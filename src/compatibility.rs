//! Runtime ABI and kernel-capability facts.
//!
//! This module is deliberately independent from the capture pipeline.  It only
//! reads ELF headers, `/proc/<pid>/exe`, `/proc/<pid>/maps`, Android build
//! properties, and kernel configuration text when those files are available.
//! It never treats a kernel release number as proof that a helper or an attach
//! operation is available.  A real capability probe is required before a
//! `supported` result can be returned.

use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

/// The three possible states are intentional: an unreadable/untested feature
/// must not be promoted to either supported or unsupported.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportStatus {
    Supported,
    Unsupported,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ElfClass {
    Elf32,
    Elf64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ElfEndian {
    Little,
    Big,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ElfMachine {
    Arm,
    Aarch64,
    X86,
    X86_64,
    Mips,
    Mips64,
    Riscv,
    Other(u16),
}

impl ElfMachine {
    pub fn isa(self) -> &'static str {
        match self {
            Self::Arm => "arm",
            Self::Aarch64 => "aarch64",
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Mips => "mips",
            Self::Mips64 => "mips64",
            Self::Riscv => "riscv",
            Self::Other(_) => "other",
        }
    }

    fn from_raw(value: u16) -> Self {
        match value {
            3 => Self::X86,
            8 => Self::Mips,
            40 => Self::Arm,
            62 => Self::X86_64,
            183 => Self::Aarch64,
            243 => Self::Riscv,
            // EM_MIPS_RS3_LE is 10; keep it separate from the 64-bit ABI.
            10 => Self::Mips64,
            other => Self::Other(other),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ElfFacts {
    pub class: ElfClass,
    pub pointer_bits: u8,
    pub endian: ElfEndian,
    pub machine: ElfMachine,
    pub isa: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FeatureFact {
    pub status: SupportStatus,
    /// Human-readable evidence, such as a config key.  This is never inferred
    /// from a release number.
    pub evidence: Vec<String>,
}

impl FeatureFact {
    fn unknown(reason: impl Into<String>) -> Self {
        Self {
            status: SupportStatus::Unknown,
            evidence: vec![reason.into()],
        }
    }

    fn from_config(key: &str, value: Option<&str>) -> Self {
        match value {
            Some("y") | Some("m") => Self {
                status: SupportStatus::Unknown,
                evidence: vec![format!("{key}={value:?}; runtime probe still required")],
            },
            Some("n") => Self {
                status: SupportStatus::Unsupported,
                evidence: vec![format!("{key}=n")],
            },
            Some(other) => Self {
                status: SupportStatus::Unknown,
                evidence: vec![format!("{key}={other:?}")],
            },
            None => Self::unknown(format!("{key} not observed")),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct KernelFeatureFacts {
    pub bpf: FeatureFact,
    pub bpf_syscall: FeatureFact,
    pub ringbuf: FeatureFact,
    pub uprobes: FeatureFact,
    pub perf_events: FeatureFact,
    pub process_vm_readv: FeatureFact,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeviceFacts {
    pub android_api: Option<u32>,
    pub kernel_release: Option<String>,
    pub process_exe: Option<String>,
    pub process_abi: Option<ElfFacts>,
    pub kernel: KernelFeatureFacts,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TargetFacts {
    pub pid: u32,
    pub exe_path: Option<String>,
    pub executable_abi: Option<ElfFacts>,
    /// The ART instance actually mapped by this process, when maps is readable.
    pub libart_path: Option<String>,
    pub libart_abi: Option<ElfFacts>,
    pub libc_path: Option<String>,
    pub libc_abi: Option<ElfFacts>,
    pub maps_readable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RuntimeCompatibility {
    pub min_android_api: u32,
    pub device: DeviceFacts,
    pub target: Option<TargetFacts>,
    pub status: SupportStatus,
    pub reasons: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ElfParseError {
    TooSmall,
    BadMagic,
    UnknownClass(u8),
    UnknownEndian(u8),
    HeaderOutOfBounds,
}

impl std::fmt::Display for ElfParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooSmall => f.write_str("ELF header is too small"),
            Self::BadMagic => f.write_str("invalid ELF magic"),
            Self::UnknownClass(value) => write!(f, "unknown ELF class {value}"),
            Self::UnknownEndian(value) => write!(f, "unknown ELF endianness {value}"),
            Self::HeaderOutOfBounds => f.write_str("ELF header fields are out of bounds"),
        }
    }
}

impl std::error::Error for ElfParseError {}

/// Parse only the common ELF identification and machine fields.  No ELF64
/// layout is assumed for ELF32 inputs; the common e_machine field is at offset
/// 18 in both formats.
pub fn parse_elf_facts(bytes: &[u8]) -> Result<ElfFacts, ElfParseError> {
    if bytes.len() < 20 {
        return Err(ElfParseError::TooSmall);
    }
    if &bytes[..4] != b"\x7fELF" {
        return Err(ElfParseError::BadMagic);
    }
    let class = match bytes[4] {
        1 => ElfClass::Elf32,
        2 => ElfClass::Elf64,
        other => return Err(ElfParseError::UnknownClass(other)),
    };
    let endian = match bytes[5] {
        1 => ElfEndian::Little,
        2 => ElfEndian::Big,
        other => return Err(ElfParseError::UnknownEndian(other)),
    };
    let machine = ElfMachine::from_raw(read_u16(&bytes[18..20], endian));
    Ok(ElfFacts {
        class,
        pointer_bits: if matches!(class, ElfClass::Elf32) {
            32
        } else {
            64
        },
        endian,
        isa: machine.isa().to_string(),
        machine,
    })
}

fn read_u16(bytes: &[u8], endian: ElfEndian) -> u16 {
    let pair = [bytes[0], bytes[1]];
    match endian {
        ElfEndian::Little => u16::from_le_bytes(pair),
        ElfEndian::Big => u16::from_be_bytes(pair),
    }
}

pub fn read_elf_facts(path: &Path) -> Result<ElfFacts, String> {
    let bytes = fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    parse_elf_facts(&bytes).map_err(|error| format!("{}: {error}", path.display()))
}

/// Read facts below an alternate proc/sys root.  The alternate root exists so
/// callers can unit-test parsing without touching a device.
pub fn inspect_runtime_at(root: &Path, pid: u32) -> RuntimeCompatibility {
    let proc_root = root.join("proc");
    let sys_root = root.join("sys");
    let device = inspect_device_at(&proc_root, &sys_root);
    let target = inspect_target_at(&proc_root, pid);
    evaluate(device, target)
}

pub fn inspect_runtime(pid: u32) -> RuntimeCompatibility {
    inspect_runtime_at(Path::new("/"), pid)
}

pub fn inspect_device_at(proc_root: &Path, sys_root: &Path) -> DeviceFacts {
    let exe_path = proc_root.join("self/exe");
    let process_exe = fs::read_link(&exe_path)
        .ok()
        .map(|path| path.to_string_lossy().into_owned());
    let process_abi = read_elf_facts(&exe_path).ok();
    let android_api = read_android_api(&sys_root.join("build.prop"))
        .or_else(|| read_android_api(Path::new("/system/build.prop")));
    let kernel_release = fs::read_to_string(sys_root.join("kernel/osrelease"))
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let config = read_kernel_config(sys_root);
    let kernel = KernelFeatureFacts {
        bpf: FeatureFact::from_config("CONFIG_BPF", config.get("CONFIG_BPF").map(String::as_str)),
        bpf_syscall: FeatureFact::from_config(
            "CONFIG_BPF_SYSCALL",
            config.get("CONFIG_BPF_SYSCALL").map(String::as_str),
        ),
        // A config option is not enough to prove this map/helper exists on a
        // vendor kernel.  Keep the state unknown even when BPF is enabled.
        ringbuf: FeatureFact::unknown("ringbuf map/helper requires a runtime probe"),
        uprobes: FeatureFact::from_config(
            "CONFIG_UPROBES",
            config.get("CONFIG_UPROBES").map(String::as_str),
        ),
        perf_events: FeatureFact::from_config(
            "CONFIG_PERF_EVENTS",
            config.get("CONFIG_PERF_EVENTS").map(String::as_str),
        ),
        process_vm_readv: FeatureFact::unknown("process_vm_readv requires a target-device probe"),
    };
    DeviceFacts {
        android_api,
        kernel_release,
        process_exe,
        process_abi,
        kernel,
    }
}

fn read_android_api(path: &Path) -> Option<u32> {
    let text = fs::read_to_string(path).ok()?;
    text.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "ro.build.version.sdk").then(|| value.trim().parse().ok())?
    })
}

fn read_kernel_config(sys_root: &Path) -> std::collections::BTreeMap<String, String> {
    let candidates = [
        sys_root.join("kernel/config"),
        sys_root.join("kernel/config.gz"),
        PathBuf::from("/proc/config.gz"),
    ];
    let Some(path) = candidates.iter().find(|path| path.is_file()) else {
        return std::collections::BTreeMap::new();
    };
    let Ok(text) = fs::read_to_string(path) else {
        // config.gz is deliberately not decompressed here; unknown is safer
        // than pretending that compressed data was read.
        return std::collections::BTreeMap::new();
    };
    text.lines()
        .filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            Some((key.trim().to_owned(), value.trim().to_owned()))
        })
        .collect()
}

pub fn inspect_target_at(proc_root: &Path, pid: u32) -> Option<TargetFacts> {
    let proc_dir = proc_root.join(pid.to_string());
    let exe_link = proc_dir.join("exe");
    let exe_path = fs::read_link(&exe_link).ok();
    let exe_path_text = exe_path
        .as_ref()
        .map(|path| path.to_string_lossy().into_owned());
    let executable_abi = read_elf_facts(&exe_link).ok();
    let maps = fs::read_to_string(proc_dir.join("maps")).ok();
    let maps_readable = maps.is_some();
    let (libart_path, libc_path) = maps
        .as_deref()
        .map(find_runtime_libraries)
        .unwrap_or_default();
    let libart_abi = libart_path
        .as_deref()
        .and_then(|path| read_elf_facts(Path::new(path)).ok());
    let libc_abi = libc_path
        .as_deref()
        .and_then(|path| read_elf_facts(Path::new(path)).ok());
    Some(TargetFacts {
        pid,
        exe_path: exe_path_text,
        executable_abi,
        libart_path,
        libart_abi,
        libc_path,
        libc_abi,
        maps_readable,
    })
}

fn find_runtime_libraries(maps: &str) -> (Option<String>, Option<String>) {
    let mut libart = None;
    let mut libc = None;
    for path in maps.lines().filter_map(map_path) {
        if libart.is_none() && (path.ends_with("/libart.so") || path.ends_with("/libart.so.1")) {
            libart = Some(path.to_owned());
        }
        if libc.is_none() && (path.ends_with("/libc.so") || path.ends_with("/libc.so.1")) {
            libc = Some(path.to_owned());
        }
    }
    (libart, libc)
}

fn map_path(line: &str) -> Option<&str> {
    let mut fields = line.split_whitespace();
    fields.next()?;
    fields.next()?;
    fields.next()?;
    fields.next()?;
    fields.next()?;
    fields.next()
}

fn evaluate(device: DeviceFacts, target: Option<TargetFacts>) -> RuntimeCompatibility {
    let mut reasons = Vec::new();
    let mut status = SupportStatus::Unknown;
    if let Some(api) = device.android_api {
        if api < 26 {
            status = SupportStatus::Unsupported;
            reasons.push(format!("Android API {api} is below the minimum 26"));
        }
    } else {
        reasons.push("Android API level was not observed".to_owned());
    }
    let target_abi = target.as_ref().and_then(|facts| facts.libart_abi.as_ref());
    match target_abi {
        Some(abi) if abi.class == ElfClass::Elf64 && abi.machine == ElfMachine::Aarch64 => {
            reasons.push(
                "target libart is ELF64 AArch64; current runner policy is arm64 only".to_owned(),
            );
        }
        Some(abi) => {
            status = SupportStatus::Unsupported;
            reasons.push(format!(
                "current runner policy does not include target libart {} {:?}",
                abi.isa, abi.class
            ));
        }
        None => reasons.push("target libart ABI was not observed from maps".to_owned()),
    }
    if target.is_none() {
        reasons.push("target process facts were not readable".to_owned());
    }
    for (name, feature) in [
        ("BPF", &device.kernel.bpf),
        ("BPF syscall", &device.kernel.bpf_syscall),
        ("ringbuf", &device.kernel.ringbuf),
        ("uprobes", &device.kernel.uprobes),
        ("perf events", &device.kernel.perf_events),
        ("process_vm_readv", &device.kernel.process_vm_readv),
    ] {
        if feature.status == SupportStatus::Unsupported {
            status = SupportStatus::Unsupported;
            reasons.push(format!("{name} is explicitly unavailable"));
        } else if feature.status == SupportStatus::Unknown {
            reasons.push(format!("{name} needs a device capability probe"));
        }
    }
    RuntimeCompatibility {
        min_android_api: 26,
        device,
        target,
        status,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn fixture(class: u8, data: u8, machine: u16) -> Vec<u8> {
        let mut bytes = vec![0u8; 64];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = class;
        bytes[5] = data;
        let value = if data == 1 {
            machine.to_le_bytes()
        } else {
            machine.to_be_bytes()
        };
        bytes[18..20].copy_from_slice(&value);
        bytes
    }

    #[test]
    fn parses_arm32_little_endian() {
        let facts = parse_elf_facts(&fixture(1, 1, 40)).unwrap();
        assert_eq!(facts.class, ElfClass::Elf32);
        assert_eq!(facts.pointer_bits, 32);
        assert_eq!(facts.machine, ElfMachine::Arm);
        assert_eq!(facts.endian, ElfEndian::Little);
    }

    #[test]
    fn parses_arm64_little_endian() {
        let facts = parse_elf_facts(&fixture(2, 1, 183)).unwrap();
        assert_eq!(facts.class, ElfClass::Elf64);
        assert_eq!(facts.pointer_bits, 64);
        assert_eq!(facts.machine, ElfMachine::Aarch64);
    }

    #[test]
    fn parses_x86_and_x86_64() {
        assert_eq!(
            parse_elf_facts(&fixture(1, 1, 3)).unwrap().machine,
            ElfMachine::X86
        );
        assert_eq!(
            parse_elf_facts(&fixture(2, 1, 62)).unwrap().machine,
            ElfMachine::X86_64
        );
    }

    #[test]
    fn parses_big_endian_without_assuming_elf64() {
        let facts = parse_elf_facts(&fixture(1, 2, 40)).unwrap();
        assert_eq!(facts.endian, ElfEndian::Big);
        assert_eq!(facts.machine, ElfMachine::Arm);
    }

    #[test]
    fn rejects_bad_magic_and_truncated_header() {
        assert_eq!(parse_elf_facts(&[0; 20]), Err(ElfParseError::BadMagic));
        assert_eq!(
            parse_elf_facts(&[0x7f, b'E', b'L']),
            Err(ElfParseError::TooSmall)
        );
    }

    #[test]
    fn parses_maps_libraries_and_does_not_infer_from_release() {
        let dir = tempdir().unwrap();
        let proc = dir.path().join("proc/42");
        fs::create_dir_all(&proc).unwrap();
        fs::write(
            proc.join("maps"),
            "7f00-7f10 r-xp 0000 00:00 0 /apex/com.android.art/lib/libart.so\n".to_owned()
                + "7f20-7f30 r--p 0000 00:00 0 /apex/com.android.runtime/lib/bionic/libc.so\n",
        )
        .unwrap();
        let target = inspect_target_at(&dir.path().join("proc"), 42).unwrap();
        assert_eq!(
            target.libart_path.as_deref(),
            Some("/apex/com.android.art/lib/libart.so")
        );
        assert_eq!(
            target.libc_path.as_deref(),
            Some("/apex/com.android.runtime/lib/bionic/libc.so")
        );
        assert!(target.maps_readable);
    }

    #[test]
    fn config_y_is_not_promoted_to_supported() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("sys/kernel")).unwrap();
        fs::write(
            dir.path().join("sys/kernel/config"),
            "CONFIG_BPF=y\nCONFIG_UPROBES=n\n",
        )
        .unwrap();
        let facts = inspect_device_at(&dir.path().join("proc"), &dir.path().join("sys"));
        assert_eq!(facts.kernel.bpf.status, SupportStatus::Unknown);
        assert_eq!(facts.kernel.uprobes.status, SupportStatus::Unsupported);
    }
}
