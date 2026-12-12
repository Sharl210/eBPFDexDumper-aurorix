use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

static JSONL_WRITER: OnceLock<Mutex<std::fs::File>> = OnceLock::new();
static JSONL_RUN_ID: OnceLock<String> = OnceLock::new();
static EVENT_SINK: OnceLock<Mutex<Option<Box<dyn EventSink>>>> = OnceLock::new();
static RUN_LOG: OnceLock<Mutex<Option<std::fs::File>>> = OnceLock::new();
static ATOMIC_WRITE_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(any(target_os = "android", target_os = "linux"))]
static REMOTE_PAGE_SIZE: OnceLock<usize> = OnceLock::new();

/// Consumer for run events when the core is driven as a library instead of a CLI.
///
/// The CLI keeps emitting newline-delimited JSON on the reserved stdout stream;
/// an in-process caller instead installs a sink and receives the same `Value`
/// before serialization, so no pipe, parsing or process boundary is involved.
pub trait EventSink: Send + 'static {
    fn on_event(&self, event: &str, run_id: &str, fields: &serde_json::Value);
}

/// Sink that writes length-prefixed JSON frames into an inherited file
/// descriptor, so the caller reads structured events without reserving stdout.
pub struct FdEventSink {
    writer: Mutex<std::fs::File>,
}

impl FdEventSink {
    /// Takes ownership of `fd`. The descriptor stays open for the process
    /// lifetime; a zero-length frame is written only by `close_with_end_marker`.
    pub fn from_raw_fd(fd: std::os::fd::RawFd) -> Self {
        use std::os::fd::FromRawFd;
        // SAFETY: the caller passes a writable descriptor it owns and grants to us.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        Self {
            writer: Mutex::new(file),
        }
    }

    /// Writes the zero-length terminator that marks an orderly end of stream.
    pub fn close_with_end_marker(&self) {
        if let Ok(mut writer) = self.writer.lock() {
            let _ = crate::frame::write_frame(&mut *writer, &[]);
        }
    }
}

/// Sink that appends frames to a file, flushing after each one.
///
/// A file is used instead of an inherited descriptor because Android's `su` does
/// not forward arbitrary descriptors, and sharing stdout with the shell lets its
/// own messages corrupt the frame stream. The host tails this file while the run
/// is live.
pub struct FileEventSink {
    writer: Mutex<std::fs::File>,
}

impl FileEventSink {
    pub fn create(path: &std::path::Path) -> std::io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        Ok(Self {
            writer: Mutex::new(file),
        })
    }

    /// Writes the zero-length terminator that marks an orderly end of stream.
    pub fn close_with_end_marker(&self) {
        if let Ok(mut writer) = self.writer.lock() {
            let _ = crate::frame::write_frame(&mut *writer, &[]);
        }
    }
}

impl EventSink for FileEventSink {
    fn on_event(&self, event: &str, run_id: &str, fields: &serde_json::Value) {
        let mut frame = fields.clone();
        let Some(object) = frame.as_object_mut() else {
            return;
        };
        object.insert("schema_version".into(), serde_json::json!(1));
        object.insert("run_id".into(), serde_json::json!(run_id));
        object.insert("event".into(), serde_json::json!(event));
        let Ok(payload) = serde_json::to_vec(&frame) else {
            return;
        };
        if let Ok(mut writer) = self.writer.lock() {
            let _ = crate::frame::write_frame(&mut *writer, &payload);
        }
    }
}

impl EventSink for FdEventSink {
    fn on_event(&self, event: &str, run_id: &str, fields: &serde_json::Value) {
        let mut frame = fields.clone();
        let Some(object) = frame.as_object_mut() else {
            return;
        };
        object.insert("schema_version".into(), serde_json::json!(1));
        object.insert("run_id".into(), serde_json::json!(run_id));
        object.insert("event".into(), serde_json::json!(event));
        let Ok(payload) = serde_json::to_vec(&frame) else {
            return;
        };
        if let Ok(mut writer) = self.writer.lock() {
            let _ = crate::frame::write_frame(&mut *writer, &payload);
        }
    }
}

/// Install the in-process event sink. Call once, before starting a run.
///
/// Installing a sink does not redirect fd 1: a library caller keeps normal stdout
/// for diagnostics, while the CLI's `configure_jsonl_stdout` remains the only
/// path that reserves fd 1 for JSONL.
pub fn install_event_sink(sink: Box<dyn EventSink>) {
    let slot = EVENT_SINK.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(sink);
    }
    assign_run_id();
}

/// Assign the run identifier shared by the CLI writer and the in-process sink.
///
/// Idempotent: the first caller wins, so a caller may install a sink or configure
/// JSONL in either order.
pub fn assign_run_id() -> &'static str {
    JSONL_RUN_ID.get_or_init(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        format!("{}-{nanos:x}", std::process::id())
    })
}

/// Redirect ordinary stdout diagnostics to stderr and reserve the original
/// stdout stream for JSONL events. Call once, before starting a run.
pub fn configure_jsonl_stdout() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::FromRawFd;
        std::io::stdout().flush()?;
        let event_fd = unsafe { libc::dup(libc::STDOUT_FILENO) };
        if event_fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if unsafe { libc::dup2(libc::STDERR_FILENO, libc::STDOUT_FILENO) } < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(event_fd) };
            return Err(err.into());
        }
        let writer = unsafe { std::fs::File::from_raw_fd(event_fd) };
        let _ = JSONL_WRITER.set(Mutex::new(writer));
    }
    #[cfg(not(unix))]
    anyhow::bail!("JSONL stdout separation is supported only on Unix platforms");

    assign_run_id();
    Ok(())
}

/// Opens `<output>/run.log` and enables a plain-text archive of the run.
///
/// The JSONL stream is machine-facing and bounded by what the UI shows; this log
/// is the record a user keeps after the run, so it uses readable lines instead of
/// frames and is written for every event the core emits.
pub fn open_run_log(dir: &std::path::Path) -> std::io::Result<()> {
    let path = dir.join("run.log");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;
    let slot = RUN_LOG.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(file);
    }
    Ok(())
}

/// Appends one human-readable line to the run log when it is open.
fn append_run_log(line: &str) {
    let Some(slot) = RUN_LOG.get() else {
        return;
    };
    if let Ok(mut guard) = slot.lock() {
        if let Some(file) = guard.as_mut() {
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }
    }
}

pub fn emit_jsonl_event(event: &str, mut fields: serde_json::Value) {
    if !fields.is_object() {
        fields = serde_json::json!({"data": fields});
    }
    // Read the summary before mutating the object: an immutable borrow cannot
    // coexist with the mutable one taken below.
    let summary = fields
        .get("message")
        .and_then(serde_json::Value::as_str)
        .or_else(|| fields.get("path").and_then(serde_json::Value::as_str))
        .map(str::to_owned)
        .unwrap_or_default();
    append_run_log(&format!("{event}\t{summary}"));

    let Some(object) = fields.as_object_mut() else {
        return;
    };
    let run_id = assign_run_id();
    object.insert("schema_version".into(), serde_json::json!(1));
    object.insert("run_id".into(), serde_json::json!(run_id));
    object.insert("event".into(), serde_json::json!(event));

    if let Some(sink) = EVENT_SINK.get() {
        if let Ok(guard) = sink.lock() {
            if let Some(sink) = guard.as_ref() {
                sink.on_event(event, run_id, &fields);
            }
        }
    }

    let Some(writer) = JSONL_WRITER.get() else {
        return;
    };
    if let Ok(mut writer) = writer.lock() {
        if serde_json::to_writer(&mut *writer, &fields).is_ok() {
            let _ = writer.write_all(b"\n");
            let _ = writer.flush();
        }
    }
}

fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h = [
        0x6a09e667u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let remainder = input.chunks_exact(64).remainder();
    let mut tail = [0u8; 128];
    tail[..remainder.len()].copy_from_slice(remainder);
    tail[remainder.len()] = 0x80;
    let padded_len = if remainder.len() + 1 + 8 <= 64 {
        64
    } else {
        128
    };
    tail[padded_len - 8..padded_len].copy_from_slice(&bit_len.to_be_bytes());
    for block in input
        .chunks_exact(64)
        .chain(tail[..padded_len].chunks_exact(64))
    {
        let mut w = [0u32; 64];
        for (idx, word) in block.chunks_exact(4).take(16).enumerate() {
            w[idx] = u32::from_be_bytes(word.try_into().expect("4-byte word"));
        }
        for idx in 16..64 {
            let s0 =
                w[idx - 15].rotate_right(7) ^ w[idx - 15].rotate_right(18) ^ (w[idx - 15] >> 3);
            let s1 = w[idx - 2].rotate_right(17) ^ w[idx - 2].rotate_right(19) ^ (w[idx - 2] >> 10);
            w[idx] = w[idx - 16]
                .wrapping_add(s0)
                .wrapping_add(w[idx - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for idx in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(choice)
                .wrapping_add(K[idx])
                .wrapping_add(w[idx]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(majority);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (dst, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *dst = dst.wrapping_add(value);
        }
    }
    let mut result = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(result, "{word:08x}");
    }
    result
}

fn write_atomically(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = parent.join(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        ATOMIC_WRITE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    let result = (|| {
        file.write_all(contents)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod sha256_tests {
    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            super::sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            super::sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            super::sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }
}

#[cfg(any(test, target_os = "android", target_os = "linux"))]
fn drain_until_idle(
    mut consume_one: impl FnMut() -> bool,
    mut keep_finalizing: impl FnMut() -> bool,
) {
    while keep_finalizing() && consume_one() {}
}

#[cfg(test)]
mod finalization_tests {
    use super::MemoryRead;

    #[test]
    fn memory_read_preserves_hole_ranges_and_merges_adjacent_reads() {
        let mut read = MemoryRead::zeroed(16);
        read.record(0..4);
        read.record(8..16);
        assert!(!read.is_complete());
        assert!(read.range_is_covered(0..4));
        assert!(!read.range_is_covered(0..12));
        assert_eq!(read.contiguous_prefix_len(), 4);
        read.record(4..8);
        assert!(read.is_complete());
        assert_eq!(read.ranges, vec![0..16]);
    }

    #[test]
    fn memory_read_merges_overlapping_ranges_in_sorted_order() {
        let mut read = MemoryRead::zeroed(32);
        read.record(12..20);
        read.record(0..8);
        read.record(6..14);
        read.record(24..32);
        read.record(20..24);
        assert_eq!(read.ranges, vec![0..32]);
        assert!(read.is_complete());
    }

    #[test]
    fn memory_read_truncate_clips_coverage_and_slice_rebases_ranges() {
        let mut read = MemoryRead::new((0u8..16).collect(), vec![0..5, 8..16]);
        read.truncate(10);
        assert_eq!(read.bytes.len(), 10);
        assert_eq!(read.ranges, vec![0..5, 8..10]);
        let slice = read.slice(2..9);
        assert_eq!(slice.bytes, vec![2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(slice.ranges, vec![0..3, 6..7]);
        assert!(!slice.is_complete());
    }

    #[test]
    fn memory_read_append_offsets_coverage_without_filling_prior_hole() {
        let mut read = MemoryRead::new(vec![1, 2, 0, 0], vec![0..2]);
        read.append(MemoryRead::new(vec![5, 6], vec![0..2]));
        assert_eq!(read.bytes, vec![1, 2, 0, 0, 5, 6]);
        assert_eq!(read.ranges, vec![0..2, 4..6]);
        assert!(!read.is_complete());
    }

    #[test]
    fn final_drain_consumes_more_than_one_batch() {
        let mut queued = 5000;
        super::drain_until_idle(
            || {
                if queued == 0 {
                    return false;
                }
                queued -= 1;
                true
            },
            || true,
        );
        assert_eq!(queued, 0);
    }

    #[test]
    fn final_drain_honors_forced_stop() {
        let mut consumed = 0;
        super::drain_until_idle(
            || {
                consumed += 1;
                true
            },
            || false,
        );
        assert_eq!(consumed, 0);
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct MemoryRead {
    bytes: Vec<u8>,
    /// Sorted, non-overlapping half-open byte intervals successfully read.
    ranges: Vec<std::ops::Range<usize>>,
}

impl MemoryRead {
    fn empty() -> Self {
        Self {
            bytes: Vec::new(),
            ranges: Vec::new(),
        }
    }

    fn zeroed(len: usize) -> Self {
        Self {
            bytes: vec![0; len],
            ranges: Vec::new(),
        }
    }

    fn complete(bytes: Vec<u8>) -> Self {
        let len = bytes.len();
        Self {
            bytes,
            ranges: (len > 0).then_some(0..len).into_iter().collect(),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn new(bytes: Vec<u8>, ranges: Vec<std::ops::Range<usize>>) -> Self {
        let mut read = Self {
            bytes,
            ranges: Vec::new(),
        };
        for range in ranges {
            read.record(range);
        }
        read
    }

    fn is_complete(&self) -> bool {
        self.bytes.is_empty()
            || (self.ranges.len() == 1
                && self.ranges[0].start == 0
                && self.ranges[0].end == self.bytes.len())
    }

    fn range_is_covered(&self, wanted: std::ops::Range<usize>) -> bool {
        if wanted.start > wanted.end || wanted.end > self.bytes.len() {
            return false;
        }
        wanted.start == wanted.end
            || self
                .ranges
                .iter()
                .any(|r| r.start <= wanted.start && r.end >= wanted.end)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn contiguous_prefix_len(&self) -> usize {
        self.ranges
            .first()
            .filter(|r| r.start == 0)
            .map_or(0, |r| r.end)
    }

    fn record(&mut self, range: std::ops::Range<usize>) {
        let start = range.start.min(self.bytes.len());
        let end = range.end.min(self.bytes.len());
        if start >= end {
            return;
        }
        let mut merged = Vec::with_capacity(self.ranges.len() + 1);
        let mut current = start..end;
        let mut inserted = false;
        for existing in self.ranges.drain(..) {
            if existing.end < current.start {
                merged.push(existing);
            } else if current.end < existing.start {
                if !inserted {
                    merged.push(current.clone());
                    inserted = true;
                }
                merged.push(existing);
            } else {
                current.start = current.start.min(existing.start);
                current.end = current.end.max(existing.end);
            }
        }
        if !inserted {
            merged.push(current);
        }
        self.ranges = merged;
    }

    fn truncate(&mut self, len: usize) {
        self.bytes.truncate(len);
        self.ranges = self
            .ranges
            .iter()
            .filter_map(|r| {
                let start = r.start.min(len);
                let end = r.end.min(len);
                (start < end).then_some(start..end)
            })
            .collect();
    }

    fn resize_to(&mut self, len: usize) {
        if len < self.bytes.len() {
            self.truncate(len);
        } else {
            self.bytes.resize(len, 0);
        }
    }

    fn slice(&self, range: std::ops::Range<usize>) -> Self {
        let start = range.start.min(self.bytes.len());
        let end = range.end.min(self.bytes.len()).max(start);
        let mut out = Self::zeroed(end - start);
        out.bytes.copy_from_slice(&self.bytes[start..end]);
        for covered in &self.ranges {
            let lo = covered.start.max(start);
            let hi = covered.end.min(end);
            if lo < hi {
                out.record(lo - start..hi - start);
            }
        }
        out
    }

    fn append(&mut self, other: Self) {
        let base = self.bytes.len();
        self.bytes.extend_from_slice(&other.bytes);
        for range in other.ranges {
            self.record(base + range.start..base + range.end);
        }
    }

    fn missing_ranges(&self) -> Vec<std::ops::Range<usize>> {
        let mut missing = Vec::new();
        let mut cursor = 0;
        for range in &self.ranges {
            if cursor < range.start {
                missing.push(cursor..range.start);
            }
            cursor = range.end;
        }
        if cursor < self.bytes.len() {
            missing.push(cursor..self.bytes.len());
        }
        missing
    }
}

#[derive(Clone, Debug)]
pub struct DumpConfig {
    pub uid: u32,
    pub pid: Option<u32>,
    pub package_name: Option<String>,
    pub libart: PathBuf,
    pub out: PathBuf,
    pub trace: bool,
    pub auto_fix: bool,
    pub execute_offset: Option<u64>,
    pub nterp_offset: Option<u64>,
    pub register_natives_offset: Option<u64>,
    pub runtime_layout: Option<crate::art::ArtRuntimeLayout>,
    pub debug_layout: bool,
    pub code_item_fallback: bool,
    pub maps_scan: bool,
    pub native_buffer_scan: bool,
    pub native_elf_scan: bool,
    /// End the run automatically once the target process exits.
    pub auto_stop: bool,
    /// Wait for the target process before attaching probes, instead of failing
    /// fast when it is absent. The APK host uses this: it launches the target
    /// itself, so the process appears shortly after the run starts.
    pub wait_for_target: bool,
    pub probe_mode: ProbeMode,
    pub libc: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeMode {
    Full,
    Lifecycle,
    MapsOnly,
}

impl ProbeMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Lifecycle => "lifecycle",
            Self::MapsOnly => "maps-only",
        }
    }

    pub fn uses_bpf(self) -> bool {
        !matches!(self, Self::MapsOnly)
    }

    pub fn attaches_interpreter(self) -> bool {
        matches!(self, Self::Full)
    }

    pub fn attaches_lifecycle(self) -> bool {
        matches!(self, Self::Full | Self::Lifecycle)
    }

    pub fn attaches_native_buffer(self) -> bool {
        matches!(self, Self::Full)
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
mod imp {
    use super::{sha256_hex, write_atomically, DumpConfig, MemoryRead};
    use crate::{
        art,
        dex::{DexError, DexParser},
        fix, shutdown,
    };
    use anyhow::{Context, Result};
    use aya::maps::{HashMap as AyaHashMap, MapData, RingBuf};
    use aya::programs::{ProgramError, UProbe};
    use aya::{include_bytes_aligned, Btf, EbpfLoader, Pod};
    use object::Endianness;
    use serde::Serialize;
    use sha1::{Digest, Sha1};
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Arc, RwLock};
    use std::thread;
    use std::time::Duration;

    const BPF_OBJECT: &[u8] =
        include_bytes_aligned!(concat!(env!("OUT_DIR"), "/bpf_arm64_bpfel.o"));
    const DEX_CHUNK_HEADER_SIZE: usize = 24;
    const METHOD_EVENT_HEADER_SIZE: usize = 40;
    const READ_FAILURE_HEADER_SIZE: usize = 24;
    const LAYOUT_DEBUG_EVENT_SIZE: usize = 40;
    const NATIVE_BUFFER_EVENT_SIZE: usize = 32;
    const DEX_HEADER_FILE_SIZE_OFFSET: usize = 0x20;
    const DEX_HEADER_SIZE_OFFSET: usize = 0x24;
    const DEX_HEADER_ENDIAN_TAG_OFFSET: usize = 0x28;
    const DEX_HEADER_MAP_OFF_OFFSET: usize = 0x34;
    const DEX_HEADER_SIZE: u32 = 0x70;
    const DEX_ENDIAN_CONSTANT: u32 = 0x1234_5678;
    const MAX_DEX_FILE_SIZE: u32 = 0x4000_0000;
    const ELF64_HEADER_SIZE: u32 = 0x40;
    const ELF64_PROGRAM_HEADER_SIZE: u16 = 0x38;
    const ELF_ET_DYN: u16 = 3;
    const ELF_EM_AARCH64: u16 = 183;
    const ELF_PT_LOAD: u32 = 1;
    const MAX_NATIVE_ELF_SIZE: u64 = 256 * 1024 * 1024;
    const NATIVE_ELF_BACKSCAN_LIMIT: u64 = 1024 * 1024;
    const NATIVE_ELF_SCAN_LIMIT: u64 = 4 * 1024 * 1024;
    const CODE_ITEM_BACKSCAN_LIMIT: u64 = 64 * 1024 * 1024;
    const CODE_ITEM_BACKSCAN_STEP: u64 = 0x1000;
    const MAPS_SCAN_MAX_REGION: u64 = 512 * 1024 * 1024;
    const NATIVE_BUFFER_SCAN_LIMIT: u64 = 64 * 1024 * 1024;
    const NATIVE_BUFFER_SCAN_STEP: u64 = 0x1000;
    fn keep_running() -> bool {
        shutdown::keep_running()
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    struct BpfConfig {
        uid: u32,
        pid: i32,
        code_item_fallback: u32,
        debug_layout: u32,
        native_buffer_scan: u32,
        reserved: u32,
    }

    unsafe impl Pod for BpfConfig {}

    unsafe impl Pod for art::ArtRuntimeLayout {}

    #[derive(Clone, Debug, Serialize)]
    struct MethodCodeRecord {
        name: String,
        method_idx: u32,
        code: String,
    }

    /// One captured RegisterNatives entry. `fn_ptr` is an absolute runtime
    /// address, resolved to a module-relative offset when symbols are written.
    #[derive(Clone, Debug)]
    struct JniMethod {
        pid: u32,
        fn_ptr: u64,
        name: String,
        sig: String,
    }

    struct DumpState {
        output_dir: PathBuf,
        /// Target package, used to decide whether a captured DEX belongs to the
        /// app being dumped (see `dex_belongs_to_target`).
        target_package: Option<String>,
        trace: bool,
        native_buffer_scan: bool,
        native_elf_scan: bool,
        dex_cache: RwLock<HashMap<(u32, u64), Vec<u8>>>,
        ambiguous_dex: RwLock<HashSet<(u32, u64)>>,
        native_elf_cache: RwLock<HashSet<(u32, u64)>>,
        dex_sizes: RwLock<HashMap<(u32, u64), u32>>,
        pending_dex: RwLock<HashMap<(u32, u64), DexRecvState>>,
        method_records: RwLock<HashMap<(u32, u64), Vec<MethodCodeRecord>>>,
        method_sig_cache: RwLock<HashMap<(u32, u64, u32), String>>,
        maps_cache: RwLock<HashMap<u32, MapsRegions>>,
        layout_events_seen: RwLock<HashSet<(u32, u64, u32, u32)>>,
        jni_methods: RwLock<Vec<JniMethod>>,
        /// Native buffer event rate limiter: (count, reset_time)
        native_buffer_budget: std::sync::Mutex<(u32, std::time::Instant)>,
        captures_sealed: std::sync::Mutex<bool>,
        /// Monotonic count of files written, plus the moment the count last
        /// changed. Used to decide that a run has finished producing output.
        produced: std::sync::atomic::AtomicU64,
        last_output_at: std::sync::Mutex<std::time::Instant>,
        /// Component factories whose constructor was observed running.
        factories: RwLock<Vec<crate::application::LiveComponentFactory>>,
        /// Distinct DEX addresses ART registered, used to state how much of the
        /// runtime was actually observed when reporting the Application.
        registered_dexes: RwLock<HashSet<(u32, u64)>>,
        /// Application subclasses whose constructor was actually observed.
        live_applications: RwLock<Vec<crate::application::LiveApplication>>,
        /// Application subclasses already recorded, so repeats are not appended.
        live_seen: RwLock<HashSet<String>>,
    }

    #[derive(Default, Clone, Debug)]
    struct MapsRegions {
        regions: Vec<MapsEntry>,
    }

    #[derive(Clone, Debug)]
    struct MapsEntry {
        start: u64,
        end: u64,
        path: String,
    }

    impl MapsRegions {
        fn refresh(&mut self, pid: u32) {
            let Ok(content) = fs::read_to_string(format!("/proc/{pid}/maps")) else {
                return;
            };
            let mut new_regions = Vec::new();
            for line in content.lines() {
                if let Some(entry) = parse_maps_entry(line) {
                    new_regions.push(entry);
                }
            }
            new_regions.sort_by_key(|r| r.start);
            self.regions = new_regions;
        }

        fn lookup(&self, addr: u64) -> Option<&str> {
            let idx = self.regions.partition_point(|r| r.start <= addr);
            if idx == 0 {
                return None;
            }
            let r = &self.regions[idx - 1];
            if addr < r.end {
                Some(r.path.as_str())
            } else {
                None
            }
        }

        fn range_is_exclusively_system(&self, start: u64, size: u32) -> bool {
            let Some(end) = start.checked_add(size as u64) else {
                return false;
            };
            let mut cursor = start;
            for region in &self.regions {
                if region.end <= cursor {
                    continue;
                }
                if region.start > cursor || cursor >= end {
                    break;
                }
                if !crate::platform::is_system_dex_path(&region.path) {
                    return false;
                }
                cursor = region.end.min(end);
                if cursor == end {
                    return true;
                }
            }
            false
        }
    }

    #[derive(Clone, Debug)]
    struct DexRecvState {
        total: u32,
        /// Sorted, non-overlapping half-open intervals `[start, end)` of bytes
        /// that have actually been received. We track real coverage instead of
        /// just `max(end)` so a tail chunk arriving without earlier ones can't
        /// be misread as completion.
        intervals: Vec<(u32, u32)>,
        buf: Vec<u8>,
        /// When the last chunk was received, for timeout-based cleanup.
        pub last_received: std::time::Instant,
    }

    impl DexRecvState {
        fn record(&mut self, start: u32, end: u32) {
            if start >= end {
                return;
            }
            // Pass-through entries that end before `start` (no overlap, no
            // adjacency on the left).
            let mut merged = Vec::with_capacity(self.intervals.len() + 1);
            let mut new = (start, end);
            let mut i = 0;
            while i < self.intervals.len() && self.intervals[i].1 < new.0 {
                merged.push(self.intervals[i]);
                i += 1;
            }
            // Coalesce everything that overlaps or is adjacent to `new`.
            while i < self.intervals.len() && self.intervals[i].0 <= new.1 {
                new.0 = new.0.min(self.intervals[i].0);
                new.1 = new.1.max(self.intervals[i].1);
                i += 1;
            }
            merged.push(new);
            while i < self.intervals.len() {
                merged.push(self.intervals[i]);
                i += 1;
            }
            self.intervals = merged;
        }

        fn is_complete(&self) -> bool {
            matches!(self.intervals.as_slice(), [(0, end)] if *end >= self.total)
        }
    }

    impl DumpState {
        fn new(
            output_dir: PathBuf,
            target_package: Option<String>,
            trace: bool,
            native_buffer_scan: bool,
            native_elf_scan: bool,
        ) -> Self {
            Self {
                output_dir,
                target_package,
                trace,
                native_buffer_scan,
                native_elf_scan,
                dex_cache: RwLock::new(HashMap::new()),
                ambiguous_dex: RwLock::new(HashSet::new()),
                native_elf_cache: RwLock::new(HashSet::new()),
                dex_sizes: RwLock::new(HashMap::new()),
                pending_dex: RwLock::new(HashMap::new()),
                method_records: RwLock::new(HashMap::new()),
                method_sig_cache: RwLock::new(HashMap::new()),
                maps_cache: RwLock::new(HashMap::new()),
                layout_events_seen: RwLock::new(HashSet::new()),
                jni_methods: RwLock::new(Vec::new()),
                native_buffer_budget: std::sync::Mutex::new((200, std::time::Instant::now())),
                captures_sealed: std::sync::Mutex::new(false),
                produced: std::sync::atomic::AtomicU64::new(0),
                last_output_at: std::sync::Mutex::new(std::time::Instant::now()),
                factories: RwLock::new(Vec::new()),
                registered_dexes: RwLock::new(HashSet::new()),
                live_applications: RwLock::new(Vec::new()),
                live_seen: RwLock::new(HashSet::new()),
            }
        }

        /// Decides whether a captured DEX should be left out of the result.
        ///
        /// The decision uses mapping origin only, never the file's contents: a
        /// shell can place real code under any package name it likes, so "this
        /// DEX declares no class of the target" would delete genuine app code.
        /// Two facts are provable from `/proc/<pid>/maps`:
        ///
        /// - a mapping under the platform's boot-classpath directories is
        ///   platform code and nothing else lives there;
        /// - a mapping under the target's own install or data directory is the
        ///   target's code and must never be dropped.
        ///
        /// Anything else — anonymous mappings, another app's files, shared
        /// libraries — is kept. Missing an uninteresting file costs nothing;
        /// deleting the app's real code cannot be undone.
        fn dex_exclusion(&self, pid: u32, addr: u64) -> Option<String> {
            let mut cache = self.maps_cache.write().unwrap();
            let maps = cache.entry(pid).or_default();
            maps.refresh(pid);

            let path = maps.lookup(addr).unwrap_or("").to_owned();
            if let Some(package) = self.target_package.as_deref() {
                if crate::platform::is_package_owned_path(&path, package) {
                    return None;
                }
            }
            if !path.is_empty() && crate::platform::is_system_dex_path(&path) {
                return Some(format!("platform boot classpath: {path}"));
            }
            None
        }

        fn should_skip_system(&self, pid: u32, addr: u64, size: u32) -> Option<String> {
            let mut cache = self.maps_cache.write().unwrap();
            let maps = cache.entry(pid).or_default();
            maps.refresh(pid);
            if maps.range_is_exclusively_system(addr, size) {
                maps.lookup(addr).map(str::to_owned)
            } else {
                None
            }
        }

        fn handle_dex_event(&self, data: &[u8]) {
            let Some(evt) = DexEvent::parse(data) else {
                eprintln!("Dex event too short: {} bytes", data.len());
                return;
            };
            self.observe_dex(evt.pid, evt.begin, evt.size);
            // A DEX becomes visible here the moment ART registers it, which is
            // before any of its classes run. Reading its class table now finds
            // the Application subclass even when the constructor itself is AOT
            // compiled and therefore never reaches the interpreter probe.
            self.scan_application_classes(evt.pid, evt.begin, evt.size);
        }

        fn handle_dex_chunk(&self, data: &[u8]) {
            let Some(hdr) = DexChunkEvent::parse(data) else {
                eprintln!("Dex chunk event too short: {} bytes", data.len());
                return;
            };
            if !(DEX_HEADER_SIZE..=MAX_DEX_FILE_SIZE).contains(&hdr.size)
                || hdr.data_len == 0
                || hdr
                    .offset
                    .checked_add(hdr.data_len)
                    .is_none_or(|end| end > hdr.size)
            {
                return;
            }
            let key = (hdr.pid, hdr.begin);
            self.observe_dex(hdr.pid, hdr.begin, hdr.size);
            if self.ambiguous_dex.read().unwrap().contains(&key) {
                return;
            }
            let payload_start = DEX_CHUNK_HEADER_SIZE;
            let payload_end = payload_start.saturating_add(hdr.data_len as usize);
            let Some(payload) = data.get(payload_start..payload_end) else {
                eprintln!("Dex chunk payload out of bounds: {} bytes", data.len());
                return;
            };

            // A fallback read may have already assembled this DEX; ignore late
            // chunks so they don't rebuild a pending entry that never
            // re-completes (and leaves a zero-filled hole).
            let cached_match = self.dex_cache.read().unwrap().get(&key).map(|bytes| {
                bytes.get(hdr.offset as usize..(hdr.offset + hdr.data_len) as usize)
                    == Some(payload)
            });
            if let Some(matches) = cached_match {
                if !matches {
                    self.quarantine_dex(hdr.pid, hdr.begin);
                }
                return;
            }

            let maybe_complete = {
                let mut pending = self.pending_dex.write().unwrap();
                let state = pending.entry(key).or_insert_with(|| DexRecvState {
                    total: hdr.size,
                    intervals: Vec::new(),
                    buf: vec![0; hdr.size as usize],
                    last_received: std::time::Instant::now(),
                });

                let end = hdr.offset + hdr.data_len;
                let conflicts = state.intervals.iter().any(|&(start, stop)| {
                    let left = start.max(hdr.offset);
                    let right = stop.min(end);
                    left < right
                        && state.buf[left as usize..right as usize]
                            != payload[(left - hdr.offset) as usize..(right - hdr.offset) as usize]
                });
                if conflicts {
                    drop(pending);
                    self.quarantine_dex(hdr.pid, hdr.begin);
                    return;
                }

                let end = hdr.offset.saturating_add(hdr.data_len);
                if end as usize <= state.buf.len() {
                    state.buf[hdr.offset as usize..end as usize].copy_from_slice(payload);
                    state.last_received = std::time::Instant::now();
                    state.record(hdr.offset, end);
                }

                if state.is_complete() {
                    pending
                        .remove(&key)
                        .map(|state| (hdr.begin, hdr.size, state.buf))
                } else {
                    None
                }
            };

            if let Some((begin, size, bytes)) = maybe_complete {
                self.save_dex(Some(hdr.pid), begin, size, MemoryRead::complete(bytes));
            }
        }

        fn handle_method_event(&self, data: &[u8]) {
            let Some(hdr) = MethodEvent::parse(data) else {
                return;
            };
            let bytecode = if hdr.codeitem_size > 0 {
                data.get(
                    METHOD_EVENT_HEADER_SIZE..METHOD_EVENT_HEADER_SIZE + hdr.codeitem_size as usize,
                )
                .unwrap_or_default()
            } else {
                &[]
            };

            self.observe_dex(hdr.pid, hdr.begin, hdr.size);
            // Application detection runs before the ambiguous-DEX guard on
            // purpose: whether a DEX is ambiguous only affects which files get
            // saved, never whether the live Application can be identified.
            self.record_live_application(hdr.pid, hdr.begin, hdr.size, hdr.method_index);
            if self
                .ambiguous_dex
                .read()
                .unwrap()
                .contains(&(hdr.pid, hdr.begin))
            {
                return;
            }
            let method_name = self.method_name(hdr.pid, hdr.begin, hdr.method_index);

            if self.trace {
                if hdr.codeitem_size > 0 {
                    println!(
                        "{} (pid={}, dex=0x{:x}, method_idx={}, art_method=0x{:x}, bytecode_size={})",
                        method_name,
                        hdr.pid,
                        hdr.begin,
                        hdr.method_index,
                        hdr.art_method_ptr,
                        hdr.codeitem_size
                    );
                } else {
                    println!(
                        "{} (pid={}, dex=0x{:x}, method_idx={}, art_method=0x{:x})",
                        method_name, hdr.pid, hdr.begin, hdr.method_index, hdr.art_method_ptr
                    );
                }
            }

            if !bytecode.is_empty() {
                let record = MethodCodeRecord {
                    name: method_name,
                    method_idx: hdr.method_index,
                    code: hex::encode(bytecode),
                };
                self.method_records
                    .write()
                    .unwrap()
                    .entry((hdr.pid, hdr.begin))
                    .or_default()
                    .push(record);
            }
        }

        fn handle_read_failure(&self, data: &[u8]) {
            let Some(evt) = ReadFailureEvent::parse(data) else {
                eprintln!("Read failure event too short: {} bytes", data.len());
                return;
            };
            if !shutdown::keep_running() {
                return;
            }
            // process_vm_readv needs the process TGID (the BPF side already
            // emits it); also clear any TBI/PAC top-byte tag on the address.
            let begin = evt.begin & 0x00ff_ffff_ffff_ffff;
            if !(DEX_HEADER_SIZE..=MAX_DEX_FILE_SIZE).contains(&evt.size) {
                eprintln!(
                    "[dex-fallback] skip dex 0x{begin:x}: unreasonable size {} (pid={})",
                    evt.size, evt.pid
                );
                return;
            }
            // The fallback (or a chunk path) may have already assembled it.
            self.observe_dex(evt.pid, begin, evt.size);
            if self
                .dex_cache
                .read()
                .unwrap()
                .contains_key(&(evt.pid, begin))
                || self
                    .ambiguous_dex
                    .read()
                    .unwrap()
                    .contains(&(evt.pid, begin))
            {
                return;
            }
            // Expected path: bpf_probe_read_user can't fault in pages, so any DEX
            // page that isn't resident yet routes through the userspace fallback.
            // Only surface it under --trace; failures of the fallback itself stay loud.
            if self.trace {
                eprintln!(
                    "[~] dex 0x{begin:x} offset {} not resident at probe time (pid={}); fetching via process_vm_readv",
                    evt.failed_offset, evt.pid
                );
            }
            let mut read = read_remote_range(evt.pid, begin, evt.size);
            let mut out_size = evt.size;
            // Trust header sizing only when its whole prefix is readable.
            if read.range_is_covered(0..DEX_HEADER_FILE_SIZE_OFFSET + 4)
                && read.bytes.starts_with(b"dex\n")
            {
                if let Some(header_size) = le32(&read.bytes, DEX_HEADER_FILE_SIZE_OFFSET) {
                    if (DEX_HEADER_SIZE..=MAX_DEX_FILE_SIZE).contains(&header_size) {
                        if header_size as usize <= read.bytes.len() {
                            read = read.slice(0..header_size as usize);
                            out_size = header_size;
                        } else {
                            let old_len = read.bytes.len();
                            let extra = read_remote_range(
                                evt.pid,
                                begin.saturating_add(old_len as u64),
                                header_size - old_len as u32,
                            );
                            read.append(extra);
                            out_size = header_size;
                        }
                    }
                }
            }
            self.save_dex_read(
                Some(evt.pid),
                begin,
                out_size,
                Some(evt.failed_offset),
                read,
            );
        }

        fn save_dex_read(
            &self,
            pid: Option<u32>,
            begin: u64,
            size: u32,
            failed_offset: Option<u32>,
            read: MemoryRead,
        ) {
            if *self.captures_sealed.lock().unwrap() {
                return;
            }
            if read.is_complete() && read.bytes.len() == size as usize {
                self.save_dex(pid, begin, size, read);
            } else if let Some(pid) = pid {
                self.observe_dex(pid, begin, size);
                let key = (pid, begin);
                if self.ambiguous_dex.read().unwrap().contains(&key)
                    || self.dex_cache.read().unwrap().contains_key(&key)
                {
                    return;
                }
                if self.should_skip_system(pid, begin, size).is_some() {
                    return;
                }
                self.save_partial_dex(pid, begin, size, failed_offset, read);
            }
        }

        fn save_partial_dex(
            &self,
            pid: u32,
            begin: u64,
            size: u32,
            failed_offset: Option<u32>,
            mut read: MemoryRead,
        ) {
            read.resize_to(size as usize);
            let dir = self.output_dir.join("partial");
            if let Err(err) = fs::create_dir_all(&dir) {
                eprintln!("[partial] create {} failed: {err}", dir.display());
                return;
            }
            let hash = sha256_hex(&read.bytes);
            let coverage = read
                .ranges
                .iter()
                .map(|range| format!("{}-{}", range.start, range.end))
                .collect::<Vec<_>>()
                .join("_");
            let coverage_hash = sha256_hex(coverage.as_bytes());
            let stem = format!("dex_{pid:x}_{begin:x}_{size:x}_{hash}_{coverage_hash}");
            let data_path = dir.join(format!("{stem}.partial"));
            let meta_path = dir.join(format!("{stem}.json"));
            let manifest_existed = meta_path.is_file();

            #[derive(Serialize)]
            struct PartialManifest {
                schema_version: u32,
                pid: u32,
                begin: String,
                expected_size: u32,
                captured_size: usize,
                failed_offset: Option<u32>,
                present_ranges: Vec<(usize, usize)>,
                missing_ranges: Vec<(usize, usize)>,
                sha256: String,
            }

            let manifest = PartialManifest {
                schema_version: 1,
                pid,
                begin: format!("0x{begin:x}"),
                expected_size: size,
                captured_size: read
                    .ranges
                    .iter()
                    .map(|range| range.end - range.start)
                    .sum(),
                failed_offset,
                present_ranges: read.ranges.iter().map(|r| (r.start, r.end)).collect(),
                missing_ranges: read
                    .missing_ranges()
                    .iter()
                    .map(|r| (r.start, r.end))
                    .collect(),
                sha256: hash,
            };
            let manifest_bytes = match serde_json::to_vec_pretty(&manifest) {
                Ok(bytes) => bytes,
                Err(err) => {
                    eprintln!(
                        "[partial] serialize manifest for {} failed: {err}",
                        data_path.display()
                    );
                    return;
                }
            };
            if let Err(err) = write_atomically(&data_path, &read.bytes) {
                eprintln!("[partial] write {} failed: {err}", data_path.display());
                return;
            }
            if let Err(err) = write_atomically(&meta_path, &manifest_bytes) {
                eprintln!(
                    "[partial] write manifest {} failed: {err}",
                    meta_path.display()
                );
                if !manifest_existed {
                    let _ = fs::remove_file(&data_path);
                }
                return;
            }
            super::emit_jsonl_event(
                "warning",
                serde_json::json!({
                    "message":"incomplete DEX preserved outside the complete-artifact directory",
                    "path":data_path.display().to_string(),
                    "manifest":meta_path.display().to_string(),
                    "kind":"dex-partial"
                }),
            );
            eprintln!(
                "[partial] preserved incomplete DEX data={} manifest={}",
                data_path.display(),
                meta_path.display()
            );
        }

        fn handle_layout_debug_event(&self, data: &[u8]) {
            let Some(evt) = LayoutDebugEvent::parse(data) else {
                eprintln!("Layout debug event too short: {} bytes", data.len());
                return;
            };
            if !shutdown::keep_running() {
                return;
            }
            let identity = if evt.begin != 0 {
                evt.begin
            } else if evt.code_item_ptr != 0 {
                evt.code_item_ptr
            } else {
                evt.art_method_ptr
            };
            if !self
                .layout_events_seen
                .write()
                .unwrap()
                .insert((evt.pid, identity, evt.reason, evt.source))
            {
                return;
            }
            if self.trace {
                println!(
                    "layout event pid={} art_method=0x{:x} code_item=0x{:x} begin=0x{:x} size={} reason={} source={}",
                    evt.pid,
                    evt.art_method_ptr,
                    evt.code_item_ptr,
                    evt.begin,
                    evt.size,
                    evt.reason,
                    evt.source
                );
            }
            if evt.code_item_ptr == 0 {
                return;
            }
            match dump_dex_from_code_item(evt.pid, evt.code_item_ptr) {
                Ok(Some((begin, size, read))) => {
                    self.save_dex_read(Some(evt.pid), begin, size, None, read)
                }
                Ok(None) => {
                    if self.trace {
                        eprintln!(
                            "code item fallback did not find dex header for pid={} code_item=0x{:x}",
                            evt.pid, evt.code_item_ptr
                        );
                    }
                }
                Err(err) => eprintln!(
                    "code item fallback failed for pid={} code_item=0x{:x}: {err:#}",
                    evt.pid, evt.code_item_ptr
                ),
            }
        }

        fn handle_native_buffer_event(&self, data: &[u8]) {
            let Some(evt) = NativeBufferEvent::parse(data) else {
                eprintln!("Native buffer event too short: {} bytes", data.len());
                return;
            };
            if !shutdown::keep_running() {
                return;
            }
            if self.trace {
                println!(
                    "native buffer event pid={} addr=0x{:x} size=0x{:x} source={} prot=0x{:x} flags=0x{:x}",
                    evt.pid, evt.addr, evt.size, evt.source, evt.prot, evt.flags
                );
            }
            // Rate limit: max 200 events/second (global, not per-PID)
            {
                use std::time::Duration;
                let mut budget = self.native_buffer_budget.lock().unwrap();
                if budget.1.elapsed() > Duration::from_secs(1) {
                    *budget = (200, std::time::Instant::now());
                }
                if budget.0 == 0 {
                    if self.trace {
                        println!("[native-buffer] rate limit hit, skipping event");
                    }
                    return;
                }
                budget.0 -= 1;
            }
            if self.native_buffer_scan {
                match dump_dex_from_native_buffer(evt.pid, evt.addr, evt.size) {
                    Ok(found) => {
                        for (begin, size, read) in found {
                            self.save_dex_read(Some(evt.pid), begin, size, None, read);
                        }
                    }
                    Err(err) => {
                        if self.trace {
                            eprintln!(
                                "native buffer scan failed for pid={} addr=0x{:x} size=0x{:x}: {err:#}",
                                evt.pid, evt.addr, evt.size
                            );
                        }
                    }
                }
            }
            if self.native_elf_scan && evt.may_contain_executable_mapping() {
                match dump_native_elf_from_event(evt.pid, evt.addr, evt.size) {
                    Ok(Some((base, size, bytes))) => {
                        self.save_native_elf(evt.pid, base, size, bytes)
                    }
                    Ok(None) => {}
                    Err(err) => {
                        if self.trace {
                            eprintln!(
                                "native ELF scan failed for pid={} addr=0x{:x} size=0x{:x}: {err:#}",
                                evt.pid, evt.addr, evt.size
                            );
                        }
                    }
                }
            }
        }

        fn save_native_elf(&self, pid: u32, base: u64, size: u64, bytes: Vec<u8>) {
            {
                let mut cache = self.native_elf_cache.write().unwrap();
                if !cache.insert((pid, base)) {
                    return;
                }
            }
            let dir = self.output_dir.join("native_elf");
            if let Err(err) = fs::create_dir_all(&dir) {
                eprintln!("failed to create {}: {err}", dir.display());
                return;
            }
            let file_name = dir.join(format!("elf_pid{pid}_{base:x}_{size:x}.so"));
            match fs::write(&file_name, &bytes) {
                Ok(()) => {
                    self.note_output();
                    println!(
                        "[+] native ELF candidate saved: {} (base=0x{base:x}, size=0x{size:x})",
                        file_name.display()
                    );
                    super::emit_jsonl_event(
                        "artifact",
                        serde_json::json!({
                            "kind":"native-elf",
                            "path":file_name.display().to_string(),
                            "bytes":size,
                            "sha256":super::sha256_hex(&bytes),
                            "validation":"ELF header and program headers",
                            "success":true
                        }),
                    );
                }
                Err(err) => eprintln!("failed to write {}: {err}", file_name.display()),
            }
        }

        fn observe_dex(&self, pid: u32, begin: u64, size: u32) {
            if !(DEX_HEADER_SIZE..=MAX_DEX_FILE_SIZE).contains(&size) {
                self.quarantine_dex(pid, begin);
                return;
            }
            let previous = self.dex_sizes.write().unwrap().insert((pid, begin), size);
            if previous.is_some_and(|old| old != size) {
                self.quarantine_dex(pid, begin);
            }
        }

        fn quarantine_dex(&self, pid: u32, begin: u64) {
            if self.ambiguous_dex.write().unwrap().insert((pid, begin)) {
                eprintln!("[!] DEX identity changed at pid={pid} begin=0x{begin:x}; bytecode association disabled for this address");
            }
            self.pending_dex.write().unwrap().remove(&(pid, begin));
            self.method_records.write().unwrap().remove(&(pid, begin));
            self.method_sig_cache
                .write()
                .unwrap()
                .retain(|(p, b, _), _| (*p, *b) != (pid, begin));
        }

        fn save_dex(&self, pid: Option<u32>, begin: u64, size: u32, read: MemoryRead) {
            let sealed = self.captures_sealed.lock().unwrap();
            if *sealed {
                return;
            }
            if read.bytes.len() != size as usize || !read.is_complete() {
                if let Some(pid) = pid {
                    self.save_partial_dex(pid, begin, size, None, read);
                }
                return;
            }
            let bytes = read.bytes;
            if let Some(pid) = pid {
                if let Some(path) = self.should_skip_system(pid, begin, size) {
                    if self.trace {
                        eprintln!("[~] skip system dex 0x{begin:x} pid={pid} path={path}");
                    }
                    return;
                }
            }
            // Ownership check: a DEX that declares none of the target's classes
            // belongs to the framework or a shared library, whatever path it was
            // mapped from. This runs after the path filter because it needs the
            // parsed class table, and it is what keeps framework DEX files out of
            // the result on devices whose framework maps look like app storage.
            if let Some(pid) = pid {
                if let Some(reason) = self.dex_exclusion(pid, begin) {
                    if self.trace {
                        eprintln!("[~] skip platform dex 0x{begin:x} ({reason})");
                    }
                    // Recorded in a file as well as in the event stream: the
                    // user needs to see, after the run, what was left out and
                    // why, without replaying a log.
                    self.note_skipped_dex(begin, size, &reason);
                    super::emit_jsonl_event(
                        "warning",
                        serde_json::json!({
                            "kind": "dex-platform",
                            "reason": reason,
                            "bytes": size,
                        }),
                    );
                    return;
                }
            }
            // Validate before taking any lock so parsing a large dex can't
            // block the other event handlers.
            if let Err(err) = DexParser::new(&bytes) {
                // Skip writing malformed dex so the fix stage stays clean
                // and we don't leave half-truncated files on disk. CompactDex
                // gets its own line so it doesn't read as a corruption bug.
                match err {
                    DexError::CompactDex => {
                        eprintln!("Skip CompactDex 0x{begin:x} ({} bytes): {err}", bytes.len())
                    }
                    _ => eprintln!(
                        "Skip malformed dex 0x{begin:x} ({} bytes): {err}",
                        bytes.len()
                    ),
                }
                return;
            }
            let Some(pid) = pid else { return };
            let key = (pid, begin);
            self.observe_dex(pid, begin, size);
            let hash = Self::dex_content_hash(&bytes);
            let mut cache = self.dex_cache.write().unwrap();
            if let Some(previous) = cache.get(&key) {
                if previous == &bytes {
                    return;
                }
                self.quarantine_dex(pid, begin);
            }
            let ambiguous = self.ambiguous_dex.read().unwrap().contains(&key);
            let stem = if ambiguous {
                format!("dex_{pid:x}_{begin:x}_{}_{size:x}", hex::encode(hash))
            } else {
                format!("dex_{pid:x}_{begin:x}_{size:x}")
            };
            let file_name = self.output_dir.join(format!("{stem}.dex"));
            let sha256 = super::sha256_hex(&bytes);
            match fs::write(&file_name, &bytes) {
                Ok(()) => {
                    self.note_output();
                    self.pending_dex.write().unwrap().remove(&key);
                    self.method_sig_cache
                        .write()
                        .unwrap()
                        .retain(|(p, b, _), _| (*p, *b) != key);
                    cache.insert(key, bytes);
                    println!("Dex file saved to {}, size {}", file_name.display(), size);
                    super::emit_jsonl_event(
                        "artifact",
                        serde_json::json!({
                            "kind":"dex",
                            "path":file_name.display().to_string(),
                            "bytes":size,
                            "sha256":sha256,
                            "validation":"dex-parser",
                            "success":true
                        }),
                    );
                }
                Err(err) => eprintln!("Write dexData failed for {}: {err}", file_name.display()),
            }
        }

        fn dex_content_hash(bytes: &[u8]) -> [u8; 20] {
            let mut sha1 = Sha1::new();
            sha1.update(bytes);
            sha1.finalize().into()
        }

        fn handle_jni_event(&self, data: &[u8]) {
            let Some(evt) = JniMethodEvent::parse(data) else {
                return;
            };
            if evt.name.is_empty() {
                return;
            }
            self.jni_methods.write().unwrap().push(JniMethod {
                pid: evt.pid,
                fn_ptr: evt.fn_ptr,
                name: evt.name,
                sig: evt.sig,
            });
        }

        /// Resolves each captured JNI fn_ptr to a module-relative offset and
        /// writes per-module `jni_symbols_<module>.txt` (plus a raw dump) under
        /// the output dir, ready to feed to `fixso --symbols`.
        fn write_jni_symbols(&self) {
            use std::fmt::Write;
            let methods = self.jni_methods.read().unwrap().clone();
            if methods.is_empty() {
                return;
            }

            let mut mod_cache: HashMap<u32, Vec<crate::so::SoModule>> = HashMap::new();
            let mut per_mod: HashMap<String, String> = HashMap::new();
            let mut raw = String::new();
            let mut seen: HashSet<(u32, u64)> = HashSet::new();

            for m in &methods {
                if !seen.insert((m.pid, m.fn_ptr)) {
                    continue;
                }
                let _ = writeln!(raw, "{} 0x{:x} {} {}", m.pid, m.fn_ptr, m.name, m.sig);
                let mods = mod_cache
                    .entry(m.pid)
                    .or_insert_with(|| modules_for_pid(m.pid));
                for md in mods.iter() {
                    if m.fn_ptr >= md.base && m.fn_ptr < md.end {
                        let entry = per_mod.entry(md.name.clone()).or_default();
                        let _ = writeln!(entry, "0x{:x} {}", m.fn_ptr - md.base, m.name);
                        break;
                    }
                }
            }

            let raw_path = self.output_dir.join("jni_symbols_raw.txt");
            if let Err(err) = fs::write(&raw_path, raw.as_bytes()) {
                eprintln!("[jni] write {} failed: {err}", raw_path.display());
            }
            for (name, body) in &per_mod {
                let path = self.output_dir.join(format!(
                    "jni_symbols_{}.txt",
                    crate::so::sanitize_so_name(name)
                ));
                if let Err(err) = fs::write(&path, body.as_bytes()) {
                    eprintln!("[jni] write {} failed: {err}", path.display());
                }
            }
            println!(
                "[+] Captured {} JNI method(s) across {} module(s); wrote jni_symbols_*.txt under {} (feed to: fixso --symbols)",
                seen.len(),
                per_mod.len(),
                self.output_dir.display()
            );
        }

        /// Appends one line to `skipped_dex.txt` for a DEX that was left out.
        fn note_skipped_dex(&self, begin: u64, size: u32, reason: &str) {
            let path = self.output_dir.join("skipped_dex.txt");
            let line = format!("0x{begin:x}\t{size}\t{reason}\n");
            let written = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .and_then(|mut file| {
                    use std::io::Write as _;
                    file.write_all(line.as_bytes())
                });
            if let Err(error) = written {
                if self.trace {
                    eprintln!("[!] cannot record skipped dex: {error}");
                }
            }
        }

        /// Records that one more file reached the output directory.
        fn note_output(&self) {
            self.produced
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Ok(mut slot) = self.last_output_at.lock() {
                *slot = std::time::Instant::now();
            }
        }

        /// How many files this run has written so far.
        fn produced_count(&self) -> u64 {
            self.produced.load(std::sync::atomic::Ordering::Relaxed)
        }

        /// Seconds since the last file was written.
        fn seconds_since_output(&self) -> u64 {
            self.last_output_at
                .lock()
                .map(|slot| slot.elapsed().as_secs())
                .unwrap_or(0)
        }

        /// Snapshot of Application subclasses seen being constructed.
        fn live_applications_snapshot(&self) -> Vec<crate::application::LiveApplication> {
            self.live_applications.read().unwrap().clone()
        }

        /// Snapshot of component factories seen being constructed.
        fn factories_snapshot(&self) -> Vec<crate::application::LiveComponentFactory> {
            self.factories.read().unwrap().clone()
        }

        /// Number of distinct DEX files ART registered in the target process.
        fn registered_dex_count(&self) -> u64 {
            self.registered_dexes
                .read()
                .map(|set| set.len() as u64)
                .unwrap_or(0)
        }

        /// Finds Application subclasses in a DEX the target has just registered.
        ///
        /// This is runtime information: it reads the DEX from the live process
        /// and reports what ART is about to load, not what an APK contains on
        /// disk. A subclass found here is one the framework can instantiate; the
        /// constructor observation below confirms which one it actually did.
        fn scan_application_classes(&self, pid: u32, begin: u64, size: u32) {
            self.registered_dexes.write().unwrap().insert((pid, begin));
            let bytes = match self.dex_cache.read().unwrap().get(&(pid, begin)) {
                Some(bytes) => bytes.clone(),
                None => match read_remote_mem(pid, begin, size) {
                    Ok(bytes) if bytes.len() == size as usize => bytes,
                    _ => return,
                },
            };
            let Ok(parser) = DexParser::new(&bytes) else {
                return;
            };
            let hierarchy: std::collections::BTreeMap<String, String> =
                parser.class_hierarchy().into_iter().collect();
            for (descriptor, _) in hierarchy.iter() {
                let chain = crate::application::chain_for(descriptor, &hierarchy);
                if chain.is_empty()
                    || chain.last().map(String::as_str) != Some("android.app.Application")
                {
                    continue;
                }
                let class_name = crate::application::descriptor_to_class(descriptor);
                {
                    let mut seen = self.live_seen.write().unwrap();
                    if !seen.insert(format!("declared:{class_name}")) {
                        continue;
                    }
                }
                if self.trace {
                    println!("[app] {class_name} registered in dex 0x{begin:x}");
                }
                // Kept in the same table as the constructed classes so the
                // report shows one ordered list: a class registered by ART and a
                // class whose constructor ran are two observations of the same
                // candidate, not two candidates.
                let mut list = self.live_applications.write().unwrap();
                if !list.iter().any(|row| row.class_name == class_name) {
                    let order = list.len() as u64 + 1;
                    list.push(crate::application::LiveApplication {
                        order,
                        class_name: class_name.clone(),
                        chain,
                        wraps_application: false,
                        lifecycle: Vec::new(),
                    });
                }
            }
        }

        /// Records an Application subclass when its constructor actually runs.
        ///
        /// Reads the method table directly instead of parsing a rendered name:
        /// `get_method_info` already returns the declaring class and the method
        /// name, so there is no string round trip to get wrong.
        fn record_live_application(&self, pid: u32, begin: u64, size: u32, method_idx: u32) {
            // The cached copy only exists after a DEX has been saved, and the
            // Application constructor runs before that in a cold start. Reading
            // the file straight out of the target process covers that window, so
            // identification does not depend on which event arrived first.
            let cached = self.dex_cache.read().unwrap().get(&(pid, begin)).cloned();
            let bytes = match cached {
                Some(bytes) => bytes,
                None => match read_remote_mem(pid, begin, size) {
                    Ok(bytes) if bytes.len() == size as usize => bytes,
                    _ => return,
                },
            };
            let Ok(parser) = DexParser::new(&bytes) else {
                return;
            };
            let Ok(info) = parser.get_method_info(method_idx) else {
                return;
            };
            let hierarchy: std::collections::BTreeMap<String, String> =
                parser.class_hierarchy().into_iter().collect();
            // Framework lifecycle calls are the proof of which instance is live:
            // the class whose constructor ran is only a candidate, while a class
            // that received `attachBaseContext` is the object the framework
            // attached and the app actually uses.
            let is_lifecycle = matches!(
                info.method_name.as_str(),
                "attachBaseContext" | "onCreate" | "onConfigurationChanged" | "onLowMemory"
            );
            if info.method_name != "<init>" && !is_lifecycle {
                return;
            }
            // A component factory is installed by subclassing the framework's
            // factory; its constructor running is the runtime proof that this
            // class is the one intercepting component creation.
            let is_factory = crate::application::inherits(
                &info.class_name,
                "Landroid/app/AppComponentFactory;",
                &hierarchy,
            );
            if is_factory {
                let name = crate::application::descriptor_to_class(&info.class_name);
                let mut list = self.factories.write().unwrap();
                if !list.iter().any(|f| f.class_name == name) {
                    list.push(crate::application::LiveComponentFactory { class_name: name });
                }
            }
            let descriptor = info.class_name.clone();
            let chain = crate::application::chain_for(&descriptor, &hierarchy);
            if chain.is_empty()
                || chain.last().map(String::as_str) != Some("android.app.Application")
            {
                return;
            }
            let class_name = chain.first().cloned().unwrap_or_else(|| descriptor.clone());
            let wraps = chain
                .iter()
                .filter(|link| {
                    link.as_str() != "android.app.Application" && link.ends_with("Application")
                })
                .count()
                > 0;

            let mut list = self.live_applications.write().unwrap();
            if let Some(existing) = list.iter_mut().find(|row| row.class_name == class_name) {
                // Same class seen again: record the lifecycle call if it is new
                // rather than adding a duplicate row.
                if is_lifecycle && !existing.lifecycle.iter().any(|m| m == &info.method_name) {
                    existing.lifecycle.push(info.method_name.clone());
                }
                return;
            }
            let order = list.len() as u64 + 1;
            list.push(crate::application::LiveApplication {
                order,
                class_name,
                chain,
                wraps_application: wraps,
                lifecycle: if is_lifecycle {
                    vec![info.method_name.clone()]
                } else {
                    Vec::new()
                },
            });
        }

        fn method_name(&self, pid: u32, begin: u64, method_idx: u32) -> String {
            if let Some(cached) = self
                .method_sig_cache
                .read()
                .unwrap()
                .get(&(pid, begin, method_idx))
                .cloned()
            {
                return cached;
            }

            let name = self
                .dex_cache
                .read()
                .unwrap()
                .get(&(pid, begin))
                .and_then(|dex| DexParser::new(dex).ok())
                .and_then(|parser| parser.get_method_info(method_idx).ok())
                .map(|method| method.pretty_method())
                .unwrap_or_else(|| format!("method_idx_{method_idx}"));

            self.method_sig_cache
                .write()
                .unwrap()
                .insert((pid, begin, method_idx), name.clone());
            name
        }

        fn flush_json(&self) -> Result<()> {
            let records_by_dex = {
                let mut records = self.method_records.write().unwrap();
                std::mem::take(&mut *records)
            };

            for ((pid, begin), records) in records_by_dex {
                if self.ambiguous_dex.read().unwrap().contains(&(pid, begin)) {
                    continue;
                }
                if records.is_empty() {
                    continue;
                }
                let size = self
                    .dex_cache
                    .read()
                    .unwrap()
                    .get(&(pid, begin))
                    .map(|dex| dex.len() as u32);
                // Without a real size we'd write `dex_<begin>_0_code.json`
                // and the fix stage would never find a matching DEX, which
                // both pollutes the output dir and is misleading. Skip these
                // — they only happen when method events arrived but the DEX
                // body was never captured.
                let Some(size) = size else {
                    eprintln!(
                        "[!] flush_json: skipping dex_{begin:x} ({} records) — no DEX body captured",
                        records.len()
                    );
                    continue;
                };
                let file_name = self
                    .output_dir
                    .join(format!("dex_{pid:x}_{begin:x}_{size:x}_code.json"));
                let file = fs::File::create(&file_name)
                    .with_context(|| format!("failed to create {}", file_name.display()))?;
                serde_json::to_writer_pretty(file, &records)
                    .with_context(|| format!("failed to write {}", file_name.display()))?;
                println!(
                    "Saved code records to {} ({} entries)",
                    file_name.display(),
                    records.len()
                );
            }
            Ok(())
        }

        fn scan_uid_maps_once(&self, uid: u32) -> usize {
            match scan_uid_maps(uid, self.trace) {
                Ok(found) => {
                    let count = found.len();
                    for (pid, begin, size, read) in found {
                        self.save_dex_read(Some(pid), begin, size, None, read);
                    }
                    count
                }
                Err(err) => {
                    if self.trace {
                        eprintln!("maps scan skipped: {err:#}");
                    }
                    0
                }
            }
        }

        /// Reads anonymous executable mappings of one process and saves any ELF.
        ///
        /// This is the file-less half of native coverage: code a packer builds
        /// with mmap never appears in `/proc/<pid>/maps` with a path, and never
        /// triggers a probe unless it runs. A plain read of those VMAs finds it
        /// without executing anything in the target.
        fn scan_anonymous_exec(&self, pid: u32) {
            if !self.native_elf_scan {
                return;
            }
            for region in anonymous_exec_regions(pid) {
                if !keep_running() {
                    return;
                }
                let size = region.end.saturating_sub(region.start);
                if size < ELF64_HEADER_SIZE as u64 {
                    continue;
                }
                match dump_native_elf_from_event(pid, region.start, size) {
                    Ok(Some((base, elf_size, bytes))) => {
                        self.save_native_elf(pid, base, elf_size, bytes)
                    }
                    Ok(None) => {}
                    Err(err) => {
                        if self.trace {
                            eprintln!("[scan] anonymous exec read failed: {err:#}");
                        }
                    }
                }
            }
        }

        fn save_scanned_dexes(&self, pid: Option<u32>, dexes: Vec<(u64, u32, MemoryRead)>) {
            for (begin, size, read) in dexes {
                self.save_dex_read(pid, begin, size, None, read);
            }
        }

        fn spawn_maps_scan(self: &Arc<Self>, uid: u32, pid: Option<u32>) -> thread::JoinHandle<()> {
            let state = Arc::clone(self);
            thread::spawn(move || match pid {
                Some(pid) => {
                    // Same reasoning as the uid path: keep sampling while the run
                    // is live, because the target keeps publishing DEX mappings.
                    let mut round = 0u32;
                    while shutdown::keep_running() {
                        match scan_process_maps(pid) {
                            Ok(dexes) => state.save_scanned_dexes(Some(pid), dexes),
                            Err(err) => {
                                if state.trace {
                                    eprintln!("maps scan failed for pid {pid}: {err:#}");
                                }
                                break;
                            }
                        }
                        round += 1;
                        let wait = if round <= 10 { 2 } else { 5 };
                        for _ in 0..wait * 4 {
                            if !shutdown::keep_running() {
                                return;
                            }
                            thread::sleep(Duration::from_millis(250));
                        }
                    }
                    if let Ok(dexes) = scan_process_maps(pid) {
                        state.save_scanned_dexes(Some(pid), dexes);
                    }
                }
                None => {
                    // Keep scanning for the whole run, not just the startup
                    // window. A packer decrypts lazily: each screen the user
                    // opens can publish new DEX mappings, so a scan that stops
                    // after a few seconds misses everything loaded later.
                    //
                    // The interval starts short (the cold-start burst is the
                    // densest) and relaxes to a steady cadence; content hashes
                    // make repeated scans cheap to discard at save time.
                    let mut round = 0u32;
                    let mut scanned_pids: std::collections::HashSet<u32> =
                        std::collections::HashSet::new();
                    while shutdown::keep_running() {
                        let before = state.scan_uid_maps_once(uid);
                        // Multi-process apps (and packers that decrypt in a
                        // helper process) publish DEX mappings under their own
                        // pid. Scan each newly seen pid once so those files are
                        // not missed just because the main process was scanned.
                        if let Ok(pids) = pids_for_uid(uid) {
                            for pid in pids {
                                if scanned_pids.insert(pid) {
                                    if state.trace {
                                        println!("[scan] new process pid {pid}");
                                    }
                                    if let Ok(dexes) = scan_process_maps(pid) {
                                        state.save_scanned_dexes(Some(pid), dexes);
                                    }
                                    state.scan_anonymous_exec(pid);
                                }
                            }
                        }
                        round += 1;
                        let wait = if round <= 10 { 2 } else { 5 };
                        if state.trace && before > 0 {
                            println!("[scan] round {round}: {before} region(s)");
                        }
                        // Sleep in short slices so a stop request is honoured fast.
                        for _ in 0..wait * 4 {
                            if !shutdown::keep_running() {
                                return;
                            }
                            thread::sleep(Duration::from_millis(250));
                        }
                    }
                    // One last pass after the stop request, to pick up files that
                    // appeared between the previous scan and shutdown.
                    state.scan_uid_maps_once(uid);
                }
            })
        }
    }

    pub fn run(config: DumpConfig) -> Result<()> {
        fs::create_dir_all(&config.out).with_context(|| {
            format!("failed to create output directory {}", config.out.display())
        })?;
        // Archive every event into the run's own directory so the record survives
        // after the UI is closed. Failure to open is not fatal: the dump itself
        // still works without a log.
        if let Err(error) = super::open_run_log(&config.out) {
            eprintln!("[!] 无法写入运行日志：{error}");
        }
        super::emit_jsonl_event(
            "phase",
            serde_json::json!({"name":"initialize","status":"started"}),
        );

        // All three modes share one lifecycle: attach what the mode needs,
        // announce readiness so the host launches the target, wait for the
        // process, then collect until output goes quiet. maps-only differs only
        // in that its "attachment" step is empty — it reads memory directly.
        let maps_only = !config.probe_mode.uses_bpf();
        if maps_only && !config.maps_scan {
            anyhow::bail!("--probe-mode maps-only requires maps scan; remove --no-maps-scan");
        }
        if maps_only {
            println!("[+] maps-only mode: no uprobes will be attached");
            install_signal_handlers();
            super::emit_jsonl_event(
                "progress",
                serde_json::json!({"stage": "armed", "message": "no probes needed; launch the target"}),
            );
            let pipe = run_maps_only(&config);
            return pipe;
        }

        let targets =
            art::find_art_offsets(&config.libart, config.execute_offset, config.nterp_offset)
                .with_context(|| {
                    format!(
                        "failed to locate ART hook targets in {}",
                        config.libart.display()
                    )
                })?;
        print_target("Execute", targets.execute);
        print_target("ExecuteNterpImpl", targets.execute_nterp);
        print_target(
            "ExecuteNterpWithClinitImpl",
            targets.execute_nterp_with_clinit,
        );
        print_target("VerifyClass", targets.verify_class);
        print_target("DexFile::DexFile", targets.dex_file_ctor);
        print_target("ClassLinker::RegisterDexFile", targets.register_dex_file);
        println!(
            "[+] nterp_op_invoke_* pattern targets: {}",
            targets.nterp_invoke_addrs.len()
        );
        let runtime_layout = match config.runtime_layout {
            Some(layout) => layout,
            None => art::resolve_runtime_layout(&config.libart).with_context(|| {
                format!(
                    "failed to resolve ART layout for {}",
                    config.libart.display()
                )
            })?,
        };
        println!("[+] ART runtime layout: {}", runtime_layout.summary());

        let asset_btf = load_asset_btf();
        let mut loader = EbpfLoader::new();
        if let Some(btf) = asset_btf.as_ref() {
            loader.btf(Some(btf));
        }
        bump_memlock_rlimit();
        let mut ebpf = loader
            .load(BPF_OBJECT)
            .context("failed to load eBPF object")?;

        let native_probe_events_enabled = config.native_buffer_scan || config.native_elf_scan;
        let mut config_map: AyaHashMap<&mut MapData, u32, BpfConfig> =
            AyaHashMap::try_from(ebpf.map_mut("config_map").context("config_map not found")?)?;
        config_map.insert(
            0,
            BpfConfig {
                uid: config.uid,
                pid: config.pid.map(|p| p as i32).unwrap_or(-1),
                code_item_fallback: u32::from(config.code_item_fallback),
                debug_layout: u32::from(config.debug_layout),
                native_buffer_scan: u32::from(native_probe_events_enabled),
                reserved: 0,
            },
            0,
        )?;
        let mut layout_map: AyaHashMap<&mut MapData, u32, art::ArtRuntimeLayout> =
            AyaHashMap::try_from(
                ebpf.map_mut("art_layout_map")
                    .context("art_layout_map not found")?,
            )?;
        layout_map.insert(0, runtime_layout, 0)?;
        println!("[+] Filtering on uid {}", config.uid);

        let mut attached_art = 0usize;
        if config.probe_mode.attaches_interpreter() {
            if let Some(target) = targets.execute {
                attach_probe(
                    &mut ebpf,
                    "uprobe_libart_execute",
                    &config.libart,
                    target.addr,
                )
                .context("failed to attach Execute uprobe")?;
                attached_art += 1;
            }
            if let Some(target) = targets.execute_nterp {
                attach_probe(
                    &mut ebpf,
                    "uprobe_libart_executeNterpImpl",
                    &config.libart,
                    target.addr,
                )
                .context("failed to attach ExecuteNterpImpl uprobe")?;
                attached_art += 1;
            }
            if let Some(target) = targets.execute_nterp_with_clinit {
                attach_probe(
                    &mut ebpf,
                    "uprobe_libart_executeNterpImpl",
                    &config.libart,
                    target.addr,
                )
                .context("failed to attach ExecuteNterpWithClinitImpl uprobe")?;
                attached_art += 1;
            }

            for target in targets.nterp_invoke_addrs {
                if let Err(err) = attach_probe(
                    &mut ebpf,
                    "uprobe_libart_nterpOpInvoke",
                    &config.libart,
                    target.addr,
                ) {
                    eprintln!(
                        "[-] failed to attach nterp_op_invoke_* at 0x{:x}: {err:#}",
                        target.addr
                    );
                }
            }
        }
        if config.probe_mode.attaches_lifecycle() {
            if let Some(target) = targets.dex_file_ctor {
                if let Err(err) = attach_probe(
                    &mut ebpf,
                    "uprobe_libart_dexFileCtor",
                    &config.libart,
                    target.addr,
                ) {
                    eprintln!(
                        "[-] failed to attach DexFile::DexFile at 0x{:x}: {err:#}",
                        target.addr
                    );
                } else {
                    attached_art += 1;
                }
            }
            if let Some(target) = targets.register_dex_file {
                if let Err(err) = attach_probe(
                    &mut ebpf,
                    "uprobe_libart_registerDexFile",
                    &config.libart,
                    target.addr,
                ) {
                    eprintln!(
                        "[-] failed to attach RegisterDexFile at 0x{:x}: {err:#}",
                        target.addr
                    );
                } else {
                    attached_art += 1;
                }
            }
            // Extra DexFile discovery path: VerifyClass hands us a DexFile*
            // even on ROMs where the DexFile constructor is inlined. Garbage
            // pointers are filtered out by the size/magic checks in BPF.
            if let Some(target) = targets.verify_class {
                if let Err(err) = attach_probe(
                    &mut ebpf,
                    "uprobe_libart_verifyClass",
                    &config.libart,
                    target.addr,
                ) {
                    eprintln!(
                        "[-] failed to attach VerifyClass at 0x{:x}: {err:#}",
                        target.addr
                    );
                } else {
                    attached_art += 1;
                }
            }
            // JNI RegisterNatives: recover names for dynamically-registered
            // native methods. Best-effort — skipped when the offset can't be
            // located (symbol, or string xref on stripped ART).
            match art::find_register_natives_offset(&config.libart, config.register_natives_offset)
            {
                Some(addr) => match attach_probe(
                    &mut ebpf,
                    "uprobe_libart_registerNatives",
                    &config.libart,
                    addr,
                ) {
                    Ok(()) => {
                        attached_art += 1;
                        println!("[+] JNI RegisterNatives hook enabled (libart offset 0x{addr:x})");
                    }
                    Err(err) => {
                        eprintln!("[-] failed to attach RegisterNatives at 0x{addr:x}: {err:#}")
                    }
                },
                None => {
                    println!("[-] RegisterNatives offset not found in libart; JNI name recovery disabled")
                }
            }
        }
        if attached_art == 0 {
            anyhow::bail!(
                "no ART uprobe was attached for probe mode {}",
                config.probe_mode.label()
            );
        }

        if native_probe_events_enabled && config.probe_mode.attaches_native_buffer() {
            if let Some(libc_path) = resolve_libc_path(config.libc.as_deref()) {
                attach_native_buffer_probes(&mut ebpf, &libc_path);
            } else {
                eprintln!("[-] libc not found; native scan disabled");
            }
        } else if native_probe_events_enabled && !config.probe_mode.attaches_native_buffer() {
            println!(
                "[+] Native probes skipped by probe mode {}",
                config.probe_mode.label()
            );
        }

        install_signal_handlers();
        super::emit_jsonl_event(
            "progress",
            serde_json::json!({"stage":"ready","message":"signal handlers installed"}),
        );
        super::emit_jsonl_event(
            "phase",
            serde_json::json!({"name":"capture","status":"started"}),
        );

        let state = Arc::new(DumpState::new(
            config.out.clone(),
            config.package_name.clone(),
            config.trace,
            config.native_buffer_scan,
            config.native_elf_scan,
        ));
        // Detach the maps-scan thread on purpose: joining it would block shutdown
        // when an in-flight read_remote_mem on a multi-MB region can't be interrupted.
        // The thread polls keep_running() between regions/pages and exits soon after
        // the first Ctrl+C; whatever is left in flight gets reaped on process exit.
        if config.maps_scan {
            let _ = state.spawn_maps_scan(config.uid, config.pid);
        }

        // Probes are attached but there is no target process yet. Announce that
        // the instrumentation is armed so the host can launch the app now: the
        // Application constructor runs within the first moments of process start,
        // so attaching after the launch would always miss it.
        super::emit_jsonl_event(
            "progress",
            serde_json::json!({"stage": "armed", "message": "probes attached; launch the target"}),
        );
        if config.probe_mode.uses_bpf() {
            let target_pid = match config.pid {
                Some(pid) => {
                    if config.wait_for_target {
                        wait_for_process(pid, config.package_name.as_deref());
                    }
                    Some(pid as i32)
                }
                None => match wait_for_uid(
                    config.uid,
                    Some(&config.package_name),
                    config.wait_for_target,
                ) {
                    Some(pids) => {
                        println!("[+] Target process detected: pid {pids:?}");
                        pids.iter().min().map(|pid| *pid as i32)
                    }
                    None => None,
                },
            };
            match target_pid {
                Some(pid) => {
                    PROBE_TARGET_PID.store(pid, std::sync::atomic::Ordering::Release);
                    println!("[+] 探针只作用于 pid {pid}");
                    super::emit_jsonl_event(
                        "progress",
                        serde_json::json!({"stage": "attached", "message": format!("scoped to pid {pid}")}),
                    );
                }
                None => {
                    anyhow::bail!(
                        "目标应用没有在运行：{}。请先打开要脱壳的应用，再回来点开始采集。",
                        config.package_name.as_deref().unwrap_or("（未知包名）")
                    );
                }
            }
        }

        let mut events =
            RingBuf::try_from(ebpf.take_map("events").context("events map not found")?)?;
        let mut method_events = RingBuf::try_from(
            ebpf.take_map("method_events")
                .context("method_events map not found")?,
        )?;
        let mut dex_chunks = RingBuf::try_from(
            ebpf.take_map("dex_chunks")
                .context("dex_chunks map not found")?,
        )?;
        let mut read_failures = RingBuf::try_from(
            ebpf.take_map("read_failures")
                .context("read_failures map not found")?,
        )?;
        let mut layout_debug_events = RingBuf::try_from(
            ebpf.take_map("layout_debug_events")
                .context("layout_debug_events map not found")?,
        )?;
        let mut native_buffer_events = RingBuf::try_from(
            ebpf.take_map("native_buffer_events")
                .context("native_buffer_events map not found")?,
        )?;
        let mut jni_events = RingBuf::try_from(
            ebpf.take_map("jni_events")
                .context("jni_events map not found")?,
        )?;

        println!("eBPF DexDumper started successfully");
        super::emit_jsonl_event(
            "log",
            serde_json::json!({"level":"info","message":"eBPF DexDumper started successfully"}),
        );
        super::emit_jsonl_event(
            "progress",
            serde_json::json!({"stage":"capturing","success":true}),
        );
        // Tracks consecutive ticks with no target process, so a restart or a
        // short-lived helper process does not end the run immediately.
        let run_started = std::time::Instant::now();
        let mut last_reported_count = 0u64;
        let mut last_report = std::time::Instant::now();
        let mut idle_ticks: u32 = 0;
        while shutdown::keep_running() {
            drain_ring(&mut events, |data| state.handle_dex_event(data));
            drain_ring(&mut method_events, |data| state.handle_method_event(data));
            drain_ring(&mut dex_chunks, |data| state.handle_dex_chunk(data));
            drain_ring(&mut read_failures, |data| state.handle_read_failure(data));
            drain_ring(&mut layout_debug_events, |data| {
                state.handle_layout_debug_event(data)
            });
            drain_ring(&mut native_buffer_events, |data| {
                state.handle_native_buffer_event(data)
            });
            drain_ring(&mut jni_events, |data| state.handle_jni_event(data));

            // Publish the file count so the host can show real progress instead
            // of an invented percentage. Rate-limited: one event per second is
            // plenty for a human reading a panel.
            let now_count = state.produced_count();
            if now_count != last_reported_count && last_report.elapsed() >= Duration::from_secs(1) {
                last_reported_count = now_count;
                last_report = std::time::Instant::now();
                super::emit_jsonl_event(
                    "progress",
                    serde_json::json!({"stage": "capturing", "files": now_count}),
                );
            }

            // Clean up stale pending_dex entries (30s timeout)
            {
                use std::time::Duration;
                let mut pending = state.pending_dex.write().unwrap();
                let before = pending.len();
                pending.retain(|_, st| st.last_received.elapsed() < Duration::from_secs(30));
                let removed = before - pending.len();
                if removed > 0 && state.trace {
                    println!("[pending-dex] cleaned up {} stale entries", removed);
                }
            }
            // Finish when the app stops producing. Waiting for the target to
            // exit never fires for an app that stays open — which is the normal
            // case — so completion is defined by output going quiet: once files
            // have been produced and nothing new arrived for a while, the dump
            // is done.
            if config.auto_stop {
                let produced = state.produced_count();
                let runtime = run_started.elapsed().as_secs();
                let quiet = state.seconds_since_output();
                if produced > 0 && runtime >= MIN_RUN_SECS && quiet >= IDLE_COMPLETE_SECS {
                    println!(
                        "[+] 已经 {quiet} 秒没有新的产物（共 {produced} 个文件），采集完成，正在收尾…"
                    );
                    super::emit_jsonl_event(
                        "progress",
                        serde_json::json!({
                            "stage": "draining",
                            "message": format!("no new output for {quiet}s; finishing"),
                            "files": produced,
                        }),
                    );
                    break;
                }
            }
            // Separate condition: the target process disappearing is also a
            // completion signal, kept for short-lived targets.
            if config.auto_stop {
                match target_still_running(config.pid.or(probe_scope_pid().map(|p| p as u32))) {
                    true => idle_ticks = 0,
                    false => {
                        idle_ticks += 1;
                        if idle_ticks == AUTO_STOP_GRACE_TICKS {
                            println!("[+] 目标应用已经退出，采集到此结束，正在收尾…");
                            super::emit_jsonl_event(
                                "progress",
                                serde_json::json!({
                                    "stage": "draining",
                                    "message": "target exited; draining events"
                                }),
                            );
                            break;
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(50));
        }

        println!("Stopping eBPF DexDumper");
        super::emit_jsonl_event(
            "phase",
            serde_json::json!({"name":"shutdown","status":"started"}),
        );
        // Detach all uprobes before the post-loop drain so the ring buffers stop
        // growing. Without this, busy ART processes can refill the rings as fast
        // as we drain them, livelocking shutdown.
        drop(ebpf);
        drain_final_ring(&mut events, |data| state.handle_dex_event(data));
        drain_final_ring(&mut method_events, |data| state.handle_method_event(data));
        drain_final_ring(&mut dex_chunks, |data| state.handle_dex_chunk(data));
        drain_final_ring(&mut read_failures, |data| state.handle_read_failure(data));
        drain_final_ring(&mut layout_debug_events, |data| {
            state.handle_layout_debug_event(data)
        });
        drain_final_ring(&mut native_buffer_events, |data| {
            state.handle_native_buffer_event(data)
        });
        drain_final_ring(&mut jni_events, |data| state.handle_jni_event(data));
        *state.captures_sealed.lock().unwrap() = true;
        state.write_jni_symbols();
        state.flush_json()?;

        // Every remaining step reports progress, so the UI and the floating panel
        // can show what is happening instead of appearing frozen after the
        // capture stops.
        super::emit_jsonl_event(
            "progress",
            serde_json::json!({"stage": "flush", "message": "writing collected files"}),
        );
        if config.auto_fix {
            super::emit_jsonl_event(
                "progress",
                serde_json::json!({"stage": "repair", "message": "repairing dumped DEX files"}),
            );
            println!("[+] Auto-fixing DEX files... (press Ctrl+C again to skip)");
            // A repair failure must not discard what was already captured: report
            // it and keep the raw files as the result of the run.
            if let Err(error) = fix::repair_directory(
                &config.out,
                None,
                fix::FixOptions {
                    force_mismatch: false,
                    dedup: true,
                },
            ) {
                eprintln!("[!] 自动修复没有全部完成：{error:#}");
                super::emit_jsonl_event(
                    "warning",
                    serde_json::json!({
                        "kind": "repair-incomplete",
                        "message": format!("{error:#}")
                    }),
                );
            }
        }
        super::emit_jsonl_event(
            "progress",
            serde_json::json!({"stage": "report", "message": "collecting Application candidates"}),
        );
        // Record which Application subclasses the dumped DEX declares. A packed
        // app declares two — the packer's and the real one — and the file states
        // that static analysis cannot tell them apart at runtime.
        write_application_report(
            &config.out,
            config.package_name.as_deref(),
            state.live_applications_snapshot(),
            state.factories_snapshot(),
            state.registered_dex_count(),
        );
        super::emit_jsonl_event(
            "progress",
            serde_json::json!({"stage": "done", "message": "run complete"}),
        );

        println!("DexDumper stopped");
        Ok(())
    }

    /// Target process for uprobes attached during this run.
    ///
    /// A uprobe on libart.so is otherwise process-wide: every app that starts
    /// while it is attached runs through the instrumented interpreter, which can
    /// crash unrelated apps and slow the whole device. Scoping the probe to the
    /// target pid keeps the instrumentation local to the app being dumped.
    static PROBE_TARGET_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

    fn probe_scope_pid() -> Option<i32> {
        match PROBE_TARGET_PID.load(std::sync::atomic::Ordering::Acquire) {
            pid if pid > 0 => Some(pid),
            _ => None,
        }
    }

    /// The maps-only capture, sharing the lifecycle the BPF modes use.
    ///
    /// Same order as everywhere else: wait for the target process, then collect
    /// until output stops arriving. Completion is decided by output going quiet,
    /// not by a fixed duration, so a slow target is not cut off and a fast one
    /// does not leave the user waiting.
    fn run_maps_only(config: &DumpConfig) -> Result<()> {
        let target_pid = match config.pid {
            Some(pid) => {
                if config.wait_for_target {
                    wait_for_process(pid, config.package_name.as_deref());
                }
                Some(pid)
            }
            None => wait_for_uid(
                config.uid,
                Some(&config.package_name),
                config.wait_for_target,
            )
            .and_then(|pids| pids.iter().min().copied()),
        };
        let Some(pid) = target_pid else {
            anyhow::bail!(
                "目标应用没有在运行：{}。请先打开要脱壳的应用，再回来点开始采集。",
                config.package_name.as_deref().unwrap_or("（未知包名）")
            );
        };
        PROBE_TARGET_PID.store(pid as i32, std::sync::atomic::Ordering::Release);
        super::emit_jsonl_event(
            "progress",
            serde_json::json!({"stage": "attached", "message": format!("scanning pid {pid}")}),
        );

        let state = DumpState::new(
            config.out.clone(),
            config.package_name.clone(),
            config.trace,
            config.native_buffer_scan,
            false,
        );
        let started = std::time::Instant::now();
        let mut idle_rounds = 0u32;
        let mut last_count = 0u64;
        super::emit_jsonl_event(
            "progress",
            serde_json::json!({"stage": "capturing", "files": 0}),
        );

        while shutdown::keep_running() {
            match scan_process_maps(pid) {
                Ok(dexes) => state.save_scanned_dexes(Some(pid), dexes),
                Err(err) => {
                    if state.trace {
                        eprintln!("maps scan failed for pid {pid}: {err:#}");
                    }
                }
            }
            let count = state.produced_count();
            if count != last_count {
                last_count = count;
                idle_rounds = 0;
                super::emit_jsonl_event(
                    "progress",
                    serde_json::json!({"stage": "capturing", "files": count}),
                );
            } else {
                idle_rounds += 1;
            }

            // Quiet output means the capture is done. The minimum runtime keeps a
            // target that has not started decrypting yet from ending the run
            // before its first file.
            let quiet = state.seconds_since_output();
            let runtime = started.elapsed().as_secs();
            if count > 0 && runtime >= MIN_RUN_SECS && quiet >= IDLE_COMPLETE_SECS {
                println!("[+] 已经 {quiet} 秒没有新的产物（共 {count} 个文件），采集完成");
                super::emit_jsonl_event(
                    "progress",
                    serde_json::json!({
                        "stage": "draining",
                        "message": format!("no new output for {quiet}s"),
                        "files": count,
                    }),
                );
                break;
            }
            // A target that dies also ends the run.
            if !std::path::Path::new(&format!("/proc/{pid}")).is_dir() {
                println!("[+] 目标进程已经退出，采集结束");
                break;
            }
            for _ in 0..8 {
                if !shutdown::keep_running() {
                    break;
                }
                thread::sleep(Duration::from_millis(250));
            }
        }

        state.flush_json()?;
        super::emit_jsonl_event(
            "progress",
            serde_json::json!({"stage": "flush", "files": state.produced_count()}),
        );
        if config.auto_fix {
            super::emit_jsonl_event(
                "progress",
                serde_json::json!({"stage": "repair", "files": state.produced_count()}),
            );
            println!("[+] Auto-fixing DEX files...");
            if let Err(error) = fix::repair_directory(
                &config.out,
                None,
                fix::FixOptions {
                    force_mismatch: false,
                    dedup: true,
                },
            ) {
                eprintln!("[!] 自动修复没有全部完成：{error:#}");
            }
        }
        super::emit_jsonl_event(
            "progress",
            serde_json::json!({"stage": "done", "files": state.produced_count()}),
        );
        println!("DexDumper stopped");
        Ok(())
    }

    fn attach_probe(
        ebpf: &mut aya::Ebpf,
        program_name: &str,
        target: &std::path::Path,
        offset: u64,
    ) -> Result<()> {
        let program: &mut UProbe = ebpf
            .program_mut(program_name)
            .with_context(|| format!("{program_name} not found"))?
            .try_into()?;
        match program.load() {
            Ok(()) | Err(ProgramError::AlreadyLoaded) => {}
            Err(err) => return Err(err.into()),
        }
        program.attach(None, offset, target, probe_scope_pid())?;
        Ok(())
    }

    fn attach_native_buffer_probes(ebpf: &mut aya::Ebpf, libc_path: &std::path::Path) {
        let probes = [
            (
                "memcpy",
                "uprobe_libc_memcpy",
                Some("uretprobe_libc_memcpy"),
            ),
            (
                "memmove",
                "uprobe_libc_memmove",
                Some("uretprobe_libc_memmove"),
            ),
            ("mmap", "uprobe_libc_mmap", Some("uretprobe_libc_mmap")),
            ("mmap64", "uprobe_libc_mmap", Some("uretprobe_libc_mmap")),
            ("mprotect", "uprobe_libc_mprotect", None),
        ];
        let mut attached = 0usize;
        for (symbol, entry_program, ret_program) in probes {
            let Some(offset) = find_elf_symbol(libc_path, symbol) else {
                continue;
            };
            let entry_result = attach_probe(ebpf, entry_program, libc_path, offset);
            match entry_result {
                Ok(()) => attached += 1,
                Err(err) => {
                    eprintln!(
                        "[-] failed to attach native probe {entry_program}:{symbol} at 0x{offset:x}: {err:#}"
                    );
                    continue;
                }
            }
            if let Some(ret_program) = ret_program {
                if let Err(err) = attach_probe(ebpf, ret_program, libc_path, offset) {
                    eprintln!(
                        "[-] failed to attach native retprobe {ret_program}:{symbol} at 0x{offset:x}: {err:#}"
                    );
                }
            }
        }
        println!(
            "[+] Native libc probes attached: {} ({})",
            attached,
            libc_path.display()
        );
    }

    fn resolve_libc_path(explicit: Option<&std::path::Path>) -> Option<PathBuf> {
        if let Some(path) = explicit {
            if path.exists() {
                return Some(path.to_path_buf());
            }
            eprintln!("[-] requested libc path does not exist: {}", path.display());
            return None;
        }
        [
            "/apex/com.android.runtime/lib64/bionic/libc.so",
            "/system/lib64/libc.so",
            "/apex/com.android.runtime/lib/bionic/libc.so",
            "/system/lib/libc.so",
        ]
        .iter()
        .map(PathBuf::from)
        .find(|path| path.exists())
    }

    fn find_elf_symbol(path: &std::path::Path, name: &str) -> Option<u64> {
        use object::{Object, ObjectSymbol};
        let bytes = fs::read(path).ok()?;
        let file = object::File::parse(bytes.as_slice()).ok()?;
        for symbol in file.dynamic_symbols().chain(file.symbols()) {
            if symbol.is_definition() && symbol.name().ok() == Some(name) {
                return Some(symbol.address());
            }
        }
        None
    }

    fn remote_page_size() -> usize {
        *super::REMOTE_PAGE_SIZE.get_or_init(|| {
            let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            usize::try_from(size)
                .ok()
                .filter(|size| *size > 0)
                .unwrap_or(4096)
        })
    }

    /// Reads a remote range while preserving the exact byte coverage. A
    /// successful byte-count total is not sufficient: pages on both sides of
    /// an unreadable hole must never be concatenated or treated as contiguous.
    fn read_remote_range(pid: u32, base: u64, len: u32) -> MemoryRead {
        if len == 0 {
            return MemoryRead::empty();
        }
        if let Ok(buf) = read_remote_mem(pid, base, len) {
            if buf.len() == len as usize {
                return MemoryRead::complete(buf);
            }
        }
        let mut result = MemoryRead::zeroed(len as usize);
        let page_size = remote_page_size();
        let mut off = 0usize;
        while off < result.bytes.len() {
            let remote = base.saturating_add(off as u64);
            let bytes_to_page_end = page_size - (remote % page_size as u64) as usize;
            let chunk = bytes_to_page_end.min(result.bytes.len() - off);
            if let Ok(page) = read_remote_mem(pid, remote, chunk as u32) {
                let got = page.len().min(chunk);
                if got > 0 {
                    result.bytes[off..off + got].copy_from_slice(&page[..got]);
                    result.record(off..off + got);
                }
            }
            off += chunk;
        }
        result
    }

    fn find_matches_in_covered_ranges(read: &MemoryRead, needle: &[u8]) -> Vec<usize> {
        let mut matches = Vec::new();
        if needle.is_empty() {
            return matches;
        }
        for range in &read.ranges {
            if range.end.saturating_sub(range.start) < needle.len() {
                continue;
            }
            let mut offset = range.start;
            while offset + needle.len() <= range.end {
                let Some(relative) = find_subslice(&read.bytes[offset..range.end], needle) else {
                    break;
                };
                let found = offset + relative;
                matches.push(found);
                offset = found + needle.len();
            }
        }
        matches
    }

    /// Lists the native modules mapped into `pid`, merging each library's
    /// segments (and anonymous ELF images) so a JNI fn_ptr can be resolved to a
    /// module-relative offset. Reuses the `so` module's grouping logic with a
    /// process_vm_readv-backed ELF-magic probe.
    fn modules_for_pid(pid: u32) -> Vec<crate::so::SoModule> {
        let Ok(content) = fs::read_to_string(format!("/proc/{pid}/maps")) else {
            return Vec::new();
        };
        let entries = crate::so::parse_map_entries(&content);
        crate::so::group_so_modules(&entries, None, true, true, &|addr| {
            read_remote_mem(pid, addr, 4)
                .map(|b| b.starts_with(b"\x7fELF"))
                .unwrap_or(false)
        })
    }

    const DRAIN_BATCH_LIMIT: usize = 1024;

    fn drain_final_ring<T: std::borrow::Borrow<MapData>, F: FnMut(&[u8])>(
        ring: &mut RingBuf<T>,
        mut handler: F,
    ) {
        // Producers are detached; drain all backlog unless a second signal
        // explicitly interrupts finalization.
        super::drain_until_idle(
            || {
                let Some(item) = ring.next() else {
                    return false;
                };
                handler(&item);
                true
            },
            shutdown::keep_finalizing,
        );
    }

    fn drain_ring<T: std::borrow::Borrow<MapData>, F: FnMut(&[u8])>(
        ring: &mut RingBuf<T>,
        mut handler: F,
    ) {
        // Cap per-call work so a high event rate can't livelock the main loop and
        // hide the keep_running() check between iterations.
        for _ in 0..DRAIN_BATCH_LIMIT {
            let Some(item) = ring.next() else {
                return;
            };
            handler(&item);
        }
    }

    fn print_target(name: &str, target: Option<art::ResolvedTarget>) {
        match target {
            Some(target) => println!("[+] {name}: 0x{:x} ({})", target.addr, target.source),
            None => println!("[-] {name}: not found"),
        }
    }

    fn load_asset_btf() -> Option<Btf> {
        if std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
            return None;
        }

        let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        let asset = if release.contains("rockchip") {
            include_bytes!("../assets/rock5b-5.10-arm64_min.btf").as_slice()
        } else {
            include_bytes!("../assets/a12-5.10-arm64_min.btf").as_slice()
        };

        match Btf::parse(asset, Endianness::Little) {
            Ok(btf) => {
                if release.contains("rockchip") {
                    println!("[+] Loaded BTF spec from rock5b-5.10-arm64_min.btf");
                } else {
                    println!("[+] Loaded BTF spec from a12-5.10-arm64_min.btf");
                }
                Some(btf)
            }
            Err(err) => {
                eprintln!("[!] Failed to parse embedded BTF spec: {err}");
                None
            }
        }
    }

    fn bump_memlock_rlimit() {
        let rlim = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
        if ret != 0 {
            eprintln!(
                "[!] Failed to raise RLIMIT_MEMLOCK: {}",
                std::io::Error::last_os_error()
            );
        }
    }

    fn install_signal_handlers() {
        unsafe {
            libc::signal(libc::SIGINT, signal_handler as *const () as usize);
            libc::signal(libc::SIGTERM, signal_handler as *const () as usize);
            libc::signal(libc::SIGHUP, signal_handler as *const () as usize);
            libc::signal(libc::SIGQUIT, signal_handler as *const () as usize);
        }
    }

    extern "C" fn signal_handler(_: libc::c_int) {
        shutdown::request_stop();
    }

    #[derive(Clone, Copy, Debug)]
    struct DexEvent {
        begin: u64,
        pid: u32,
        size: u32,
    }

    impl DexEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            Some(Self {
                begin: le64(data, 0)?,
                pid: le32(data, 8)?,
                size: le32(data, 12)?,
            })
        }
    }

    #[derive(Clone, Copy, Debug)]
    struct DexChunkEvent {
        begin: u64,
        pid: u32,
        size: u32,
        offset: u32,
        data_len: u32,
    }

    impl DexChunkEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            if data.len() < DEX_CHUNK_HEADER_SIZE {
                return None;
            }
            Some(Self {
                begin: le64(data, 0)?,
                pid: le32(data, 8)?,
                size: le32(data, 12)?,
                offset: le32(data, 16)?,
                data_len: le32(data, 20)?,
            })
        }
    }

    #[derive(Clone, Copy, Debug)]
    struct MethodEvent {
        begin: u64,
        pid: u32,
        size: u32,
        art_method_ptr: u64,
        method_index: u32,
        codeitem_size: u32,
    }

    impl MethodEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            if data.len() < METHOD_EVENT_HEADER_SIZE {
                return None;
            }
            Some(Self {
                begin: le64(data, 0)?,
                pid: le32(data, 8)?,
                size: le32(data, 12)?,
                art_method_ptr: le64(data, 24)?,
                method_index: le32(data, 32)?,
                codeitem_size: le32(data, 36)?,
            })
        }
    }

    #[derive(Clone, Copy, Debug)]
    struct ReadFailureEvent {
        begin: u64,
        pid: u32,
        size: u32,
        failed_offset: u32,
    }

    impl ReadFailureEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            if data.len() < READ_FAILURE_HEADER_SIZE {
                return None;
            }
            Some(Self {
                begin: le64(data, 0)?,
                pid: le32(data, 8)?,
                size: le32(data, 12)?,
                failed_offset: le32(data, 16)?,
            })
        }
    }

    #[derive(Clone, Copy, Debug)]
    struct LayoutDebugEvent {
        art_method_ptr: u64,
        code_item_ptr: u64,
        begin: u64,
        pid: u32,
        size: u32,
        reason: u32,
        source: u32,
    }

    impl LayoutDebugEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            if data.len() < LAYOUT_DEBUG_EVENT_SIZE {
                return None;
            }
            Some(Self {
                art_method_ptr: le64(data, 0)?,
                code_item_ptr: le64(data, 8)?,
                begin: le64(data, 16)?,
                pid: le32(data, 24)?,
                size: le32(data, 28)?,
                reason: le32(data, 32)?,
                source: le32(data, 36)?,
            })
        }
    }

    // JNI RegisterNatives event: matches `struct jni_method_event_t` in bpf.
    // Layout (with C alignment): pid@0, fn_ptr@8, name[96]@16, sig[96]@112.
    const JNI_NAME_MAX: usize = 96;
    const JNI_SIG_MAX: usize = 96;
    const JNI_METHOD_EVENT_SIZE: usize = 16 + JNI_NAME_MAX + JNI_SIG_MAX;

    struct JniMethodEvent {
        pid: u32,
        fn_ptr: u64,
        name: String,
        sig: String,
    }

    impl JniMethodEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            if data.len() < JNI_METHOD_EVENT_SIZE {
                return None;
            }
            Some(Self {
                pid: le32(data, 0)?,
                fn_ptr: le64(data, 8)?,
                name: cstr_field(&data[16..16 + JNI_NAME_MAX]),
                sig: cstr_field(&data[16 + JNI_NAME_MAX..16 + JNI_NAME_MAX + JNI_SIG_MAX]),
            })
        }
    }

    fn cstr_field(b: &[u8]) -> String {
        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..end]).into_owned()
    }

    #[derive(Clone, Copy, Debug)]
    struct NativeBufferEvent {
        addr: u64,
        size: u64,
        pid: u32,
        source: u32,
        prot: u32,
        flags: u32,
    }

    impl NativeBufferEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            if data.len() < NATIVE_BUFFER_EVENT_SIZE {
                return None;
            }
            Some(Self {
                addr: le64(data, 0)?,
                size: le64(data, 8)?,
                pid: le32(data, 16)?,
                source: le32(data, 20)?,
                prot: le32(data, 24)?,
                flags: le32(data, 28)?,
            })
        }

        fn may_contain_executable_mapping(self) -> bool {
            const NATIVE_SOURCE_MMAP: u32 = 1;
            const NATIVE_SOURCE_MPROTECT: u32 = 2;
            const PROT_EXEC: u32 = 0x4;

            matches!(self.source, NATIVE_SOURCE_MMAP | NATIVE_SOURCE_MPROTECT)
                && self.size >= ELF64_HEADER_SIZE as u64
                && (self.prot & PROT_EXEC) != 0
        }
    }

    fn dump_dex_from_code_item(
        pid: u32,
        code_item_ptr: u64,
    ) -> Result<Option<(u64, u32, MemoryRead)>> {
        if code_item_ptr == 0 {
            return Ok(None);
        }
        let mut scan = code_item_ptr & !(CODE_ITEM_BACKSCAN_STEP - 1);
        let scan_floor = code_item_ptr.saturating_sub(CODE_ITEM_BACKSCAN_LIMIT);
        while scan >= scan_floor {
            if !shutdown::keep_running() {
                return Ok(None);
            }
            let page = read_remote_range(pid, scan, CODE_ITEM_BACKSCAN_STEP as u32);
            for page_off in find_matches_in_covered_ranges(&page, b"dex\n") {
                let begin = scan + page_off as u64;
                if begin > code_item_ptr {
                    continue;
                }
                let header_in_page = page
                    .range_is_covered(page_off..page_off + DEX_HEADER_SIZE as usize)
                    .then(|| page.slice(page_off..page_off + DEX_HEADER_SIZE as usize));
                let header = header_in_page
                    .unwrap_or_else(|| read_remote_range(pid, begin, DEX_HEADER_SIZE));
                if !header.is_complete() {
                    continue;
                }
                let Some(size) = validate_dex_header_contains(&header.bytes, begin, code_item_ptr)
                else {
                    continue;
                };
                let read = read_remote_range(pid, begin, size);
                if read.is_complete() {
                    if DexParser::new(&read.bytes).is_ok() {
                        return Ok(Some((begin, size, read)));
                    }
                } else {
                    return Ok(Some((begin, size, read)));
                }
            }
            if scan < CODE_ITEM_BACKSCAN_STEP {
                break;
            }
            scan -= CODE_ITEM_BACKSCAN_STEP;
        }
        Ok(None)
    }

    fn dump_dex_from_native_buffer(
        pid: u32,
        addr: u64,
        size: u64,
    ) -> Result<Vec<(u64, u32, MemoryRead)>> {
        if addr == 0 || size == 0 {
            return Ok(Vec::new());
        }
        let end = addr
            .checked_add(size.min(NATIVE_BUFFER_SCAN_LIMIT))
            .context("native buffer address overflow")?;
        let mut found = Vec::new();

        let header = read_remote_range(pid, addr, DEX_HEADER_SIZE);
        if header.is_complete() {
            if let Some(file_size) = validate_dex_header(&header.bytes) {
                if addr + file_size as u64 <= end {
                    let read = read_remote_range(pid, addr, file_size);
                    if !read.is_complete() || DexParser::new(&read.bytes).is_ok() {
                        found.push((addr, file_size, read));
                        return Ok(found);
                    }
                }
            }
        }

        scan_native_range_for_dex(pid, addr, end, &mut found);
        Ok(found)
    }

    fn scan_native_range_for_dex(
        pid: u32,
        start: u64,
        end: u64,
        found: &mut Vec<(u64, u32, MemoryRead)>,
    ) {
        let mut pos = start;
        while pos.saturating_add(DEX_HEADER_SIZE as u64) <= end {
            if !shutdown::keep_running() {
                return;
            }
            let remaining = end.saturating_sub(pos);
            let read_len = remaining.min(NATIVE_BUFFER_SCAN_STEP) as u32;
            let page = read_remote_range(pid, pos, read_len);
            for offset in find_matches_in_covered_ranges(&page, b"dex\n") {
                let begin = pos + offset as u64;
                if begin.saturating_add(DEX_HEADER_SIZE as u64) > end {
                    continue;
                }
                let header = read_remote_range(pid, begin, DEX_HEADER_SIZE);
                if !header.is_complete() {
                    continue;
                }
                let Some(size) = validate_dex_header(&header.bytes) else {
                    continue;
                };
                if begin.saturating_add(size as u64) > end {
                    continue;
                }
                let read = read_remote_range(pid, begin, size);
                if !read.is_complete() || DexParser::new(&read.bytes).is_ok() {
                    found.push((begin, size, read));
                }
            }
            pos = pos.saturating_add(NATIVE_BUFFER_SCAN_STEP);
        }
    }

    fn dump_native_elf_from_event(
        pid: u32,
        addr: u64,
        size: u64,
    ) -> Result<Option<(u64, u64, Vec<u8>)>> {
        if addr == 0 || size < ELF64_HEADER_SIZE as u64 {
            return Ok(None);
        }
        let start = addr.saturating_sub(NATIVE_ELF_BACKSCAN_LIMIT);
        let end = addr
            .checked_add(size.min(NATIVE_ELF_SCAN_LIMIT))
            .context("native ELF event address overflow")?;
        let Some(base) = find_native_elf_base(pid, start, end)? else {
            return Ok(None);
        };
        let header = read_remote_mem(pid, base, ELF64_HEADER_SIZE)
            .with_context(|| format!("read native ELF header from 0x{base:x}"))?;
        let Some(elf_size) = validate_elf64_header(pid, base, &header)? else {
            return Ok(None);
        };
        if elf_size > MAX_NATIVE_ELF_SIZE {
            return Ok(None);
        }
        let bytes = read_remote_mem(pid, base, elf_size as u32)
            .with_context(|| format!("read native ELF from 0x{base:x}"))?;
        Ok(Some((base, elf_size, bytes)))
    }

    fn find_native_elf_base(pid: u32, start: u64, end: u64) -> Result<Option<u64>> {
        let mut pos = start & !0xfffu64;
        while pos + ELF64_HEADER_SIZE as u64 <= end {
            if !shutdown::keep_running() {
                return Ok(None);
            }
            let remaining = end.saturating_sub(pos);
            let read_len = remaining.min(NATIVE_ELF_SCAN_LIMIT) as u32;
            let Ok(page) = read_remote_mem(pid, pos, read_len) else {
                pos = pos.saturating_add(NATIVE_BUFFER_SCAN_STEP);
                continue;
            };
            let mut off = 0usize;
            while let Some(idx) = find_subslice(&page[off..], b"\x7fELF") {
                let base = pos + (off + idx) as u64;
                if base + ELF64_HEADER_SIZE as u64 <= end {
                    let header_end = off + idx + ELF64_HEADER_SIZE as usize;
                    if let Some(header) = page.get(off + idx..header_end) {
                        if validate_elf64_header(pid, base, header)?.is_some() {
                            return Ok(Some(base));
                        }
                    }
                }
                off += idx + 4;
                if off >= page.len() {
                    break;
                }
            }
            pos = pos.saturating_add(NATIVE_BUFFER_SCAN_STEP);
        }
        Ok(None)
    }

    fn validate_elf64_header(pid: u32, base: u64, header: &[u8]) -> Result<Option<u64>> {
        if header.len() < ELF64_HEADER_SIZE as usize || !header.starts_with(b"\x7fELF") {
            return Ok(None);
        }
        if header.get(4) != Some(&2) || header.get(5) != Some(&1) {
            return Ok(None);
        }
        if le16(header, 0x10) != Some(ELF_ET_DYN) || le16(header, 0x12) != Some(ELF_EM_AARCH64) {
            return Ok(None);
        }
        let phoff = le64(header, 0x20).unwrap_or(0);
        let phentsize = le16(header, 0x36).unwrap_or(0);
        let phnum = le16(header, 0x38).unwrap_or(0);
        if phoff == 0 || phentsize < ELF64_PROGRAM_HEADER_SIZE || phnum == 0 || phnum > 128 {
            return Ok(None);
        }
        let ph_size = phentsize as u64 * phnum as u64;
        if phoff
            .checked_add(ph_size)
            .filter(|v| *v <= 1024 * 1024)
            .is_none()
        {
            return Ok(None);
        }
        let phdr = read_remote_mem(pid, base + phoff, ph_size as u32)
            .with_context(|| format!("read native ELF program headers from 0x{base:x}"))?;
        let mut max_end = 0u64;
        let mut load_count = 0u32;
        for idx in 0..phnum as usize {
            let off = idx * phentsize as usize;
            let Some(entry) = phdr.get(off..off + phentsize as usize) else {
                return Ok(None);
            };
            if le32(entry, 0) != Some(ELF_PT_LOAD) {
                continue;
            }
            load_count += 1;
            let p_offset = le64(entry, 0x08).unwrap_or(0);
            let p_filesz = le64(entry, 0x20).unwrap_or(0);
            if p_filesz == 0 {
                continue;
            }
            if let Some(seg_end) = p_offset.checked_add(p_filesz) {
                max_end = max_end.max(seg_end);
            }
        }
        if load_count == 0 || max_end < ELF64_HEADER_SIZE as u64 {
            return Ok(None);
        }
        let size = align_up(max_end, 0x1000);
        if size > MAX_NATIVE_ELF_SIZE {
            return Ok(None);
        }
        Ok(Some(size))
    }

    fn validate_dex_header(header: &[u8]) -> Option<u32> {
        if header.len() < DEX_HEADER_SIZE as usize {
            return None;
        }
        if !header.starts_with(b"dex\n") {
            return None;
        }
        let file_size = le32(header, DEX_HEADER_FILE_SIZE_OFFSET)?;
        if !(DEX_HEADER_SIZE..=MAX_DEX_FILE_SIZE).contains(&file_size) {
            return None;
        }
        let header_size = le32(header, DEX_HEADER_SIZE_OFFSET)?;
        if header_size != DEX_HEADER_SIZE {
            return None;
        }
        let endian_tag = le32(header, DEX_HEADER_ENDIAN_TAG_OFFSET)?;
        if endian_tag != DEX_ENDIAN_CONSTANT {
            return None;
        }
        let map_off = le32(header, DEX_HEADER_MAP_OFF_OFFSET)?;
        if map_off != 0 && map_off >= file_size {
            return None;
        }
        Some(file_size)
    }

    fn validate_dex_header_contains(header: &[u8], begin: u64, addr: u64) -> Option<u32> {
        let file_size = validate_dex_header(header)?;
        let dex_end = begin.checked_add(file_size as u64)?;
        if addr < begin || addr >= dex_end {
            return None;
        }
        Some(file_size)
    }

    fn scan_uid_maps(uid: u32, trace: bool) -> Result<Vec<(u32, u64, u32, MemoryRead)>> {
        let mut found = Vec::new();
        for pid in pids_for_uid(uid)? {
            if !keep_running() {
                break;
            }
            match scan_process_maps(pid) {
                Ok(dexes) => found.extend(
                    dexes
                        .into_iter()
                        .map(|(begin, size, read)| (pid, begin, size, read)),
                ),
                Err(err) => {
                    if trace {
                        eprintln!("maps scan failed for pid {pid}: {err:#}");
                    }
                }
            }
        }
        Ok(found)
    }

    /// How long to wait for the target process before attaching probes anyway.
    /// 30 ticks of 500 ms keeps the worst case at 15 s while staying short
    /// enough that the user does not stare at a frozen screen.
    const WAIT_TICKS: u32 = 30;
    const WAIT_STEP: Duration = Duration::from_millis(500);

    fn pids_for_uid(uid: u32) -> Result<Vec<u32>> {
        let mut pids = Vec::new();
        for entry in fs::read_dir("/proc").context("read /proc")? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(pid) = name.parse::<u32>() else {
                continue;
            };
            let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
            if status.lines().any(|line| uid_line_matches(line, uid)) {
                pids.push(pid);
            }
        }
        Ok(pids)
    }

    /// Writes `real_application.txt` next to the dumped files.
    ///
    /// Failure to write is reported and ignored: a missing report must not turn a
    /// successful dump into a failed run.
    fn write_application_report(
        dir: &std::path::Path,
        package: Option<&str>,
        live: Vec<crate::application::LiveApplication>,
        factories: Vec<crate::application::LiveComponentFactory>,
        dexes_seen: u64,
    ) {
        let report = crate::application::render_report(
            &live,
            &factories,
            package.unwrap_or("(unknown)"),
            dexes_seen,
        );
        let path = dir.join("real_application.txt");
        if let Err(error) = std::fs::write(&path, report) {
            eprintln!("[!] 无法写入 {}: {error}", path.display());
            return;
        }
        super::emit_jsonl_event(
            "artifact",
            serde_json::json!({
                "path": path.display().to_string(),
                "kind": "application-report",
                "validation": format!("运行时观测到 {} 个 Application", live.len())
            }),
        );
        println!(
            "[+] real_application.txt: 运行时观测到 {} 个 Application",
            live.len()
        );
    }

    /// Ticks the target may stay absent before the run ends by itself (about 6 s).
    const AUTO_STOP_GRACE_TICKS: u32 = 12;

    /// A run that has produced nothing for this long is considered finished.
    /// Chosen above the slowest observed gap between DEX publications during a
    /// cold start, so ordinary startup pauses do not end a run early.
    const IDLE_COMPLETE_SECS: u64 = 45;

    /// Never finish before this many seconds, so a target that produces one file
    /// and pauses during startup is not cut off.
    const MIN_RUN_SECS: u64 = 20;

    /// Reports whether the captured target is still alive.
    ///
    /// When probes were scoped to a pid, that pid is the target: its exit means
    /// the dump is done. Checking the whole UID instead (the earlier behaviour)
    /// never fired, because packers keep resident helper processes alive long
    /// after the main process is gone.
    fn target_still_running(pid: Option<u32>) -> bool {
        match pid {
            Some(pid) => std::path::Path::new(&format!("/proc/{pid}")).is_dir(),
            // No pid was captured: fall back to "still running" so auto-stop
            // cannot end the run prematurely.
            None => true,
        }
    }

    /// Blocks until a process with `pid` exists, or the run is asked to stop.
    fn wait_for_process(pid: u32, package_name: Option<&str>) {
        for _ in 0..WAIT_TICKS {
            if !shutdown::keep_running() {
                return;
            }
            if std::path::Path::new(&format!("/proc/{pid}/status")).is_file() {
                println!("[+] Target process {pid} is running");
                return;
            }
            thread::sleep(WAIT_STEP);
        }
        if let Some(name) = package_name {
            println!("[!] 进程 {pid}（{name}）在等待窗口内没有出现");
        }
    }

    /// Blocks until at least one process of `uid` exists, returning its pids.
    fn wait_for_uid(
        uid: u32,
        package_name: Option<&Option<String>>,
        wait: bool,
    ) -> Option<Vec<u32>> {
        let ticks = if wait { WAIT_TICKS } else { 1 };
        for _ in 0..ticks {
            if !shutdown::keep_running() {
                return None;
            }
            if let Ok(pids) = pids_for_uid(uid) {
                if !pids.is_empty() {
                    return Some(pids);
                }
            }
            thread::sleep(WAIT_STEP);
        }
        if let Some(Some(name)) = package_name {
            println!("[!] {name} 在等待窗口内没有启动");
        }
        None
    }

    fn uid_line_matches(line: &str, uid: u32) -> bool {
        let Some(rest) = line.strip_prefix("Uid:") else {
            return false;
        };
        rest.split_whitespace()
            .next()
            .and_then(|value| value.parse::<u32>().ok())
            == Some(uid)
    }

    fn scan_process_maps(pid: u32) -> Result<Vec<(u64, u32, MemoryRead)>> {
        let maps = fs::read_to_string(format!("/proc/{pid}/maps"))
            .with_context(|| format!("read /proc/{pid}/maps"))?;
        let regions: Vec<_> = maps.lines().filter_map(parse_readable_map_region).collect();
        let system_ranges = MapsRegions {
            regions: maps.lines().filter_map(parse_maps_entry).collect(),
        };
        let mut found = Vec::new();
        for (index, region) in regions.iter().enumerate() {
            if !keep_running() {
                break;
            }
            if region.end <= region.start || region.end - region.start > MAPS_SCAN_MAX_REGION {
                continue;
            }
            // A protector can put the four-byte magic at the very end of one
            // mapping and the rest of the DEX in the next mapping. Extend the
            // readable limit across adjacent VMAs, but scan each VMA's bytes
            // only once for candidate magic.
            let readable_end = contiguous_readable_end(&regions, index);
            scan_region_for_dex(pid, region.start, region.end, readable_end, &mut found);
        }
        found.retain(|(begin, size, _)| !system_ranges.range_is_exclusively_system(*begin, *size));
        Ok(found)
    }

    #[derive(Clone, Debug)]
    struct MapRegion {
        start: u64,
        end: u64,
    }

    fn contiguous_readable_end(regions: &[MapRegion], index: usize) -> u64 {
        let mut end = regions[index].end;
        for next in &regions[index + 1..] {
            if next.start != end {
                break;
            }
            end = next.end;
        }
        end
    }

    fn parse_readable_map_region(line: &str) -> Option<MapRegion> {
        let mut parts = line.split_whitespace();
        let range = parts.next()?;
        let perms = parts.next()?;
        if !perms.starts_with('r') {
            return None;
        }
        // skip offset, dev, inode
        let _ = parts.next()?;
        let _ = parts.next()?;
        let _ = parts.next()?;
        let (start, end) = range.split_once('-')?;
        Some(MapRegion {
            start: u64::from_str_radix(start, 16).ok()?,
            end: u64::from_str_radix(end, 16).ok()?,
        })
    }

    /// Collects anonymous executable mappings for one process.
    ///
    /// Packers often build code pages with mmap/mprotect and never link them to
    /// a file, so they have no path in `/proc/<pid>/maps`. Scanning those VMAs
    /// directly finds them without waiting for an mmap probe event and without
    /// touching the target app: it is a read of memory the process already
    /// mapped.
    fn anonymous_exec_regions(pid: u32) -> Vec<MapRegion> {
        let Ok(maps) = fs::read_to_string(format!("/proc/{pid}/maps")) else {
            return Vec::new();
        };
        maps.lines()
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                let range = parts.next()?;
                let perms = parts.next()?;
                // Executable and anonymous: no pathname component follows the
                // inode column for these.
                if !perms.starts_with('r') || !perms.contains('x') {
                    return None;
                }
                let inode = parts.nth(2)?;
                if inode != "0" {
                    return None;
                }
                let (start, end) = range.split_once('-')?;
                Some(MapRegion {
                    start: u64::from_str_radix(start, 16).ok()?,
                    end: u64::from_str_radix(end, 16).ok()?,
                })
            })
            .take(64)
            .collect()
    }

    fn parse_maps_entry(line: &str) -> Option<MapsEntry> {
        let mut parts = line.split_whitespace();
        let range = parts.next()?;
        let _perms = parts.next()?;
        let _ = parts.next()?;
        let _ = parts.next()?;
        let _ = parts.next()?;
        let path = parts.collect::<Vec<_>>().join(" ");
        let (start, end) = range.split_once('-')?;
        Some(MapsEntry {
            start: u64::from_str_radix(start, 16).ok()?,
            end: u64::from_str_radix(end, 16).ok()?,
            path,
        })
    }

    fn scan_region_for_dex(
        pid: u32,
        start: u64,
        scan_end: u64,
        readable_end: u64,
        found: &mut Vec<(u64, u32, MemoryRead)>,
    ) {
        let mut pos = start;
        while pos < scan_end {
            if !keep_running() {
                return;
            }
            let chunk = CODE_ITEM_BACKSCAN_STEP.min(scan_end - pos) as u32;
            let page = read_remote_range(pid, pos, chunk);
            for offset in find_matches_in_covered_ranges(&page, b"dex\n") {
                let begin = pos + offset as u64;
                if begin.saturating_add(DEX_HEADER_SIZE as u64) > readable_end {
                    continue;
                }
                let header = read_remote_range(pid, begin, DEX_HEADER_SIZE);
                if !header.is_complete() {
                    continue;
                }
                let Some(size) = validate_dex_header(&header.bytes) else {
                    continue;
                };
                if begin.saturating_add(size as u64) > readable_end {
                    continue;
                }
                let read = read_remote_range(pid, begin, size);
                if !read.is_complete() || DexParser::new(&read.bytes).is_ok() {
                    found.push((begin, size, read));
                }
            }
            pos = pos.saturating_add(CODE_ITEM_BACKSCAN_STEP);
        }
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() {
            return Some(0);
        }
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
    }

    fn read_remote_mem(pid: u32, remote_addr: u64, len: u32) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len as usize];
        let mut local = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut remote = libc::iovec {
            iov_base: remote_addr as usize as *mut libc::c_void,
            iov_len: len as usize,
        };

        let read = unsafe {
            libc::syscall(
                libc::SYS_process_vm_readv,
                pid as libc::pid_t,
                &mut local,
                1usize,
                &mut remote,
                1usize,
                0usize,
            )
        };
        if read < 0 {
            return Err(std::io::Error::last_os_error()).context("process_vm_readv");
        }
        let read = read as usize;
        if read < buf.len() {
            eprintln!(
                "process_vm_readv partial read: expected {}, got {read}",
                buf.len()
            );
            buf.truncate(read);
        }
        Ok(buf)
    }

    fn align_up(value: u64, align: u64) -> u64 {
        if align == 0 {
            return value;
        }
        value
            .checked_add(align - 1)
            .map(|v| v & !(align - 1))
            .unwrap_or(value)
    }

    fn le16(data: &[u8], offset: usize) -> Option<u16> {
        Some(u16::from_le_bytes(
            data.get(offset..offset + 2)?.try_into().ok()?,
        ))
    }

    fn le32(data: &[u8], offset: usize) -> Option<u32> {
        Some(u32::from_le_bytes(
            data.get(offset..offset + 4)?.try_into().ok()?,
        ))
    }

    fn le64(data: &[u8], offset: usize) -> Option<u64> {
        Some(u64::from_le_bytes(
            data.get(offset..offset + 8)?.try_into().ok()?,
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn test_dex(marker: u8) -> Vec<u8> {
            let mut bytes = vec![0; DEX_HEADER_SIZE as usize];
            bytes[..8].copy_from_slice(b"dex\n035\0");
            bytes[32..36].copy_from_slice(&DEX_HEADER_SIZE.to_le_bytes());
            bytes[36..40].copy_from_slice(&DEX_HEADER_SIZE.to_le_bytes());
            bytes[8] = marker;
            bytes
        }

        #[test]
        fn incomplete_read_is_written_only_as_partial_with_manifest() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            // A capture smaller than a DEX header is quarantined as an invalid
            // identity, so use a realistic length for the coverage assertion.
            let size = 0x80u32;
            let read = MemoryRead::new(
                (0..size as usize).map(|value| value as u8).collect(),
                vec![0..4, 8..size as usize],
            );
            state.save_dex_read(Some(101), 0x1000, size, Some(4), read);

            assert!(!dir.path().join("dex_65_1000_80.dex").exists());
            assert!(state.dex_cache.read().unwrap().is_empty());
            let partial_dir = dir.path().join("partial");
            let mut entries = fs::read_dir(&partial_dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect::<Vec<_>>();
            entries.sort();
            assert_eq!(entries.len(), 2);
            let data_path = entries
                .iter()
                .find(|path| path.extension().is_some_and(|ext| ext == "partial"))
                .unwrap();
            let manifest_path = entries
                .iter()
                .find(|path| path.extension().is_some_and(|ext| ext == "json"))
                .unwrap();
            let bytes = fs::read(data_path).unwrap();
            let manifest: serde_json::Value =
                serde_json::from_slice(&fs::read(manifest_path).unwrap()).unwrap();
            assert_eq!(manifest["expected_size"], size);
            assert_eq!(
                manifest["present_ranges"],
                serde_json::json!([[0, 4], [8, 128]])
            );
            assert_eq!(manifest["missing_ranges"], serde_json::json!([[4, 8]]));
            assert_eq!(manifest["sha256"], super::super::sha256_hex(&bytes));
        }

        fn method_event(pid: u32) -> Vec<u8> {
            let mut bytes = vec![0; METHOD_EVENT_HEADER_SIZE + 2];
            bytes[..8].copy_from_slice(&0x1000u64.to_le_bytes());
            bytes[8..12].copy_from_slice(&pid.to_le_bytes());
            bytes[12..16].copy_from_slice(&DEX_HEADER_SIZE.to_le_bytes());
            bytes[36..40].copy_from_slice(&2u32.to_le_bytes());
            bytes[METHOD_EVENT_HEADER_SIZE] = 0x0e;
            bytes
        }

        fn chunk_event(pid: u32, offset: u32, payload: &[u8]) -> Vec<u8> {
            let mut bytes = vec![0; DEX_CHUNK_HEADER_SIZE];
            bytes[..8].copy_from_slice(&0x1000u64.to_le_bytes());
            bytes[8..12].copy_from_slice(&pid.to_le_bytes());
            bytes[12..16].copy_from_slice(&DEX_HEADER_SIZE.to_le_bytes());
            bytes[16..20].copy_from_slice(&offset.to_le_bytes());
            bytes[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            bytes.extend_from_slice(payload);
            bytes
        }

        #[test]
        fn same_address_isolated_by_process_through_json_output() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            // Identical contents must still retain both process identities.
            for pid in [101, 202] {
                state.save_dex(
                    Some(pid),
                    0x1000,
                    DEX_HEADER_SIZE,
                    MemoryRead::complete(test_dex(1)),
                );
                state.handle_method_event(&method_event(pid));
            }
            assert_eq!(state.dex_cache.read().unwrap().len(), 2);
            state.flush_json().unwrap();
            for pid in [101, 202] {
                assert!(dir.path().join(format!("dex_{pid:x}_1000_70.dex")).exists());
                assert!(dir
                    .path()
                    .join(format!("dex_{pid:x}_1000_70_code.json"))
                    .exists());
            }
        }

        #[test]
        fn interleaved_chunks_do_not_mix_processes() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            let a = test_dex(1);
            let b = test_dex(2);
            state.handle_dex_chunk(&chunk_event(101, 0, &a[..56]));
            state.handle_dex_chunk(&chunk_event(202, 56, &b[56..]));
            assert_eq!(state.pending_dex.read().unwrap().len(), 2);
            assert!(state.dex_cache.read().unwrap().is_empty());
            state.handle_dex_chunk(&chunk_event(202, 0, &b[..56]));
            state.handle_dex_chunk(&chunk_event(101, 56, &a[56..]));
            let cache = state.dex_cache.read().unwrap();
            assert_eq!(cache[&(101, 0x1000)], a);
            assert_eq!(cache[&(202, 0x1000)], b);
        }

        #[test]
        fn changed_content_quarantines_bytecode_without_overwriting_original() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            state.save_dex(
                Some(101),
                0x1000,
                DEX_HEADER_SIZE,
                MemoryRead::complete(test_dex(1)),
            );
            state.handle_method_event(&method_event(101));
            state.save_dex(
                Some(101),
                0x1000,
                DEX_HEADER_SIZE,
                MemoryRead::complete(test_dex(2)),
            );
            state.handle_method_event(&method_event(101));
            state.flush_json().unwrap();
            assert!(state.ambiguous_dex.read().unwrap().contains(&(101, 0x1000)));
            assert!(!dir.path().join("dex_65_1000_70_code.json").exists());
            assert_eq!(
                fs::read(dir.path().join("dex_65_1000_70.dex")).unwrap(),
                test_dex(1)
            );
        }

        #[test]
        fn conflicting_chunks_and_size_changes_are_quarantined() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            state.handle_dex_chunk(&chunk_event(101, 0, &test_dex(1)[..56]));
            state.handle_dex_chunk(&chunk_event(101, 0, &test_dex(2)[..56]));
            assert!(state.pending_dex.read().unwrap().is_empty());
            assert!(state.ambiguous_dex.read().unwrap().contains(&(101, 0x1000)));
            state.observe_dex(202, 0x1000, DEX_HEADER_SIZE);
            state.observe_dex(202, 0x1000, DEX_HEADER_SIZE + 4);
            assert!(state.ambiguous_dex.read().unwrap().contains(&(202, 0x1000)));
        }

        #[test]
        fn invalid_chunk_range_does_not_allocate_or_panic() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            state.handle_dex_chunk(&chunk_event(101, u32::MAX, &[1, 2]));
            assert!(state.pending_dex.read().unwrap().is_empty());
        }

        fn empty_state(total: u32) -> DexRecvState {
            DexRecvState {
                total,
                intervals: Vec::new(),
                buf: vec![0; total as usize],
                last_received: std::time::Instant::now(),
            }
        }

        #[test]
        fn merges_adjacent_intervals_in_order() {
            let mut s = empty_state(100);
            s.record(0, 30);
            s.record(30, 60);
            s.record(60, 100);
            assert_eq!(s.intervals, vec![(0, 100)]);
            assert!(s.is_complete());
        }

        #[test]
        fn out_of_order_chunks_keep_gaps_and_block_completion() {
            let mut s = empty_state(100);
            s.record(60, 100);
            // A tail-only state must NOT be considered complete just because
            // recv == total — that was the old max-only bug.
            assert_eq!(s.intervals, vec![(60, 100)]);
            assert!(!s.is_complete());

            s.record(0, 30);
            assert_eq!(s.intervals, vec![(0, 30), (60, 100)]);
            assert!(!s.is_complete());

            s.record(30, 60);
            assert_eq!(s.intervals, vec![(0, 100)]);
            assert!(s.is_complete());
        }

        #[test]
        fn overlapping_chunks_are_coalesced() {
            let mut s = empty_state(100);
            s.record(10, 50);
            s.record(40, 80);
            s.record(0, 20);
            s.record(70, 100);
            assert_eq!(s.intervals, vec![(0, 100)]);
            assert!(s.is_complete());
        }

        #[test]
        fn empty_intervals_ignored() {
            let mut s = empty_state(50);
            s.record(10, 10);
            assert!(s.intervals.is_empty());
            assert!(!s.is_complete());
        }

        #[test]
        fn system_range_must_not_cross_into_anonymous_mapping() {
            let maps = MapsRegions {
                regions: vec![
                    MapsEntry {
                        start: 0x1000,
                        end: 0x2000,
                        path: "/apex/com.android.runtime/lib64/bionic/libm.so".into(),
                    },
                    MapsEntry {
                        start: 0x2000,
                        end: 0x5000,
                        path: String::new(),
                    },
                ],
            };
            assert!(maps.range_is_exclusively_system(0x1100, 0x100));
            assert!(!maps.range_is_exclusively_system(0x1ffc, 0x2000));
        }

        #[test]
        fn contiguous_readable_span_crosses_vma_boundaries() {
            let regions = vec![
                MapRegion {
                    start: 0x1000,
                    end: 0x2000,
                },
                MapRegion {
                    start: 0x2000,
                    end: 0x5000,
                },
                MapRegion {
                    start: 0x6000,
                    end: 0x7000,
                },
            ];
            assert_eq!(contiguous_readable_end(&regions, 0), 0x5000);
            assert_eq!(contiguous_readable_end(&regions, 2), 0x7000);
        }
    }
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
mod imp {
    use super::DumpConfig;
    use crate::art;
    use anyhow::{Context, Result};
    use std::fs;

    pub fn run(config: DumpConfig) -> Result<()> {
        fs::create_dir_all(&config.out).with_context(|| {
            format!("failed to create output directory {}", config.out.display())
        })?;
        let targets =
            art::find_art_offsets(&config.libart, config.execute_offset, config.nterp_offset)
                .with_context(|| {
                    format!(
                        "failed to locate ART hook targets in {}",
                        config.libart.display()
                    )
                })?;
        print_target("Execute", targets.execute);
        print_target("ExecuteNterpImpl", targets.execute_nterp);
        print_target(
            "ExecuteNterpWithClinitImpl",
            targets.execute_nterp_with_clinit,
        );
        print_target("VerifyClass", targets.verify_class);
        print_target("DexFile::DexFile", targets.dex_file_ctor);
        print_target("ClassLinker::RegisterDexFile", targets.register_dex_file);
        println!(
            "[+] nterp_op_invoke_* pattern targets: {}",
            targets.nterp_invoke_addrs.len()
        );
        let runtime_layout = match config.runtime_layout {
            Some(layout) => layout,
            None => art::resolve_runtime_layout(&config.libart).with_context(|| {
                format!(
                    "failed to resolve ART layout for {}",
                    config.libart.display()
                )
            })?,
        };
        println!("[+] ART runtime layout: {}", runtime_layout.summary());
        println!("[+] Filtering on uid {}", config.uid);
        let _ = (
            config.pid,
            config.package_name,
            config.trace,
            config.auto_fix,
            config.debug_layout,
            config.code_item_fallback,
            config.maps_scan,
            config.native_buffer_scan,
            config.probe_mode,
            config.libc,
        );
        anyhow::bail!("live dump is available only when built for Linux/Android")
    }

    fn print_target(name: &str, target: Option<art::ResolvedTarget>) {
        match target {
            Some(target) => println!("[+] {name}: 0x{:x} ({})", target.addr, target.source),
            None => println!("[-] {name}: not found"),
        }
    }
}

pub use imp::run;
