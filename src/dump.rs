use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

static JSONL_WRITER: OnceLock<Mutex<std::fs::File>> = OnceLock::new();
static JSONL_RUN_ID: OnceLock<String> = OnceLock::new();
static EVENT_SINK: OnceLock<Mutex<Option<Box<dyn EventSink>>>> = OnceLock::new();
static RUN_LOG: OnceLock<Mutex<Option<std::fs::File>>> = OnceLock::new();
static ATOMIC_WRITE_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Names of the `capture_losses` slots, index for index with `enum loss_slot`
/// in `bpf.c`. Slot 0 is the total and is reported separately.
const LOSS_SLOT_NAMES: [&str; 8] = [
    "total",
    "dex_header_ring",
    "method_ring",
    "dex_chunk_ring",
    "read_failure_ring",
    "layout_debug_ring",
    "native_buffer_ring",
    "map_update",
];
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
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            let _ = writeln!(file, "{stamp}\t{line}");
            let _ = file.flush();
        }
    }
}

// Keep stage-only frames meaningful without archiving the entire event payload.
fn log_summary(fields: &serde_json::Value) -> String {
    let mut summary = serde_json::Map::new();
    for key in [
        "stage",
        "name",
        "kind",
        "reason",
        "status",
        "success",
        "files",
        "rounds",
        "pending",
        "discovered",
        "saved",
        "rejected",
        "owned",
        "unfinished",
        "registered",
        "settled_rounds",
        "settled_required",
        "total",
        "written",
        "failed",
        "skipped",
        "records",
        "count",
        "message",
        "path",
    ] {
        if let Some(value) = fields.get(key).filter(|v| !v.is_null()) {
            summary.insert(key.to_owned(), value.clone());
        }
    }
    serde_json::Value::Object(summary).to_string()
}

pub fn emit_jsonl_event(event: &str, mut fields: serde_json::Value) {
    if !fields.is_object() {
        fields = serde_json::json!({"data": fields});
    }
    if RUN_LOG.get().is_some() {
        append_run_log(&format!("{event}\t{}", log_summary(&fields)));
    }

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
    let (input_blocks, remainder) = input.as_chunks::<64>();
    let mut tail = [0u8; 128];
    tail[..remainder.len()].copy_from_slice(remainder);
    tail[remainder.len()] = 0x80;
    let padded_len = if remainder.len() + 1 + 8 <= 64 {
        64
    } else {
        128
    };
    tail[padded_len - 8..padded_len].copy_from_slice(&bit_len.to_be_bytes());
    let (padding_blocks, _) = tail[..padded_len].as_chunks::<64>();
    for block in input_blocks.iter().chain(padding_blocks.iter()) {
        let mut w = [0u32; 64];
        let (words, _) = block.as_chunks::<4>();
        for (idx, word) in words.iter().take(16).enumerate() {
            w[idx] = u32::from_be_bytes(*word);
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

    #[cfg(test)]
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

    #[cfg(test)]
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
    /// Probes on the libart inode before the target exists. Off by default:
    /// inode-level uprobes cost a kernel trap on every process in the system
    /// that executes the library, and the resulting timing disturbance trips
    /// hardened shells' self-checks — a real run crashed the target on every
    /// capture with this on, and never without it. Kept for diagnosis only.
    pub early_attach: bool,
    /// End the run automatically once unpacking is complete: every DEX the
    /// target still maps is fully saved and the set stops growing.
    pub auto_stop: bool,
    /// Wait for the target process before attaching probes, instead of failing
    /// fast when it is absent. The APK host uses this: it launches the target
    /// itself, so the process appears shortly after the run starts.
    pub wait_for_target: bool,
    pub probe_mode: ProbeMode,
    pub libc: Option<PathBuf>,
    pub control_file: Option<PathBuf>,
}

/// ABI boundary for the checked-in eBPF object and ART register layout.
/// This is deliberately explicit: no 32-bit target claim is made here.
pub const TARGET_ELF_CLASS: &str = "ELF64";
pub const RUNNER_ABI: &str = "aarch64-linux-android";
pub const ABI_SCOPE: &str = "arm64-userspace-only;32-bit-target-unsupported";

#[derive(Clone, Debug)]
pub struct RunOutcome {
    pub status: &'static str,
    pub stop_reason: &'static str,
    pub files: u64,
    pub incomplete: bool,
    pub probe_mode: &'static str,
    pub attached_art: u64,
    pub target_elf_class: &'static str,
    pub runner_abi: &'static str,
    pub abi_scope: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeMode {
    Full,
    Lifecycle,
    /// The smallest observable set: interpreter and DEX lifecycle only. No JIT
    /// entry, no RegisterNatives, no native probes. For isolating which probe
    /// set a hardened target senses — a run in this mode either survives or
    /// narrows the cause.
    Minimal,
    MapsOnly,
}

impl ProbeMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Lifecycle => "lifecycle",
            Self::Minimal => "minimal",
            Self::MapsOnly => "maps-only",
        }
    }

    pub fn uses_bpf(self) -> bool {
        !matches!(self, Self::MapsOnly)
    }

    pub fn attaches_interpreter(self) -> bool {
        matches!(self, Self::Full | Self::Minimal)
    }

    pub fn attaches_lifecycle(self) -> bool {
        matches!(self, Self::Full | Self::Lifecycle | Self::Minimal)
    }

    pub fn attaches_native_buffer(self) -> bool {
        matches!(self, Self::Full)
    }

    /// Whether the JIT compile-entry probe attaches. Kept out of Minimal so a
    /// hardened target can be tested without the highest-frequency hook.
    pub fn attaches_jit(self) -> bool {
        matches!(self, Self::Full)
    }

    pub fn supports_maps_scan_setting(self, maps_scan_enabled: bool) -> bool {
        self.uses_bpf() || maps_scan_enabled
    }
}

#[cfg(test)]
mod probe_mode_tests {
    use super::ProbeMode;

    #[test]
    fn each_mode_has_the_expected_probe_and_scan_matrix() {
        let cases = [
            (ProbeMode::Full, "full", true, true, true, true),
            (ProbeMode::Lifecycle, "lifecycle", true, false, true, false),
            (ProbeMode::MapsOnly, "maps-only", false, false, false, false),
        ];

        for (mode, label, uses_bpf, interpreter, lifecycle, native_buffer) in cases {
            assert_eq!(mode.label(), label);
            assert_eq!(mode.uses_bpf(), uses_bpf, "{label}");
            assert_eq!(mode.attaches_interpreter(), interpreter, "{label}");
            assert_eq!(mode.attaches_lifecycle(), lifecycle, "{label}");
            assert_eq!(mode.attaches_native_buffer(), native_buffer, "{label}");
        }
    }

    #[test]
    fn maps_only_requires_maps_scan_but_bpf_modes_do_not() {
        assert!(!ProbeMode::MapsOnly.supports_maps_scan_setting(false));
        assert!(ProbeMode::MapsOnly.supports_maps_scan_setting(true));
        assert!(ProbeMode::Full.supports_maps_scan_setting(false));
        assert!(ProbeMode::Lifecycle.supports_maps_scan_setting(false));
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
mod imp {
    use super::{
        sha256_hex, write_atomically, DumpConfig, MemoryRead, RunOutcome, ABI_SCOPE, RUNNER_ABI,
        TARGET_ELF_CLASS,
    };
    use crate::{
        art,
        dex::{DexError, DexParser},
        fix, shutdown,
    };
    use anyhow::{Context, Result};
    use aya::maps::{HashMap as AyaHashMap, MapData, RingBuf};
    use aya::programs::uprobe::UProbeLink;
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
    const DEX_CHUNK_HEADER_SIZE: usize = 32;
    const METHOD_EVENT_HEADER_SIZE: usize = 72;
    const READ_FAILURE_HEADER_SIZE: usize = 32;
    const LAYOUT_DEBUG_EVENT_SIZE: usize = 40;
    const NATIVE_BUFFER_EVENT_SIZE: usize = 32;
    const DEX_HEADER_FILE_SIZE_OFFSET: usize = 0x20;
    /// The 20-byte SHA-1 a DEX carries over everything but its own header.
    const DEX_SIGNATURE_RANGE: std::ops::Range<usize> = 12..32;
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
        // Where the first vreg sits in a ShadowFrame: the receiver of an
        // instance method lives there, and reading it is what turns a table
        // scan into live-object evidence.
        shadow_frame_vreg_offset: u32,
        reserved: u32,
    }

    unsafe impl Pod for BpfConfig {}

    unsafe impl Pod for art::ArtRuntimeLayout {}

    #[derive(Clone, Debug, Serialize)]
    struct MethodCodeRecord {
        name: String,
        method_idx: u32,
        code: String,
        expected_code_bytes: Option<usize>,
        capture_complete: Option<bool>,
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
        dex_cache: RwLock<HashMap<(u32, u64), PathBuf>>,
        /// The 20-byte DEX signature of the file `dex_cache` points at.
        ///
        /// A DEX signature is a SHA-1 over everything but its own header, so two
        /// identical signatures mean identical class tables, strings and code —
        /// the difference between two DEXes is inside what it covers. Comparing
        /// it to the first 32 bytes of the next scan's read proves the file did
        /// not change without fetching or hashing the whole thing again. A map
        /// scan re-reads every candidate on every round, so for a large app this
        /// turns most of the repeated IO into one 32-byte read per address.
        dex_signatures: RwLock<HashMap<(u32, u64), [u8; 20]>>,
        ambiguous_dex: RwLock<HashSet<(u32, u64)>>,
        native_elf_cache: RwLock<HashSet<(u32, u64)>>,
        dex_sizes: RwLock<HashMap<(u32, u64), u32>>,
        dex_generations: RwLock<HashMap<(u32, u64), u64>>,
        process_identities: RwLock<HashMap<u32, ProcessIdentity>>,
        /// The Application class the manifest declares, read once at startup.
        /// DEX registrations not yet armed on the receiver watch list.
        pending_watch_dexes: RwLock<Vec<(u32, u64)>>,
        /// Process-wide class hierarchy, merged from every registered DEX.
        ///
        /// `record_live_application` must decide inheritance per method event,
        /// but an app's chain is split across DEXes: `DJIApplication`'s parent
        /// lives in a different DEX from the class, and judging on one DEX
        /// reports unknown for exactly the class this report exists to find.
        /// Each registration absorbs its tables once; events then probe the
        /// merged map at no per-event read cost.
        hierarchy: std::sync::Mutex<crate::remote_dex::Hierarchy>,
        /// LoadedApk objects seen by the framework-holder probe, per pid.
        framework_holder_candidates: RwLock<HashMap<u32, Vec<u64>>>,
        /// Runtime class pointer → class name, learned from objects that
        /// executed their own methods. Lets a field value be identified without
        /// assuming any layout inside `mirror::Class`, whose fields move
        /// between ART releases.
        class_names: RwLock<HashMap<(u32, u64), String>>,
        /// The live Application object of each process, and the framework
        /// factory read out of it.
        ///
        /// The factory is built before any application code runs and lives in a
        /// boot-image class the interpreter never enters, so no method probe can
        /// see it. Reading `LoadedApk.mAppComponentFactory` off the object is the
        /// only route, and it needs the Application instance as the starting
        /// point — the receiver events carry it.
        live_factories: RwLock<HashMap<u32, crate::application::FrameworkFactoryRead>>,
        /// DEX indexes already built per (pid, address).
        ///
        /// Naming one unknown class costs a full class-table scan; a factory walk
        /// asks about every field of two objects. Without this, the same DEX is
        /// parsed again for each question and the cost is quadratic in fields.
        dex_indexes: RwLock<HashMap<(u32, u64), std::sync::Arc<crate::remote_dex::DexIndex>>>,
        /// Lifecycle calls, in the order they executed, per PID.
        ///
        /// The framework builds the Application and its factory in a fixed
        /// order — instantiateApplication, then attach, then the providers'
        /// onCreate, then Application.onCreate. Recording the observed order is
        /// what lets a report say a factory call was missed rather than never
        /// made: if later steps of that order are present, the earlier one had
        /// its chance.
        startup_order: RwLock<HashMap<u32, Vec<(u64, String)>>>,
        /// Pids whose target process was confirmed gone this run.
        ///
        /// The kernel keeps queueing read-failure events for addresses the dead
        /// process used to own, so the reader would otherwise resolve
        /// `/proc/<pid>` and print a line once per queued event. A real run
        /// produced thousands of identical `process identity changed` lines for
        /// a single dead pid and buried the capture progress under them. Once a
        /// pid is settled as gone, further events for it are dropped without the
        /// /proc read and without another line. A pid can be reused by a later
        /// process, so a verified new identity clears the entry.
        gone_pids: RwLock<HashSet<u32>>,
        /// One line per (pid, reason) for reader-side skips, so a burst of
        /// identical events cannot flood the log on its first occurrence either.
        announced_read_skips: RwLock<HashSet<(u32, &'static str)>>,
        pending_dex: RwLock<HashMap<(u32, u64), DexRecvState>>,
        method_records: RwLock<HashMap<(u32, u64), Vec<MethodCodeRecord>>>,
        method_sig_cache: RwLock<HashMap<(u32, u64, u32), String>>,
        maps_cache: RwLock<HashMap<u32, MapsRegions>>,
        layout_events_seen: RwLock<HashSet<(u32, u64, u32, u32)>>,
        jni_methods: RwLock<Vec<JniMethod>>,
        /// Native buffer event rate limiter: (count, reset_time)
        incomplete: std::sync::atomic::AtomicBool,
        captures_sealed: std::sync::Mutex<bool>,
        /// Monotonic count of files written, plus the moment the count last
        /// changed. Used to decide that a run has finished producing output.
        produced: std::sync::atomic::AtomicU64,
        activity: std::sync::atomic::AtomicU64,
        /// Component factories whose constructor was observed running.
        factories: RwLock<Vec<crate::application::LiveComponentFactory>>,
        /// Classes read out of captured DEX tables. Declared, not observed:
        /// the report keeps them apart from runtime evidence so a table entry
        /// is never read as an instantiated one.
        declared_factories: RwLock<Vec<crate::application::LiveComponentFactory>>,
        declared_applications: RwLock<Vec<crate::application::LiveApplication>>,
        /// Distinct DEX addresses ART registered, used to state how much of the
        /// runtime was actually observed when reporting the Application.
        registered_dexes: RwLock<HashSet<(u32, u64)>>,
        /// DEX addresses this run decided are not the target's code, with the
        /// reason. These are settled for the purpose of finishing a run: waiting
        /// for a framework jar to be "saved" would never complete.
        rejected_dex: RwLock<HashMap<(u32, u64), String>>,
        /// Rejection reasons already announced on the event stream.
        ///
        /// The address-keyed table above cannot dedupe the *message*: one jar is
        /// mapped at many addresses, so `/system/framework/framework.jar` reached
        /// the panel ten times in a single run and pushed the result off screen.
        /// Dedupe by reason instead — same cause, one line, however many
        /// addresses carry it.
        announced_rejections: RwLock<HashSet<String>>,
        /// Application subclasses whose constructor was actually observed.
        live_applications: RwLock<Vec<crate::application::LiveApplication>>,
    }

    /// Names a runtime class by walking back to the DEX that defined it.
    ///
    /// `mirror::Class::name_` is the cheap answer, but ART fills it lazily from
    /// `ComputeName`, so a class nobody asked about yet has nothing there. The
    /// DEX type index is set when the class is defined, so it always answers — as
    /// long as the DEX file itself can be read, which fails for a boot-image class
    /// whose DEX was never captured. Callers treat `None` as "cannot name this",
    /// never as "no such class".
    struct DexIndexLookup<'a> {
        state: &'a DumpState,
        pid: u32,
    }

    impl crate::live_objects::DescriptorSource for DexIndexLookup<'_> {
        fn descriptor_of(&self, class_ptr: u64) -> Option<String> {
            let memory = |pid: u32, address: u64, len: u32| {
                read_remote_mem(pid, address, len).unwrap_or_default()
            };
            let reader = crate::live_objects::HeapReader::new(self.pid, &memory);
            let (begin, _) = crate::live_objects::dex_of_class(&reader, class_ptr)?;
            let type_idx = crate::live_objects::dex_type_idx_of_class(&reader, class_ptr)?;
            let index = self.state.dex_index_at(self.pid, begin)?;
            let source = crate::remote_dex::ProcessSource {
                pid: self.pid,
                base: begin,
                read: |pid, address, len| read_remote_mem(pid, address, len).unwrap_or_default(),
            };
            index.class_descriptor(&source, type_idx)
        }
    }

    #[derive(Default, Clone, Debug)]
    struct MapsRegions {
        regions: Vec<MapsEntry>,
        /// When `regions` was last read from the target.
        read_at: Option<std::time::Instant>,
    }

    #[derive(Clone, Debug)]
    struct MapsEntry {
        start: u64,
        end: u64,
        path: String,
    }

    impl MapsRegions {
        fn refresh(&mut self, pid: u32) {
            // One scan round asks for the path of every candidate it finds, and
            // each answer re-read and re-sorted all of `/proc/{pid}/maps`. On a
            // real round that was 179 full map parses for one mapping. Ownership
            // cannot change inside a round — the maps are re-read anyway when the
            // round publishes them — so a short window is enough to make repeated
            // lookups cheap while still following a process that remaps.
            if self
                .read_at
                .is_some_and(|at| at.elapsed() < MAPS_CACHE_WINDOW)
            {
                return;
            }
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
            self.read_at = Some(std::time::Instant::now());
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
        identity: u64,
        /// Sorted, non-overlapping half-open intervals `[start, end)` of bytes
        /// that have actually been received. We track real coverage instead of
        /// just `max(end)` so a tail chunk arriving without earlier ones can't
        /// be misread as completion.
        intervals: Vec<(u32, u32)>,
        path: PathBuf,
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
                dex_signatures: RwLock::new(HashMap::new()),
                ambiguous_dex: RwLock::new(HashSet::new()),
                native_elf_cache: RwLock::new(HashSet::new()),
                dex_sizes: RwLock::new(HashMap::new()),
                dex_generations: RwLock::new(HashMap::new()),
                process_identities: RwLock::new(HashMap::new()),
                pending_watch_dexes: RwLock::new(Vec::new()),
                hierarchy: std::sync::Mutex::new(crate::remote_dex::Hierarchy::default()),
                framework_holder_candidates: RwLock::new(HashMap::new()),
                class_names: RwLock::new(HashMap::new()),
                live_factories: RwLock::new(HashMap::new()),
                dex_indexes: RwLock::new(HashMap::new()),
                startup_order: RwLock::new(HashMap::new()),
                gone_pids: RwLock::new(HashSet::new()),
                announced_read_skips: RwLock::new(HashSet::new()),
                pending_dex: RwLock::new(HashMap::new()),
                method_records: RwLock::new(HashMap::new()),
                method_sig_cache: RwLock::new(HashMap::new()),
                maps_cache: RwLock::new(HashMap::new()),
                layout_events_seen: RwLock::new(HashSet::new()),
                jni_methods: RwLock::new(Vec::new()),
                incomplete: std::sync::atomic::AtomicBool::new(false),
                captures_sealed: std::sync::Mutex::new(false),
                produced: std::sync::atomic::AtomicU64::new(0),
                activity: std::sync::atomic::AtomicU64::new(0),
                factories: RwLock::new(Vec::new()),
                declared_factories: RwLock::new(Vec::new()),
                declared_applications: RwLock::new(Vec::new()),
                registered_dexes: RwLock::new(HashSet::new()),
                rejected_dex: RwLock::new(HashMap::new()),
                announced_rejections: RwLock::new(HashSet::new()),
                live_applications: RwLock::new(Vec::new()),
            }
        }

        /// Decides whether a DEX actually belongs to the target application, by
        /// looking at the classes it declares rather than at the mapping path.
        ///
        /// A framework or system-service jar can be mapped into the target
        /// process — and its map entry can even sit in the range that looks like
        /// app storage — without contributing a single line of the app's code.
        /// Saving those files is what put framework DEX files in the result on a
        /// real device. Ownership is therefore the only cheap, reliable signal:
        /// a file that declares no class of the target package is not the app.
        fn foreign_dex_reason(&self, parser: &DexParser, path: &str) -> Option<String> {
            let package = self.target_package.as_deref()?;
            // The app's own install/data path wins over the class table: a thin
            // APK DEX legitimately declares only a launcher, and a factory-built
            // DEX may declare nothing of the package at all.
            if !path.is_empty() && crate::platform::is_package_owned_path(path, package) {
                return None;
            }
            let prefix = format!("L{}/", package.replace('.', "/"));
            if parser
                .class_hierarchy()
                .iter()
                .any(|(name, _)| name.starts_with(&prefix))
            {
                return None;
            }
            Some(if path.is_empty() {
                "declares no class of the target package".to_string()
            } else {
                format!("declares no class of the target package: {path}")
            })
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

        /// The mapping path that backs an address, empty when it is anonymous.
        fn mapped_path(&self, pid: u32, addr: u64) -> String {
            let mut cache = self.maps_cache.write().unwrap();
            let maps = cache.entry(pid).or_default();
            maps.refresh(pid);
            maps.lookup(addr).unwrap_or("").to_owned()
        }

        /// Proves a mapped DEX is foreign before its body is read.
        ///
        /// The classification below is what decides ownership, but it used to run
        /// only after the whole file had been streamed into the output directory
        /// and hashed. On a real run the map scan found 179 DEXes and 169 of them
        /// were other people's code: every one travelled the full
        /// remote-read → write → hash path over a FUSE volume and was then deleted.
        /// That is most of the 424 seconds the run took.
        ///
        /// A DEX header carries the offsets of its own class table, so the
        /// descriptor of every class can be fetched with a handful of small reads
        /// from the target instead of one large one. `Some` means proven foreign
        /// and safe to reject; `None` means "not proven", which includes every
        /// inconclusive read, so the existing after-the-fact check still decides
        /// and nothing is rejected on bad evidence.
        fn preclassify_remote_dex(
            &self,
            identity: &ProcessIdentity,
            begin: u64,
            size: u32,
        ) -> Option<String> {
            let package = self.target_package.as_deref()?;
            let path = self.mapped_path(identity.pid, begin);
            // Same precedence as `foreign_dex_reason`: an install/data path owned
            // by the package proves ownership without looking at any class.
            if crate::platform::is_package_owned_path(&path, package) {
                return None;
            }
            let header = read_remote_range(identity.pid, begin, DEX_HEADER_SIZE);
            if !header.is_complete() {
                return None;
            }
            let layout = DexLayout::from_mapping(&header.bytes, size)?;
            let prefix = format!("L{}/", package.replace('.', "/"));
            match layout.declares_any(identity.pid, begin, &prefix) {
                Some(true) => return None,
                // One unreadable table makes the whole verdict a guess.
                None => return None,
                Some(false) => {}
            }
            Some(if path.is_empty() {
                "declares no class of the target package".to_string()
            } else {
                format!("declares no class of the target package: {path}")
            })
        }

        /// Whether this address already holds exactly the bytes we saved.
        ///
        /// The map scan re-reads every candidate on every round, so without this
        /// a large app is streamed out of the target and written through the FUSE
        /// volume again and again while nothing changes. The DEX signature covers
        /// everything except the header itself, so an unchanged file is proven by
        /// one 112-byte read; the recorded length is checked too, since a torn
        /// rewrite could keep a signature while changing the extent.
        ///
        /// `false` means "not proven unchanged", which sends the file down the
        /// full capture path — the safe direction, because the slow path is what
        /// saves a genuinely new version.
        fn already_saved_unchanged(&self, pid: u32, begin: u64, size: u32) -> bool {
            let key = (pid, begin);
            let Some(saved) = self.dex_cache.read().unwrap().get(&key).cloned() else {
                return false;
            };
            // A file saved before the signature table existed, or by a run whose
            // header read failed, still has one on disk. Read it once and remember
            // it: without this an address whose recording failed is re-read from
            // the target on every round for the life of the run.
            // The guard must be released before `record_dex_signature`, which
            // takes the write side of this same lock.
            let recorded = self.dex_signatures.read().unwrap().get(&key).copied();
            let signature = match recorded {
                Some(signature) => signature,
                None => {
                    self.record_dex_signature(key, &saved);
                    let Some(signature) = self.dex_signatures.read().unwrap().get(&key).copied()
                    else {
                        return false;
                    };
                    signature
                }
            };
            let header = read_remote_range(pid, begin, DEX_HEADER_SIZE);
            if !header.is_complete() || header.bytes.len() < DEX_HEADER_SIZE as usize {
                return false;
            }
            if !header_matches_saved_signature(&header.bytes, &signature) {
                return false;
            }
            fs::metadata(&saved).is_ok_and(|meta| meta.len() == u64::from(size))
        }

        /// Records that an address is not the target's code, so the finish rule
        /// counts it as settled instead of waiting for a file that must not exist.
        /// Rejections are reported: a silently dropped DEX would look like a
        /// complete result that simply never had it.
        fn reject_dex(&self, pid: u32, begin: u64, size: u32, reason: &str) {
            self.reject_dex_with_temp(pid, begin, size, reason, None);
        }

        /// Same rejection, plus the assembled chunk temporary the caller already
        /// detached from the pending table. Completion removes that entry before
        /// the DEX is classified, so passing it here is the only way the file gets
        /// deleted instead of orphaned in the result directory.
        fn reject_dex_with_temp(
            &self,
            pid: u32,
            begin: u64,
            size: u32,
            reason: &str,
            detached_temp: Option<&std::path::Path>,
        ) {
            let key = (pid, begin);
            let first_for_address = self
                .rejected_dex
                .write()
                .unwrap()
                .insert(key, reason.to_owned())
                .is_none();
            if first_for_address {
                self.note_skipped_dex(begin, size, reason);
            }
            // The archive keeps one line per address — that is the record of what
            // was examined. The event stream speaks to a person reading the panel,
            // and one jar mapped at ten addresses is one fact, not ten. The
            // running count in the progress line still reports every address, so
            // nothing is hidden by collapsing these.
            let first_for_reason = self
                .announced_rejections
                .write()
                .unwrap()
                .insert(reason.to_owned());
            if first_for_reason {
                super::emit_jsonl_event(
                    "warning",
                    serde_json::json!({
                        "kind": "dex-not-target",
                        "reason": reason,
                        "bytes": size,
                    }),
                );
            }
            // A rejected address must not keep a half-received copy alive. That is
            // expected for a file we will never keep, so it is not an incomplete
            // capture and must not turn the whole run into a partial result.
            // The temporary chunk file is removed too: dropping the bookkeeping
            // entry alone left a `.chunks_*.tmp` behind on every rejected jar.
            let orphan = self
                .pending_dex
                .write()
                .unwrap()
                .remove(&key)
                .map(|pending| pending.path)
                .or_else(|| detached_temp.map(|path| path.to_path_buf()));
            if let Some(path) = orphan {
                if let Err(error) = fs::remove_file(&path) {
                    if self.trace {
                        eprintln!("[chunks] drop {}: {error}", path.display());
                    }
                }
            }
        }

        fn handle_dex_event(&self, data: &[u8]) {
            let Some(evt) = DexEvent::parse(data) else {
                eprintln!("Dex event too short: {} bytes", data.len());
                return;
            };
            self.observe_dex_generation(evt.pid, evt.begin, evt.identity);
            self.observe_dex(evt.pid, evt.begin, evt.size);
            self.registered_dexes
                .write()
                .unwrap()
                .insert((evt.pid, evt.begin));
            self.pending_watch_dexes
                .write()
                .unwrap()
                .push((evt.pid, evt.begin));
            // Absorb this DEX's hierarchy rows once, at registration. Later
            // method events then judge inheritance against the merged map
            // without re-reading any table.
            if let Ok(mut hierarchy) = self.hierarchy.lock() {
                let source = crate::remote_dex::ProcessSource {
                    pid: evt.pid,
                    base: evt.begin,
                    read: |pid, address, len| {
                        read_remote_mem(pid, address, len).unwrap_or_default()
                    },
                };
                if let Some(index) = crate::remote_dex::DexIndex::load(&source) {
                    hierarchy.absorb(&index, &source);
                }
            }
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
            self.observe_dex_generation(hdr.pid, hdr.begin, hdr.identity);
            self.observe_dex(hdr.pid, hdr.begin, hdr.size);
            if self.ambiguous_dex.read().unwrap().contains(&key) {
                return;
            }
            // Chunks for a file already known not to be the target's code are
            // discarded early: they would only hold memory and an incomplete flag.
            if self.rejected_dex.read().unwrap().contains_key(&key) {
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
            let cached_path = {
                let generations = self.dex_generations.read().unwrap();
                if generations.get(&key) == Some(&hdr.identity) {
                    self.dex_cache.read().unwrap().get(&key).cloned()
                } else {
                    None
                }
            };
            let cached_match = cached_path.and_then(|path| {
                use std::os::unix::fs::FileExt;
                let file = fs::File::open(path).ok()?;
                let mut bytes = vec![0; payload.len()];
                file.read_exact_at(&mut bytes, hdr.offset as u64).ok()?;
                Some(bytes == payload)
            });
            if let Some(matches) = cached_match {
                if matches {
                    return;
                }
                // Address reuse or in-place mutation: quarantine the old DEX,
                // then assemble this new generation instead of dropping it.
                self.quarantine_dex(hdr.pid, hdr.begin);
            }

            let maybe_complete = {
                let mut pending = self.pending_dex.write().unwrap();
                let state = pending.entry(key).or_insert_with(|| DexRecvState {
                    total: hdr.size,
                    identity: hdr.identity,
                    intervals: Vec::new(),
                    path: {
                        let path = self.output_dir.join(format!(
                            ".chunks_{}_{}_{}.tmp",
                            hdr.pid,
                            hdr.begin,
                            super::ATOMIC_WRITE_ID
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        ));
                        match fs::OpenOptions::new()
                            .create_new(true)
                            .read(true)
                            .write(true)
                            .open(&path)
                        {
                            Ok(file) => {
                                if let Err(error) = file.set_len(hdr.size as u64) {
                                    self.incomplete
                                        .store(true, std::sync::atomic::Ordering::Release);
                                    eprintln!("[chunks] reserve {}: {error}", path.display());
                                }
                            }
                            Err(error) => {
                                self.incomplete
                                    .store(true, std::sync::atomic::Ordering::Release);
                                eprintln!("[chunks] create {}: {error}", path.display());
                            }
                        }
                        path
                    },
                    last_received: std::time::Instant::now(),
                });

                let end = hdr.offset + hdr.data_len;
                use std::os::unix::fs::FileExt;
                let file = match fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&state.path)
                {
                    Ok(file) => file,
                    Err(error) => {
                        self.incomplete
                            .store(true, std::sync::atomic::Ordering::Release);
                        eprintln!("[chunks] open {}: {error}", state.path.display());
                        return;
                    }
                };
                let conflicts = state.intervals.iter().any(|&(start, stop)| {
                    let left = start.max(hdr.offset);
                    let right = stop.min(end);
                    if left >= right {
                        return false;
                    }
                    let mut existing = vec![0u8; (right - left) as usize];
                    file.read_exact_at(&mut existing, left as u64).is_err()
                        || existing
                            != payload[(left - hdr.offset) as usize..(right - hdr.offset) as usize]
                });
                if conflicts {
                    drop(pending);
                    self.quarantine_dex(hdr.pid, hdr.begin);
                    return;
                }

                let end = hdr.offset.saturating_add(hdr.data_len);
                if end <= state.total {
                    use std::os::unix::fs::FileExt;
                    if let Err(error) = file.write_all_at(payload, hdr.offset as u64) {
                        self.incomplete
                            .store(true, std::sync::atomic::Ordering::Release);
                        eprintln!("[chunks] write {}: {error}", state.path.display());
                        return;
                    }
                    state.last_received = std::time::Instant::now();
                    state.record(hdr.offset, end);
                }

                if state.is_complete() {
                    pending
                        .remove(&key)
                        .map(|state| (hdr.begin, hdr.size, state.path))
                } else {
                    None
                }
            };

            if let Some((begin, size, path)) = maybe_complete {
                if let Err(error) =
                    self.save_received_dex(hdr.pid, begin, size, hdr.identity, &path)
                {
                    self.incomplete
                        .store(true, std::sync::atomic::Ordering::Release);
                    eprintln!(
                        "[chunks] finish pid={} begin=0x{begin:x}: {error:#}",
                        hdr.pid
                    );
                }
            }
        }

        fn handle_method_event(&self, data: &[u8]) {
            let Some(hdr) = MethodEvent::parse(data) else {
                return;
            };
            // A DEX already proven not to be the target's code will never produce
            // a code file, so its method events are pure overhead: they occupy the
            // method ring, force a /proc read to resolve the identity, and then
            // surface at flush time as "records whose DEX never arrived". A real
            // run reported 13950 such records. Dropping them here is the earliest
            // point the answer is already known.
            if self
                .rejected_dex
                .read()
                .unwrap()
                .contains_key(&(hdr.pid, hdr.begin))
            {
                return;
            }
            let inline = data
                .get(
                    METHOD_EVENT_HEADER_SIZE..METHOD_EVENT_HEADER_SIZE + hdr.codeitem_size as usize,
                )
                .unwrap_or_default();
            // Large methods carry their full source extent, not a silent clamp.
            let expanded = if hdr.expected_code_bytes > hdr.codeitem_size && hdr.code_begin != 0 {
                Some(read_remote_range(
                    hdr.pid,
                    hdr.code_begin,
                    hdr.expected_code_bytes,
                ))
            } else {
                None
            };
            // The BPF side reports an unresolved identity because reading it in
            // the probe cost the verifier a user-memory read per method event and
            // the program stopped loading. Resolve it here from the same DEX
            // bytes instead; the value is identical to what the probe used to
            // read (the checksum/signature word at begin + 8).
            let identity = if hdr.dex_identity == u64::MAX {
                let head = read_remote_range(hdr.pid, hdr.begin.saturating_add(8), 8);
                if head.is_complete() && head.bytes.len() == 8 {
                    let mut word = [0u8; 8];
                    word.copy_from_slice(&head.bytes);
                    u64::from_le_bytes(word)
                } else {
                    u64::MAX
                }
            } else {
                hdr.dex_identity
            };
            let generation_matches = self.accept_method_generation(hdr.pid, hdr.begin, identity);
            let (bytecode, bytecode_complete) = match expanded.as_ref() {
                Some(read) if read.is_complete() => (read.bytes.as_slice(), true),
                Some(_) => (inline, false),
                None => (inline, hdr.expected_code_bytes as usize == inline.len()),
            };
            if !generation_matches
                || !bytecode_complete
                || hdr.expected_code_bytes as usize != bytecode.len()
            {
                self.incomplete
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            self.observe_dex(hdr.pid, hdr.begin, hdr.size);
            // Application detection runs before the ambiguous-DEX guard on
            // purpose: whether a DEX is ambiguous only affects which files get
            // saved, never whether the live Application can be identified.
            // A method event is the only place the declaring class of running
            // code is known, so identification is driven from here.
            self.record_live_application(
                hdr.pid,
                hdr.begin,
                hdr.method_index,
                hdr.timestamp_ns,
                self.target_package.as_deref(),
            );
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
                    expected_code_bytes: Some(hdr.expected_code_bytes as usize),
                    capture_complete: Some(
                        generation_matches
                            && bytecode_complete
                            && hdr.expected_code_bytes as usize == bytecode.len(),
                    ),
                };
                let mut records = self.method_records.write().unwrap();
                let records = records.entry((hdr.pid, hdr.begin)).or_default();
                if let Some(existing) = records
                    .iter_mut()
                    .find(|r| r.method_idx == record.method_idx)
                {
                    if existing.code == record.code {
                        return;
                    }
                    *existing = record;
                } else {
                    records.push(record);
                }
                self.activity
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
            if self.trace {
                eprintln!(
                    "[dex-fallback] read failure at offset {} (pid={})",
                    evt.failed_offset, evt.pid
                );
            }
            // A pid already proven gone stays gone for the rest of this run's
            // queue: the kernel had queued read failures before the process
            // exited and keeps delivering them. Resolving `/proc` and printing
            // for each one turned a single dead process into thousands of
            // identical lines in a real run.
            if self.gone_pids.read().unwrap().contains(&evt.pid) {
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
            self.observe_dex_generation(evt.pid, begin, evt.identity);
            self.observe_dex(evt.pid, begin, evt.size);
            if self
                .ambiguous_dex
                .read()
                .unwrap()
                .contains(&(evt.pid, begin))
            {
                return;
            }
            let identity = self
                .process_identities
                .read()
                .unwrap()
                .get(&evt.pid)
                .cloned();
            let Some(identity) = identity else {
                self.incomplete
                    .store(true, std::sync::atomic::Ordering::Release);
                // No birth identity was ever verified for this pid, which means
                // the process was gone before its identity was recorded. Mark it
                // so the rest of the queued events do not repeat this work.
                self.settle_gone_process(evt.pid);
                self.announce_read_skip(
                    evt.pid,
                    "unverified_identity",
                    &format!("[dex-fallback] no verified process birth identity for pid={}; refusing unscoped read", evt.pid),
                );
                return;
            };
            if process_identity(evt.pid, identity.uid).as_ref() != Some(&identity) {
                self.incomplete
                    .store(true, std::sync::atomic::Ordering::Release);
                self.settle_gone_process(evt.pid);
                self.announce_read_skip(
                    evt.pid,
                    "identity_changed",
                    &format!(
                        "[dex-fallback] process identity changed before fallback read for pid={}",
                        evt.pid
                    ),
                );
                return;
            }
            if let Err(error) = self.capture_remote_dex(
                &identity,
                identity.uid,
                begin,
                evt.size,
                Some(evt.identity),
            ) {
                self.incomplete
                    .store(true, std::sync::atomic::Ordering::Release);
                eprintln!(
                    "[dex-fallback] streamed read failed pid={} begin=0x{begin:x}: {error:#}",
                    evt.pid
                );
            }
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
                    || self.rejected_dex.read().unwrap().contains_key(&key)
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
            // A rejected address is known not to be the target's code; keeping a
            // partial copy of it would only add noise and an incomplete flag.
            if self
                .rejected_dex
                .read()
                .unwrap()
                .contains_key(&(pid, begin))
            {
                return;
            }
            read.resize_to(size as usize);
            self.incomplete
                .store(true, std::sync::atomic::Ordering::Release);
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

        fn observe_dex_generation(&self, pid: u32, begin: u64, identity: u64) {
            if identity == u64::MAX {
                self.incomplete
                    .store(true, std::sync::atomic::Ordering::Release);
                return;
            }
            let key = (pid, begin);
            let previous = self.dex_generations.write().unwrap().insert(key, identity);
            if let Some(old_identity) = previous.filter(|old| *old != identity) {
                // Preserve the previously validated DEX under a generation-specific
                // name before changing this address's active generation.
                let old_path = self.dex_cache.read().unwrap().get(&key).cloned();
                if let Some(old_path) = old_path.filter(|path| path.exists()) {
                    let size = fs::metadata(&old_path).map(|meta| meta.len()).unwrap_or(0);
                    let stem = format!("dex_{pid:x}_{begin:x}_{old_identity:016x}_{size:x}");
                    let mut archived = self.output_dir.join(format!("{stem}.dex"));
                    if archived.exists() {
                        archived = self.output_dir.join(format!(
                            "{stem}_{}.dex",
                            super::ATOMIC_WRITE_ID
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        ));
                    }
                    if let Err(error) = fs::rename(&old_path, &archived) {
                        self.incomplete
                            .store(true, std::sync::atomic::Ordering::Release);
                        eprintln!(
                            "[dex] preserve old generation {}: {error}",
                            old_path.display()
                        );
                    }
                }
                self.quarantine_dex(pid, begin);
                self.dex_cache.write().unwrap().remove(&key);
                self.dex_signatures.write().unwrap().remove(&key);
                self.dex_sizes.write().unwrap().remove(&key);
                self.ambiguous_dex.write().unwrap().remove(&key);
                self.method_sig_cache
                    .write()
                    .unwrap()
                    .retain(|(p, b, _), _| (*p, *b) != key);
            }
        }

        fn accept_method_generation(&self, pid: u32, begin: u64, identity: u64) -> bool {
            if identity == u64::MAX {
                self.incomplete
                    .store(true, std::sync::atomic::Ordering::Release);
                return false;
            }
            let key = (pid, begin);
            let mut generations = self.dex_generations.write().unwrap();
            match generations.get(&key).copied() {
                Some(current) => current == identity,
                None => {
                    generations.insert(key, identity);
                    true
                }
            }
        }

        fn set_process_identity(&self, identity: ProcessIdentity) {
            // A pid can be reused. A freshly verified birth identity means the
            // "gone" verdict belonged to a previous process at the same pid, so
            // it must not suppress this one's events.
            self.gone_pids.write().unwrap().remove(&identity.pid);
            self.process_identities
                .write()
                .unwrap()
                .insert(identity.pid, identity);
        }

        /// Record that this pid's process is gone, and drop the per-address
        /// bookkeeping that only made sense while it was alive.
        ///
        /// Called from the reader-side skips so one dead process cannot make the
        /// rest of its queued events repeat the same `/proc` resolve and log line.
        fn settle_gone_process(&self, pid: u32) {
            if !self.gone_pids.write().unwrap().insert(pid) {
                return;
            }
            self.maps_cache.write().unwrap().remove(&pid);
        }

        /// Print a reader-side skip once per (pid, reason).
        ///
        /// The queue can hold thousands of events for one dead pid. The first
        /// line states the fact; the rest would only repeat it.
        fn announce_read_skip(&self, pid: u32, reason: &'static str, message: &str) {
            if self
                .announced_read_skips
                .write()
                .unwrap()
                .insert((pid, reason))
            {
                eprintln!("{message}");
            }
        }

        fn remove_process_identity(&self, pid: u32) {
            self.process_identities.write().unwrap().remove(&pid);
        }

        fn observe_dex(&self, pid: u32, begin: u64, size: u32) {
            if !(DEX_HEADER_SIZE..=MAX_DEX_FILE_SIZE).contains(&size) {
                self.quarantine_dex(pid, begin);
                return;
            }
            let previous = self.dex_sizes.write().unwrap().insert((pid, begin), size);
            if previous.is_some_and(|old| old != size) {
                // The recorded signature described a different extent, so the
                // skip proof it would provide is no longer about this mapping.
                self.dex_signatures.write().unwrap().remove(&(pid, begin));
                self.quarantine_dex(pid, begin);
            }
        }

        /// Every DEX address this run has evidence for, from any producer: a
        /// registration event, a chunk, a method event, a saved file, a rejected
        /// address, or the latest map scan. This union is the only honest
        /// denominator; a single producer's view under-counts badly.
        fn captured_addresses(&self, round: &[DexMapping]) -> HashSet<(u32, u64)> {
            let mut keys: HashSet<(u32, u64)> =
                self.dex_sizes.read().unwrap().keys().copied().collect();
            keys.extend(self.dex_cache.read().unwrap().keys().copied());
            keys.extend(self.rejected_dex.read().unwrap().keys().copied());
            keys.extend(round.iter().map(|&(pid, begin, _)| (pid, begin)));
            keys
        }

        /// DEX addresses this run has evidence for but has neither saved nor
        /// rejected as not the target's code.
        fn unsettled_dexes(&self, round: &[DexMapping]) -> u64 {
            let cache = self.dex_cache.read().unwrap();
            let rejected = self.rejected_dex.read().unwrap();
            self.captured_addresses(round)
                .into_iter()
                .filter(|key| !cache.contains_key(key) && !rejected.contains_key(key))
                .count() as u64
        }

        fn quarantine_dex(&self, pid: u32, begin: u64) {
            self.incomplete
                .store(true, std::sync::atomic::Ordering::Release);
            if self.ambiguous_dex.write().unwrap().insert((pid, begin)) {
                eprintln!("[!] DEX identity changed at pid={pid} begin=0x{begin:x}; bytecode association disabled for this address");
            }
            if let Some(pending) = self.pending_dex.write().unwrap().remove(&(pid, begin)) {
                self.incomplete
                    .store(true, std::sync::atomic::Ordering::Release);
                let dir = self.output_dir.join("partial");
                if fs::create_dir_all(&dir).is_ok() {
                    let path = dir.join(format!("dex_{pid:x}_{begin:x}_conflict.partial"));
                    if fs::rename(&pending.path, &path).is_ok() {
                        let ranges: Vec<_> = pending
                            .intervals
                            .iter()
                            .map(|(start, end)| [*start, *end])
                            .collect();
                        let manifest = path.with_extension("json");
                        let payload = serde_json::to_vec_pretty(&serde_json::json!({
                            "status":"partial", "pid":pid, "begin":begin,
                            "expected_size":pending.total, "expected_generation":pending.identity,
                            "covered_ranges":ranges, "target_elf_class":TARGET_ELF_CLASS,
                            "runner_abi":RUNNER_ABI, "abi_scope":ABI_SCOPE,
                            "reason":"conflicting chunks or DEX identity change"
                        }))
                        .unwrap_or_default();
                        if let Err(error) = write_atomically(&manifest, &payload) {
                            eprintln!("[partial] manifest {}: {error}", manifest.display());
                        }
                    }
                }
            }
            self.method_records.write().unwrap().remove(&(pid, begin));
            self.method_sig_cache
                .write()
                .unwrap()
                .retain(|(p, b, _), _| (*p, *b) != (pid, begin));
        }

        fn save_received_dex(
            &self,
            pid: u32,
            begin: u64,
            size: u32,
            expected_identity: u64,
            temp: &std::path::Path,
        ) -> Result<()> {
            use sha2::{Digest as _, Sha256};
            // Read the finished file instead of mapping it. The output directory
            // lives on /storage/emulated, a FUSE mount, and a mapped region past
            // the last written page faulted with SEGV_MAPERR on the device even
            // though the length and the file contents checked out. Reading is
            // bounded by the size check below and never depends on page state.
            let bytes = fs::read(temp)?;
            anyhow::ensure!(bytes.len() == size as usize, "chunk file size mismatch");
            let data = bytes.as_slice();
            let parser = DexParser::new(data).context("assembled chunks are not a valid DEX")?;
            let generation = le64(data, 8).unwrap_or(0);
            anyhow::ensure!(
                expected_identity == u64::MAX || generation == expected_identity,
                "chunk header generation disagrees with assembled DEX header"
            );
            let mut hasher = Sha256::new();
            hasher.update(data);
            let digest = hex::encode(hasher.finalize());
            // Chunk assembly is fed by the runtime's own registration events, so
            // this normally is the app; the same ownership rule applies anyway so
            // a framework jar can never reach the result through this path.
            //
            // This must run while the mapping is still live. `parser` borrows the
            // mapped bytes, so classifying after `drop(mapping)` read memory that
            // had already been unmapped: on a real 10 MB framework jar that is a
            // segfault, which killed the whole run right after attach.
            let mapped = self.mapped_path(pid, begin);
            let foreign = self.foreign_dex_reason(&parser, &mapped);
            if let Some(reason) = foreign {
                fs::remove_file(temp)?;
                self.reject_dex_with_temp(pid, begin, size, &reason, Some(temp));
                return Ok(());
            }
            self.observe_dex_generation(pid, begin, generation);
            let key = (pid, begin);
            let mut cache = self.dex_cache.write().unwrap();
            if let Some(previous) = cache.get(&key) {
                let previous_hash = super::sha256_hex(&fs::read(previous)?);
                if previous_hash == digest {
                    fs::remove_file(temp)?;
                    return Ok(());
                }
                self.quarantine_dex(pid, begin);
            }
            let ambiguous = self.ambiguous_dex.read().unwrap().contains(&key);
            let stem = if ambiguous {
                format!("dex_{pid:x}_{begin:x}_{digest}_{size:x}")
            } else {
                format!("dex_{pid:x}_{begin:x}_{size:x}")
            };
            let path = self.output_dir.join(format!("{stem}.dex"));
            fs::rename(temp, &path)?;
            cache.insert(key, path.clone());
            self.pending_dex.write().unwrap().remove(&key);
            self.note_output();
            drop(cache);
            self.record_dex_signature(key, &path);
            super::emit_jsonl_event(
                "artifact",
                serde_json::json!({"kind":"dex","path":path,"bytes":size,
                "sha256":digest,"validation":"dex-parser",
                "target_elf_class": TARGET_ELF_CLASS, "runner_abi": RUNNER_ABI,
                "abi_scope": ABI_SCOPE, "success":true}),
            );
            Ok(())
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
                    self.reject_dex(pid, begin, size, &format!("platform mapping: {path}"));
                    return;
                }
            }
            // Ownership check: a DEX that declares none of the target's classes
            // belongs to the framework or a shared library, whatever path it was
            // mapped from. It runs after the mapping filter because it needs the
            // parsed class table, and it is what keeps framework DEX files out of
            // the result on devices whose framework maps look like app storage.
            if let Some(pid) = pid {
                let path = self.mapped_path(pid, begin);
                let reason = match DexParser::new(&bytes) {
                    Ok(parser) => self.foreign_dex_reason(&parser, &path),
                    Err(_) => None,
                };
                if let Some(reason) = reason {
                    self.reject_dex(pid, begin, size, &reason);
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
            let generation = le64(&bytes, 8).unwrap_or(0);
            self.observe_dex_generation(pid, begin, generation);
            let key = (pid, begin);
            self.observe_dex(pid, begin, size);
            let hash = Self::dex_content_hash(&bytes);
            let mut cache = self.dex_cache.write().unwrap();
            if let Some(previous) = cache.get(&key) {
                if fs::read(previous).ok().as_deref() == Some(bytes.as_slice()) {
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
                    cache.insert(key, file_name.clone());
                    self.record_dex_signature(key, &file_name);
                    println!("Dex file saved to {}, size {}", file_name.display(), size);
                    super::emit_jsonl_event(
                        "artifact",
                        serde_json::json!({
                            "kind":"dex",
                            "path":file_name.display().to_string(),
                            "bytes":size,
                            "sha256":sha256,
                            "validation":"dex-parser",
                            "target_elf_class": TARGET_ELF_CLASS,
                            "runner_abi": RUNNER_ABI,
                            "abi_scope": ABI_SCOPE,
                            "success":true
                        }),
                    );
                }
                Err(err) => {
                    self.incomplete
                        .store(true, std::sync::atomic::Ordering::Release);
                    eprintln!("Write dexData failed for {}: {err}", file_name.display());
                }
            }
        }

        /// Remembers the signature of the file just written, so the next round
        /// can recognise it without reading it. Read back from the file rather
        /// than taken from the caller's buffer: the file is what later rounds
        /// compare against, and it must be described by its own bytes.
        fn record_dex_signature(&self, key: (u32, u64), path: &std::path::Path) {
            use std::io::Read as _;
            let mut head = [0u8; 32];
            let Ok(mut file) = fs::File::open(path) else {
                return;
            };
            if file.read_exact(&mut head).is_err() {
                return;
            }
            let Some(signature) = head
                .get(DEX_SIGNATURE_RANGE)
                .and_then(|sig| sig.try_into().ok())
            else {
                return;
            };
            self.dex_signatures.write().unwrap().insert(key, signature);
        }

        fn dex_content_hash(bytes: &[u8]) -> [u8; 20] {
            let mut sha1 = Sha1::new();
            sha1.update(bytes);
            sha1.finalize().into()
        }

        /// Handles one framework-holder event.
        ///
        /// The event carries the LoadedApk object. Its `mApplication` and
        /// `mAppComponentFactory` fields hold the instances the framework
        /// actually uses; both are object references, and each is validated by
        /// walking object header → runtime class → descriptor through the
        /// captured DEX tables. A candidate that does not resolve to the right
        /// hierarchy is dropped, so a wrong field offset yields nothing rather
        /// than a wrong name. Field offsets are probed in a small window and the
        /// first one that validates wins; the validation is the evidence, not a
        /// name comparison.
        /// Handles one JIT-entry event.
        ///
        /// A compiled method never passes the interpreter probes; the identity
        /// walk here is the same one method events use, so JIT-only execution
        /// reports identically. The handler feeds the shared
        /// `record_live_application` path — an Application subclass entering the
        /// JIT is exactly as interesting as one being interpreted.
        fn handle_jit_event(&self, data: &[u8]) {
            let Some(evt) = JitEvent::parse(data) else {
                return;
            };
            self.record_live_application(
                evt.pid,
                evt.dex_begin,
                evt.method_index,
                // The JIT event carries no probe timestamp; zero means "not
                // ordered" and the comparison that uses it skips such rows.
                0,
                self.target_package.as_deref(),
            );
        }

        fn handle_framework_holder_event(&self, data: &[u8]) {
            let Some(evt) = FrameworkHolderEvent::parse(data) else {
                return;
            };
            super::append_run_log(&format!(
                "holder\tevent\tpid={}\tloaded_apk=0x{:x}",
                evt.pid, evt.loaded_apk
            ));
            // The object is the framework's own LoadedApk: read the fields that
            // hold the Application and the AppComponentFactory. This does not
            // depend on catching their construction — the framework keeps them
            // for the whole process — so it works where no probe could reach.
            self.read_holder_fields(evt.pid, evt.loaded_apk);
        }

        /// Reads `LoadedApk.mApplication` and `mAppComponentFactory`.
        ///
        /// The offsets move between framework releases and the framework here is
        /// precompiled, so no method of `LoadedApk` runs under our probes to
        /// derive them. Instead a window of candidate offsets is read and each
        /// candidate is validated the only way that cannot lie: the object it
        /// points at must name a class whose hierarchy reaches Application or
        /// AppComponentFactory. A wrong offset yields an object of some other
        /// class, which fails the check and is dropped — it cannot produce a
        /// wrong answer, only no answer.
        fn read_holder_fields(&self, pid: u32, loaded_apk: u64) {
            // ART reorders instance fields by type to pack them, so the DEX
            // declaration order is not the runtime offset. The window covers
            // the reference fields of a LoadedApk on 64-bit ART; every slot is
            // validated by what it points at, so scanning is safe where guessing
            // one offset would not be.
            for &(offset, wanted) in &LOADED_APK_FIELD_WINDOW {
                let Some(class_name) = self.object_class_name_at(pid, loaded_apk + offset) else {
                    continue;
                };
                let descriptor = crate::application::class_to_descriptor(&class_name);
                let reaches = self.hierarchy.lock().unwrap().inherits(
                    &descriptor,
                    match wanted {
                        HolderField::Application => "Landroid/app/Application;",
                        HolderField::ComponentFactory => "Landroid/app/AppComponentFactory;",
                    },
                ) == Some(true);
                super::append_run_log(&format!(
                    "holder\tfield\tpid={pid}\toffset=0x{offset:x}\tclass={class_name}\treaches={reaches}"
                ));
                if !reaches {
                    continue;
                }
                let belongs_to_shell = self
                    .target_package
                    .as_deref()
                    .is_some_and(|pkg| !self.owns_package(&class_name, &descriptor, pkg));
                match wanted {
                    HolderField::Application => {
                        let mut list = self.live_applications.write().unwrap();
                        if let Some(existing) = list
                            .iter_mut()
                            .find(|row| row.class_name == class_name && row.pid == pid)
                        {
                            existing.provenance = crate::application::Provenance::FrameworkField;
                        } else {
                            let order = list.len() as u64 + 1;
                            list.push(crate::application::LiveApplication {
                                order,
                                pid,
                                class_name,
                                chain: Vec::new(),
                                wraps_application: false,
                                lifecycle: Vec::new(),
                                belongs_to_shell,
                                provenance: crate::application::Provenance::FrameworkField,
                            });
                        }
                    }
                    HolderField::ComponentFactory => {
                        let mut list = self.factories.write().unwrap();
                        if !list.iter().any(|f| f.class_name == class_name) {
                            list.push(crate::application::LiveComponentFactory {
                                class_name,
                                calls: Vec::new(),
                                belongs_to_shell,
                            });
                        }
                    }
                }
            }
        }

        /// The runtime class name of the object whose reference is stored at
        /// `address`, or `None` when nothing valid sits there.
        ///
        /// A mirrored object starts with its class reference, and a class object
        /// resolves to a descriptor through the DEX it came from — the same walk
        /// the method events use, so no ART-internal layout is assumed beyond
        /// that first word.
        fn object_class_name_at(&self, pid: u32, address: u64) -> Option<String> {
            let raw = read_remote_mem(pid, address, 8).ok()?;
            let reference = u64::from_le_bytes(raw.get(0..8)?.try_into().ok()?);
            // Compressed references and tagged pointers both appear here.
            let class_ptr = reference & 0x0000_ffff_ffff_ffff;
            if class_ptr < 0x1000 {
                return None;
            }
            let names = self.class_names.read().unwrap();
            let hit = names.get(&(pid, class_ptr)).cloned();
            if hit.is_none() {
                super::append_run_log(&format!(
                    "holder\tlookup-miss\tpid={pid}\tclass_ptr=0x{class_ptr:x}"
                ));
            }
            hit
        }

        /// Handles one live-receiver event.
        ///
        /// The class is named through the DEX the executing `ArtMethod` points
        /// into — the same index walk the method events use. That avoids any
        /// assumption about the layout of `mirror::Class`, whose descriptor field
        /// moves between ART releases. An earlier version of this comment claimed
        /// the name was read out of the class object itself, which this code has
        /// never done.
        ///
        /// Events are emitted only for methods on the watch list, which user
        /// space filled from the Application and factory candidates, so volume
        /// stays low.
        fn handle_receiver_event(&self, data: &[u8]) {
            let Some(evt) = ReceiverEvent::parse(data) else {
                return;
            };
            let descriptor =
                match self.resolve_method_descriptor(evt.pid, evt.dex_begin, evt.method_index) {
                    Some(name) => name,
                    None => return,
                };
            let class_name = crate::application::descriptor_to_class(&descriptor);
            if evt.object_class >= 0x1000 {
                self.class_names
                    .write()
                    .unwrap()
                    .insert((evt.pid, evt.object_class), class_name.clone());
            }
            // The receiver is the live object itself. For an Application that is
            // the starting point of the only route to the component factory: the
            // framework builds the factory before any of this code runs, so the
            // object graph is where the answer lives.
            self.observe_framework_factory(evt.pid, evt.receiver, self.target_package.as_deref());
            // The receiver pointer is the object itself. When the framework
            // holder probe saw this same pointer in a LoadedApk field, this
            // class is not merely something that ran — it is what the framework
            // holds. That pairing is the unique evidence; no name heuristic
            // takes part.
            let held = self
                .framework_holder_candidates
                .read()
                .unwrap()
                .get(&evt.pid)
                .is_some_and(|list| list.contains(&evt.receiver));
            let mut list = self.live_applications.write().unwrap();
            if let Some(existing) = list
                .iter_mut()
                .find(|row| row.class_name == class_name && row.pid == evt.pid)
            {
                if held {
                    existing.provenance = crate::application::Provenance::FrameworkField;
                }
                return;
            }
            let order = list.len() as u64 + 1;
            list.push(crate::application::LiveApplication {
                order,
                pid: evt.pid,
                class_name: class_name.clone(),
                chain: Vec::new(),
                wraps_application: false,
                lifecycle: Vec::new(),
                belongs_to_shell: false,
                provenance: if held {
                    crate::application::Provenance::FrameworkField
                } else {
                    crate::application::Provenance::Ran
                },
            });
        }

        /// Resolves which class declares one method of one captured DEX.
        fn resolve_method_descriptor(
            &self,
            pid: u32,
            begin: u64,
            method_index: u32,
        ) -> Option<String> {
            if begin == 0 {
                return None;
            }
            let source = crate::remote_dex::ProcessSource {
                pid,
                base: begin,
                read: |pid, address, len| read_remote_mem(pid, address, len).unwrap_or_default(),
            };
            let index = crate::remote_dex::DexIndex::load(&source)?;
            index.method_declaring_class(&source, method_index)
        }

        /// Records the live Application object of a process and reads the factory
        /// the framework holds for it.
        ///
        /// Only the first sighting per process does any work: the Application is
        /// replaced at most once on a normal start, and a second lifecycle call on
        /// the same object would repeat an identical walk.
        fn observe_framework_factory(&self, pid: u32, receiver: u64, package: Option<&str>) {
            if receiver < 0x1000 {
                return;
            }
            if self.live_factories.read().unwrap().contains_key(&pid) {
                return;
            }
            let found = {
                let memory = |pid: u32, address: u64, len: u32| {
                    read_remote_mem(pid, address, len).unwrap_or_default()
                };
                let reader = crate::live_objects::HeapReader::new(pid, &memory);
                let descriptors = DexIndexLookup { state: self, pid };
                crate::live_objects::read_framework_factory(&reader, &descriptors, receiver)
            };
            let Some(found) = found else {
                // Recorded so the walk is not repeated for every later lifecycle
                // call: nothing about this process's Application changes, so a
                // second attempt would ask the same questions of the same objects.
                super::append_run_log(&format!(
                    "factory\tunread\tpid={pid}\tapplication=0x{receiver:x}\t{}",
                    self.explain_factory_miss(pid, receiver)
                ));
                self.live_factories.write().unwrap().insert(
                    pid,
                    crate::application::FrameworkFactoryRead {
                        pid,
                        class_name: String::new(),
                        is_platform_default: false,
                        belongs_to_shell: false,
                    },
                );
                return;
            };
            let belongs_to_shell = package.is_some_and(|pkg| {
                !self.owns_package(
                    &found.factory_class,
                    &crate::application::class_to_descriptor(&found.factory_class),
                    pkg,
                )
            });
            super::append_run_log(&format!(
                "factory\tread\tpid={pid}\tclass={}\tloaded_apk=0x{:x}\tfield=0x{:x}\tdefault={}",
                found.factory_class,
                found.loaded_apk,
                found.loaded_apk_field,
                found.is_platform_default()
            ));
            super::emit_jsonl_event(
                "progress",
                serde_json::json!({
                    "stage": "factory",
                    "message": "已从 LoadedApk.mAppComponentFactory 读出工厂",
                    "class": &found.factory_class,
                }),
            );
            let is_platform_default = found.is_platform_default();
            self.live_factories.write().unwrap().insert(
                pid,
                crate::application::FrameworkFactoryRead {
                    pid,
                    class_name: found.factory_class,
                    is_platform_default,
                    belongs_to_shell,
                },
            );
        }

        /// Why the factory walk came back empty, in terms that name the step.
        ///
        /// "No factory" and "the walk could not start" are different findings, and
        /// a bare failure line cannot tell them apart on a real run.
        fn explain_factory_miss(&self, pid: u32, receiver: u64) -> String {
            let memory = |pid: u32, address: u64, len: u32| {
                read_remote_mem(pid, address, len).unwrap_or_default()
            };
            let reader = crate::live_objects::HeapReader::new(pid, &memory);
            let Some(class_ptr) = crate::live_objects::class_of(&reader, receiver) else {
                return "stage=application-header".to_owned();
            };
            let descriptors = DexIndexLookup { state: self, pid };
            let named = crate::live_objects::descriptor_of_class(&reader, &descriptors, class_ptr);
            let fields = crate::live_objects::field_references(&reader, receiver).len();
            format!(
                "stage=loaded-apk\tapplication-class={}\tfields={fields}",
                named.unwrap_or_else(|| "unnamed".to_owned())
            )
        }

        /// A DEX index for one address, built once and reused.
        fn dex_index_at(
            &self,
            pid: u32,
            begin: u64,
        ) -> Option<std::sync::Arc<crate::remote_dex::DexIndex>> {
            if let Some(cached) = self.dex_indexes.read().unwrap().get(&(pid, begin)).cloned() {
                return Some(cached);
            }
            let source = crate::remote_dex::ProcessSource {
                pid,
                base: begin,
                read: |pid, address, len| read_remote_mem(pid, address, len).unwrap_or_default(),
            };
            let index = std::sync::Arc::new(crate::remote_dex::DexIndex::load(&source)?);
            self.dex_indexes
                .write()
                .unwrap()
                .insert((pid, begin), index.clone());
            Some(index)
        }

        fn factory_reads_snapshot(&self) -> Vec<crate::application::FrameworkFactoryRead> {
            self.live_factories
                .read()
                .unwrap()
                .values()
                .filter(|row| !row.class_name.is_empty())
                .cloned()
                .collect()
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
        ///
        /// Written once per address: the platform filter runs on every scan pass,
        /// so an appending writer produced 630 lines for 82 addresses in a real
        /// run and buried the actual result.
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

        /// Maps capture streams to a file; only one transfer window stays in
        /// RAM. Validation maps the completed file read-only so the OS can reclaim
        /// pages instead of retaining a Vec for every DEX in every process.
        fn capture_remote_dex(
            &self,
            identity: &ProcessIdentity,
            uid: u32,
            begin: u64,
            size: u32,
            expected_generation: Option<u64>,
        ) -> Result<()> {
            use sha2::{Digest as _, Sha256};
            use std::io::{Read, Write};
            if let Some(reason) = self.should_skip_system(identity.pid, begin, size) {
                self.reject_dex(
                    identity.pid,
                    begin,
                    size,
                    &format!("platform mapping: {reason}"),
                );
                return Ok(());
            }
            // Nothing to do when this address still holds the bytes already saved.
            // Checked before ownership so an app's own large DEX also stops being
            // streamed out again on every following round.
            if self.already_saved_unchanged(identity.pid, begin, size) {
                return Ok(());
            }
            // Decide ownership before the body is fetched. The classification at
            // the end of this function stays as the authority for everything the
            // header cannot settle — which is most of the app's own DEXes, since
            // proving ownership is what makes it through here.
            if let Some(reason) = self.preclassify_remote_dex(identity, begin, size) {
                self.reject_dex(identity.pid, begin, size, &reason);
                return Ok(());
            }
            let temp = self.output_dir.join(format!(
                ".capture_{}_{}_{}.tmp",
                identity.pid,
                begin,
                super::ATOMIC_WRITE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&temp)?;
            let mut covered = Vec::new();
            let mut offset = 0u32;
            let mut hash = Sha256::new();
            let mut complete = true;
            let mut generation = None;
            while offset < size {
                if !keep_running() {
                    complete = false;
                    break;
                }
                let length = (size - offset).min(64 * 1024);
                let read = read_remote_range(identity.pid, begin + offset as u64, length);
                if offset == 0 && read.range_is_covered(8..16) {
                    generation = le64(&read.bytes, 8);
                    if expected_generation.is_some_and(|expected| {
                        expected != u64::MAX && Some(expected) != generation
                    }) {
                        complete = false;
                    }
                }
                for range in &read.ranges {
                    covered.push((offset as usize + range.start, offset as usize + range.end));
                }
                if !read.is_complete() {
                    complete = false;
                }
                file.write_all(&read.bytes)?;
                hash.update(&read.bytes);
                offset += length;
            }
            if offset < size {
                let zeros = [0u8; 65536];
                while offset < size {
                    let length = (size - offset).min(zeros.len() as u32) as usize;
                    file.write_all(&zeros[..length])?;
                    hash.update(&zeros[..length]);
                    offset += length as u32;
                }
            }
            file.flush()?;
            if process_identity(identity.pid, uid).as_ref() != Some(identity) {
                complete = false;
            }
            let digest = hex::encode(hash.finalize());
            if !complete {
                self.incomplete
                    .store(true, std::sync::atomic::Ordering::Release);
                let dir = self.output_dir.join("partial");
                fs::create_dir_all(&dir)?;
                let path = dir.join(format!(
                    "dex_{:x}_{begin:x}_{size:x}_{digest}.partial",
                    identity.pid
                ));
                fs::rename(&temp, &path)?;
                let manifest = path.with_extension("json");
                write_atomically(
                    &manifest,
                    &serde_json::to_vec_pretty(&serde_json::json!({
                        "status":"partial", "pid":identity.pid,"start_time":identity.start_time,
                        "target_elf_class": TARGET_ELF_CLASS, "runner_abi": RUNNER_ABI,
                        "abi_scope": ABI_SCOPE,
                        "begin":begin,"expected_size":size,
                        "expected_generation":expected_generation,
                        "observed_generation":generation,
                        "covered_ranges":covered,
                        "sha256":digest,"reason":"unreadable memory, identity change, or requested stop"
                    }))?,
                )?;
                super::emit_jsonl_event(
                    "artifact",
                    serde_json::json!({"kind":"dex-partial","path":path,"manifest":manifest}),
                );
                return Ok(());
            }
            // Same reason as the chunk path: read the finished file rather than
            // mapping it. This file also sits on the FUSE output volume, where a
            // mapped read past the last written page faulted with SEGV_MAPERR.
            let stored = fs::read(&temp)?;
            anyhow::ensure!(stored.len() == size as usize, "streamed DEX size mismatch");
            let bytes = stored.as_slice();
            let parsed = DexParser::new(bytes);
            let valid = parsed.is_ok();
            let generation = le64(bytes, 8).or(generation).unwrap_or(0);
            // The map scan reads every DEX header it can find in the target, so
            // this path is where a framework jar would otherwise become a file in
            // the result. Ownership is decided by the class table.
            let foreign = match &parsed {
                Ok(parser) => {
                    let path = self.mapped_path(identity.pid, begin);
                    self.foreign_dex_reason(parser, &path)
                }
                Err(_) => None,
            };
            if let Some(reason) = foreign {
                let _ = fs::remove_file(&temp);
                self.reject_dex(identity.pid, begin, size, &reason);
                return Ok(());
            }
            if !valid {
                self.incomplete
                    .store(true, std::sync::atomic::Ordering::Release);
                let invalid_dir = self.output_dir.join("partial");
                fs::create_dir_all(&invalid_dir)?;
                let path = invalid_dir.join(format!(
                    "invalid_{:x}_{begin:x}_{digest}.partial",
                    identity.pid
                ));
                fs::rename(&temp, &path)?;
                let manifest = path.with_extension("json");
                let covered_ranges = if size == 0 {
                    Vec::new()
                } else {
                    vec![[0, size]]
                };
                write_atomically(
                    &manifest,
                    &serde_json::to_vec_pretty(&serde_json::json!({
                        "status":"partial", "pid":identity.pid, "start_time":identity.start_time,
                        "target_elf_class":TARGET_ELF_CLASS, "runner_abi":RUNNER_ABI,
                        "abi_scope":ABI_SCOPE, "begin":begin, "expected_size":size,
                        "expected_generation":expected_generation,
                        "observed_generation":generation, "covered_ranges":covered_ranges,
                        "sha256":digest, "reason":"complete byte read failed DEX parser validation"
                    }))?,
                )?;
                super::emit_jsonl_event(
                    "artifact",
                    serde_json::json!({
                        "kind":"dex-partial", "path":path, "manifest":manifest
                    }),
                );
                return Ok(());
            }
            self.observe_dex_generation(identity.pid, begin, generation);
            let key = (identity.pid, begin);
            let mut cache = self.dex_cache.write().unwrap();
            if let Some(previous) = cache.get(&key) {
                let mut a = fs::File::open(previous)?;
                let mut b = fs::File::open(&temp)?;
                let mut left = [0u8; 65536];
                let mut right = [0u8; 65536];
                let mut equal = a.metadata()?.len() == b.metadata()?.len();
                while equal {
                    let n = a.read(&mut left)?;
                    let m = b.read(&mut right)?;
                    if n != m || left[..n] != right[..m] {
                        equal = false;
                        break;
                    }
                    if n == 0 {
                        break;
                    }
                }
                if equal {
                    fs::remove_file(&temp)?;
                    return Ok(());
                }
                self.quarantine_dex(identity.pid, begin);
            }
            let ambiguous = self.ambiguous_dex.read().unwrap().contains(&key);
            let stem = if ambiguous {
                format!("dex_{:x}_{begin:x}_{digest}_{size:x}", identity.pid)
            } else {
                format!("dex_{:x}_{begin:x}_{size:x}", identity.pid)
            };
            let path = self.output_dir.join(format!("{stem}.dex"));
            fs::rename(&temp, &path)?;
            cache.insert(key, path.clone());
            self.pending_dex.write().unwrap().remove(&key);
            self.note_output();
            drop(cache);
            self.record_dex_signature(key, &path);
            super::emit_jsonl_event(
                "artifact",
                serde_json::json!({"kind":"dex","path":path,
                "bytes":size,"sha256":digest,"validation":"dex-parser","success":true}),
            );
            Ok(())
        }

        fn forget_process(&self, pid: u32) {
            // Do not associate an old address with a newly born process.
            let addresses: Vec<_> = self
                .dex_cache
                .read()
                .unwrap()
                .keys()
                .filter(|(p, _)| *p == pid)
                .copied()
                .collect();
            for (_, begin) in addresses {
                self.quarantine_dex(pid, begin);
            }
            self.ambiguous_dex
                .write()
                .unwrap()
                .retain(|(p, _)| *p != pid);
            self.dex_sizes
                .write()
                .unwrap()
                .retain(|(p, _), _| *p != pid);
            self.dex_generations
                .write()
                .unwrap()
                .retain(|(p, _), _| *p != pid);
            self.remove_process_identity(pid);
            self.maps_cache.write().unwrap().remove(&pid);
            // A pid that is reused must not inherit the previous process's
            // "gone" verdict or its already-announced skip lines.
            self.gone_pids.write().unwrap().remove(&pid);
            self.announced_read_skips
                .write()
                .unwrap()
                .retain(|(p, _)| *p != pid);
            self.method_sig_cache
                .write()
                .unwrap()
                .retain(|(p, _, _), _| *p != pid);
            self.native_elf_cache
                .write()
                .unwrap()
                .retain(|(p, _)| *p != pid);
        }

        fn preserve_pending(&self) {
            let pending = std::mem::take(&mut *self.pending_dex.write().unwrap());
            // A half-received copy of a file that is not the target's code is not
            // a partial result: it must not be preserved, counted or reported.
            let rejected = self.rejected_dex.read().unwrap().clone();
            // Renaming a partial file crosses the FUSE output volume, which is the
            // same slow path flush_json writes through, so it is reported the same
            // way. The denominator is known before the first rename.
            let total = pending.len() as u64;
            let mut kept = 0u64;
            let mut done = 0u64;
            if total > 0 {
                super::emit_jsonl_event(
                    "progress",
                    serde_json::json!({
                        "stage":"partial_work", "total":total, "kept":kept, "done":done
                    }),
                );
            }
            for ((pid, begin), entry) in pending {
                if self.keep_one_pending(pid, begin, &entry, &rejected) {
                    kept += 1;
                }
                // Every entry advances the count, including the ones dropped as
                // another app's code or that failed to rename: a denominator that
                // only moves on success stalls the display at 1/3 forever.
                done += 1;
                super::emit_jsonl_event(
                    "progress",
                    serde_json::json!({
                        "stage":"partial_work", "total":total, "kept":kept, "done":done
                    }),
                );
            }
        }

        /// Preserves one half-received DEX. Returns whether a file was kept.
        fn keep_one_pending(
            &self,
            pid: u32,
            begin: u64,
            entry: &DexRecvState,
            rejected: &HashMap<(u32, u64), String>,
        ) -> bool {
            if rejected.contains_key(&(pid, begin)) {
                let _ = fs::remove_file(&entry.path);
                return false;
            }
            self.incomplete
                .store(true, std::sync::atomic::Ordering::Release);
            let dir = self.output_dir.join("partial");
            if let Err(error) = fs::create_dir_all(&dir) {
                eprintln!("[partial] create {}: {error}", dir.display());
                return false;
            }
            let path = dir.join(format!("dex_{pid:x}_{begin:x}_{}.partial", entry.total));
            if let Err(error) = fs::rename(&entry.path, &path) {
                eprintln!("[partial] preserve {}: {error}", entry.path.display());
                return false;
            }
            let manifest = path.with_extension("json");
            let ranges: Vec<_> = entry
                .intervals
                .iter()
                .map(|(start, end)| [*start, *end])
                .collect();
            if let Err(error) = write_atomically(
                &manifest,
                &serde_json::to_vec_pretty(&serde_json::json!({
                    "status":"partial", "pid":pid,"begin":begin,"expected_size":entry.total,
                    "expected_generation":entry.identity,
                    "target_elf_class":TARGET_ELF_CLASS, "runner_abi":RUNNER_ABI,
                    "abi_scope":ABI_SCOPE,
                    "covered_ranges":ranges,"reason":"capture stopped before all chunks arrived"
                }))
                .unwrap_or_default(),
            ) {
                eprintln!("[partial] manifest {}: {error}", manifest.display());
            }
            super::emit_jsonl_event(
                "artifact",
                serde_json::json!({"kind":"dex-partial","path":path,"manifest":manifest}),
            );
            true
        }

        /// Records that one more file reached the output directory.
        fn note_output(&self) {
            self.activity
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.produced
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        /// How many files this run has written so far.
        fn produced_count(&self) -> u64 {
            self.produced.load(std::sync::atomic::Ordering::Relaxed)
        }

        /// Snapshot of Application subclasses seen being constructed.
        fn live_applications_snapshot(&self) -> Vec<crate::application::LiveApplication> {
            self.live_applications.read().unwrap().clone()
        }

        /// The startup steps observed, sorted by when they ran.
        ///
        /// Ring buffer delivery order is not execution order, so the sort is not
        /// cosmetic: without it the recorded sequence would describe the
        /// collector's schedule instead of the framework's.
        fn startup_order_snapshot(&self) -> Vec<(u32, Vec<(u64, String)>)> {
            let order = self.startup_order.read().unwrap();
            order
                .iter()
                .map(|(pid, steps)| {
                    let mut sorted = steps.clone();
                    sorted.sort_by_key(|(ts, _)| *ts);
                    (*pid, sorted)
                })
                .collect()
        }

        /// Snapshot of component factories seen being constructed.
        fn declared_factories_snapshot(&self) -> Vec<crate::application::LiveComponentFactory> {
            self.declared_factories.read().unwrap().clone()
        }

        fn declared_applications_snapshot(&self) -> Vec<crate::application::LiveApplication> {
            self.declared_applications.read().unwrap().clone()
        }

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

        /// Records an unconfirmed Application-class/method diagnostic candidate.
        /// A method's declaring class does not identify the runtime receiver or
        /// prove that the framework retained this instance.
        /// Whether a class name belongs to the target's own code.
        ///
        /// The manifest package (`dji.mimo`) and the Java package
        /// (`com.dji.mimo`) differ by a `com.` prefix, and application code lives
        /// under the Java one. Matching only the manifest form would classify the
        /// application's main class as the shell's — the exact mistake this
        /// report must not make.
        fn owns_package(&self, class_name: &str, descriptor: &str, package: &str) -> bool {
            // Application code does not always live under the manifest package.
            // dji.mimo's own base classes live in `dji.libs.common` and
            // `dji.publics` — the first segment of the manifest package, not the
            // whole package. Matching only the full names classified the
            // application's own base classes as the shell's, which is exactly
            // the mistake this report must not make. The shell's stand-in
            // (`com.AppGuard.AppGuard.*`) shares no segment and stays foreign.
            let first_segment = package.split('.').next().unwrap_or(package);
            class_name.starts_with(package)
                || class_name.starts_with(&format!("com.{package}"))
                || class_name.starts_with(&format!("{first_segment}."))
                || class_name.starts_with(&format!("com.{first_segment}."))
                || descriptor.starts_with(&format!("L{package}/"))
                || descriptor.starts_with(&format!("Lcom/{package}/"))
                || descriptor.starts_with(&format!("L{first_segment}/"))
                || descriptor.starts_with(&format!("Lcom/{first_segment}/"))
        }

        fn record_live_application(
            &self,
            pid: u32,
            begin: u64,
            method_idx: u32,
            timestamp_ns: u64,
            package: Option<&str>,
        ) {
            // Answering "which class declares this method" must not read the
            // whole DEX. On a cold start the first method events arrive before
            // any DEX has been saved, and a compiled app DEX is tens of
            // megabytes: one `process_vm_readv` of that size comes back short,
            // and a short read cannot be told apart from "no answer". A real run
            // therefore reported no clues at all. The index tables answer the
            // same question from a few hundred bytes.
            let source = crate::remote_dex::ProcessSource {
                pid,
                base: begin,
                read: |pid, address, len| read_remote_mem(pid, address, len).unwrap_or_default(),
            };
            let Some(index) = crate::remote_dex::DexIndex::load(&source) else {
                return;
            };
            // Where this DEX came from decides what its classes can prove. A
            // DEX backed by the installed APK ships with the package: its
            // Application is whatever the manifest declared, shell included. A
            // DEX with no file path — an anonymous mapping — exists only if
            // running code built it in memory, which for a packed app is the
            // unpacked payload. Its Application subclass executing a lifecycle
            // method is the application's real entry: unique (one process, one
            // attached instance), name-independent, and observed at runtime.
            let backing_path = self
                .maps_cache
                .read()
                .unwrap()
                .get(&pid)
                .and_then(|maps| maps.lookup(begin))
                .unwrap_or("")
                .to_owned();
            let from_memory = backing_path.is_empty() || backing_path.starts_with('[');
            let Some(descriptor) = index.method_declaring_class(&source, method_idx) else {
                return;
            };
            let Some(method_name) = index.method_name(&source, method_idx) else {
                return;
            };
            // Inheritance is judged against the merged process hierarchy: an
            // app's chain is split across DEXes, and judging on the DEX that
            // declares the class reports unknown for exactly the class this
            // report exists to find.
            let Ok(hierarchy) = self.hierarchy.lock() else {
                return;
            };
            let is_factory = hierarchy.inherits_with_closure(
                &descriptor,
                "Landroid/app/AppComponentFactory;",
                &source,
                Some(&index),
            ) == Some(true);
            let is_application =
                hierarchy.inherits(&descriptor, "Landroid/app/Application;") == Some(true);
            // The startup record is written before the lifecycle filter, because
            // that filter drops exactly what the record exists to show: a
            // factory's `instantiateApplication` is neither a constructor nor a
            // lifecycle callback, so recording after the filter would have
            // omitted every step that answers the factory question.
            //
            // It is still limited to the two hierarchies the report is about.
            // Recording every class's every method produced a 171 KB line with
            // 2641 steps — gson, jiguang, bugly — and each new step was compared
            // against all earlier ones on every method event, so the growth made
            // the capture slower the longer it ran.
            if timestamp_ns != 0 && (is_factory || is_application) {
                let label = format!(
                    "{}.{}",
                    crate::application::descriptor_to_class(&descriptor),
                    method_name
                );
                let mut order = self.startup_order.write().unwrap();
                let entry = order.entry(pid).or_default();
                // One line per distinct call. A busy process can execute the same
                // constructor thousands of times; the question this table answers
                // is whether a call happened at all, and a deduplicated record
                // keeps the log readable while losing nothing it was asked for.
                if !entry.iter().any(|(_, seen)| *seen == label) {
                    entry.push((timestamp_ns, label));
                }
            }
            // The factory is recorded before any method-name filter. A factory's
            // work is `instantiateApplication`, `instantiateClassLoader`,
            // `instantiateProvider` and friends — none of them a constructor or
            // a lifecycle callback. Registering it only for those methods meant a
            // factory that the framework really did call could still read as
            // "not observed", from a filter that had nothing to do with it.
            if is_factory {
                let name = crate::application::descriptor_to_class(&descriptor);
                let belongs_to_shell = self
                    .target_package
                    .as_deref()
                    .is_some_and(|pkg| !self.owns_package(&name, &descriptor, pkg));
                let mut list = self.factories.write().unwrap();
                if !list.iter().any(|f| f.class_name == name) {
                    list.push(crate::application::LiveComponentFactory {
                        class_name: name,
                        calls: vec![method_name.clone()],
                        belongs_to_shell,
                    });
                }
            }

            // Only a constructor or a lifecycle callback says anything about the
            // Application's lifetime; any other method would add noise. This
            // filter applies to the Application verdict only, which is why it now
            // sits after the factory record.
            let is_lifecycle = matches!(
                method_name.as_str(),
                "attachBaseContext" | "onCreate" | "onConfigurationChanged" | "onLowMemory"
            );
            if method_name != "<init>" && !is_lifecycle {
                return;
            }

            if !is_application {
                return;
            }
            let chain = hierarchy.chain(&descriptor);
            let class_name = crate::application::descriptor_to_class(&descriptor);
            let wraps = chain
                .iter()
                .skip(1)
                .filter(|link| {
                    link.as_str() != "Landroid/app/Application;"
                        && crate::application::descriptor_to_class(link).ends_with("Application")
                })
                .count()
                > 0;
            let chain_classes: Vec<String> = chain
                .iter()
                .map(|link| crate::application::descriptor_to_class(link))
                .collect();

            let mut list = self.live_applications.write().unwrap();
            if let Some(existing) = list
                .iter_mut()
                .find(|row| row.class_name == class_name && row.pid == pid)
            {
                // Same class seen again in the same process: record the lifecycle
                // call if it is new rather than adding a duplicate row.
                if is_lifecycle && !existing.lifecycle.iter().any(|m| m == &method_name) {
                    existing.lifecycle.push(method_name.clone());
                }
                // A lifecycle execution inside a memory DEX promotes the row:
                // the class is the unpacked application's own entry, and that
                // mapping exists only because running code built it.
                if from_memory && is_lifecycle {
                    existing.provenance = crate::application::Provenance::Unpacked;
                }
                return;
            }
            let order = list.len() as u64 + 1;
            let own = package
                .map(|pkg| {
                    self.owns_package(
                        &class_name,
                        &crate::application::class_to_descriptor(&class_name),
                        pkg,
                    ) || chain_classes.iter().any(|link| {
                        self.owns_package(link, &crate::application::class_to_descriptor(link), pkg)
                    })
                })
                .unwrap_or(true);
            list.push(crate::application::LiveApplication {
                order,
                pid,
                class_name,
                chain: chain_classes,
                wraps_application: wraps,
                lifecycle: if is_lifecycle {
                    vec![method_name]
                } else {
                    Vec::new()
                },
                belongs_to_shell: !own,
                // The same rule as the promotion above, applied at creation.
                // Reading it only on the second sighting made the label depend
                // on which method happened to be observed first: a class whose
                // very first event is a lifecycle call never got here at all.
                provenance: if from_memory && is_lifecycle {
                    crate::application::Provenance::Unpacked
                } else {
                    crate::application::Provenance::Ran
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
                .and_then(|path| fs::read(path).ok())
                .and_then(|bytes| {
                    DexParser::new(&bytes)
                        .ok()
                        .and_then(|parser| parser.get_method_info(method_idx).ok())
                })
                .map(|method| method.pretty_method())
                .unwrap_or_else(|| format!("method_idx_{method_idx}"));

            self.method_sig_cache
                .write()
                .unwrap()
                .insert((pid, begin, method_idx), name.clone());
            name
        }

        /// Scans every DEX this run captured, and records the Application and
        /// factory classes its tables define.
        ///
        /// Method events only fire while a probe is attached, and an
        /// Application's constructor usually runs before that: a real run
        /// captured the DEX that defines `AGApplication` and still reported no
        /// runtime clue, because its `<init>` executed in the first second and
        /// its later lifecycle methods belong to classes the event filter
        /// ignored. The captured bytes are runtime evidence regardless — they
        /// are what the target actually held — so their class tables are scanned
        /// at the end of the run for every class that inherits Application or
        /// AppComponentFactory. This cannot say which instance the framework
        /// kept; it says which candidates the running process carried.
        /// Whether the captured DEXes define no Application subclass.
        ///
        /// A package without a custom Application has no such class anywhere in
        /// its own tables; the framework then uses the default
        /// `android.app.Application`, and the report must say that instead of
        /// claiming insufficient data.
        /// Whether the captured class tables prove no Application subclass exists.
        ///
        /// "No subclass found" is only a finding when something was actually read.
        /// With an empty hierarchy the same answer would come from having captured
        /// nothing, and the report would state an absence it never established.
        fn no_custom_application(&self) -> bool {
            let hierarchy = self.hierarchy.lock().unwrap();
            hierarchy.known_classes() > 0 && !hierarchy.defines_target("Landroid/app/Application;")
        }

        fn scan_captured_dexes_for_application(&self, package: Option<&str>) {
            let paths: Vec<std::path::PathBuf> =
                self.dex_cache.read().unwrap().values().cloned().collect();
            let mut order = self.live_applications.read().unwrap().len() as u64;
            // The class tables are split across DEXes, so inheritance is judged
            // over the merge of every captured one: `DJIApplication`'s parent
            // lives in a different DEX from the class itself, and deciding on one
            // DEX alone reports unknown for exactly the class this scan exists to
            // find.
            let mut hierarchy = crate::remote_dex::Hierarchy::default();
            let mut loaded: Vec<(crate::remote_dex::DexIndex, crate::remote_dex::FileSource)> =
                Vec::new();
            // Read what the analysis asks for, not the whole file. A packer's
            // own DEX can be hundreds of megabytes while declaring a handful of
            // classes — the very file whose table answers the factory question.
            // A size limit here would skip it and report the absence it caused.
            for path in &paths {
                let Ok(source) = crate::remote_dex::FileSource::open(path) else {
                    continue;
                };
                if source.is_empty() {
                    continue;
                }
                if let Some(index) = crate::remote_dex::DexIndex::load(&source) {
                    hierarchy.absorb(&index, &source);
                    loaded.push((index, source));
                }
            }
            for (index, source) in loaded {
                for (descriptor, _) in index.application_candidates(&source) {
                    let class_name = crate::application::descriptor_to_class(&descriptor);
                    let is_app =
                        hierarchy.inherits(&descriptor, "Landroid/app/Application;") == Some(true);
                    let is_factory = hierarchy
                        .inherits(&descriptor, "Landroid/app/AppComponentFactory;")
                        == Some(true);
                    if !is_app && !is_factory {
                        continue;
                    }
                    // The shell's stand-in carries the shell's own package. A
                    // class under the target's package is the application's own
                    // and is what this report exists to name; the rest is the
                    // packer's, which is real evidence about the shell but not
                    // the answer.
                    let own =
                        package.is_none_or(|pkg| self.owns_package(&class_name, &descriptor, pkg));
                    // A class read out of a DEX table has not run. Filing it
                    // with the runtime evidence would turn "this DEX declares
                    // one" into "the app uses this one" — the same static claim
                    // the manifest path was removed for. It goes to its own
                    // list, which the report labels by what it actually is.
                    if is_factory {
                        let mut list = self.declared_factories.write().unwrap();
                        if !list.iter().any(|f| f.class_name == class_name) {
                            list.push(crate::application::LiveComponentFactory {
                                class_name: class_name.clone(),
                                calls: Vec::new(),
                                belongs_to_shell: !own,
                            });
                        }
                        continue;
                    }
                    if is_app {
                        let mut list = self.declared_applications.write().unwrap();
                        if list.iter().any(|row| row.class_name == class_name) {
                            continue;
                        }
                        order += 1;
                        list.push(crate::application::LiveApplication {
                            order,
                            // A class table has no process: this row describes a
                            // declaration, not an instance.
                            pid: 0,
                            class_name,
                            // The merged hierarchy follows the chain across
                            // DEXes, which is what makes the chain readable
                            // instead of stopping at this DEX's edge.
                            chain: hierarchy
                                .chain(&descriptor)
                                .iter()
                                .map(|link| crate::application::descriptor_to_class(link))
                                .collect(),
                            wraps_application: false,
                            lifecycle: Vec::new(),
                            // Kept beside the app's own classes rather than
                            // dropped: the stand-in is what the packer used.
                            belongs_to_shell: !own,
                            provenance: crate::application::Provenance::Ran,
                        });
                    }
                }
            }
        }

        fn flush_json(&self) -> Result<()> {
            let records_by_dex = {
                let mut records = self.method_records.write().unwrap();
                std::mem::take(&mut *records)
            };

            // Writing one code file per DEX took 22 seconds on a real run while
            // the panel showed nothing between "draining" and "flush", which is
            // the longest stretch a user waits with a frozen screen. Both counts
            // are known up front, so the wait can be reported rather than endured.
            let total = records_by_dex.len() as u64;
            let mut done = 0u64;
            let mut written = 0u64;
            let mut missing = 0u64;
            super::emit_jsonl_event(
                "progress",
                serde_json::json!({
                    "stage":"flush_work", "total":total,
                    "done":done, "written":written, "missing":missing
                }),
            );
            for ((pid, begin), records) in records_by_dex {
                if self.ambiguous_dex.read().unwrap().contains(&(pid, begin)) {
                    done += 1;
                    continue;
                }
                if records.is_empty() {
                    done += 1;
                    continue;
                }
                let size = self
                    .dex_cache
                    .read()
                    .unwrap()
                    .get(&(pid, begin))
                    .and_then(|path| fs::metadata(path).ok())
                    .map(|metadata| metadata.len() as u32);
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
                    // Method events arrived but the DEX body was never
                    // captured; reporting success here would hide the loss.
                    self.incomplete
                        .store(true, std::sync::atomic::Ordering::Release);
                    super::emit_jsonl_event(
                        "warning",
                        serde_json::json!({
                            "kind":"method_records_without_dex_body",
                            "pid":pid, "begin":begin, "records":records.len()
                        }),
                    );
                    missing += 1;
                    done += 1;
                    super::emit_jsonl_event(
                        "progress",
                        serde_json::json!({
                            "stage":"flush_work", "total":total,
                            "done":done, "written":written, "missing":missing
                        }),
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
                written += 1;
                done += 1;
                super::emit_jsonl_event(
                    "progress",
                    serde_json::json!({
                        "stage":"flush_work", "total":total,
                        "done":done, "written":written, "missing":missing
                    }),
                );
            }
            Ok(())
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
    }

    struct BpfCapture {
        ebpf: Option<aya::Ebpf>,
        links: Vec<UProbeLink>,
        incomplete: bool,
        attached_art: usize,
        events: RingBuf<aya::maps::MapData>,
        method_events: RingBuf<aya::maps::MapData>,
        dex_chunks: RingBuf<aya::maps::MapData>,
        read_failures: RingBuf<aya::maps::MapData>,
        layout_debug_events: RingBuf<aya::maps::MapData>,
        native_buffer_events: RingBuf<aya::maps::MapData>,
        jni_events: RingBuf<aya::maps::MapData>,
        receiver_events: RingBuf<aya::maps::MapData>,
        receiver_watch: AyaHashMap<MapData, u64, u32>,
        framework_holder_events: RingBuf<aya::maps::MapData>,
        jit_events: RingBuf<aya::maps::MapData>,
        loaded_apk_watch: AyaHashMap<MapData, u64, u32>,
    }

    impl BpfCapture {
        /// Arms the watch list for every DEX registered since the last drain.
        fn arm_pending_watch(&mut self, state: &DumpState) {
            let pending: Vec<(u32, u64)> =
                std::mem::take(&mut *state.pending_watch_dexes.write().unwrap());
            for (pid, begin) in pending {
                self.arm_receiver_watch(pid, begin);
            }
        }

        /// Fills the watch list for one registered DEX.
        ///
        /// The classes to watch come from the manifest declaration, read once at
        /// startup: the platform builds exactly those, so their methods are where
        /// a live Application object first exists. The method indexes come from
        /// the DEX the runtime just registered — same file, same table — and a
        /// later event only has to match `(begin, index)` to hand user space a
        /// live receiver. A DEX that does not define the declared class costs
        /// nothing beyond its index tables.
        /// Arms the receiver probe for every Application and factory candidate
        /// in a newly registered DEX, plus `LoadedApk`.
        ///
        /// This used to key off the class the manifest declared. That reading was
        /// removed as static evidence, which left the field permanently empty and
        /// this function returning on its first line — so the whole
        /// framework-held path was dead code for several releases. The arming
        /// list is now derived from the DEX being registered: a class whose
        /// declared parent reaches Application or AppComponentFactory is exactly
        /// the set whose own method executions can identify a live instance.
        fn arm_receiver_watch(&mut self, pid: u32, begin: u64) {
            let source = crate::remote_dex::ProcessSource {
                pid,
                base: begin,
                read: |pid, address, len| read_remote_mem(pid, address, len).unwrap_or_default(),
            };
            let Some(index) = crate::remote_dex::DexIndex::load(&source) else {
                return;
            };
            let mut armed_classes = 0usize;
            let mut armed_methods = 0usize;
            for (descriptor, _) in index.application_candidates(&source) {
                let Some(row) = index.class_index_of(&descriptor) else {
                    continue;
                };
                // The row number positions the class table; the type index
                // stored in that row is what method_ids entries compare against.
                let Some(type_idx) = index.class_index_of_row(&source, row) else {
                    continue;
                };
                armed_classes += 1;
                for method_index in index.method_indexes_of_class(&source, type_idx) {
                    let key = (begin << 32) | u64::from(method_index);
                    let _ = self.receiver_watch.insert(key, 1u32, 0);
                    armed_methods += 1;
                }
            }
            if armed_classes > 0 {
                super::append_run_log(&format!(
                    "watch\tarmed\tpid={pid}\tclasses={armed_classes}\tmethods={armed_methods}"
                ));
            }
            // The framework holder probe rides on the same DEX registration: a
            // DEX that defines `android.app.LoadedApk` arms its methods too,
            // because reading the held instances needs the LoadedApk object and
            // any method execution hands it over as the receiver.
            //
            // On stock Android this arms methods that never fire: LoadedApk is a
            // boot-image class, so its code runs from boot.oat and never reaches
            // an interpreter entry. A run that logs `holder-armed` and then no
            // holder event is reporting that boundary, not a missing probe.
            if let Some(loaded_apk_row) = index.class_index_of("Landroid/app/LoadedApk;") {
                if let Some(loaded_apk_type) = index.class_index_of_row(&source, loaded_apk_row) {
                    let mut holder_methods = 0usize;
                    for method_index in index.method_indexes_of_class(&source, loaded_apk_type) {
                        let key = (begin << 32) | u64::from(method_index);
                        let _ = self.loaded_apk_watch.insert(key, 1u32, 0);
                        holder_methods += 1;
                    }
                    super::append_run_log(&format!(
                        "watch\tholder-armed\tpid={pid}\tbegin=0x{begin:x}\tmethods={holder_methods}"
                    ));
                }
            }
        }

        fn attach(config: &DumpConfig, pid: u32) -> Result<Self> {
            Self::attach_with_mode(config, pid, false)
        }

        /// Early attach: only the DEX-registration probes go on the inode.
        ///
        /// This reduces the cost but not the effect. A run restricted to these
        /// two low-frequency probes still crashed the target within two seconds,
        /// so the shell is not measuring how often the probe fires. Kept for
        /// reproducing the comparison, not for production runs.
        fn attach_early(config: &DumpConfig) -> Result<Self> {
            Self::attach_with_mode(config, 0, true)
        }

        fn attach_with_mode(config: &DumpConfig, pid: u32, early: bool) -> Result<Self> {
            anyhow::ensure!(pid <= i32::MAX as u32, "invalid target PID");
            // Resolving ART offsets parses the whole libart image, which took the
            // bulk of the second between the target's launch and its first
            // attached probe — a window the packer's factory and Application
            // constructors run inside. The offsets cannot change while the
            // library file is unchanged, so one resolution serves every attach.
            let t0 = std::time::Instant::now();
            let resolved = resolved_art(config)?;
            let t_resolved = t0.elapsed();
            let targets = resolved.targets;
            print_target("Execute", targets.execute);
            print_target("ExecuteNterpImpl", targets.execute_nterp);
            print_target(
                "ExecuteNterpWithClinitImpl",
                targets.execute_nterp_with_clinit,
            );
            print_target("VerifyClass", targets.verify_class);
            if targets.jit_compile.is_none() {
                super::append_run_log("hook\tjit\tnot-resolved");
            }
            print_target("DexFile::DexFile", targets.dex_file_ctor);
            print_target("ClassLinker::RegisterDexFile", targets.register_dex_file);
            println!(
                "[+] nterp_op_invoke_* pattern targets: {}",
                targets.nterp_invoke_addrs.len()
            );
            let runtime_layout = match config.runtime_layout {
                Some(layout) => layout,
                None => resolved.layout,
            };
            println!("[+] ART runtime layout: {}", runtime_layout.summary());

            let tb = std::time::Instant::now();
            let asset_btf = load_asset_btf();
            let t_btf = tb.elapsed();
            let mut loader = EbpfLoader::new();
            if let Some(btf) = asset_btf.as_ref() {
                loader.btf(Some(btf));
            }
            bump_memlock_rlimit();
            let mut ebpf = loader
                .load(BPF_OBJECT)
                .context("failed to load eBPF object")?;
            let t_loaded = t0.elapsed();
            super::append_run_log(&format!(
                "attach-timing\tpid={pid}\tresolve={:?}\tbtf={:?}\tload={:?}",
                t_resolved,
                t_btf,
                t_loaded.saturating_sub(t_resolved + t_btf)
            ));

            // Native ELF capture rides on the libc copy/mmap events, but scanning
            // those buffers for a DEX is a separate, speculative job. Keep the
            // producer switched on for ELF capture and let user space do only the
            // work each flag asked for.
            let native_probe_events_enabled =
                native_events_needed(config.native_buffer_scan, config.native_elf_scan);
            let mut config_map: AyaHashMap<&mut MapData, u32, BpfConfig> =
                AyaHashMap::try_from(ebpf.map_mut("config_map").context("config_map not found")?)?;
            let attach_config = BpfConfig {
                uid: config.uid,
                pid: pid as i32,
                code_item_fallback: u32::from(config.code_item_fallback),
                debug_layout: u32::from(config.debug_layout),
                native_buffer_scan: u32::from(native_probe_events_enabled),
                // Android 13+ ARM64: method_ at +0x08, followed by the
                // linker tag and the vregs. The exact value is layout
                // sourced so a ROM that moves it can override it.
                shadow_frame_vreg_offset: runtime_layout.shadow_frame_method_offset + 0x18,
                reserved: 0,
            };
            config_map.insert(0, attach_config, 0)?;

            let mut layout_map: AyaHashMap<&mut MapData, u32, art::ArtRuntimeLayout> =
                AyaHashMap::try_from(
                    ebpf.map_mut("art_layout_map")
                        .context("art_layout_map not found")?,
                )?;
            layout_map.insert(0, runtime_layout, 0)?;
            println!("[+] Filtering on uid {}", config.uid);

            // Seven probe attachments measure about 3-4.5ms each, roughly 27ms
            // together, while the whole attach takes 260-290ms. Reordering or
            // deferring probes therefore saves almost nothing; the cost is
            // object loading and the wait for the target to appear. Any future
            // attempt to shrink the observation window should start there.
            let mut attached_art = 0usize;
            let mut capture_incomplete = false;
            let mut links = Vec::new();
            if config.probe_mode.attaches_interpreter() && !early {
                if let Some(target) = targets.execute {
                    attach_probe(
                        &mut ebpf,
                        pid,
                        "uprobe_libart_execute",
                        &config.libart,
                        target.addr,
                        &mut links,
                    )
                    .context("failed to attach Execute uprobe")?;
                    attached_art += 1;
                }
                if let Some(target) = targets.execute_nterp {
                    attach_probe(
                        &mut ebpf,
                        pid,
                        "uprobe_libart_executeNterpImpl",
                        &config.libart,
                        target.addr,
                        &mut links,
                    )
                    .context("failed to attach ExecuteNterpImpl uprobe")?;
                    attached_art += 1;
                }
                if let Some(target) = targets.execute_nterp_with_clinit {
                    attach_probe(
                        &mut ebpf,
                        pid,
                        "uprobe_libart_executeNterpImpl",
                        &config.libart,
                        target.addr,
                        &mut links,
                    )
                    .context("failed to attach ExecuteNterpWithClinitImpl uprobe")?;
                    attached_art += 1;
                }

                if let Some(target) = targets
                    .jit_compile
                    .filter(|_| config.probe_mode.attaches_jit())
                {
                    match attach_probe(
                        &mut ebpf,
                        pid,
                        "uprobe_libart_jitCompile",
                        &config.libart,
                        target.addr,
                        &mut links,
                    ) {
                        Ok(()) => {
                            attached_art += 1;
                            super::append_run_log(&format!(
                                "hook\tjit\tpid={pid}\toffset=0x{:x}",
                                target.addr
                            ));
                            println!(
                                "[+] JIT CompileMethod hook enabled (libart offset 0x{:x})",
                                target.addr
                            );
                        }
                        Err(err) => {
                            capture_incomplete = true;
                            eprintln!("[-] failed to attach JIT CompileMethod: {err:#}")
                        }
                    }
                }

                if !targets.nterp_invoke_addrs.is_empty() {
                    capture_incomplete = true;
                    eprintln!("[!] Internal nterp handler candidates have no verified argument ABI; entry-style attachment disabled");
                }
            }
            if config.probe_mode.attaches_lifecycle() || early {
                if let Some(target) = targets.dex_file_ctor {
                    if let Err(err) = attach_probe(
                        &mut ebpf,
                        pid,
                        "uprobe_libart_dexFileCtor",
                        &config.libart,
                        target.addr,
                        &mut links,
                    ) {
                        capture_incomplete = true;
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
                        pid,
                        "uprobe_libart_registerDexFile",
                        &config.libart,
                        target.addr,
                        &mut links,
                    ) {
                        capture_incomplete = true;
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
                        pid,
                        "uprobe_libart_verifyClass",
                        &config.libart,
                        target.addr,
                        &mut links,
                    ) {
                        capture_incomplete = true;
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
                // Minimal mode skips this hook: RegisterNatives fires for every
                // JNI method a shell registers, making it one of the highest-
                // frequency attachments and a candidate for what hardened
                // targets sense.
                match if config.probe_mode.attaches_jit() {
                    art::find_register_natives_offset(
                        &config.libart,
                        config.register_natives_offset,
                    )
                } else {
                    None
                } {
                    Some(addr) => match attach_probe(
                        &mut ebpf,
                        pid,
                        "uprobe_libart_registerNatives",
                        &config.libart,
                        addr,
                        &mut links,
                    ) {
                        Ok(()) => {
                            attached_art += 1;
                            println!(
                                "[+] JNI RegisterNatives hook enabled (libart offset 0x{addr:x})"
                            );
                        }
                        Err(err) => {
                            capture_incomplete = true;
                            eprintln!("[-] failed to attach RegisterNatives at 0x{addr:x}: {err:#}")
                        }
                    },
                    None => {
                        capture_incomplete = true;
                        println!("[-] RegisterNatives offset not found in libart; JNI name recovery disabled")
                    }
                }
            }
            if config.probe_mode.attaches_interpreter()
                && targets.execute.is_none()
                && targets.execute_nterp.is_none()
            {
                capture_incomplete = true;
            }
            if config.probe_mode.attaches_lifecycle()
                && (targets.dex_file_ctor.is_none()
                    || targets.register_dex_file.is_none()
                    || targets.verify_class.is_none())
            {
                capture_incomplete = true;
            }
            if attached_art == 0 {
                anyhow::bail!(
                    "no ART uprobe was attached for probe mode {}",
                    config.probe_mode.label()
                );
            }

            super::append_run_log(&format!(
                "attach-phase\tpid={pid}\tart_done={:?}",
                t0.elapsed()
            ));
            if native_probe_events_enabled && config.probe_mode.attaches_native_buffer() {
                if let Some(libc_path) = resolve_libc_path(config.libc.as_deref()) {
                    if attach_native_buffer_probes(&mut ebpf, pid, &libc_path, &mut links) == 0 {
                        capture_incomplete = true;
                    }
                } else {
                    capture_incomplete = true;
                    eprintln!("[-] libc not found; native scan disabled");
                }
            } else if native_probe_events_enabled && !config.probe_mode.attaches_native_buffer() {
                println!(
                    "[+] Native probes skipped by probe mode {}",
                    config.probe_mode.label()
                );
            }

            let events =
                RingBuf::try_from(ebpf.take_map("events").context("events map not found")?)?;
            let method_events = RingBuf::try_from(
                ebpf.take_map("method_events")
                    .context("method_events map not found")?,
            )?;
            let dex_chunks = RingBuf::try_from(
                ebpf.take_map("dex_chunks")
                    .context("dex_chunks map not found")?,
            )?;
            let read_failures = RingBuf::try_from(
                ebpf.take_map("read_failures")
                    .context("read_failures map not found")?,
            )?;
            let layout_debug_events = RingBuf::try_from(
                ebpf.take_map("layout_debug_events")
                    .context("layout_debug_events map not found")?,
            )?;
            let native_buffer_events = RingBuf::try_from(
                ebpf.take_map("native_buffer_events")
                    .context("native_buffer_events map not found")?,
            )?;
            let jni_events = RingBuf::try_from(
                ebpf.take_map("jni_events")
                    .context("jni_events map not found")?,
            )?;
            let receiver_watch = AyaHashMap::try_from(
                ebpf.take_map("receiver_watch_map")
                    .context("receiver_watch_map not found")?,
            )?;
            let loaded_apk_watch = AyaHashMap::try_from(
                ebpf.take_map("loaded_apk_watch_map")
                    .context("loaded_apk_watch_map not found")?,
            )?;
            let framework_holder_events = RingBuf::try_from(
                ebpf.take_map("framework_holder_events")
                    .context("framework_holder_events map not found")?,
            )?;
            let jit_events = RingBuf::try_from(
                ebpf.take_map("jit_events")
                    .context("jit_events map not found")?,
            )?;
            let receiver_events = RingBuf::try_from(
                ebpf.take_map("receiver_events")
                    .context("receiver_events map not found")?,
            )?;

            super::append_run_log(&format!(
                "attach-phase\tpid={pid}\tall_done={:?}",
                t0.elapsed()
            ));
            Ok(Self {
                ebpf: Some(ebpf),
                links,
                incomplete: capture_incomplete,
                attached_art,
                events,
                method_events,
                dex_chunks,
                read_failures,
                layout_debug_events,
                native_buffer_events,
                jni_events,
                receiver_events,
                receiver_watch,
                framework_holder_events,
                jit_events,
                loaded_apk_watch,
            })
        }
        fn drain(&mut self, state: &DumpState, final_pass: bool) {
            macro_rules! drain {
                ($ring:ident, $handler:ident) => {
                    if final_pass {
                        drain_final_ring(&mut self.$ring, |data| state.$handler(data));
                    } else {
                        drain_ring(&mut self.$ring, |data| state.$handler(data));
                    }
                };
            }
            drain!(events, handle_dex_event);
            // Arming must happen after the events were drained into `state`,
            // because arming consumes the pending list and touches the watch
            // map the probes read from.
            self.arm_pending_watch(state);
            drain!(method_events, handle_method_event);
            drain!(dex_chunks, handle_dex_chunk);
            drain!(read_failures, handle_read_failure);
            drain!(layout_debug_events, handle_layout_debug_event);
            drain!(native_buffer_events, handle_native_buffer_event);
            drain!(jni_events, handle_jni_event);
            drain!(receiver_events, handle_receiver_event);
            drain!(framework_holder_events, handle_framework_holder_event);
            drain!(jit_events, handle_jit_event);
        }
        fn detach(&mut self, state: &DumpState) {
            if let Some(ebpf) = self.ebpf.take() {
                self.links.clear();
                // Slot 0 is the total; each further slot names its own ring or
                // map. A single total could not say whether the diagnostics or
                // the method stream was short, and those need opposite fixes.
                let counts: Vec<u64> = ebpf
                    .map("capture_losses")
                    .and_then(|map| aya::maps::Array::<_, u64>::try_from(map).ok())
                    .map(|map| {
                        (0..super::LOSS_SLOT_NAMES.len())
                            .map(|index| map.get(&(index as u32), 0).unwrap_or(0))
                            .collect()
                    })
                    .unwrap_or_default();
                let loss = counts.first().copied().unwrap_or(0);
                if loss > 0 {
                    state
                        .incomplete
                        .store(true, std::sync::atomic::Ordering::Release);
                    let mut detail = serde_json::Map::new();
                    for (index, name) in super::LOSS_SLOT_NAMES.iter().enumerate() {
                        let count = counts.get(index).copied().unwrap_or(0);
                        if index > 0 && count > 0 {
                            detail.insert((*name).into(), serde_json::json!(count));
                        }
                    }
                    super::emit_jsonl_event(
                        "warning",
                        serde_json::json!({"kind":"producer_loss","count":loss,"by_source":detail}),
                    );
                }
                drop(ebpf);
            }
        }
    }

    #[derive(Clone, Debug, Eq, PartialEq, Hash)]
    struct ProcessIdentity {
        pid: u32,
        uid: u32,
        start_time: u64,
        parent: u32,
        name: String,
    }

    fn package_process(name: &str, package: &str) -> bool {
        name == package
            || name
                .strip_prefix(package)
                .is_some_and(|rest| rest.starts_with(':'))
    }

    fn process_identity(pid: u32, uid: u32) -> Option<ProcessIdentity> {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        identity_from_status(pid, uid, &status)
    }

    /// Builds an identity from status text the caller already read.
    fn identity_from_status(pid: u32, uid: u32, status: &str) -> Option<ProcessIdentity> {
        if !status.lines().any(|line| uid_line_matches(line, uid)) {
            return None;
        }
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let fields: Vec<_> = stat.rsplit_once(") ")?.1.split_whitespace().collect();
        let start_time = fields.get(19)?.parse().ok()?;
        let parent = fields.get(1)?.parse().ok()?;
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let name = String::from_utf8_lossy(cmdline.split(|b| *b == 0).next()?).into_owned();
        Some(ProcessIdentity {
            pid,
            uid,
            start_time,
            parent,
            name,
        })
    }

    fn process_entry_exists(proc_root: &std::path::Path, pid: u32) -> bool {
        proc_root.join(pid.to_string()).exists()
    }

    fn attach_failure_is_process_exit(
        error: &anyhow::Error,
        proc_root: &std::path::Path,
        pid: u32,
    ) -> bool {
        let not_found = error.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
        });
        let maps_path = proc_root.join(pid.to_string()).join("maps");
        let expected_path = maps_path.display().to_string();
        let maps_missing = error
            .chain()
            .any(|cause| cause.to_string().contains(&expected_path));
        not_found && maps_missing && !process_entry_exists(proc_root, pid)
    }

    fn attach_failed_after_process_exit(error: &anyhow::Error, pid: u32) -> bool {
        attach_failure_is_process_exit(error, std::path::Path::new("/proc"), pid)
    }

    fn target_processes(config: &DumpConfig) -> Result<Vec<ProcessIdentity>> {
        let all: Vec<_> = processes_for_uid(config.uid)?
            .into_iter()
            .filter_map(|(pid, status)| identity_from_status(pid, config.uid, &status))
            .collect();
        let mut selected: Vec<_> = all
            .iter()
            .filter(|identity| {
                let named = config
                    .package_name
                    .as_deref()
                    .is_none_or(|package| package_process(&identity.name, package));
                named && config.pid.is_none_or(|pid| pid == identity.pid)
            })
            .cloned()
            .collect();
        // A child may exec under another name. Accept it only with a verified
        // same-UID parent chain rooted in a named target, not merely the UID.
        loop {
            let before = selected.len();
            for identity in &all {
                if !selected.iter().any(|p| p.pid == identity.pid)
                    && selected.iter().any(|p| p.pid == identity.parent)
                {
                    selected.push(identity.clone());
                }
            }
            if selected.len() == before {
                break;
            }
        }
        selected.sort_by_key(|identity| identity.pid);
        Ok(selected)
    }

    fn control_requested(config: &DumpConfig) -> bool {
        config
            .control_file
            .as_ref()
            .and_then(|path| fs::read_to_string(path).ok())
            .is_some_and(|text| matches!(text.trim(), "stop" | "request_stop"))
    }

    fn result_status(files: u64, incomplete: bool) -> &'static str {
        if incomplete {
            "partial"
        } else if files == 0 {
            "no_data"
        } else {
            "completed"
        }
    }

    /// What this run has actually unpacked so far. Unpacking is only finished
    /// when DEX files have been saved, nothing is still being reassembled from
    /// chunks, and every saved file is still completely on disk. A running app
    /// never exits, so its exit says nothing about this: the DEX set going
    /// still is the finish line, not the process going away.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    struct DexCaptureSnapshot {
        saved: u64,
        registered: u64,
        pending: u64,
    }

    /// Everything the panel would redraw when an unpack progress event arrives.
    ///
    /// It exists as one value so a field cannot be left out of the comparison
    /// that decides whether to emit the event. `saved` was missing once and the
    /// panel showed "已完整落盘 10" while 11 files were already on disk, until
    /// some unrelated field happened to move.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    struct UnpackStatus<'a> {
        reason: &'a str,
        round: u64,
        pending: usize,
        discovered: usize,
        saved: u64,
    }

    impl DexCaptureSnapshot {
        fn settled(&self) -> bool {
            self.saved > 0 && self.pending == 0
        }
    }

    /// How many further complete rounds must repeat the same fully saved DEX
    /// set, after the round that first established it, before unpacking counts
    /// as finished.
    const REQUIRED_SETTLED_ROUNDS: u64 = 2;

    /// How long a run keeps waiting after the target stops being observable.
    /// This is a give-up on a vanished target, and the result stays unconfirmed;
    /// it is never treated as a finished copy.
    const ABSENT_GIVE_UP: std::time::Duration = std::time::Duration::from_secs(30);

    /// One DEX found in the target's maps: `(pid, begin, size)`.
    type DexMapping = (u32, u64, u32);

    /// The DEX set of one completed round together with what was saved for it.
    #[derive(Clone, Debug, Eq, PartialEq)]
    struct DexRound {
        dexes: Vec<DexMapping>,
        snapshot: DexCaptureSnapshot,
    }

    /// The finish line is not time and not silence: it is that every DEX the
    /// target still maps is completely on disk, nothing is still being
    /// reassembled, and two consecutive complete rounds agree on that set. A
    /// copy that keeps growing resets the streak, so an app that is still
    /// unpacking never looks finished.
    #[derive(Default)]
    struct DexSettle {
        last: Option<DexRound>,
        settled_rounds: u64,
    }

    impl DexSettle {
        /// Returns true once the streak is complete. `unfinished` is how many
        /// of the round's DEX addresses are not yet fully saved.
        fn observe(
            &mut self,
            dexes: &[DexMapping],
            unfinished: u64,
            snapshot: DexCaptureSnapshot,
            finished_rounds: u64,
            interrupted: bool,
        ) -> bool {
            let current = DexRound {
                dexes: dexes.to_vec(),
                snapshot,
            };
            if interrupted || unfinished != 0 || !snapshot.settled() {
                self.last = Some(current);
                self.settled_rounds = 0;
                return false;
            }
            if self.last.as_ref() != Some(&current) {
                self.last = Some(current);
                self.settled_rounds = 0;
                return false;
            }
            if finished_rounds == 0 {
                // Between rounds nothing changes, so an already reached streak
                // stays reached; a fresh baseline needs further rounds.
                return self.settled_rounds == REQUIRED_SETTLED_ROUNDS;
            }
            self.settled_rounds = self
                .settled_rounds
                .saturating_add(finished_rounds)
                .min(REQUIRED_SETTLED_ROUNDS);
            self.settled_rounds == REQUIRED_SETTLED_ROUNDS
        }
    }

    #[derive(Default)]
    struct ScanProgress {
        rounds: u64,
        active: bool,
        interrupted: bool,
        failed: bool,
        mapping_version: u64,
        /// Every valid DEX address the last fully completed round read out of
        /// the target's maps. This is the denominator of the real progress.
        round_dexes: Vec<DexMapping>,
    }

    struct MapsWorker {
        stop: Arc<std::sync::atomic::AtomicBool>,
        progress: Arc<std::sync::Mutex<ScanProgress>>,
        handle: Option<thread::JoinHandle<()>>,
    }
    impl MapsWorker {
        fn start(config: &DumpConfig, state: Arc<DumpState>) -> Self {
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let progress = Arc::new(std::sync::Mutex::new(ScanProgress::default()));
            let thread_stop = Arc::clone(&stop);
            let thread_progress = Arc::clone(&progress);
            let config = config.clone();
            let handle = thread::spawn(move || {
                let mut previous_maps = String::new();
                while keep_running() && !thread_stop.load(std::sync::atomic::Ordering::Acquire) {
                    let targets = match target_processes(&config) {
                        Ok(targets) => targets,
                        Err(error) => {
                            thread_progress.lock().unwrap().failed = true;
                            eprintln!("[maps] target discovery failed: {error:#}");
                            break;
                        }
                    };
                    let mapping_snapshot: String = targets
                        .iter()
                        .filter_map(|identity| {
                            fs::read_to_string(format!("/proc/{}/maps", identity.pid)).ok()
                        })
                        .collect();
                    if mapping_snapshot != previous_maps {
                        thread_progress.lock().unwrap().mapping_version += 1;
                        previous_maps = mapping_snapshot;
                    }
                    thread_progress.lock().unwrap().active = true;
                    let mut complete = !targets.is_empty();
                    let mut round_dexes = Vec::new();
                    for identity in targets {
                        if !keep_running() || thread_stop.load(std::sync::atomic::Ordering::Acquire)
                        {
                            complete = false;
                            break;
                        }
                        // Revalidate birth identity immediately before reading.
                        if process_identity(identity.pid, config.uid).as_ref() != Some(&identity) {
                            complete = false;
                            continue;
                        }
                        let pid = identity.pid;
                        let mut seen_here = Vec::new();
                        if let Err(error) = scan_process_map_candidates(
                            identity.pid,
                            &thread_stop,
                            |begin, size| {
                                seen_here.push((pid, begin, size));
                                state.capture_remote_dex(&identity, config.uid, begin, size, None)
                            },
                        ) {
                            complete = false;
                            thread_progress.lock().unwrap().failed = true;
                            if config.trace {
                                eprintln!("[maps] pid {}: {error:#}", identity.pid);
                            }
                        }
                        round_dexes.append(&mut seen_here);
                        state.scan_anonymous_exec(identity.pid);
                    }
                    let mut progress = thread_progress.lock().unwrap();
                    progress.active = false;
                    if complete && keep_running() {
                        progress.rounds += 1;
                        // Only a fully completed round publishes its set, so the
                        // main loop never compares half a round with a whole one.
                        progress.round_dexes = round_dexes;
                    } else {
                        progress.interrupted = true;
                    }
                    drop(progress);
                    // Inter-round pacing bounds sustained I/O, not coverage.
                    for _ in 0..20 {
                        if !keep_running() || thread_stop.load(std::sync::atomic::Ordering::Acquire)
                        {
                            break;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                }
                thread_progress.lock().unwrap().active = false;
            });
            Self {
                stop,
                progress,
                handle: Some(handle),
            }
        }
        fn finish(&mut self) -> bool {
            self.stop.store(true, std::sync::atomic::Ordering::Release);
            self.handle
                .take()
                .is_none_or(|handle| handle.join().is_ok())
        }
    }
    impl Drop for MapsWorker {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Release);
            if self.handle.is_some() {
                if keep_running() {
                    shutdown::request_stop();
                }
                let _ = self.finish();
            }
        }
    }

    pub fn run(config: DumpConfig) -> Result<RunOutcome> {
        fs::create_dir_all(&config.out)
            .with_context(|| format!("create {}", config.out.display()))?;
        super::open_run_log(&config.out).context("open run log")?;
        super::append_run_log(&format!("probe_mode\t{}", config.probe_mode.label()));
        install_signal_handlers();
        let state = Arc::new(DumpState::new(
            config.out.clone(),
            config.package_name.clone(),
            config.trace,
            config.native_buffer_scan,
            config.native_elf_scan,
        ));
        // The control file is watched off the main loop. Polling it only between
        // loop iterations tied stop latency to one iteration's work, and one
        // iteration drains up to DRAIN_BATCH_LIMIT buffered events, each of which
        // can read a multi-megabyte DEX. A real run ignored the panel's stop for
        // 95 seconds that way, while the eBPF rings kept filling and 6.08 million
        // events were dropped. The watcher turns the file into the same signal a
        // SIGTERM would raise, so every keep_running() check honours it at once.
        if let Some(path) = config.control_file.clone() {
            thread::spawn(move || {
                while keep_running() {
                    let requested = fs::read_to_string(&path)
                        .ok()
                        .is_some_and(|text| matches!(text.trim(), "stop" | "request_stop"));
                    if requested {
                        shutdown::request_stop();
                        return;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            });
        }
        anyhow::ensure!(
            config
                .probe_mode
                .supports_maps_scan_setting(config.maps_scan),
            "maps-only requires maps scanning"
        );
        // Early attach puts probes on the libart inode before the target exists.
        // It covers the target's first second, and it makes hardened targets
        // crash: two real runs with it on died within two seconds of starting,
        // one with the full probe set and one with only the DEX-registration
        // probes, while the same build with it off ran normally. The cost model
        // was never the issue — the shell senses the uprobe itself. Off by
        // default; on only to reproduce that comparison.
        let mut early_capture: Option<BpfCapture> = None;
        // A/B switch, not a default: with these probes on the inode the target
        // crashed in the same 0x79c way the earlier full early-attach did, so
        // the low-frequency set is not exempt. Logged either way so a run
        // states which configuration it was.
        super::append_run_log(&format!("config\tearly_attach={}", config.early_attach));
        if config.probe_mode.uses_bpf() && config.early_attach {
            match BpfCapture::attach_early(&config) {
                Ok(capture) => {
                    super::append_run_log(&format!(
                        "attached\tearly\tprobe_mode={}\tattached_art={}",
                        config.probe_mode.label(),
                        capture.attached_art
                    ));
                    early_capture = Some(capture);
                }
                Err(error) => {
                    eprintln!("[-] early attach failed, falling back to PID-scoped: {error:#}");
                }
            }
        }
        // Everything that does not depend on the target gets done before the
        // target exists: resolving libart's symbol table and layout parses a
        // 100MB library, and the packer's factory and Application are built in
        // the first second of the process. Doing it here moves that work off
        // the critical path instead of racing it.
        let warm_started = std::time::Instant::now();
        match resolved_art(&config) {
            Ok(_) => {
                super::append_run_log(&format!("warm\tart-resolved\t{:?}", warm_started.elapsed()))
            }
            Err(error) => eprintln!("[-] ART resolution before launch failed: {error:#}"),
        }
        super::emit_jsonl_event(
            "progress",
            serde_json::json!({
                "stage":"armed", "launch_ready":true,
                "message":"ready for normal target launch"
            }),
        );
        let mut stop_reason = "requested";
        // The wait for the target to appear is the largest single piece of the
        // window between launch and the first covered instruction: a run measured
        // 363ms from armed to found, of which 300ms was three 100ms sleeps and
        // about 15ms per poll was the process-table scan. The search therefore
        // runs at 20ms while the wait is young and backs off to 100ms once it is
        // a second old. A second at that rate is about 40% of one core's scanning,
        // so the fast phase has to end; it covers the launch that follows the
        // button.
        let mut discovery_polls = 0u32;
        let wait_started = std::time::Instant::now();
        let initial = loop {
            if control_requested(&config) || !keep_running() {
                break Vec::new();
            }
            let poll_started = std::time::Instant::now();
            let targets = target_processes(&config)?;
            discovery_polls += 1;
            if targets.is_empty() {
                super::append_run_log(&format!(
                    "discovery\tpoll={discovery_polls}\tcost={:?}",
                    poll_started.elapsed()
                ));
            } else {
                super::append_run_log(&format!(
                    "discovery\tfound\tpolls={discovery_polls}\tcost={:?}",
                    poll_started.elapsed()
                ));
                break targets;
            }
            if !config.wait_for_target {
                anyhow::bail!("target UID/package/PID identity is not running");
            }
            let interval_ms = if wait_started.elapsed() < std::time::Duration::from_secs(1) {
                20
            } else {
                100
            };
            thread::sleep(Duration::from_millis(interval_ms));
        };
        let mut captures: HashMap<ProcessIdentity, BpfCapture> = HashMap::new();
        let mut attached_art_total = 0u64;
        let mut scanner: Option<MapsWorker> = None;
        let mut identities = Vec::new();
        let mut absent_since = None;
        let mut last_count = 0;
        let mut last_activity = 0;
        let mut last_round = 0;
        let mut last_mapping_version = 0;
        let mut settle = DexSettle::default();
        let mut last_saved = 0u64;
        let mut last_status = None;
        let mut capture_error: Option<anyhow::Error> = None;
        while !initial.is_empty() && keep_running() && !control_requested(&config) {
            let current = match target_processes(&config) {
                Ok(current) => current,
                Err(error) => {
                    capture_error = Some(error);
                    break;
                }
            };
            let mut changed = current != identities;
            if changed {
                // Detach before any PID can be rebound to a different birth identity.
                captures.retain(|identity, capture| {
                    if current.contains(identity) {
                        true
                    } else {
                        state.remove_process_identity(identity.pid);
                        capture.detach(&state);
                        capture.drain(&state, true);
                        false
                    }
                });
                for identity in &current {
                    if identities.contains(identity) {
                        continue;
                    }
                    state.forget_process(identity.pid);
                    state.set_process_identity(identity.clone());
                    if config.probe_mode.uses_bpf() {
                        // Early attach covers the birth window. Once the PID is
                        // verified, the global probes come down and a
                        // PID-scoped set takes over: a PID-scoped uprobe only
                        // fires for that process, so every other app — a game,
                        // anything — pays nothing from here on. The handoff
                        // happens seconds into the target's life, far past the
                        // birth window the early probes exist to cover, so the
                        // millisecond gap between detach and attach costs
                        // nothing that matters.
                        if early_capture.is_some() {
                            if process_identity(identity.pid, config.uid).as_ref() != Some(identity)
                            {
                                continue;
                            }
                            let mut early = early_capture.take().unwrap();
                            early.detach(&state);
                            let attach_started = std::time::Instant::now();
                            match BpfCapture::attach(&config, identity.pid) {
                                Ok(capture) => {
                                    if capture.incomplete {
                                        state
                                            .incomplete
                                            .store(true, std::sync::atomic::Ordering::Release);
                                    }
                                    attached_art_total = attached_art_total
                                        .saturating_add(capture.attached_art as u64);
                                    identities.push(identity.clone());
                                    captures.insert(identity.clone(), capture);
                                    super::append_run_log(&format!(
                                        "attached\tpid-scoped-takeover\tpid={}\ttotal={:?}",
                                        identity.pid,
                                        attach_started.elapsed()
                                    ));
                                }
                                Err(error) => {
                                    // The scoped attach failed; the early probes
                                    // were already down. Re-attach globally so
                                    // the run keeps its coverage, and report.
                                    super::append_run_log(&format!(
                                        "attach-fallback\tpid={}\terror={error:#}",
                                        identity.pid
                                    ));
                                    match BpfCapture::attach(&config, 0) {
                                        Ok(capture) => {
                                            early_capture = Some(capture);
                                        }
                                        Err(retry) => {
                                            capture_error = Some(error.context(retry));
                                            break;
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        let attach_started = std::time::Instant::now();
                        match BpfCapture::attach(&config, identity.pid) {
                            Ok(mut capture) => {
                                if process_identity(identity.pid, config.uid).as_ref()
                                    != Some(identity)
                                {
                                    capture.detach(&state);
                                    state
                                        .incomplete
                                        .store(true, std::sync::atomic::Ordering::Release);
                                    continue;
                                }
                                if capture.incomplete {
                                    state
                                        .incomplete
                                        .store(true, std::sync::atomic::Ordering::Release);
                                }
                                attached_art_total =
                                    attached_art_total.saturating_add(capture.attached_art as u64);
                                super::append_run_log(&format!(
                                    "attached\tpid={}\tprobe_mode={}\tattached_art={}\ttotal={:?}",
                                    identity.pid,
                                    config.probe_mode.label(),
                                    capture.attached_art,
                                    attach_started.elapsed()
                                ));
                                captures.insert(identity.clone(), capture);
                            }
                            Err(error) => {
                                // A child of the target can exit between the
                                // identity poll and the uprobe attach; its
                                // /proc entry is then gone and the attach fails
                                // with ENOENT. That is an ordinary race, not a
                                // capture failure, so the run keeps going for
                                // the processes that still exist. Any other
                                // attach error still stops the run.
                                if !attach_failed_after_process_exit(&error, identity.pid) {
                                    capture_error = Some(error);
                                    break;
                                }
                                if config.trace {
                                    eprintln!(
                                        "[~] target pid {} exited before its probes attached",
                                        identity.pid
                                    );
                                }
                                state.remove_process_identity(identity.pid);
                                continue;
                            }
                        }
                    }
                    super::emit_jsonl_event(
                        "progress",
                        serde_json::json!({
                            "stage": if config.probe_mode.uses_bpf() { "attached" } else { "target_observed" },
                            "pid":identity.pid, "start_time":identity.start_time,
                            "target_elf_class": TARGET_ELF_CLASS,
                            "runner_abi": RUNNER_ABI,
                            "abi_scope": ABI_SCOPE,
                            "strategy":config.probe_mode.label(),
                            "attached_art": captures.get(identity).map_or(0, |capture| capture.attached_art),
                            "message": if config.probe_mode.uses_bpf() { "verified target identity and attached explicit-PID probes" } else { "verified target identity for maps scanning; no probes attached" }
                        }),
                    );
                }
                identities = current;
            }
            if capture_error.is_some() {
                break;
            }
            if scanner.is_none() && config.maps_scan && !identities.is_empty() {
                scanner = Some(MapsWorker::start(&config, Arc::clone(&state)));
            }
            for capture in captures.values_mut() {
                capture.drain(&state, false);
            }
            let count = state.produced_count();
            let activity = state.activity.load(std::sync::atomic::Ordering::Acquire);
            changed |= activity != last_activity;
            last_activity = activity;
            if count != last_count {
                last_count = count;
                super::emit_jsonl_event(
                    "progress",
                    serde_json::json!({"stage":"capturing","files":count}),
                );
            }
            let (finished, scanning, interrupted, round_dexes) = if let Some(worker) = &scanner {
                let mut progress = worker.progress.lock().unwrap();
                changed |= progress.mapping_version != last_mapping_version;
                last_mapping_version = progress.mapping_version;
                let finished = progress.rounds - last_round;
                last_round = progress.rounds;
                (
                    finished,
                    progress.active,
                    std::mem::take(&mut progress.interrupted),
                    progress.round_dexes.clone(),
                )
            } else {
                // Without maps scanning there is no DEX set to settle, so the
                // run can only end on a request or an error.
                (0, false, false, Vec::new())
            };
            let absent_now = identities.is_empty();
            // Losing the target is not completion, but it cannot leave the run
            // waiting forever either. It stops as an unconfirmed run.
            if absent_now {
                let absent = absent_since.get_or_insert_with(std::time::Instant::now);
                if config.auto_stop && absent.elapsed() >= ABSENT_GIVE_UP {
                    state
                        .incomplete
                        .store(true, std::sync::atomic::Ordering::Release);
                    stop_reason = "absent";
                    break;
                }
            } else {
                absent_since = None;
            }
            let pending_count = state.pending_dex.read().unwrap().len();
            // A DEX address counts as unpacked only when its validated file is
            // on disk. Plain file counts are not the finish line, but a file
            // landing after the last round still restarts the streak.
            let saved = state.dex_cache.read().unwrap().len() as u64;
            let grew = saved != last_saved;
            last_saved = saved;
            changed |= grew;
            // The denominator is every DEX address this run has evidence for, not
            // just what one scan pass happened to see. Waiting only for the map
            // scan's own finds kept a real run stuck at 5/84 forever.
            let discovered = state.captured_addresses(&round_dexes).len();
            let rejected = state.rejected_dex.read().unwrap().len();
            let unfinished = if scanning {
                0
            } else {
                state.unsettled_dexes(&round_dexes)
            };
            let owned = discovered.saturating_sub(rejected);
            let snapshot = DexCaptureSnapshot {
                saved,
                registered: state.registered_dex_count(),
                pending: pending_count as u64,
            };
            let settled = !scanning
                && settle.observe(
                    &round_dexes,
                    unfinished,
                    snapshot,
                    finished,
                    interrupted || grew,
                );
            let reason = if settled {
                "dex_settled"
            } else if absent_now {
                "absent"
            } else if interrupted {
                "incomplete"
            } else if pending_count != 0 {
                "pending"
            } else if scanning {
                "checking"
            } else if unfinished != 0 {
                "unfinished"
            } else if saved == 0 {
                "no_output"
            } else if grew || changed {
                "changed"
            } else {
                "waiting"
            };
            // `saved` belongs here: without it a DEX that finished saving did not
            // change the tuple, so the panel kept showing the previous count until
            // some unrelated field moved. A real run showed "写入 11" next to
            // "已完整落盘 10" on the same screen for the rest of the run.
            let status = UnpackStatus {
                reason,
                round: last_round,
                pending: pending_count,
                discovered,
                saved,
            };
            if last_status != Some(status) {
                last_status = Some(status);
                super::emit_jsonl_event(
                    "progress",
                    serde_json::json!({
                        "stage":"unpack", "reason":reason,
                        "discovered":discovered, "saved":saved, "rejected":rejected,
                        "owned":owned, "unfinished":unfinished,
                        "pending":pending_count, "registered":snapshot.registered,
                        "settled_rounds":settle.settled_rounds,
                        "settled_required":REQUIRED_SETTLED_ROUNDS,
                        "rounds":last_round, "files":count
                    }),
                );
            }
            if settled && config.auto_stop {
                stop_reason = "dex_settled";
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        if capture_error.is_some() {
            stop_reason = "error";
        }
        super::emit_jsonl_event(
            "progress",
            serde_json::json!({
                "stage":"draining", "reason":stop_reason,
                "message":"正在停止并处理剩余数据，尚未确认结果"
            }),
        );
        // Both producers stop before any output is sealed or repaired.
        for capture in captures.values_mut() {
            capture.detach(&state);
        }
        if keep_running() {
            shutdown::request_stop();
        }
        if let Some(scanner) = &mut scanner {
            if !scanner.finish() || scanner.progress.lock().unwrap().failed {
                state
                    .incomplete
                    .store(true, std::sync::atomic::Ordering::Release);
            }
        }
        for capture in captures.values_mut() {
            capture.drain(&state, true);
        }
        state.preserve_pending();
        *state.captures_sealed.lock().unwrap() = true;
        super::emit_jsonl_event(
            "progress",
            serde_json::json!({"stage":"flush", "files":state.produced_count()}),
        );
        state.write_jni_symbols();
        // The scan runs before the report is written so its findings land in the
        // same file, and before the code records are flushed so a method record
        // for an Application class is not the only thing that survives.
        state.scan_captured_dexes_for_application(config.package_name.as_deref());
        state.flush_json()?;
        if config.auto_fix {
            let has_output = state.produced_count() > 0;
            let message = if has_output {
                "正在核对修复清单"
            } else {
                "没有原始写入，跳过修复"
            };
            super::emit_jsonl_event(
                "progress",
                serde_json::json!({"stage":"repair", "message":message}),
            );
            if has_output {
                if let Err(error) = fix::repair_directory_with_progress(
                    &config.out,
                    None,
                    fix::FixOptions {
                        force_mismatch: false,
                        dedup: true,
                    },
                    |total, written, failed, skipped| {
                        super::emit_jsonl_event(
                            "progress",
                            serde_json::json!({
                                "stage":"repair_work", "total":total,
                                "written":written,"failed":failed,"skipped":skipped
                            }),
                        );
                    },
                ) {
                    state
                        .incomplete
                        .store(true, std::sync::atomic::Ordering::Release);
                    super::emit_jsonl_event(
                        "warning",
                        serde_json::json!({"kind":"repair-incomplete","message":format!("{error:#}")}),
                    );
                }
            }
        }
        // The observed startup order, written where a run can be read back. This
        // is diagnosis, not verdict: it exists so a missing factory call can be
        // judged against the steps that did happen.
        for (pid, steps) in state.startup_order_snapshot() {
            if steps.is_empty() {
                continue;
            }
            let joined: Vec<String> = steps
                .iter()
                .map(|(ts, label)| format!("{label}@{ts}"))
                .collect();
            super::append_run_log(&format!(
                "startup-order\tpid={pid}\tsteps={}",
                joined.join(",")
            ));
        }
        super::emit_jsonl_event("progress", serde_json::json!({"stage":"report"}));
        // No manifest is read: a declaration is static text the packer wrote,
        // and the user rejected it as evidence. Everything in the report comes
        // from what the process did.
        // The snapshots must outlive the call, so they are built first: passing
        // them inline would borrow temporaries that the struct holds.
        let live_snapshot = state.live_applications_snapshot();
        // Which processes ran an Application at all. A multi-process app runs one
        // per process that opts in, so this count is what decides whether the
        // verdict can be a single class or has to name several.
        {
            let mut seen: Vec<(u32, &str)> = live_snapshot
                .iter()
                .filter(|row| row.pid != 0)
                .map(|row| (row.pid, row.class_name.as_str()))
                .collect();
            seen.sort_unstable();
            seen.dedup();
            if !seen.is_empty() {
                let joined: Vec<String> = seen
                    .iter()
                    .map(|(pid, name)| format!("{pid}:{name}"))
                    .collect();
                super::append_run_log(&format!("applications\t{}", joined.join(",")));
            }
        }
        let factory_snapshot = state.factories_snapshot();
        let framework_factories = state.factory_reads_snapshot();
        let table_factories = state.declared_factories_snapshot();
        let table_applications = state.declared_applications_snapshot();
        if let Err(error) = write_application_report(
            &config.out,
            crate::application::ReportInputs {
                live: &live_snapshot,
                factories: &factory_snapshot,
                framework_factories: &framework_factories,
                package: config.package_name.as_deref().unwrap_or("(unknown)"),
                dexes_seen: state.registered_dex_count(),
                no_custom_application: state.no_custom_application(),
                table_factories: &table_factories,
                table_applications: &table_applications,
            },
        ) {
            state
                .incomplete
                .store(true, std::sync::atomic::Ordering::Release);
            super::emit_jsonl_event(
                "warning",
                serde_json::json!({"kind":"application-report-failed","message":format!("{error:#}")}),
            );
        }
        if let Some(error) = capture_error {
            return Err(error.context("capture stopped after preserving collected data"));
        }
        let files = state.produced_count();
        let incomplete = state.incomplete.load(std::sync::atomic::Ordering::Acquire);
        let status = result_status(files, incomplete);
        let outcome = RunOutcome {
            status,
            stop_reason,
            files,
            incomplete,
            probe_mode: config.probe_mode.label(),
            attached_art: attached_art_total,
            target_elf_class: TARGET_ELF_CLASS,
            runner_abi: RUNNER_ABI,
            abi_scope: ABI_SCOPE,
        };
        super::emit_jsonl_event(
            "progress",
            serde_json::json!({
                "stage":"done","status":status,"files":files,"incomplete":incomplete,
                "probe_mode": outcome.probe_mode,
                "attached_art": outcome.attached_art,
                "target_elf_class": TARGET_ELF_CLASS, "runner_abi": RUNNER_ABI,
                "abi_scope": ABI_SCOPE,
                "success":status == "completed", "reason":stop_reason,
                "coverage":"仅反映本次已观察到的数据，不代表完整覆盖"
            }),
        );
        Ok(outcome)
    }

    fn attach_probe(
        ebpf: &mut aya::Ebpf,
        pid: u32,
        program_name: &str,
        target: &std::path::Path,
        offset: u64,
        links: &mut Vec<UProbeLink>,
    ) -> Result<()> {
        let program: &mut UProbe = ebpf
            .program_mut(program_name)
            .with_context(|| format!("{program_name} not found"))?
            .try_into()?;
        // Loading a program runs the verifier, and it happens per program, so
        // seven of these sit inside the attach but outside the `cost` measured
        // below. A run with load=34ms, probes summing to 53ms and art_done at
        // 266ms left about 180ms unexplained; this is where it has to be.
        let load_started = std::time::Instant::now();
        match program.load() {
            Ok(()) | Err(ProgramError::AlreadyLoaded) => {}
            Err(err) => return Err(err.into()),
        }
        let load_cost = load_started.elapsed();
        // pid == 0 means "attach to the inode, every process". The kernel-side
        // UID filter keeps the run correct, and events start from the first
        // instruction of any process that maps this library — including the
        // target's earliest shell setup, which the PID-scoped mode missed
        // because user space needed about a second to notice the new PID.
        let pid_scoped = pid > 0;
        anyhow::ensure!(pid <= i32::MAX as u32, "invalid target PID");
        let bytes = probe_image(target)?;
        let offset_started = std::time::Instant::now();
        let file_offset = executable_file_offset(&bytes, offset)?;
        let offset_cost = offset_started.elapsed();
        let started = std::time::Instant::now();
        let link_id = if pid_scoped {
            program.attach(None, file_offset, target, Some(pid as i32))?
        } else {
            program.attach(None, file_offset, target, None)?
        };
        links.push(program.take_link(link_id)?);
        super::append_run_log(&format!(
            "probe\tattached\tpid={pid}\tprogram={program_name}\tload={load_cost:?}\toffset={offset_cost:?}\tcost={:?}",
            started.elapsed()
        ));
        Ok(())
    }

    /// The probe target's bytes, read once per file and shared.
    ///
    /// Every probe attachment used to read the whole library again — seven times
    /// for one attach, and libart is over a hundred megabytes. Cached by path
    /// and modification time behind an `Arc`, so seven probes cost one read.
    fn probe_image(target: &std::path::Path) -> Result<std::sync::Arc<Vec<u8>>> {
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex, OnceLock};
        use std::time::SystemTime;

        type Key = (std::path::PathBuf, Option<SystemTime>);
        static CACHE: OnceLock<Mutex<HashMap<Key, Arc<Vec<u8>>>>> = OnceLock::new();
        let stamp = std::fs::metadata(target).and_then(|m| m.modified()).ok();
        let key = (target.to_path_buf(), stamp);
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Some(hit) = cache.lock().unwrap().get(&key) {
            return Ok(Arc::clone(hit));
        }
        let bytes = std::sync::Arc::new(
            fs::read(target).with_context(|| format!("read {}", target.display()))?,
        );
        cache.lock().unwrap().insert(key, Arc::clone(&bytes));
        Ok(bytes)
    }

    fn executable_file_offset(bytes: &[u8], address: u64) -> Result<u64> {
        use object::{Object, ObjectSegment};
        anyhow::ensure!(
            address.is_multiple_of(4),
            "unaligned AArch64 probe address 0x{address:x}"
        );
        let elf = object::File::parse(bytes).context("parse probe ELF")?;
        for segment in elf.segments() {
            let executable = matches!(segment.flags(), object::SegmentFlags::Elf { p_flags } if p_flags & 1 != 0);
            let (file_start, file_size) = segment.file_range();
            if executable && address >= segment.address() && address - segment.address() < file_size
            {
                return file_start
                    .checked_add(address - segment.address())
                    .context("ELF probe offset overflow");
            }
        }
        anyhow::bail!("probe address 0x{address:x} is not in a file-backed executable LOAD segment")
    }

    fn attach_native_buffer_probes(
        ebpf: &mut aya::Ebpf,
        pid: u32,
        libc_path: &std::path::Path,
        links: &mut Vec<UProbeLink>,
    ) -> usize {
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
            let entry_result = attach_probe(ebpf, pid, entry_program, libc_path, offset, links);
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
                if let Err(err) = attach_probe(ebpf, pid, ret_program, libc_path, offset, links) {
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
        attached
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
        let mut result = MemoryRead::zeroed(len as usize);
        let page_size = remote_page_size();
        let mut off = 0usize;
        while off < result.bytes.len() {
            if !keep_running() {
                break;
            }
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

    /// Whether the libc probe producer has any consumer this run.
    ///
    /// Both native features read the same events, so the producer is on when
    /// either asked for it. What must not happen is one feature turning the
    /// other's consumer on: buffer scanning is speculative and most candidates
    /// are rejected, so it stays bound to its own flag.
    fn native_events_needed(native_buffer_scan: bool, native_elf_scan: bool) -> bool {
        native_buffer_scan || native_elf_scan
    }
    /// How long a parsed `/proc/{pid}/maps` stays usable for path and platform
    /// lookups. Long enough to cover one scan round's candidates, short enough
    /// that a process which remaps is not classified from a stale table.
    const MAPS_CACHE_WINDOW: Duration = Duration::from_millis(500);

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

    /// One ART resolution per libart image, shared by every attach.
    ///
    /// Both lookups parse the library file; repeating them for each process (or
    /// each retry) put the target's first second — where a packer's factory and
    /// Application are constructed — ahead of the probes. Cached by path and
    /// modification time, so a replaced library resolves again.
    fn resolved_art(config: &DumpConfig) -> Result<ResolvedArt> {
        use std::collections::HashMap;
        use std::sync::{Mutex, OnceLock};
        use std::time::SystemTime;

        // Keyed by library path and modification time; a replaced library
        // resolves again.
        type Key = (std::path::PathBuf, Option<SystemTime>);
        type Cache = Mutex<HashMap<Key, ResolvedArt>>;
        static CACHE: OnceLock<Cache> = OnceLock::new();
        let stamp = std::fs::metadata(&config.libart)
            .and_then(|meta| meta.modified())
            .ok();
        let key = (config.libart.clone(), stamp);
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Some(hit) = cache.lock().unwrap().get(&key) {
            return Ok(hit.clone());
        }
        let targets =
            art::find_art_offsets(&config.libart, config.execute_offset, config.nterp_offset)
                .with_context(|| {
                    format!(
                        "failed to locate ART hook targets in {}",
                        config.libart.display()
                    )
                })?;
        let layout = match config.runtime_layout {
            Some(layout) => layout,
            None => art::resolve_runtime_layout(&config.libart).with_context(|| {
                format!(
                    "failed to resolve ART layout for {}",
                    config.libart.display()
                )
            })?,
        };
        let resolved = ResolvedArt { targets, layout };
        cache.lock().unwrap().insert(key, resolved.clone());
        Ok(resolved)
    }

    #[derive(Clone)]
    struct ResolvedArt {
        targets: art::ArtHookTargets,
        layout: art::ArtRuntimeLayout,
    }

    /// Candidate offsets for `LoadedApk`'s held instances.
    ///
    /// Both fields are object references; on 64-bit ART the object header is two
    /// words, and the reference fields follow within the first stretch of the
    /// instance. Every candidate is validated against the class it points at, so
    /// a wrong slot yields nothing rather than a wrong name. Both fields are
    /// probed for both roles because a release could swap which reference holds
    /// which.
    const LOADED_APK_FIELD_WINDOW: [(u64, HolderField); 24] = [
        (0x10, HolderField::Application),
        (0x18, HolderField::Application),
        (0x20, HolderField::Application),
        (0x28, HolderField::Application),
        (0x30, HolderField::Application),
        (0x38, HolderField::Application),
        (0x40, HolderField::Application),
        (0x48, HolderField::Application),
        (0x50, HolderField::Application),
        (0x58, HolderField::Application),
        (0x60, HolderField::Application),
        (0x68, HolderField::Application),
        (0x10, HolderField::ComponentFactory),
        (0x18, HolderField::ComponentFactory),
        (0x20, HolderField::ComponentFactory),
        (0x28, HolderField::ComponentFactory),
        (0x30, HolderField::ComponentFactory),
        (0x38, HolderField::ComponentFactory),
        (0x40, HolderField::ComponentFactory),
        (0x48, HolderField::ComponentFactory),
        (0x50, HolderField::ComponentFactory),
        (0x58, HolderField::ComponentFactory),
        (0x60, HolderField::ComponentFactory),
        (0x68, HolderField::ComponentFactory),
    ];

    #[derive(Clone, Copy)]
    enum HolderField {
        Application,
        ComponentFactory,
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
        identity: u64,
    }

    impl DexEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            Some(Self {
                begin: le64(data, 0)?,
                pid: le32(data, 8)?,
                size: le32(data, 12)?,
                identity: le64(data, 16)?,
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
        identity: u64,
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
                identity: le64(data, 24)?,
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
        expected_code_bytes: u32,
        code_begin: u64,
        dex_identity: u64,
        /// Monotonic nanoseconds taken at the probe. Unlike arrival order, this
        /// orders two events by when they actually executed.
        timestamp_ns: u64,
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
                expected_code_bytes: le32(data, 40)?,
                code_begin: le64(data, 48)?,
                dex_identity: le64(data, 56)?,
                timestamp_ns: le64(data, 64)?,
            })
        }
    }

    #[derive(Clone, Copy, Debug)]
    struct ReadFailureEvent {
        begin: u64,
        pid: u32,
        size: u32,
        failed_offset: u32,
        identity: u64,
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
                identity: le64(data, 24)?,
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

    // Framework-holder event: matches `struct framework_holder_event_data_t`.
    // Layout: loaded_apk@0, dex_begin@8, method_index@16, pid@20.
    const FRAMEWORK_HOLDER_EVENT_SIZE: usize = 24;

    struct FrameworkHolderEvent {
        loaded_apk: u64,
        // Protocol fields kept for parity with the kernel event; the pairing
        // path keys on the object pointer alone.
        #[allow(dead_code)]
        dex_begin: u64,
        #[allow(dead_code)]
        method_index: u32,
        pid: u32,
    }

    impl FrameworkHolderEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            if data.len() < FRAMEWORK_HOLDER_EVENT_SIZE {
                return None;
            }
            let read_u64 = |off: usize| -> Option<u64> {
                u64::from_le_bytes(data.get(off..off + 8)?.try_into().ok()?).into()
            };
            let read_u32 = |off: usize| -> Option<u32> {
                u32::from_le_bytes(data.get(off..off + 4)?.try_into().ok()?).into()
            };
            Some(Self {
                loaded_apk: read_u64(0)?,
                dex_begin: read_u64(8)?,
                method_index: read_u32(16)?,
                pid: read_u32(20)?,
            })
        }
    }

    // JIT entry event: matches `struct jit_method_event_data_t` in bpf.
    // Layout: art_method_ptr@0, dex_begin@8, method_index@16, pid@20.
    const JIT_EVENT_SIZE: usize = 24;

    struct JitEvent {
        dex_begin: u64,
        method_index: u32,
        pid: u32,
    }

    impl JitEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            if data.len() < JIT_EVENT_SIZE {
                return None;
            }
            let read_u64 = |off: usize| -> Option<u64> {
                u64::from_le_bytes(data.get(off..off + 8)?.try_into().ok()?).into()
            };
            let read_u32 = |off: usize| -> Option<u32> {
                u32::from_le_bytes(data.get(off..off + 4)?.try_into().ok()?).into()
            };
            Some(Self {
                dex_begin: read_u64(8)?,
                method_index: read_u32(16)?,
                pid: read_u32(20)?,
            })
        }
    }

    // Live receiver event: matches `struct receiver_event_data_t` in bpf.
    // Layout: art_method_ptr@0, receiver@8, object_class@16, dex_begin@24,
    // method_index@32, pid@36.
    const RECEIVER_EVENT_SIZE: usize = 40;

    struct ReceiverEvent {
        receiver: u64,
        /// The object's runtime class pointer, as the kernel read it from the
        /// object header. Paired with the name resolved below, it becomes the
        /// lookup that identifies any field value pointing at that class.
        object_class: u64,
        dex_begin: u64,
        method_index: u32,
        pid: u32,
    }

    impl ReceiverEvent {
        fn parse(data: &[u8]) -> Option<Self> {
            if data.len() < RECEIVER_EVENT_SIZE {
                return None;
            }
            let read_u64 = |off: usize| -> Option<u64> {
                u64::from_le_bytes(data.get(off..off + 8)?.try_into().ok()?).into()
            };
            let read_u32 = |off: usize| -> Option<u32> {
                u32::from_le_bytes(data.get(off..off + 4)?.try_into().ok()?).into()
            };
            Some(Self {
                receiver: read_u64(8)?,
                object_class: read_u64(16)?,
                dex_begin: read_u64(24)?,
                method_index: read_u32(32)?,
                pid: read_u32(36)?,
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
            .checked_add(size)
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
                if offset >= read_len as usize {
                    continue;
                }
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
            .checked_add(size)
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
        let read = read_remote_range(pid, base, elf_size as u32);
        anyhow::ensure!(read.is_complete(), "incomplete native ELF at 0x{base:x}");
        Ok(Some((base, elf_size, read.bytes)))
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
            pos = pos.saturating_add((read_len as u64).saturating_sub(3).max(1));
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

    /// Whether a DEX string item under `prefix`, as serialised at `data`, names a
    /// class in the target package.
    ///
    /// The string item is a ULEB128 length followed by modified UTF-8, and a class
    /// descriptor starts with `L` followed by the slash-separated package name. A
    /// partial read that stops mid-descriptor is still enough to answer the
    /// question: the prefix either fits in what was read or it cannot match.
    fn descriptor_matches(prefix: &str, data: &[u8]) -> Option<bool> {
        let (length, start) = crate::dex::read_uleb128(data, 0).ok()?;
        let text = data.get(start..)?;
        let length = (length as usize).min(text.len());
        Some(text[..length].starts_with(prefix.as_bytes()))
    }

    /// Whether a header read from the target carries the signature of what was
    /// already written for that address.
    ///
    /// Split out so the comparison has one definition: the writer records the
    /// signature of the bytes it actually stored, and this is the only reader of
    /// the live header, so a mismatch here always means the mapping changed.
    fn header_matches_saved_signature(header: &[u8], saved: &[u8; 20]) -> bool {
        header
            .get(DEX_SIGNATURE_RANGE)
            .is_some_and(|signature| signature == saved)
    }

    /// Fetches string items from one mapped DEX, one page at a time.
    ///
    /// A class table can name thousands of descriptors, and each is a separate
    /// address inside the same file. Reading every one on its own would make the
    /// page cache useless and turn a cheap pre-check into a slow one, so strings
    /// are pulled a page at a time and reused while the walk stays in that page.
    struct DescriptorReader {
        pid: u32,
        begin: u64,
        file_size: u32,
        wanted: u32,
        page: Vec<u8>,
        page_start: u32,
        prefix: String,
    }

    impl DescriptorReader {
        /// One page covers the descriptors of a dense class table; a longer
        /// descriptor that runs past it is simply read again from its own offset.
        const PAGE: u32 = 64 * 1024;

        fn new(pid: u32, begin: u64, file_size: u32, prefix: &str) -> Self {
            Self {
                pid,
                begin,
                file_size,
                // The descriptor's head is all the prefix test needs, plus the
                // ULEB128 length that precedes it.
                wanted: (prefix.len() + 8).min(u32::MAX as usize) as u32,
                page: Vec::new(),
                page_start: 0,
                prefix: prefix.to_owned(),
            }
        }

        fn matches(&mut self, offset: u32) -> Option<bool> {
            if !self.page_covers(offset) {
                // Stay inside the file. A descriptor near its end would otherwise
                // ask for a page that runs past the mapping, fail the read, and
                // send every such DEX down the slow path for no reason.
                let available = self.file_size.checked_sub(offset)?;
                let want = Self::PAGE.min(available);
                let read = read_remote_range(self.pid, self.begin + u64::from(offset), want);
                if !read.is_complete() {
                    return None;
                }
                self.page = read.bytes;
                self.page_start = offset;
            }
            let relative = (offset - self.page_start) as usize;
            descriptor_matches(&self.prefix, self.page.get(relative..)?)
        }

        fn page_covers(&self, offset: u32) -> bool {
            offset >= self.page_start
                && (offset - self.page_start) as u64 + u64::from(self.wanted)
                    <= self.page.len() as u64
        }
    }

    fn validate_dex_header_contains(header: &[u8], begin: u64, addr: u64) -> Option<u32> {
        let file_size = validate_dex_header(header)?;
        let dex_end = begin.checked_add(file_size as u64)?;
        if addr < begin || addr >= dex_end {
            return None;
        }
        Some(file_size)
    }

    /// The three tables a DEX needs to answer "which classes do I declare".
    ///
    /// Read from the header alone, so ownership can be decided from a few hundred
    /// bytes per class instead of the whole file. Every field is bounds-checked
    /// against `file_size` before use: a DEX being rewritten while it is scanned
    /// can carry offsets that describe a larger file, and following those would
    /// read past the mapping.
    #[derive(Clone, Copy, Debug)]
    struct DexLayout {
        file_size: u32,
        string_ids_size: u32,
        string_ids_off: u32,
        type_ids_size: u32,
        type_ids_off: u32,
        class_defs_size: u32,
        class_defs_off: u32,
    }

    impl DexLayout {
        /// Reads the tables from a header read out of a live mapping.
        ///
        /// Rejects a header whose stated size disagrees with the region the map
        /// scan handed over: a truncated or half-rewritten DEX must take the full
        /// capture path, so it is preserved as a partial file rather than dropped.
        fn from_mapping(header: &[u8], mapped_size: u32) -> Option<Self> {
            let file_size = validate_dex_header(header)?;
            if file_size != mapped_size {
                return None;
            }
            let layout = Self::parse(header, file_size)?;
            layout.is_sane().then_some(layout)
        }

        /// Reads the tables from a header that `validate_dex_header` accepted.
        fn parse(header: &[u8], file_size: u32) -> Option<Self> {
            Some(Self {
                file_size,
                string_ids_size: le32(header, 56)?,
                string_ids_off: le32(header, 60)?,
                type_ids_size: le32(header, 64)?,
                type_ids_off: le32(header, 68)?,
                class_defs_size: le32(header, 96)?,
                class_defs_off: le32(header, 100)?,
            })
        }

        fn contains(&self, offset: u32, length: u64) -> bool {
            u64::from(offset)
                .checked_add(length)
                .is_some_and(|end| end <= u64::from(self.file_size))
        }

        fn is_sane(&self) -> bool {
            self.contains(
                self.type_ids_off,
                u64::from(self.type_ids_size).saturating_mul(4),
            ) && self.contains(
                self.string_ids_off,
                u64::from(self.string_ids_size).saturating_mul(4),
            ) && self.contains(
                self.class_defs_off,
                u64::from(self.class_defs_size).saturating_mul(32),
            )
        }

        /// Whether any class definition names a descriptor under `prefix`.
        ///
        /// The three tables are fetched once as byte ranges instead of field by
        /// field: a large jar declares six thousand classes, and reading four
        /// words per class over `process_vm_readv` would cost twenty-five thousand
        /// syscalls for an answer that three bulk reads already contain.
        ///
        /// `None` means the question could not be settled — a short read, an index
        /// outside its table, or a stop request. Callers must treat that as "keep
        /// going the slow way", never as a verdict.
        fn declares_any(&self, pid: u32, begin: u64, prefix: &str) -> Option<bool> {
            let string_ids = self.fetch(
                pid,
                begin,
                self.string_ids_off,
                self.string_ids_size.saturating_mul(4),
            )?;
            let type_ids = self.fetch(
                pid,
                begin,
                self.type_ids_off,
                self.type_ids_size.saturating_mul(4),
            )?;
            let class_defs = self.fetch(
                pid,
                begin,
                self.class_defs_off,
                self.class_defs_size.saturating_mul(32),
            )?;
            let mut descriptors = DescriptorReader::new(pid, begin, self.file_size, prefix);
            for index in 0..self.class_defs_size {
                if !keep_running() {
                    return None;
                }
                let def_off = index as usize * 32;
                let class_idx = le32(&class_defs, def_off)?;
                if class_idx >= self.type_ids_size {
                    return None;
                }
                let descriptor_idx = le32(&type_ids, class_idx as usize * 4)?;
                if descriptor_idx >= self.string_ids_size {
                    return None;
                }
                let data_off = le32(&string_ids, descriptor_idx as usize * 4)?;
                if !self.contains(data_off, 1) {
                    return None;
                }
                if descriptors.matches(data_off)? {
                    return Some(true);
                }
            }
            Some(false)
        }

        fn fetch(&self, pid: u32, begin: u64, offset: u32, length: u32) -> Option<Vec<u8>> {
            if length == 0 {
                return Some(Vec::new());
            }
            if !self.contains(offset, u64::from(length)) {
                return None;
            }
            let read = read_remote_range(pid, begin + u64::from(offset), length);
            read.is_complete().then_some(read.bytes)
        }
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct MapRegion {
        start: u64,
        end: u64,
    }

    fn parse_readable_map_region(line: &str) -> Option<MapRegion> {
        let mut parts = line.split_whitespace();
        let range = parts.next()?;
        let perms = parts.next()?;
        if !perms.starts_with('r') {
            return None;
        }
        let _offset = parts.next()?;
        let _device = parts.next()?;
        let _inode = parts.next()?;
        let (start, end) = range.split_once('-')?;
        Some(MapRegion {
            start: u64::from_str_radix(start, 16).ok()?,
            end: u64::from_str_radix(end, 16).ok()?,
        })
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

    fn parse_maps_entry(line: &str) -> Option<MapsEntry> {
        let mut parts = line.split_whitespace();
        let range = parts.next()?;
        let _perms = parts.next()?;
        let _offset = parts.next()?;
        let _device = parts.next()?;
        let _inode = parts.next()?;
        let path = parts.collect::<Vec<_>>().join(" ");
        let (start, end) = range.split_once('-')?;
        Some(MapsEntry {
            start: u64::from_str_radix(start, 16).ok()?,
            end: u64::from_str_radix(end, 16).ok()?,
            path,
        })
    }

    fn anonymous_exec_regions(pid: u32) -> Vec<MapRegion> {
        let Ok(maps) = fs::read_to_string(format!("/proc/{pid}/maps")) else {
            return Vec::new();
        };
        maps.lines()
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                let range = parts.next()?;
                let perms = parts.next()?;
                if !perms.starts_with('r') || !perms.contains('x') {
                    return None;
                }
                let _offset = parts.next()?;
                let _device = parts.next()?;
                let inode = parts.next()?;
                if inode != "0" {
                    return None;
                }
                let (start, end) = range.split_once('-')?;
                Some(MapRegion {
                    start: u64::from_str_radix(start, 16).ok()?,
                    end: u64::from_str_radix(end, 16).ok()?,
                })
            })
            .collect()
    }

    fn uid_line_matches(line: &str, uid: u32) -> bool {
        line.strip_prefix("Uid:")
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|value| value.parse::<u32>().ok())
            == Some(uid)
    }

    /// Every process of `uid`, with the status text already read.
    ///
    /// The text is returned rather than the PID alone because the caller used to
    /// read the same file a second time to re-check the same UID. This runs on
    /// each discovery poll, so that was two passes over the process table per
    /// poll — the scan that makes the wait for a target measurable.
    fn processes_for_uid(uid: u32) -> Result<Vec<(u32, String)>> {
        let mut found = Vec::new();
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
                found.push((pid, status));
            }
        }
        Ok(found)
    }

    fn write_application_report(
        dir: &std::path::Path,
        inputs: crate::application::ReportInputs<'_>,
    ) -> Result<()> {
        let live_count = inputs.live.len();
        let report = crate::application::render_report(inputs);
        let path = dir.join("real_application.txt");
        std::fs::write(&path, report).with_context(|| format!("write {}", path.display()))?;
        super::emit_jsonl_event(
            "artifact",
            serde_json::json!({
                "path":path.display().to_string(), "kind":"application-report",
                "validation":"observed executions only; no manifest is read and DEX tables are a cross-check"
            }),
        );
        println!("[+] real_application.txt: 运行期观测到 {live_count} 个类");
        Ok(())
    }

    /// Walks the readable maps of one process looking for DEX headers.
    ///
    /// `abandon` is the scanner's own stop flag, separate from the global one.
    /// Only the global flag was honoured here, so a stop request made while a
    /// round was in progress could not interrupt that round: the main loop broke
    /// out at the next control-file poll, then blocked in `finish()` joining a
    /// worker that kept reading every remaining candidate. On a real run that gap
    /// was 95 seconds, and because the eBPF rings kept filling meanwhile, 6.08
    /// million events were lost.
    fn scan_process_map_candidates(
        pid: u32,
        abandon: &std::sync::atomic::AtomicBool,
        mut consume: impl FnMut(u64, u32) -> Result<()>,
    ) -> Result<()> {
        let maps = fs::read_to_string(format!("/proc/{pid}/maps"))?;
        let regions: Vec<_> = maps.lines().filter_map(parse_readable_map_region).collect();
        for (index, region) in regions.iter().enumerate() {
            let readable_end = contiguous_readable_end(&regions, index);
            let mut position = region.start;
            while position < region.end {
                if !keep_running() || abandon.load(std::sync::atomic::Ordering::Acquire) {
                    return Ok(());
                }
                let length = (region.end - position).min(64 * 1024);
                let page = read_remote_range(
                    pid,
                    position,
                    (length + 3).min(readable_end - position) as u32,
                );
                for offset in find_matches_in_covered_ranges(&page, b"dex\n") {
                    if offset >= length as usize {
                        continue;
                    }
                    let begin = position + offset as u64;
                    if begin.saturating_add(DEX_HEADER_SIZE as u64) > readable_end {
                        continue;
                    }
                    let header = read_remote_range(pid, begin, DEX_HEADER_SIZE);
                    if !header.is_complete() {
                        continue;
                    }
                    if let Some(size) = validate_dex_header(&header.bytes) {
                        if begin.saturating_add(size as u64) <= readable_end {
                            consume(begin, size)?;
                        }
                    }
                }
                position += length;
                // Yield between transfer windows; no region or candidate is dropped.
                thread::sleep(Duration::from_millis(1));
            }
        }
        Ok(())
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

        #[test]
        fn unpacking_is_finished_only_when_the_dex_set_goes_still() {
            let snapshot = |saved: u64, pending: u64| DexCaptureSnapshot {
                saved,
                registered: saved,
                pending,
            };
            let round = |end: u64| vec![(12, 0x1000, 100), (12, end, 200)];
            let mut settle = DexSettle::default();
            // One round alone is never enough.
            assert!(!settle.observe(&round(0x2000), 0, snapshot(2, 0), 1, false));
            // Neither are polls between rounds.
            for _ in 0..50 {
                assert!(!settle.observe(&round(0x2000), 0, snapshot(2, 0), 0, false));
            }
            // Two further complete rounds on the same saved set finish it.
            assert!(!settle.observe(&round(0x2000), 0, snapshot(2, 0), 1, false));
            assert!(settle.observe(&round(0x2000), 0, snapshot(2, 0), 1, false));
        }

        #[test]
        fn a_copy_that_is_still_growing_never_looks_finished() {
            let snapshot = |saved: u64| DexCaptureSnapshot {
                saved,
                registered: saved,
                pending: 0,
            };
            let mut settle = DexSettle::default();
            // Each round discovers one more DEX, so nothing settles however
            // many rounds pass and however quiet the output looks.
            for extra in 0..50u64 {
                let dexes = vec![(12, 0x1000, 100), (12, 0x2000 + extra, 200)];
                assert!(!settle.observe(&dexes, 0, snapshot(2 + extra), 1, false));
            }
            // A file landing between rounds restarts the streak too.
            let stable = vec![(12, 0x1000, 100)];
            assert!(!settle.observe(&stable, 0, snapshot(3), 1, false));
            assert!(!settle.observe(&stable, 0, snapshot(3), 1, true));
            assert!(!settle.observe(&stable, 0, snapshot(3), 1, false));
            assert!(settle.observe(&stable, 0, snapshot(3), 1, false));
        }

        #[test]
        fn an_unsaved_or_pending_dex_keeps_the_run_open() {
            let dexes = vec![(12, 0x1000, 100)];
            let snapshot = |pending: u64| DexCaptureSnapshot {
                saved: 1,
                registered: 1,
                pending,
            };
            // A DEX the round saw but never saved is still unpacking.
            let mut settle = DexSettle::default();
            for _ in 0..10 {
                assert!(!settle.observe(&dexes, 1, snapshot(0), 1, false));
            }
            // Chunks still being reassembled block it the same way.
            assert!(!settle.observe(&dexes, 0, snapshot(1), 1, false));
            // Nothing saved at all is not completion either.
            let mut empty = DexSettle::default();
            let none = DexCaptureSnapshot {
                saved: 0,
                registered: 0,
                pending: 0,
            };
            assert!(!empty.observe(&[], 0, none, 1, false));
            assert!(!empty.observe(&[], 0, none, 1, false));
        }

        #[test]
        fn output_result_does_not_depend_on_how_the_session_stopped() {
            assert_eq!(result_status(0, false), "no_data");
            assert_eq!(result_status(0, true), "partial");
            assert_eq!(result_status(3, true), "partial");
            assert_eq!(result_status(3, false), "completed");
        }

        #[test]
        fn a_finished_dex_alone_invalidates_the_last_unpack_status() {
            let before = UnpackStatus {
                reason: "pending",
                round: 12,
                pending: 2,
                discovered: 125,
                saved: 10,
            };
            // One more DEX landed. Nothing else about the run moved: same reason,
            // same round, same pending items, same discovered set. The old tuple
            // compared equal here and the panel stayed at 10 for good.
            let after = UnpackStatus {
                saved: 11,
                ..before
            };
            assert_ne!(before, after);
        }

        #[test]
        fn unpack_status_still_ignores_a_repeat_of_the_same_counters() {
            let first = UnpackStatus {
                reason: "waiting",
                round: 6,
                pending: 0,
                discovered: 84,
                saved: 5,
            };
            // The scan polls far faster than anything changes; repeating the same
            // snapshot must not emit an event every poll.
            assert_eq!(first, UnpackStatus { ..first });
        }

        #[test]
        fn archived_events_keep_numbers_reasons_and_outcomes_on_one_line() {
            let fields = serde_json::json!({"stage":"unpack", "reason":"unfinished",
                "pending":0, "rounds":6, "discovered":84, "saved":5, "rejected":79,
                "owned":5, "unfinished":0, "files":95,
                "message":"one\ntwo", "private":true});
            let text = super::super::log_summary(&fields);
            assert_eq!(text.lines().count(), 1);
            let summary: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(summary["reason"], "unfinished");
            assert_eq!(summary["rounds"], 6);
            assert_eq!(summary["discovered"], 84);
            assert_eq!(summary["saved"], 5);
            // The counts that explain why saved is below discovered must survive
            // the archive, or run.log cannot answer the question it exists for.
            assert_eq!(summary["rejected"], 79);
            assert_eq!(summary["owned"], 5);
            assert_eq!(summary["unfinished"], 0);
            assert!(summary.get("private").is_none());
            let terminal = serde_json::json!({"status":"partial", "success":false});
            assert_eq!(super::super::log_summary(&terminal), terminal.to_string());
        }

        #[test]
        fn settled_progress_never_counts_a_partial_round() {
            let mut settle = DexSettle::default();
            let dexes = vec![(12, 0x1000, 100)];
            let ok = DexCaptureSnapshot {
                saved: 1,
                registered: 1,
                pending: 0,
            };
            // Countless polls without a finished scan round change nothing.
            for _ in 0..200 {
                assert!(!settle.observe(&dexes, 0, ok, 0, false));
            }
            assert_eq!(settle.settled_rounds, 0);
            // One interrupted round wipes the streak even if output was calm.
            assert!(!settle.observe(&dexes, 0, ok, 1, false));
            assert!(!settle.observe(&dexes, 0, ok, 1, true));
            assert_eq!(settle.settled_rounds, 0);
            // Two clean rounds on the same set finish it.
            assert!(!settle.observe(&dexes, 0, ok, 1, false));
            assert!(settle.observe(&dexes, 0, ok, 1, false));
            assert_eq!(settle.settled_rounds, REQUIRED_SETTLED_ROUNDS);
            // Further rounds cannot inflate the count past the requirement.
            assert!(settle.observe(&dexes, 0, ok, 1, false));
            assert_eq!(settle.settled_rounds, REQUIRED_SETTLED_ROUNDS);
        }

        #[test]
        fn only_enoent_with_missing_process_is_a_benign_attach_race() {
            let proc_root = tempfile::tempdir().unwrap();
            let pid = 24634;
            let maps_path = proc_root.path().join(pid.to_string()).join("maps");
            let vanished = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::NotFound))
                .context(maps_path.display().to_string());
            assert!(attach_failure_is_process_exit(
                &vanished,
                proc_root.path(),
                pid
            ));
            let unrelated_missing =
                anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::NotFound))
                    .context("/tmp/unrelated-file");
            assert!(!attach_failure_is_process_exit(
                &unrelated_missing,
                proc_root.path(),
                pid
            ));

            std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
            assert!(!attach_failure_is_process_exit(
                &vanished,
                proc_root.path(),
                pid
            ));

            let other_error =
                anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            std::fs::remove_dir(proc_root.path().join(pid.to_string())).unwrap();
            assert!(!attach_failure_is_process_exit(
                &other_error,
                proc_root.path(),
                pid
            ));
        }
        #[test]
        fn target_process_name_requires_exact_package_or_android_suffix() {
            assert!(package_process("com.example.app", "com.example.app"));
            assert!(package_process("com.example.app:remote", "com.example.app"));
            assert!(!package_process(
                "com.example.application",
                "com.example.app"
            ));
            assert!(!package_process("unrelated", "com.example.app"));
        }

        #[test]
        fn proc_uid_parser_uses_real_uid_field() {
            assert!(uid_line_matches("Uid:\t10234\t10234\t10234\t10234", 10234));
            assert!(!uid_line_matches("Uid:\t10234\t10234\t10234\t10234", 1023));
            assert!(!uid_line_matches("Gid:\t10234\t10234", 10234));
        }

        #[test]
        fn maps_ranges_preserve_readability_and_contiguous_boundaries() {
            let first = parse_readable_map_region("1000-2000 r--p 00000000 00:00 0").unwrap();
            let second = parse_readable_map_region("2000-2800 rw-p 00000000 00:00 0").unwrap();
            let third = parse_readable_map_region("3000-4000 r-xp 00000000 00:00 0").unwrap();
            assert!(parse_readable_map_region("4000-5000 ---p 00000000 00:00 0").is_none());
            assert_eq!(contiguous_readable_end(&[first, second, third], 0), 0x2800);
            assert_eq!(
                contiguous_readable_end(
                    &[
                        MapRegion {
                            start: 0x1000,
                            end: 0x2000
                        },
                        MapRegion {
                            start: 0x3000,
                            end: 0x4000
                        }
                    ],
                    0
                ),
                0x2000
            );
        }

        #[test]
        fn maps_parser_preserves_paths_with_spaces() {
            let entry =
                parse_maps_entry("1000-2000 r--p 00000000 08:01 123 /data/app/My App/base.apk")
                    .unwrap();
            assert_eq!(entry.start, 0x1000);
            assert_eq!(entry.end, 0x2000);
            assert_eq!(entry.path, "/data/app/My App/base.apk");
        }

        fn test_dex(marker: u8) -> Vec<u8> {
            let mut bytes = vec![0; DEX_HEADER_SIZE as usize];
            bytes[..8].copy_from_slice(b"dex\n035\0");
            bytes[32..36].copy_from_slice(&DEX_HEADER_SIZE.to_le_bytes());
            bytes[36..40].copy_from_slice(&DEX_HEADER_SIZE.to_le_bytes());
            bytes[8] = marker;
            bytes
        }

        /// A DEX declaring one class, with real `string_ids`, `type_ids` and
        /// `class_defs` tables, because ownership is decided from those tables.
        /// `class_idx` is a type id, so a fixture that writes the string index
        /// there exercises the wrong path and proves nothing.
        fn owned_dex(class_descriptor: &str) -> Vec<u8> {
            let string_ids_off = DEX_HEADER_SIZE as usize;
            let type_ids_off = string_ids_off + 4;
            let class_defs_off = type_ids_off + 4;
            let mut dex = vec![0u8; class_defs_off + 32];
            dex[..8].copy_from_slice(b"dex\n035\0");

            let string_data_off = dex.len() as u32;
            dex.push(class_descriptor.len() as u8);
            dex.extend_from_slice(class_descriptor.as_bytes());
            dex.push(0);

            dex[string_ids_off..string_ids_off + 4].copy_from_slice(&string_data_off.to_le_bytes());
            dex[type_ids_off..type_ids_off + 4].copy_from_slice(&0u32.to_le_bytes());
            // class_defs[0]: class_idx = 0, access_flags, superclass_idx = NO_INDEX.
            dex[class_defs_off..class_defs_off + 4].copy_from_slice(&0u32.to_le_bytes());
            dex[class_defs_off + 8..class_defs_off + 12].copy_from_slice(&u32::MAX.to_le_bytes());

            let file_size = dex.len() as u32;
            dex[32..36].copy_from_slice(&file_size.to_le_bytes());
            dex[36..40].copy_from_slice(&DEX_HEADER_SIZE.to_le_bytes());
            dex[56..60].copy_from_slice(&1u32.to_le_bytes());
            dex[60..64].copy_from_slice(&(string_ids_off as u32).to_le_bytes());
            dex[64..68].copy_from_slice(&1u32.to_le_bytes());
            dex[68..72].copy_from_slice(&(type_ids_off as u32).to_le_bytes());
            dex[96..100].copy_from_slice(&1u32.to_le_bytes());
            dex[100..104].copy_from_slice(&(class_defs_off as u32).to_le_bytes());
            dex
        }

        #[test]
        fn a_dex_declaring_none_of_the_target_classes_is_left_out() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(
                dir.path().into(),
                Some("com.example.app".to_string()),
                false,
                false,
                false,
            );
            let framework = owned_dex("Ldalvik/system/BlockGuard;");
            let own = owned_dex("Lcom/example/app/MainActivity;");
            let framework_len = framework.len();
            let own_len = own.len();

            state.save_dex(
                Some(101),
                0x1000,
                framework_len as u32,
                MemoryRead::new(framework, vec![0..framework_len]),
            );
            state.save_dex(
                Some(101),
                0x2000,
                own_len as u32,
                MemoryRead::new(own, vec![0..own_len]),
            );

            // Only the app's own DEX becomes a file; the framework jar mapped
            // into the same process is recorded as rejected instead.
            let files: Vec<_> = fs::read_dir(dir.path())
                .unwrap()
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name.ends_with(".dex"))
                .collect();
            assert_eq!(files.len(), 1, "{files:?}");
            assert!(state
                .rejected_dex
                .read()
                .unwrap()
                .contains_key(&(101, 0x1000)));
            // The rejection is written down, not silently dropped.
            let skipped = fs::read_to_string(dir.path().join("skipped_dex.txt")).unwrap();
            assert!(
                skipped.contains("declares no class of the target package"),
                "{skipped}"
            );

            // A rejected address is settled, so a run can finish with it present.
            assert_eq!(state.unsettled_dexes(&[]), 0);
        }

        #[test]
        fn one_rejection_is_written_once_however_often_it_is_seen() {
            // The platform filter runs on every scan pass. A real run produced 630
            // lines for 82 addresses, which buried the result it was meant to explain.
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            for _ in 0..40 {
                state.reject_dex(
                    101,
                    0x1000,
                    512,
                    "platform mapping: /system/framework/framework.jar",
                );
            }
            state.reject_dex(101, 0x2000, 512, "declares no class of the target package");
            let skipped = fs::read_to_string(dir.path().join("skipped_dex.txt")).unwrap();
            assert_eq!(skipped.lines().count(), 2, "{skipped}");
            assert!(skipped.contains("0x1000") && skipped.contains("0x2000"));
        }

        #[test]
        fn elf_capture_does_not_turn_on_buffer_scanning() {
            // These two used to be one flag: `--native-elf-scan` also enabled the
            // speculative DEX buffer scan, which then charged the chunk ring for
            // candidates that were mostly not DEXes. Each feature now switches on
            // only its own work, while the shared producer still comes up for ELF.
            assert!(!native_events_needed(false, false));
            assert!(
                native_events_needed(false, true),
                "ELF capture needs the events"
            );
            assert!(
                native_events_needed(true, false),
                "buffer scan needs the events"
            );
            assert!(native_events_needed(true, true));

            // The scan itself is what must stay off, and it is bound to its own
            // flag rather than to whether any native event exists at all.
            let dir = tempfile::tempdir().unwrap();
            let without_scan = DumpState::new(dir.path().into(), None, false, false, true);
            assert!(!without_scan.native_buffer_scan);
            let with_scan = DumpState::new(dir.path().into(), None, false, true, false);
            assert!(with_scan.native_buffer_scan);
        }

        #[test]
        fn one_jar_at_many_addresses_is_announced_once() {
            // A real run mapped `/system/framework/framework.jar` at ten addresses
            // and printed it ten times, pushing the actual result off the panel.
            // The archive still records every address; only the message collapses.
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            let reason = "declares no class of the target package: /system/framework/framework.jar";
            for index in 0..10 {
                state.reject_dex(101, 0x1000 * (index + 1), 512, reason);
            }
            state.reject_dex(101, 0x9000, 512, "declares no class of the target package");
            state.reject_dex(101, 0x10000, 512, "declares no class of the target package");
            assert_eq!(state.rejected_dex.read().unwrap().len(), 11);
            assert_eq!(state.announced_rejections.read().unwrap().len(), 2);
            let skipped = fs::read_to_string(dir.path().join("skipped_dex.txt")).unwrap();
            assert_eq!(skipped.lines().count(), 11, "{skipped}");
        }

        #[test]
        fn a_header_describing_a_bigger_file_is_not_trusted() {
            // A DEX being rewritten while it is scanned can carry offsets that
            // describe more than the mapping holds. Following them would read
            // outside the region, so the layout must refuse to be used.
            let mut dex = owned_dex("Lcom/example/app/MainActivity;");
            let file_size = dex.len() as u32;
            let layout = DexLayout::parse(&dex, file_size).unwrap();
            assert!(layout.is_sane());

            // class_defs pointing one entry past the end of the file.
            let past_end = file_size as usize;
            dex[96..100].copy_from_slice(&1u32.to_le_bytes());
            dex[100..104].copy_from_slice(&(past_end as u32).to_le_bytes());
            let stretched = DexLayout::parse(&dex, file_size).unwrap();
            assert!(!stretched.is_sane());

            // A file_size smaller than its own tables is just as suspect.
            let layout = DexLayout::parse(&owned_dex("Lcom/example/app/MainActivity;"), 8);
            assert!(layout.is_none_or(|layout| !layout.is_sane()));
        }

        #[test]
        fn descriptor_prefix_test_rejects_lookalikes() {
            // `com.example.application` must not satisfy a `com.example.app` test.
            let encoded = |descriptor: &str| {
                let mut item = vec![descriptor.len() as u8];
                item.extend_from_slice(descriptor.as_bytes());
                item
            };
            let prefix = "Lcom/example/app/";
            assert_eq!(
                descriptor_matches(prefix, &encoded("Lcom/example/app/MainActivity;")),
                Some(true)
            );
            assert_eq!(
                descriptor_matches(prefix, &encoded("Lcom/example/application/Other;")),
                Some(false)
            );
            assert_eq!(
                descriptor_matches(prefix, &encoded("Ldalvik/system/BlockGuard;")),
                Some(false)
            );
            // A truncated descriptor that still carries the prefix is a match.
            let mut truncated = encoded("Lcom/example/app/Very/Long/Name;");
            // Keep the ULEB length byte, stop right after the prefix itself.
            truncated.truncate(1 + prefix.len());
            assert_eq!(descriptor_matches(prefix, &truncated), Some(true));
            // A read that stopped before the prefix ends proves nothing.
            let mut short = encoded("Lcom/example/app/MainActivity;");
            short.truncate(4);
            assert_eq!(descriptor_matches(prefix, &short), Some(false));
            assert_eq!(descriptor_matches(prefix, &[]), None);
        }

        #[test]
        fn an_inconsistent_layout_is_refused_before_any_remote_read() {
            // pid 0 has no maps, so any attempt to read it returns nothing. A
            // layout that fails validation must answer `None` without reaching
            // that point, which is what keeps a torn header from driving reads.
            let mut dex = owned_dex("Lcom/example/app/MainActivity;");
            let file_size = dex.len() as u32;
            // A class table claiming to start at the very end of the mapping, so
            // its single entry would sit entirely outside the file.
            dex[96..100].copy_from_slice(&1u32.to_le_bytes());
            dex[100..104].copy_from_slice(&file_size.to_le_bytes());
            let layout = DexLayout::parse(&dex, file_size).unwrap();
            assert!(!layout.is_sane());
            assert_eq!(layout.declares_any(0, 0, "Lcom/example/app/"), None);
        }

        #[test]
        fn descriptor_page_is_reused_while_the_offset_stays_inside_it() {
            // Thousands of descriptors share a page; re-reading each one would
            // make the pre-check cost more than the read it replaces.
            let mut reader = DescriptorReader::new(1, 0, 0x100000, "Lcom/example/app/");
            reader.page = vec![0u8; DescriptorReader::PAGE as usize];
            reader.page_start = 0x1000;
            assert!(reader.page_covers(0x1000));
            assert!(reader.page_covers(0x2000));
            // Before the page, or so late that the prefix would run past its end.
            assert!(!reader.page_covers(0x0fff));
            let near_end = DescriptorReader::PAGE - 1;
            assert!(!reader.page_covers(0x1000 + near_end));
        }

        #[test]
        fn a_saved_dex_is_only_skipped_on_a_matching_signature() {
            // The skip proof is one comparison, and every way of failing it must
            // land on "not proven": a changed signature, a short header, or a
            // header with no signature field at all.
            let mut header = owned_dex("Lcom/example/app/MainActivity;");
            let saved: [u8; 20] = header[DEX_SIGNATURE_RANGE].try_into().unwrap();
            assert!(header_matches_saved_signature(&header, &saved));

            let mut changed = saved;
            changed[0] ^= 0xff;
            assert!(!header_matches_saved_signature(&header, &changed));
            assert!(!header_matches_saved_signature(&header[..16], &saved));
            assert!(!header_matches_saved_signature(&[], &saved));

            // Rewriting the signature is what a repacked DEX does; the recorded
            // one must stop matching rather than silently keep the old verdict.
            header[12] ^= 0xff;
            assert!(!header_matches_saved_signature(&header, &saved));
        }

        #[test]
        fn the_startup_record_sorts_by_probe_time_not_delivery_order() {
            // Events arrive through a ring buffer, so they can be recorded out of
            // order. A sequence that reflected delivery order would describe the
            // collector rather than the framework.
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            {
                let mut order = state.startup_order.write().unwrap();
                let entry = order.entry(7).or_default();
                entry.push((300, "com.example.App.onCreate".to_owned()));
                entry.push((100, "com.example.App.attachBaseContext".to_owned()));
                entry.push((200, "com.example.Factory.instantiateApplication".to_owned()));
            }
            let snapshot = state.startup_order_snapshot();
            let labels: Vec<&str> = snapshot[0].1.iter().map(|(_, l)| l.as_str()).collect();
            assert_eq!(
                labels,
                vec![
                    "com.example.App.attachBaseContext",
                    "com.example.Factory.instantiateApplication",
                    "com.example.App.onCreate",
                ]
            );
        }

        #[test]
        fn a_missing_recorded_signature_is_rebuilt_from_the_file_on_disk() {
            // Recording happens by reading the file back, so it can fail on its
            // own while the file itself was written. An address whose recording
            // failed must not then be re-read from the target every round for the
            // rest of the run; the file still describes it.
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            let bytes = owned_dex("Lcom/example/app/MainActivity;");
            let path = dir.path().join("dex_1_1000_98.dex");
            fs::write(&path, &bytes).unwrap();
            let key = (1u32, 0x1000u64);
            state.dex_cache.write().unwrap().insert(key, path.clone());
            assert!(!state.dex_signatures.read().unwrap().contains_key(&key));
            // pid 0 has no maps, so the comparison cannot be proven and the answer
            // stays "not proven"; what matters is that the table was repopulated.
            assert!(!state.already_saved_unchanged(1, 0x1000, bytes.len() as u32));
            assert_eq!(
                state.dex_signatures.read().unwrap().get(&key).copied(),
                Some(<[u8; 20]>::try_from(&bytes[DEX_SIGNATURE_RANGE]).unwrap())
            );
        }

        #[test]
        fn a_thin_app_dex_kept_by_its_own_path_is_never_rejected() {
            // The mapping path under the package's install directory proves
            // ownership even when the class table names nothing of the package.
            let state = DumpState::new(
                PathBuf::from("/tmp"),
                Some("com.example.app".to_string()),
                false,
                false,
                false,
            );
            let thin = owned_dex("Lcom/example/app/Burst;");
            let framework = owned_dex("Ldalvik/system/BlockGuard;");
            let parser = DexParser::new(&thin).unwrap();
            let framework_parser = DexParser::new(&framework).unwrap();
            assert!(state
                .foreign_dex_reason(&parser, "/data/app/com.example.app-1/base.apk")
                .is_none());
            assert!(state
                .foreign_dex_reason(&framework_parser, "/system/framework/framework.jar")
                .is_some());
            // Without a package to compare against, nothing may be rejected.
            let unknown = DumpState::new(PathBuf::from("/tmp"), None, false, false, false);
            assert!(unknown.foreign_dex_reason(&framework_parser, "").is_none());
        }

        #[test]
        fn addresses_waiting_for_a_file_still_block_the_finish_line() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            // Evidence from a registration event and from the map scan must both
            // count: waiting only on the scan kept a real run open forever.
            state.observe_dex(101, 0x1000, DEX_HEADER_SIZE);
            let round = vec![(101u32, 0x2000u64, DEX_HEADER_SIZE)];
            assert_eq!(state.unsettled_dexes(&round), 2);
            assert_eq!(state.captured_addresses(&round).len(), 2);

            state.reject_dex(101, 0x1000, DEX_HEADER_SIZE, "not target");
            let saved = test_dex(3);
            state.save_dex(
                Some(101),
                0x2000,
                DEX_HEADER_SIZE,
                MemoryRead::new(saved, vec![0..DEX_HEADER_SIZE as usize]),
            );
            assert_eq!(state.unsettled_dexes(&round), 0);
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

            assert!(!dir.path().join("dex_65_1000_70.dex").exists());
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

        fn method_event(pid: u32, identity: u64) -> Vec<u8> {
            let mut bytes = vec![0; METHOD_EVENT_HEADER_SIZE + 2];
            bytes[..8].copy_from_slice(&0x1000u64.to_le_bytes());
            bytes[8..12].copy_from_slice(&pid.to_le_bytes());
            bytes[12..16].copy_from_slice(&DEX_HEADER_SIZE.to_le_bytes());
            bytes[36..40].copy_from_slice(&1u32.to_le_bytes());
            bytes[40..44].copy_from_slice(&1u32.to_le_bytes());
            bytes[56..64].copy_from_slice(&identity.to_le_bytes());
            bytes[METHOD_EVENT_HEADER_SIZE] = identity as u8;
            bytes
        }

        #[test]
        fn event_headers_preserve_generation_identity() {
            let chunk =
                DexChunkEvent::parse(&chunk_event(101, 0x1122_3344_5566_7788, 0, &[1, 2])).unwrap();
            assert_eq!(chunk.identity, 0x1122_3344_5566_7788);
            let method = MethodEvent::parse(&method_event(101, 1)).unwrap();
            assert_eq!(method.dex_identity, 1);
            let mut failure = vec![0u8; READ_FAILURE_HEADER_SIZE];
            failure[0..8].copy_from_slice(&0x1000u64.to_le_bytes());
            failure[8..12].copy_from_slice(&101u32.to_le_bytes());
            failure[12..16].copy_from_slice(&DEX_HEADER_SIZE.to_le_bytes());
            failure[24..32].copy_from_slice(&0x99u64.to_le_bytes());
            assert_eq!(ReadFailureEvent::parse(&failure).unwrap().identity, 0x99);
        }
        fn chunk_event(pid: u32, identity: u64, offset: u32, payload: &[u8]) -> Vec<u8> {
            let mut bytes = vec![0; DEX_CHUNK_HEADER_SIZE];
            bytes[..8].copy_from_slice(&0x1000u64.to_le_bytes());
            bytes[8..12].copy_from_slice(&pid.to_le_bytes());
            bytes[12..16].copy_from_slice(&DEX_HEADER_SIZE.to_le_bytes());
            bytes[16..20].copy_from_slice(&offset.to_le_bytes());
            bytes[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            bytes[24..32].copy_from_slice(&identity.to_le_bytes());
            bytes.extend_from_slice(payload);
            bytes
        }

        #[test]
        fn methods_of_a_rejected_dex_are_dropped_on_arrival() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            state.save_dex(
                Some(101),
                0x1000,
                DEX_HEADER_SIZE,
                MemoryRead::complete(test_dex(1)),
            );
            state.handle_method_event(&method_event(101, 1));
            assert_eq!(state.method_records.read().unwrap().len(), 1);

            // This address is another app's code: it can never produce a code
            // file. Its methods used to be collected anyway, then reported at
            // flush time as records whose DEX never arrived.
            state.reject_dex(
                101,
                0x1000,
                DEX_HEADER_SIZE,
                "declares no class of the target",
            );
            state.method_records.write().unwrap().clear();
            state.handle_method_event(&method_event(101, 1));
            assert!(
                state.method_records.read().unwrap().is_empty(),
                "a rejected DEX must not accumulate method records"
            );
        }

        #[test]
        fn a_pid_confirmed_gone_is_not_resolved_again() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            state.set_process_identity(ProcessIdentity {
                pid: 4242,
                uid: 10046,
                start_time: 1,
                parent: 1,
                name: "dji.mimo".into(),
            });
            assert!(
                !state.gone_pids.read().unwrap().contains(&4242),
                "a verified identity must not start out settled as gone"
            );

            // The target exits, and the kernel keeps delivering the read
            // failures it queued while the process was alive. One real run
            // printed thousands of identical lines for a single dead pid.
            state.settle_gone_process(4242);
            assert!(state.gone_pids.read().unwrap().contains(&4242));
            state.settle_gone_process(4242);
            assert_eq!(
                state.gone_pids.read().unwrap().len(),
                1,
                "settling twice must stay idempotent"
            );

            // A pid can be reused. A freshly verified birth identity at the same
            // pid belongs to a different process, so it must receive its events.
            state.set_process_identity(ProcessIdentity {
                pid: 4242,
                uid: 10046,
                start_time: 2,
                parent: 1,
                name: "dji.mimo".into(),
            });
            assert!(
                !state.gone_pids.read().unwrap().contains(&4242),
                "a new process at a reused pid must not inherit the gone verdict"
            );
        }

        #[test]
        fn a_reader_side_skip_is_announced_once_per_pid_and_reason() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            assert!(state
                .announced_read_skips
                .write()
                .unwrap()
                .insert((7, "identity_changed")));
            assert!(
                !state
                    .announced_read_skips
                    .write()
                    .unwrap()
                    .insert((7, "identity_changed")),
                "the same pid and reason must not announce twice"
            );
            assert!(
                state
                    .announced_read_skips
                    .write()
                    .unwrap()
                    .insert((7, "unverified_identity")),
                "a different reason for the same pid is its own line"
            );
            assert!(
                state
                    .announced_read_skips
                    .write()
                    .unwrap()
                    .insert((8, "identity_changed")),
                "a different pid is its own line"
            );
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
                state.handle_method_event(&method_event(pid, 1));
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
        fn a_foreign_dex_arriving_in_chunks_is_rejected_without_a_crash() {
            // Reproduces the reported run: the shell hands over framework jars in
            // chunks. Assembly now classifies a live mapping, and a rejected jar
            // must leave neither a .dex nor its temporary chunk file behind.
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(
                dir.path().into(),
                Some("com.example.app".to_owned()),
                false,
                false,
                false,
            );
            let foreign = owned_dex("Lcom/example/framework/Widget;");
            let total = foreign.len() as u32;
            let identity = u64::from_le_bytes(foreign[8..16].try_into().unwrap());
            let cut = 56usize;
            // chunk_event pins the size field to the DEX header length, which is
            // shorter than this fixture, so build the header with the real total.
            let piece = |offset: usize, payload: &[u8]| {
                let mut bytes = vec![0u8; DEX_CHUNK_HEADER_SIZE];
                bytes[..8].copy_from_slice(&0x1000u64.to_le_bytes());
                bytes[8..12].copy_from_slice(&303u32.to_le_bytes());
                bytes[12..16].copy_from_slice(&total.to_le_bytes());
                bytes[16..20].copy_from_slice(&(offset as u32).to_le_bytes());
                bytes[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
                // Must equal the DEX header word at offset 8, or assembly drops it.
                bytes[24..32].copy_from_slice(&identity.to_le_bytes());
                bytes.extend_from_slice(payload);
                bytes
            };
            state.handle_dex_chunk(&piece(0, &foreign[..cut]));
            assert_eq!(
                state.pending_dex.read().unwrap().len(),
                1,
                "first chunk is pending"
            );
            state.handle_dex_chunk(&piece(cut, &foreign[cut..]));
            assert!(state.pending_dex.read().unwrap().is_empty());
            assert!(state.dex_cache.read().unwrap().is_empty());
            assert!(!dir.path().join("dex_12f_1000_bb8.dex").exists());
            let leftovers: Vec<_> = fs::read_dir(dir.path())
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|name| name.starts_with(".chunks_"))
                .collect();
            assert!(
                leftovers.is_empty(),
                "temporary chunks left behind: {leftovers:?} rejected={:?}",
                state
                    .rejected_dex
                    .read()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>()
            );
            let skipped = fs::read_to_string(dir.path().join("skipped_dex.txt")).unwrap();
            assert!(skipped.contains("0x1000"), "{skipped}");
        }

        #[test]
        fn interleaved_chunks_do_not_mix_processes() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            let a = test_dex(1);
            let b = test_dex(2);
            state.handle_dex_chunk(&chunk_event(101, 1, 0, &a[..56]));
            state.handle_dex_chunk(&chunk_event(202, 2, 56, &b[56..]));
            assert_eq!(state.pending_dex.read().unwrap().len(), 2);
            assert!(state.dex_cache.read().unwrap().is_empty());
            state.handle_dex_chunk(&chunk_event(202, 2, 0, &b[..56]));
            state.handle_dex_chunk(&chunk_event(101, 1, 56, &a[56..]));
            let cache = state.dex_cache.read().unwrap();
            assert_eq!(fs::read(&cache[&(101, 0x1000)]).unwrap(), a);
            assert_eq!(fs::read(&cache[&(202, 0x1000)]).unwrap(), b);
        }

        #[test]
        fn address_reuse_generation_never_mixes_old_chunks_with_new_dex() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            let old = test_dex(1);
            let new = test_dex(2);
            state.handle_dex_chunk(&chunk_event(101, 1, 0, &old[..48]));
            assert_eq!(state.pending_dex.read().unwrap().len(), 1);
            state.handle_dex_chunk(&chunk_event(101, 2, 0, &new[..48]));
            assert_eq!(state.pending_dex.read().unwrap().len(), 1);
            state.handle_dex_chunk(&chunk_event(101, 2, 48, &new[48..]));
            let cache = state.dex_cache.read().unwrap();
            assert_eq!(fs::read(&cache[&(101, 0x1000)]).unwrap(), new);
            let partials = fs::read_dir(dir.path().join("partial"))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect::<Vec<_>>();
            assert!(partials
                .iter()
                .any(|path| path.extension().is_some_and(|ext| ext == "json")));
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
            state.handle_method_event(&method_event(101, 1));
            state.save_dex(
                Some(101),
                0x1000,
                DEX_HEADER_SIZE,
                MemoryRead::complete(test_dex(2)),
            );
            state.handle_method_event(&method_event(101, 2));
            state.flush_json().unwrap();
            let records_path = dir.path().join("dex_65_1000_70_code.json");
            assert!(records_path.exists());
            let records: Vec<serde_json::Value> =
                serde_json::from_slice(&fs::read(records_path).unwrap()).unwrap();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0]["code"], "02");
            assert_eq!(records[0]["expected_code_bytes"], 1);
            assert_eq!(records[0]["capture_complete"], true);
            assert!(dir
                .path()
                .join("dex_65_1000_0000000000000001_70.dex")
                .exists());
            assert_eq!(
                fs::read(dir.path().join("dex_65_1000_70.dex")).unwrap(),
                test_dex(2)
            );
        }

        #[test]
        fn conflicting_chunks_and_size_changes_are_quarantined() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            state.handle_dex_chunk(&chunk_event(101, 1, 0, &test_dex(1)[..56]));
            state.handle_dex_chunk(&chunk_event(101, 1, 0, &test_dex(2)[..56]));
            assert!(state.pending_dex.read().unwrap().is_empty());
            assert!(state.ambiguous_dex.read().unwrap().contains(&(101, 0x1000)));
            let partial_dir = dir.path().join("partial");
            let manifest_path = fs::read_dir(&partial_dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| path.extension().is_some_and(|ext| ext == "json"))
                .unwrap();
            let manifest: serde_json::Value =
                serde_json::from_slice(&fs::read(manifest_path).unwrap()).unwrap();
            assert_eq!(manifest["status"], "partial");
            assert_eq!(manifest["expected_generation"], 1);
            assert_eq!(manifest["covered_ranges"], serde_json::json!([[0, 56]]));
            assert!(state.incomplete.load(std::sync::atomic::Ordering::Acquire));
            state.observe_dex(202, 0x1000, DEX_HEADER_SIZE);
            state.observe_dex(202, 0x1000, DEX_HEADER_SIZE + 4);
            assert!(state.ambiguous_dex.read().unwrap().contains(&(202, 0x1000)));
        }

        #[test]
        fn invalid_chunk_range_does_not_allocate_or_panic() {
            let dir = tempfile::tempdir().unwrap();
            let state = DumpState::new(dir.path().into(), None, false, false, false);
            state.handle_dex_chunk(&chunk_event(101, 1, u32::MAX, &[1, 2]));
            assert!(state.pending_dex.read().unwrap().is_empty());
        }

        fn empty_state(total: u32) -> DexRecvState {
            DexRecvState {
                total,
                identity: 0,
                intervals: Vec::new(),
                path: PathBuf::new(),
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
                read_at: None,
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

    pub fn run(config: DumpConfig) -> Result<super::RunOutcome> {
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
