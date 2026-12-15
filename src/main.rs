use anyhow::{Context, Result};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use ebpf_dex_dumper_aurorix::{art, dump, fix, platform, so, so_fix};
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "eBPFDexDumper",
    about = "Aurorix Android eBPF DEX dumper and repair toolkit",
    version,
    after_help = "Project: https://github.com/Sharl210/eBPFDexDumper-aurorix",
    disable_help_subcommand = true
)]
struct Cli {
    /// Emit newline-delimited JSON events on stdout for supervisor/UI integration.
    #[arg(long, global = true)]
    jsonl: bool,

    /// Write length-prefixed JSON event frames into this inherited descriptor
    /// instead of stdout. Used by the APK host, which keeps stdout for
    /// diagnostics and needs no text parsing.
    #[arg(long, global = true, value_name = "FD")]
    events_fd: Option<i32>,

    /// Write length-prefixed JSON event frames into this file instead of stdout.
    /// Preferred by the APK host: Android's `su` does not forward extra
    /// descriptors, and a shared stdout lets the shell corrupt the frames.
    #[arg(long, global = true, value_name = "PATH")]
    events_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start eBPF-based DEX dumper.
    Dump(DumpArgs),
    /// Fix dumped DEX files in a directory.
    Fix(FixArgs),
    /// Dump native .so libraries from a running process's memory.
    DumpSo(DumpSoArgs),
    /// Fix dumped .so files in a directory for static-analysis tools.
    FixSo(FixSoArgs),
    /// Repair packed DEX files: header bounds, map list, and the code_items a
    /// packer stripped out.
    Repair(RepairArgs),
    /// Locate ART interpreter hook targets in a libart.so ELF.
    Offsets(OffsetsArgs),
}

#[derive(Debug, Parser)]
struct DumpArgs {
    /// Filter by Android UID. Use either --uid or --name.
    #[arg(short, long)]
    uid: Option<u32>,

    /// Optional pid filter applied in addition to --uid.
    #[arg(short = 'p', long)]
    pid: Option<u32>,

    /// Android package name used to derive UID.
    #[arg(short, long)]
    name: Option<String>,

    /// Path to libart.so on target device.
    #[arg(short, long, default_value = "/apex/com.android.art/lib64/libart.so")]
    libart: PathBuf,

    /// Output directory on target device. By default a target subdirectory is added.
    #[arg(
        short,
        long,
        alias = "output",
        default_value = "/data/local/tmp/dex_out"
    )]
    out: PathBuf,

    /// Use --out exactly as provided (the Android host already creates a run path).
    #[arg(long)]
    exact_output: bool,

    /// Read an atomic `stop` request from this host-owned file.
    #[arg(long, value_name = "PATH")]
    control_file: Option<PathBuf>,

    /// Print executed methods while dumping.
    #[arg(short, long)]
    trace: bool,

    /// Automatically fix DEX files after dumping.
    #[arg(short = 'f', long, default_value_t = true)]
    auto_fix: bool,

    /// Disable automatic DEX fixing.
    #[arg(long)]
    no_auto_fix: bool,

    /// Debug fallback for art::interpreter::Execute, decimal or 0x-prefixed hex.
    #[arg(long, value_parser = parse_u64)]
    execute_offset: Option<u64>,

    /// Debug fallback for ExecuteNterpImpl, decimal or 0x-prefixed hex.
    #[arg(long, value_parser = parse_u64)]
    nterp_offset: Option<u64>,

    /// Manual offset for art::JNI<>::RegisterNatives (hex); auto-detected via
    /// symbol or string xref when omitted.
    #[arg(long, value_parser = parse_u64)]
    register_natives_offset: Option<u64>,

    /// Override ART runtime layout offsets as ten comma-separated integers.
    #[arg(long, value_parser = parse_art_layout)]
    art_layout: Option<art::ArtRuntimeLayout>,

    /// Enable CodeItem fallback events and ART layout diagnostics.
    #[arg(long)]
    debug_layout: bool,

    /// Disable user-space DEX header backscan from CodeItem events.
    #[arg(long)]
    no_code_item_fallback: bool,

    /// Disable one-shot /proc/<pid>/maps DEX scan for the target UID.
    #[arg(long)]
    no_maps_scan: bool,

    /// Scan libc mmap/mprotect/memcpy buffers for DEX candidates.
    ///
    /// Off by default. The events are speculative: every candidate costs a ring
    /// slot and a user-space scan, and most of them are not a DEX. It used to be
    /// on whenever native ELF capture was on, which silently charged the DEX
    /// rings for work that only that other feature needed.
    #[arg(long)]
    native_buffer_scan: bool,

    /// Experimental: dump anonymous executable ARM64 ELF candidates from native loader behavior.
    #[arg(long)]
    native_elf_scan: bool,
    /// DEX-registration probes on the libart inode before the target exists.
    /// On by default: they fire once per registered DEX, so the system cost is
    /// negligible, and the target keeps coverage from its first instruction.
    /// The high-frequency probes still attach per-PID afterwards.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    early_attach: bool,

    /// Probe set to attach: full, lifecycle, or maps-only.
    #[arg(long, value_enum, default_value_t = ProbeModeArg::Full)]
    probe_mode: ProbeModeArg,

    /// End the run by itself once unpacking is complete: every DEX the target
    /// still maps is fully saved and that set stops growing.
    #[arg(long, default_value_t = true)]
    auto_stop: bool,

    /// Keep dumping instead of ending automatically when unpacking completes.
    #[arg(long)]
    no_auto_stop: bool,

    /// Wait for the target process instead of failing when it is not running.
    /// The APK host launches the target itself and relies on this.
    #[arg(long)]
    wait_for_target: bool,

    /// Path to libc.so used for native buffer probes.
    #[arg(long)]
    libc: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ProbeModeArg {
    /// Attach ART interpreter, DexFile lifecycle, nterp invoke, and libc native buffer probes.
    Full,
    /// Attach only DexFile lifecycle probes; keeps maps scan but reduces uprobe footprint.
    Lifecycle,
    /// Interpreter plus DEX lifecycle only: no JIT entry, no RegisterNatives,
    /// no native probes. The isolation set for hardened targets.
    Minimal,
    /// Do not attach uprobes; only scan target process maps.
    MapsOnly,
}

impl ProbeModeArg {
    const fn label(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Lifecycle => "lifecycle",
            Self::Minimal => "minimal",
            Self::MapsOnly => "maps-only",
        }
    }
}

impl From<ProbeModeArg> for dump::ProbeMode {
    fn from(value: ProbeModeArg) -> Self {
        match value {
            ProbeModeArg::Full => Self::Full,
            ProbeModeArg::Lifecycle => Self::Lifecycle,
            ProbeModeArg::Minimal => Self::Minimal,
            ProbeModeArg::MapsOnly => Self::MapsOnly,
        }
    }
}

#[cfg(test)]
mod probe_mode_arg_tests {
    use super::{dump, ProbeModeArg};
    use clap::ValueEnum;

    #[test]
    fn clap_mode_names_match_the_android_runner_protocol() {
        for (value, label, expected_mode) in [
            ("full", "full", dump::ProbeMode::Full),
            ("lifecycle", "lifecycle", dump::ProbeMode::Lifecycle),
            ("maps-only", "maps-only", dump::ProbeMode::MapsOnly),
        ] {
            let parsed = ProbeModeArg::from_str(value, false).unwrap();
            assert_eq!(parsed.label(), label);
            assert_eq!(dump::ProbeMode::from(parsed), expected_mode);
        }
        assert!(ProbeModeArg::from_str("maps", false).is_err());
    }
}

#[derive(Debug, Parser)]
struct FixArgs {
    /// Directory containing dumped DEX files.
    #[arg(short, long)]
    dir: PathBuf,

    /// Apply method bytecode even when its length does not match the DEX
    /// header's `insns_size` (truncating or zero-padding to fit). Off by
    /// default — mismatches usually indicate stale headers and writing back
    /// can corrupt the bytecode stream.
    #[arg(long)]
    force_mismatch: bool,
}

#[derive(Debug, Parser)]
struct DumpSoArgs {
    /// Filter by Android UID. Use either --uid or --name.
    #[arg(short, long)]
    uid: Option<u32>,

    /// Android package name used to derive UID.
    #[arg(short, long)]
    name: Option<String>,

    /// Only dump libraries whose path contains this substring (default: all).
    #[arg(short, long)]
    lib: Option<String>,

    /// Output directory on target device.
    #[arg(
        short,
        long,
        alias = "output",
        default_value = "/data/local/tmp/so_out"
    )]
    out: PathBuf,

    /// Also scan anonymous memory regions for self-mapped ELF images.
    #[arg(short, long, default_value_t = true)]
    anon: bool,

    /// Automatically fix dumped .so files after dumping.
    #[arg(short = 'f', long, default_value_t = true)]
    auto_fix: bool,

    /// Disable anonymous ELF region scanning.
    #[arg(long)]
    no_anon: bool,

    /// Disable automatic .so fixing.
    #[arg(long)]
    no_auto_fix: bool,

    /// Also dump system libraries under /system, /apex, /vendor (default: skip).
    #[arg(long)]
    include_system: bool,

    /// Keep watching the process and dump modules as they appear.
    #[arg(short, long)]
    watch: bool,

    /// Seconds between map re-scans in --watch mode.
    #[arg(long, default_value_t = 1)]
    watch_interval: u64,

    /// Stop --watch after N seconds (0 = until interrupted).
    #[arg(long, default_value_t = 60)]
    watch_timeout: u64,
}

#[derive(Debug, Parser)]
struct FixSoArgs {
    /// Directory containing dumped .so files.
    #[arg(short, long)]
    dir: PathBuf,

    /// File of "offset name" lines to inject as .symtab symbols (e.g. recovered
    /// JNI functions).
    #[arg(short, long)]
    symbols: Option<PathBuf>,
}

#[derive(Debug, Parser)]
struct RepairArgs {
    /// Directory containing dumped DEX files.
    #[arg(short, long)]
    dir: PathBuf,

    /// Directory containing the `*_code.json` records (default: same as --dir).
    #[arg(long)]
    code_records: Option<PathBuf>,

    /// Keep going when a captured method body does not fully decode — a
    /// bytecode stream the eBPF side had to clamp, for instance. The recovered
    /// register window is then a best guess instead of a measurement, so the
    /// method is dropped by default rather than rebuilt from a wrong header.
    #[arg(long)]
    force_mismatch: bool,

    /// Disable deduplication of DEX files by content before repairing.
    #[arg(long)]
    no_dedup: bool,
}

#[derive(Debug, Parser)]
struct OffsetsArgs {
    /// Path to libart.so.
    #[arg(short, long)]
    libart: PathBuf,

    /// Debug fallback for art::interpreter::Execute, decimal or 0x-prefixed hex.
    #[arg(long, value_parser = parse_u64)]
    execute_offset: Option<u64>,

    /// Debug fallback for ExecuteNterpImpl, decimal or 0x-prefixed hex.
    #[arg(long, value_parser = parse_u64)]
    nterp_offset: Option<u64>,

    /// Override ART runtime layout offsets as ten comma-separated integers.
    #[arg(long, value_parser = parse_art_layout)]
    art_layout: Option<art::ArtRuntimeLayout>,

    /// Print machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct OffsetsJson {
    execute: Option<art::ResolvedTarget>,
    execute_nterp_impl: Option<art::ResolvedTarget>,
    execute_nterp_with_clinit_impl: Option<art::ResolvedTarget>,
    verify_class: Option<art::ResolvedTarget>,
    dex_file_ctor: Option<art::ResolvedTarget>,
    register_dex_file: Option<art::ResolvedTarget>,
    nterp_op_invoke: Vec<art::ResolvedTarget>,
    runtime_layout: art::ArtRuntimeLayout,
    android_16_notes: &'static str,
}

fn main() -> Result<()> {
    let matches = Cli::command()
        .arg_required_else_help(true)
        .try_get_matches_from(std::env::args_os())?;
    let cli = Cli::from_arg_matches(&matches)?;
    let jsonl = cli.jsonl;
    let command = cli.command.as_ref().map(command_name).unwrap_or("help");
    let file_sink = match cli.events_file.as_deref() {
        Some(path) => Some(std::sync::Arc::new(
            dump::FileEventSink::create(path).map_err(|error| {
                anyhow::anyhow!("cannot open event file {}: {error}", path.display())
            })?,
        )),
        None => None,
    };
    let fd_sink = match (cli.events_fd, file_sink.is_some()) {
        (Some(fd), false) if fd >= 0 => {
            let sink = std::sync::Arc::new(dump::FdEventSink::from_raw_fd(fd));
            let forwarded = std::sync::Arc::clone(&sink);
            dump::install_event_sink(Box::new(ForwardSink { inner: forwarded }));
            Some(sink)
        }
        _ => None,
    };
    if let Some(sink) = file_sink.as_ref() {
        dump::install_event_sink(Box::new(FileForwardSink {
            inner: std::sync::Arc::clone(sink),
        }));
    }
    let emit_events = jsonl || fd_sink.is_some() || file_sink.is_some();
    if jsonl {
        dump::configure_jsonl_stdout()?;
    }
    if emit_events {
        dump::emit_jsonl_event(
            "run_started",
            serde_json::json!({"command": command, "pid": std::process::id()}),
        );
        dump::emit_jsonl_event(
            "phase",
            serde_json::json!({"name":command,"status":"started"}),
        );
        dump::emit_jsonl_event(
            "log",
            serde_json::json!({"level":"info","message":format!("Starting {command}")}),
        );
    }
    let probe_mode = match cli.command.as_ref() {
        Some(Command::Dump(args)) => Some(args.probe_mode.label()),
        _ => None,
    };
    let result = dispatch(cli);
    if emit_events {
        if let Err(err) = &result {
            dump::emit_jsonl_event("error", serde_json::json!({"message": format!("{err:#}")}));
        }
        let (status, success, files, incomplete, attached_art) = match &result {
            Ok(Some(outcome)) => (
                outcome.status,
                outcome.status == "completed" && !outcome.incomplete,
                Some(outcome.files),
                outcome.incomplete,
                Some(outcome.attached_art),
            ),
            Ok(None) => ("completed", true, None, false, None),
            Err(_) => ("failed", false, None, true, None),
        };
        dump::emit_jsonl_event(
            "phase",
            serde_json::json!({"name": command, "status": status}),
        );
        dump::emit_jsonl_event(
            "run_finished",
            serde_json::json!({
                "status": status, "success": success,
                "reason": result.as_ref().ok().and_then(Option::as_ref).map(|o| o.stop_reason),
                "files": files, "incomplete": incomplete,
                "probe_mode": probe_mode,
                "attached_art": attached_art
            }),
        );
    }
    if let Some(sink) = fd_sink {
        sink.close_with_end_marker();
    }
    if let Some(sink) = file_sink {
        sink.close_with_end_marker();
    }
    result?;
    Ok(())
}

/// Adapter so `FileEventSink` can share the process-wide sink slot while `main`
/// keeps a handle for the end-of-stream marker.
struct FileForwardSink {
    inner: std::sync::Arc<dump::FileEventSink>,
}

impl dump::EventSink for FileForwardSink {
    fn on_event(&self, event: &str, run_id: &str, fields: &serde_json::Value) {
        self.inner.on_event(event, run_id, fields);
    }
}

/// Adapter so `FdEventSink` can be shared with the process-wide sink slot while
/// `main` keeps a handle for the end-of-stream marker.
struct ForwardSink {
    inner: std::sync::Arc<dump::FdEventSink>,
}

impl dump::EventSink for ForwardSink {
    fn on_event(&self, event: &str, run_id: &str, fields: &serde_json::Value) {
        self.inner.on_event(event, run_id, fields);
    }
}

fn command_name(command: &Command) -> &'static str {
    match command {
        Command::Dump(_) => "dump",
        Command::Fix(_) => "fix",
        Command::DumpSo(_) => "dumpso",
        Command::FixSo(_) => "fixso",
        Command::Repair(_) => "repair",
        Command::Offsets(_) => "offsets",
    }
}

fn dispatch(cli: Cli) -> Result<Option<dump::RunOutcome>> {
    match cli.command {
        None => Ok(None),
        Some(Command::Fix(args)) => fix::fix_dex_directory_with(
            &args.dir,
            fix::FixOptions {
                force_mismatch: args.force_mismatch,
                dedup: false,
            },
        )
        .map(|()| None),
        Some(Command::DumpSo(args)) => {
            let uid = match (args.uid, args.name.as_deref()) {
                (Some(uid), _) if uid != 0 => uid,
                (_, Some(pkg)) => {
                    let uid = platform::lookup_uid_by_package_name(pkg)?;
                    println!("[+] Resolved UID {uid} from package {pkg:?}");
                    uid
                }
                _ => anyhow::bail!("either --uid or --name must be provided"),
            };
            let watch_timeout = (args.watch_timeout != 0)
                .then(|| std::time::Duration::from_secs(args.watch_timeout));
            let config = so::DumpSoConfig {
                uid,
                lib_filter: args.lib,
                out: args.out,
                include_anon: args.anon && !args.no_anon,
                include_system: args.include_system,
                auto_fix: args.auto_fix && !args.no_auto_fix,
                watch: args.watch,
                watch_interval: std::time::Duration::from_secs(args.watch_interval),
                watch_timeout,
            };
            so::run(config).map(|()| None)
        }
        Some(Command::FixSo(args)) => {
            let (injected, target) = match args.symbols.as_deref() {
                Some(sf) => {
                    let syms = so_fix::parse_symbol_file(sf)?;
                    let target = so_fix::module_stem_from_symbols_file(sf);
                    if target.is_empty() {
                        println!(
                            "[+] Loaded {} symbol(s) from {}; couldn't infer target module, will inject into every .so",
                            syms.len(),
                            sf.display()
                        );
                    } else {
                        println!(
                            "[+] Loaded {} symbol(s) from {} (target module {target:?})",
                            syms.len(),
                            sf.display()
                        );
                    }
                    (syms, target)
                }
                None => (Vec::new(), String::new()),
            };
            so_fix::fix_so_directory(&args.dir, &injected, &target).map(|()| None)
        }
        Some(Command::Repair(args)) => fix::repair_directory(
            &args.dir,
            args.code_records.as_deref(),
            fix::FixOptions {
                force_mismatch: args.force_mismatch,
                dedup: !args.no_dedup,
            },
        )
        .map(|()| None),
        Some(Command::Offsets(args)) => {
            let targets = if args.json {
                art::find_art_offsets_quiet(&args.libart, args.execute_offset, args.nterp_offset)
            } else {
                art::find_art_offsets(&args.libart, args.execute_offset, args.nterp_offset)
            }
            .with_context(|| format!("failed to parse {}", args.libart.display()))?;
            let runtime_layout = match args.art_layout {
                Some(layout) => layout,
                None => art::resolve_runtime_layout(&args.libart).with_context(|| {
                    format!("failed to resolve ART layout for {}", args.libart.display())
                })?,
            };
            if args.json {
                serde_json::to_writer_pretty(
                    std::io::stdout(),
                    &OffsetsJson {
                        execute: targets.execute,
                        execute_nterp_impl: targets.execute_nterp,
                        execute_nterp_with_clinit_impl: targets.execute_nterp_with_clinit,
                        verify_class: targets.verify_class,
                        dex_file_ctor: targets.dex_file_ctor,
                        register_dex_file: targets.register_dex_file,
                        nterp_op_invoke: targets.nterp_invoke_addrs,
                        runtime_layout,
                        android_16_notes: "android16-release keeps arm64 ExecuteNterpWithClinitImpl branching into ExecuteNterpImpl and ArtMethod::data_ as runtime CodeItem*",
                    },
                )?;
                println!();
            } else {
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
                    "nterp_op_invoke_*: {} target(s)",
                    targets.nterp_invoke_addrs.len()
                );
                println!("ART runtime layout: {}", runtime_layout.summary());
            }
            Ok(None)
        }
        Some(Command::Dump(args)) => {
            let auto_fix = args.auto_fix && !args.no_auto_fix;
            let uid = match (args.uid, args.name.as_deref()) {
                (Some(uid), _) if uid != 0 => uid,
                (_, Some(pkg)) => {
                    let uid = platform::lookup_uid_by_package_name(pkg)?;
                    println!("[+] Resolved UID {uid} from package {pkg:?}");
                    uid
                }
                _ => anyhow::bail!("either --uid or --name must be provided"),
            };

            let subdir = if let Some(pkg) = args.name.as_deref() {
                platform::sanitize_path_component(pkg)
            } else if let Some(pid) = args.pid {
                platform::package_name_from_pid(pid)
                    .map(|n| platform::sanitize_path_component(&n))
                    .unwrap_or_else(|| format!("pid_{pid}"))
            } else {
                format!("uid_{uid}")
            };
            let out_dir = if args.exact_output {
                args.out
            } else {
                args.out.join(&subdir)
            };
            println!("[+] Output directory: {}", out_dir.display());

            let config = dump::DumpConfig {
                uid,
                pid: args.pid,
                package_name: args.name,
                libart: args.libart,
                out: out_dir,
                trace: args.trace,
                auto_fix,
                execute_offset: args.execute_offset,
                nterp_offset: args.nterp_offset,
                register_natives_offset: args.register_natives_offset,
                runtime_layout: args.art_layout,
                debug_layout: args.debug_layout,
                code_item_fallback: !args.no_code_item_fallback,
                maps_scan: !args.no_maps_scan,
                native_buffer_scan: args.native_buffer_scan,
                native_elf_scan: args.native_elf_scan,
                early_attach: args.early_attach,
                auto_stop: args.auto_stop && !args.no_auto_stop,
                wait_for_target: args.wait_for_target,
                control_file: args.control_file,
                probe_mode: args.probe_mode.into(),
                libc: args.libc,
            };
            dump::run(config).map(Some)
        }
    }
}

fn parse_u64(s: &str) -> Result<u64, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|err| err.to_string())
    } else {
        s.parse::<u64>().map_err(|err| err.to_string())
    }
}

fn parse_u32(s: &str) -> Result<u32, String> {
    let value = parse_u64(s)?;
    u32::try_from(value).map_err(|_| format!("{s} is larger than u32"))
}

fn parse_art_layout(s: &str) -> Result<art::ArtRuntimeLayout, String> {
    let parts = s
        .split(',')
        .map(str::trim)
        .map(parse_u32)
        .collect::<Result<Vec<_>, _>>()?;
    let [
        shadow_frame_method_offset,
        art_method_declaring_class_offset,
        art_method_dex_method_index_offset,
        art_method_data_offset,
        class_dex_cache_offset,
        dex_cache_dex_file_offset,
        dex_file_begin_offset,
        dex_header_file_size_offset,
        code_item_insns_size_offset,
        code_item_insns_offset,
    ]: [u32; 10] = parts.try_into().map_err(|parts: Vec<u32>| {
        format!(
            "expected 10 comma-separated offsets, got {}",
            parts.len()
        )
    })?;

    Ok(art::ArtRuntimeLayout {
        shadow_frame_method_offset,
        art_method_declaring_class_offset,
        art_method_dex_method_index_offset,
        art_method_data_offset,
        class_dex_cache_offset,
        dex_cache_dex_file_offset,
        dex_file_begin_offset,
        dex_header_file_size_offset,
        code_item_insns_size_offset,
        code_item_insns_offset,
    })
}

fn print_target(name: &str, target: Option<art::ResolvedTarget>) {
    match target {
        Some(target) => println!("{name}: 0x{:x} ({})", target.addr, target.source),
        None => println!("{name}: not found"),
    }
}
