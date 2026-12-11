#![allow(non_snake_case)]

use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolEvent {
    pub run_id: Option<String>,
    pub event: String,
    pub message: Option<String>,
    pub stage: Option<String>,
    pub path: Option<String>,
    pub kind: Option<String>,
    pub bytes: Option<u64>,
    pub sha256: Option<String>,
    pub validation: Option<String>,
    pub success: Option<bool>,
}

impl ProtocolEvent {
    pub fn parse_jsonl(line: &str) -> Option<Self> {
        let value: Value = serde_json::from_str(line).ok()?;
        let object = value.as_object()?;
        if object.get("schema_version")?.as_u64()? != 1 {
            return None;
        }
        let event = object.get("event")?.as_str()?.to_owned();
        Some(Self {
            run_id: object
                .get("run_id")
                .and_then(Value::as_str)
                .map(str::to_owned),
            event,
            message: object
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_owned),
            stage: object
                .get("stage")
                .or_else(|| object.get("name"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            path: object
                .get("path")
                .and_then(Value::as_str)
                .map(str::to_owned),
            kind: object
                .get("kind")
                .and_then(Value::as_str)
                .map(str::to_owned),
            bytes: object.get("bytes").and_then(Value::as_u64),
            sha256: object
                .get("sha256")
                .and_then(Value::as_str)
                .map(str::to_owned),
            validation: object
                .get("validation")
                .and_then(Value::as_str)
                .map(str::to_owned),
            success: object.get("success").and_then(Value::as_bool),
        })
    }

    #[cfg(target_os = "android")]
    fn display_text(&self) -> String {
        self.message
            .clone()
            .or_else(|| self.stage.clone())
            .or_else(|| self.path.clone())
            .unwrap_or_else(|| match self.event.as_str() {
                "run_started" => "采集程序已启动".into(),
                "run_finished" => "采集程序已结束".into(),
                "artifact" => "已记录产物".into(),
                event => event_label(event).into(),
            })
    }
}

#[cfg(target_os = "android")]
fn event_label(event: &str) -> &'static str {
    match event {
        "run_started" => "开始运行",
        "run_finished" => "运行结束",
        "progress" => "进度",
        "log" => "日志",
        "artifact" => "产物",
        "warning" => "警告",
        "error" => "错误",
        "phase" => "阶段",
        _ => "事件",
    }
}

pub fn is_valid_package_name(value: &str) -> bool {
    let mut segments = value.split('.');
    let valid_segment = |segment: &str| {
        !segment.is_empty()
            && segment
                .chars()
                .next()
                .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
            && segment
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
    };
    segments.next().is_some_and(valid_segment) && segments.all(valid_segment)
}

/// Small self-contained SHA-256 implementation keeps the host test path free of Android crates.
#[allow(dead_code, clippy::chunks_exact_to_as_chunks)]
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
    let mut state = [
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
    let mut padded = input.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut words = [0u32; 64];
        for (index, bytes) in chunk.chunks_exact(4).take(16).enumerate() {
            words[index] = u32::from_be_bytes(bytes.try_into().expect("four byte word"));
        }
        for index in 16..64 {
            let x = words[index - 15];
            let y = words[index - 2];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for index in 0..64 {
            let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(sum1)
                .wrapping_add(choose)
                .wrapping_add(K[index])
                .wrapping_add(words[index]);
            let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let t2 = sum0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
    state.iter().map(|word| format!("{word:08x}")).collect()
}

#[cfg(target_os = "android")]
#[path = "liquid_glass.rs"]
mod liquid_glass;

// The picker's sorting/filtering rules are pure Rust and run on the host too,
// so their tests do not need an Android target or NDK linker. On non-Android
// builds only the tests reference them.
#[path = "app_index.rs"]
#[cfg_attr(not(test), allow(dead_code))]
mod app_index;

#[cfg(target_os = "android")]
#[path = "app_list.rs"]
mod app_list;

// Pipe plumbing for the privileged runner's event stream. Pure libc, so the
// framing tests also run on the host.
#[path = "event_pipe.rs"]
#[cfg_attr(not(test), allow(dead_code))]
mod event_pipe;

#[cfg(target_os = "android")]
mod android {
    use super::app_list::{self, AppListRequest, InstalledApp};
    use super::event_label;
    use super::event_pipe;
    use super::liquid_glass;
    use super::liquid_glass::{LiquidGlass, SpringBubble};
    use super::{is_valid_package_name, sha256_hex, ProtocolEvent, Value};
    use android_activity::ndk::asset::AssetManager;
    use eframe::egui::{self, Align, Color32, FontId, Layout, RichText, Stroke, Vec2};
    use std::ffi::CString;
    use std::fs::{self, OpenOptions};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::thread;
    use std::time::Duration;
    use winit::platform::android::activity::AndroidApp;

    const RUNNER_ASSET: &str = "eBPFDexDumper";
    const RUNNER_CHECKSUM_ASSET: &str = "eBPFDexDumper.sha256";
    const MAX_RUNNER_BYTES: usize = 128 * 1024 * 1024;
    const MAX_EVENT_BYTES: usize = 1024 * 1024;
    const MAX_LOG_LINES: usize = 300;

    #[derive(Clone, Debug)]
    struct ArtifactRow {
        name: String,
        path: PathBuf,
        kind: String,
        category: String,
        bytes: u64,
        sha256: Option<String>,
        validation: String,
        complete: bool,
        missing_ranges: Vec<(u64, u64)>,
    }

    #[derive(Clone, Debug)]
    struct EventRow {
        run_id: Option<String>,
        event: String,
        message: String,
        detail: String,
        at: String,
        path: Option<PathBuf>,
    }

    enum ProcessMessage {
        /// One decoded JSON event frame from the runner's event pipe.
        Event(String),
        /// One line of diagnostics from the runner's stdout/stderr.
        Diagnostic(String),
    }

    struct RunnerSession {
        child: Child,
        messages: Receiver<ProcessMessage>,
        runner_path: PathBuf,
        ready: bool,
        stop_sent: bool,
    }

    impl RunnerSession {
        /// Starts the privileged runner with its own event pipe.
        ///
        /// `su -c` receives a plain command line (no shell pipeline, no reader
        /// loop, no JSON on stdout). The runner writes length-prefixed event
        /// frames into an inherited descriptor and reads stop requests from its
        /// stdin, so the UI never parses text and a stray `println!` in the core
        /// cannot corrupt the event stream.
        fn spawn(
            app: &AndroidApp,
            package: &str,
            output: &Path,
            trace: bool,
            probe_mode: &str,
            auto_fix: bool,
            native_elf_scan: bool,
        ) -> Result<Self, String> {
            let runner_path = materialize_runner(app)?;
            let (pipe, write_fd) = event_pipe::EventPipe::new()
                .map_err(|error| format!("无法建立事件管道：{error}"))?;
            event_pipe::make_inheritable(write_fd)
                .map_err(|error| format!("无法让采集程序继承事件管道：{error}"))?;

            let mut args = vec![
                "dump".to_owned(),
                "-n".to_owned(),
                package.to_owned(),
                "-o".to_owned(),
                output.display().to_string(),
                "--probe-mode".to_owned(),
                probe_mode.to_owned(),
            ];
            if trace {
                args.push("--trace".into());
            }
            if !auto_fix {
                args.push("--no-auto-fix".into());
            }
            if native_elf_scan {
                args.push("--native-elf-scan".into());
            }
            let command = format!(
                "exec {linker} {runner} {args}",
                linker = "/system/bin/linker64",
                runner = shell_quote(&runner_path.display().to_string()),
                args = args
                    .iter()
                    .cloned()
                    .map(|part| shell_quote(&part))
                    .collect::<Vec<_>>()
                    .join(" "),
            );
            // `su` hands the child a fixed set of descriptors (stdin/stdout/stderr)
            // rather than inheriting arbitrary ones, so the write end travels as
            // fd 0 and the runner adopts it before reading stop requests. A
            // `3>&N` redirect across the `su` boundary fails with EBADF.
            let writer = event_pipe::take_writer(write_fd);
            let mut child = Command::new("su")
                .arg("-c")
                // The event pipe is fd 0 in the child: `su` gives it a fixed
                // descriptor set, so the pipe travels as the runner's stdin.
                .arg(format!("exec {command} --events-fd 0"))
                .stdin(Stdio::from(writer))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|error| format!("无法启动特权采集程序：{error}"))?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| "无法访问采集程序诊断流".to_owned())?;
            let stderr = child
                .stderr
                .take()
                .ok_or_else(|| "无法访问采集程序错误流".to_owned())?;
            // The parent must not keep its own write end open, or it would never
            // observe end-of-stream after the runner exits. The child duplicated
            // the descriptor before `exec`, so closing it here is safe.
            event_pipe::close_raw(write_fd);

            let (sender, messages) = mpsc::channel();
            spawn_reader(stdout, sender.clone());
            spawn_reader(stderr, sender.clone());
            spawn_event_reader(pipe.into_reader(), sender);
            Ok(Self {
                child,
                messages,
                runner_path,
                ready: false,
                stop_sent: false,
            })
        }

        /// Asks the runner to stop.
        ///
        /// The core installs SIGTERM/SIGINT handlers that call its internal
        /// `request_stop`, which detaches probes, drains the event queue and exits
        /// cleanly. Sending the signal therefore replaces the old stdin control
        /// channel, which the event pipe now occupies.
        fn request_stop(&mut self) -> Result<(), String> {
            if self.stop_sent {
                return Ok(());
            }
            self.stop_sent = true;
            match self.child.id() {
                id if id == 0 => Ok(()),
                id => {
                    // SAFETY: kill(2) with a positive pid only signals that process.
                    if unsafe { libc::kill(id as libc::pid_t, libc::SIGTERM) } != 0 {
                        return Err(format!(
                            "无法向采集程序发送停止信号：{}",
                            std::io::Error::last_os_error()
                        ));
                    }
                    Ok(())
                }
            }
        }

        fn poll(&mut self) -> Vec<ProcessMessage> {
            self.messages.try_iter().collect()
        }

        fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>, String> {
            self.child.try_wait().map_err(|error| error.to_string())
        }
    }

    impl Drop for RunnerSession {
        fn drop(&mut self) {
            while self.child.try_wait().ok().flatten().is_none() && !self.ready {
                match self.messages.recv_timeout(Duration::from_millis(100)) {
                    Ok(ProcessMessage::Event(line)) => {
                        if let Some(event) = ProtocolEvent::parse_jsonl(&line) {
                            if event.event == "progress" && event.stage.as_deref() == Some("ready")
                            {
                                self.ready = true;
                            }
                        }
                    }
                    Ok(ProcessMessage::Diagnostic(_)) | Err(_) => {}
                }
            }
            if self.ready && self.child.try_wait().ok().flatten().is_none() {
                let _ = self.request_stop();
            }
            let _ = self.child.wait();
            cleanup_runner(&self.runner_path);
        }
    }

    /// Forwards one diagnostic stream (runner stdout or stderr) to the UI.
    fn spawn_reader<R: Read + Send + 'static>(reader: R, sender: Sender<ProcessMessage>) {
        thread::spawn(move || {
            let mut reader = BufReader::new(reader);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if line.len() > MAX_EVENT_BYTES {
                            let warning = "采集程序诊断输出超出大小上限，已丢弃。".to_owned();
                            let _ = sender.send(ProcessMessage::Diagnostic(warning));
                            continue;
                        }
                        let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
                        if sender.send(ProcessMessage::Diagnostic(trimmed)).is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }

    /// Reads length-prefixed event frames from the runner's event pipe.
    ///
    /// A framing error is reported as a diagnostic and ends the reader: a
    /// half-frame must never be parsed as a complete event.
    fn spawn_event_reader<R: Read + Send + 'static>(mut reader: R, sender: Sender<ProcessMessage>) {
        thread::spawn(move || loop {
            match event_pipe::read_frame(&mut reader) {
                Ok(Some(payload)) => {
                    let text = String::from_utf8_lossy(&payload).into_owned();
                    if sender.send(ProcessMessage::Event(text)).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    let _ = sender.send(ProcessMessage::Diagnostic(format!(
                        "事件管道读取失败，已停止接收事件：{error}"
                    )));
                    break;
                }
            }
        });
    }

    fn materialize_runner(app: &AndroidApp) -> Result<PathBuf, String> {
        let base = app
            .internal_data_path()
            .ok_or_else(|| "应用私有存储目录不可用".to_owned())?;
        let runner_dir = base.join("runner");
        fs::create_dir_all(&runner_dir)
            .map_err(|error| format!("无法准备采集程序的私有存储：{error}"))?;
        let mut binary = read_asset(&app.asset_manager(), RUNNER_ASSET)?;
        if binary.len() > MAX_RUNNER_BYTES {
            binary.fill(0);
            return Err("随包采集程序超过允许大小".into());
        }
        let checksum = String::from_utf8(read_asset(&app.asset_manager(), RUNNER_CHECKSUM_ASSET)?)
            .map_err(|_| "采集程序校验信息不是有效 UTF-8 文本".to_owned())?;
        let expected = checksum.split_whitespace().next().unwrap_or_default();
        if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            binary.fill(0);
            return Err("采集程序校验信息格式无效".into());
        }
        let actual = sha256_hex(&binary);
        if !actual.eq_ignore_ascii_case(expected) {
            binary.fill(0);
            return Err("采集程序 SHA-256 与校验清单不一致".into());
        }

        let path = runner_dir.join(RUNNER_ASSET);
        let staging = runner_dir.join("eBPFDexDumper.tmp");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&staging)
            .map_err(|error| format!("无法暂存私有采集程序：{error}"))?;
        file.write_all(&binary)
            .and_then(|_| file.sync_all())
            .map_err(|error| format!("无法写入私有采集程序：{error}"))?;
        drop(file);
        binary.fill(0);
        fs::rename(&staging, &path).map_err(|error| format!("无法发布私有采集程序：{error}"))?;
        Ok(path)
    }

    fn read_asset(manager: &AssetManager, name: &str) -> Result<Vec<u8>, String> {
        let name = CString::new(name).map_err(|_| "随包资源路径无效".to_owned())?;
        let mut asset = manager
            .open(&name)
            .ok_or_else(|| "缺少必需的采集程序资源".to_owned())?;
        let length = asset.length();
        if length > MAX_RUNNER_BYTES {
            return Err("随包采集程序资源超过允许大小".into());
        }
        let mut bytes = Vec::with_capacity(length);
        asset
            .read_to_end(&mut bytes)
            .map_err(|error| format!("无法读取随包采集程序资源：{error}"))?;
        Ok(bytes)
    }

    fn shell_quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "'\\''"))
    }

    fn cleanup_runner(path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = fs::remove_file(path);
            let _ = fs::remove_file(parent.join("eBPFDexDumper.tmp"));
            let _ = fs::remove_dir(parent);
        }
    }

    struct DexScopeApp {
        app: AndroidApp,
        tab: usize,
        package: String,
        output: String,
        mode: usize,
        trace: bool,
        auto_fix: bool,
        native_elf: bool,
        status: String,
        events: Vec<EventRow>,
        artifacts: Vec<ArtifactRow>,
        runner: Option<RunnerSession>,
        stop_requested: bool,
        run_id: Option<String>,
        run_started: Option<std::time::Instant>,
        event_count: u64,
        selected_run: Option<String>,
        selected_artifact: Option<PathBuf>,
        scan_message: String,
        show_quick: bool,
        apps: Vec<InstalledApp>,
        app_query: String,
        app_list_request: Option<AppListRequest>,
        app_list_error: Option<String>,
        app_list_loading: bool,
        show_system_apps: bool,
        picker_open: bool,
        picker_scroll_to_package: Option<String>,
        liquid_glass: LiquidGlass,
        bubble: SpringBubble,
    }

    impl DexScopeApp {
        fn new(app: AndroidApp) -> Self {
            let base = app
                .internal_data_path()
                .unwrap_or_else(|| PathBuf::from("/data/local/tmp"));
            let output = base.join("dumps");
            let mut this = Self {
                app,
                tab: 0,
                package: String::new(),
                output: output.display().to_string(),
                mode: 0,
                trace: false,
                auto_fix: true,
                native_elf: false,
                status: "空闲".into(),
                events: Vec::new(),
                artifacts: Vec::new(),
                runner: None,
                stop_requested: false,
                run_id: None,
                run_started: None,
                event_count: 0,
                selected_run: None,
                selected_artifact: None,
                scan_message: "尚未扫描输出目录".into(),
                show_quick: false,
                apps: Vec::new(),
                app_query: String::new(),
                app_list_request: None,
                app_list_error: None,
                app_list_loading: false,
                show_system_apps: false,
                picker_open: false,
                picker_scroll_to_package: None,
                liquid_glass: LiquidGlass::default(),
                bubble: SpringBubble::new(0.0, 4),
            };
            this.refresh_artifacts();
            this.refresh_app_list();
            this
        }

        /// Ask the runtime for the installed package list. The worker thread owns
        /// the JNI scope; the UI polls `app_list_request` in `update`.
        fn refresh_app_list(&mut self) {
            self.app_list_loading = true;
            self.app_list_error = None;
            self.app_list_request = Some(app_list::request_installed_apps(
                &self.app,
                self.show_system_apps,
            ));
        }

        fn poll_app_list(&mut self) {
            let Some(request) = &self.app_list_request else {
                return;
            };
            let Some(result) = request.try_take() else {
                return;
            };
            self.app_list_request = None;
            self.app_list_loading = false;
            match result {
                Ok(apps) => {
                    self.app_list_error = None;
                    self.apps = apps;
                }
                Err(error) => {
                    self.app_list_error = Some(error);
                }
            }
        }

        fn apps_matching_query(&self) -> Vec<InstalledApp> {
            let query = self.app_query.trim();
            self.apps
                .iter()
                .filter(|app| app.matches(query))
                .cloned()
                .collect()
        }

        fn selected_app(&self) -> Option<&InstalledApp> {
            let package = self.package.trim();
            self.apps.iter().find(|app| app.package == package)
        }

        fn start_run(&mut self) {
            let package = self.package.trim().to_owned();
            if !is_valid_package_name(&package) {
                self.status = "包名格式有误".into();
                self.push_log("请输入完整的 Android 包名，例如 com.example.app。");
                return;
            }
            let output = PathBuf::from(self.output.trim());
            if output.as_os_str().is_empty() {
                self.status = "请选择输出目录".into();
                return;
            }
            let mode = ["full", "lifecycle", "maps-only"][self.mode];
            self.status = "正在启动".into();
            self.run_id = None;
            self.run_started = Some(std::time::Instant::now());
            self.event_count = 0;
            self.push_log("正在准备校验过的采集程序…");
            match RunnerSession::spawn(
                &self.app,
                &package,
                &output,
                self.trace,
                mode,
                self.auto_fix,
                self.native_elf,
            ) {
                Ok(runner) => {
                    self.runner = Some(runner);
                    self.stop_requested = false;
                }
                Err(error) => {
                    self.status = "采集程序不可用".into();
                    self.push_log(&error);
                }
            }
        }

        fn request_stop(&mut self) {
            if let Some(runner) = &mut self.runner {
                if !runner.ready {
                    self.stop_requested = true;
                    self.status = "等待安全停止点".into();
                    return;
                }
                match runner.request_stop() {
                    Ok(()) => {
                        self.status = "正在停止".into();
                        self.push_log("已请求停止，正在收尾并排空当前事件。");
                    }
                    Err(error) => self.push_log(&error),
                }
            }
        }

        fn poll_runner(&mut self) {
            if self.runner.is_none() {
                return;
            }
            let messages = self
                .runner
                .as_mut()
                .map(RunnerSession::poll)
                .unwrap_or_default();
            for message in messages {
                match message {
                    ProcessMessage::Event(line) => {
                        if let Some(event) = ProtocolEvent::parse_jsonl(&line) {
                            self.apply_event(event);
                        } else {
                            self.push_log("已忽略格式无效或版本不支持的事件。");
                        }
                    }
                    ProcessMessage::Diagnostic(line) => {
                        if !line.is_empty() {
                            self.push_log(&line);
                        }
                    }
                }
            }
            let status = self
                .runner
                .as_mut()
                .and_then(|runner| runner.try_wait().ok().flatten());
            if let Some(status) = status {
                let success = status.success();
                self.status = if success {
                    "已完成"
                } else {
                    "采集程序已退出"
                }
                .into();
                self.push_log(if success {
                    "采集程序正常退出。"
                } else {
                    "采集程序异常退出，请查看原始错误日志。"
                });
                self.runner.take();
                self.refresh_artifacts();
            }
        }

        fn apply_event(&mut self, event: ProtocolEvent) {
            self.event_count = self.event_count.saturating_add(1);
            if event.event == "run_started" {
                self.run_id = event.run_id.clone();
                self.status = "正在初始化".into();
            }
            if event.event == "progress" && event.stage.as_deref() == Some("ready") {
                if let Some(runner) = &mut self.runner {
                    runner.ready = true;
                }
                self.status = "探针已就绪".into();
                if self.stop_requested {
                    self.request_stop();
                }
            } else if event.event == "progress" && event.stage.as_deref() == Some("capturing") {
                self.status = "正在采集".into();
            } else if event.event == "phase" {
                if let Some(stage) = &event.stage {
                    self.status = format!("阶段：{}", chinese_stage(stage));
                }
            } else if event.event == "run_finished" {
                self.status = if event.success == Some(false) {
                    "结束时有错误"
                } else {
                    "正在收尾"
                }
                .into();
            } else if event.event == "error" {
                self.status = "采集出错".into();
            }
            let run_id = event.run_id.clone().or_else(|| self.run_id.clone());
            let path = event.path.as_ref().map(PathBuf::from);
            if event.event == "artifact" {
                if let Some(path) = path.clone() {
                    let kind = event.kind.clone().unwrap_or_else(|| "未知".into());
                    self.artifacts.push(ArtifactRow {
                        name: path
                            .file_name()
                            .and_then(|v| v.to_str())
                            .unwrap_or("未知文件")
                            .to_owned(),
                        category: artifact_category(&path, &kind),
                        path,
                        kind,
                        bytes: event.bytes.unwrap_or(0),
                        sha256: event.sha256.clone(),
                        validation: event
                            .validation
                            .clone()
                            .unwrap_or_else(|| "未提供校验信息".into()),
                        complete: true,
                        missing_ranges: Vec::new(),
                    });
                }
            }
            if event.event == "warning" && event.kind.as_deref() == Some("dex-partial") {
                if let Some(path) = path.clone() {
                    self.add_partial_manifest(
                        &path,
                        event.kind.clone().unwrap_or_else(|| "残缺片段".into()),
                    );
                }
            }
            self.events.push(EventRow {
                run_id,
                event: event.event.clone(),
                message: event.display_text(),
                detail: event.stage.clone().unwrap_or_else(|| event.event.clone()),
                at: elapsed_label(self.run_started),
                path,
            });
            self.trim_events();
        }

        fn add_partial_manifest(&mut self, path: &Path, kind: String) {
            let manifest = if path.extension().is_some_and(|e| e == "json") {
                path.to_path_buf()
            } else {
                path.with_extension("json")
            };
            let Ok(text) = fs::read_to_string(&manifest) else {
                return;
            };
            let Ok(value) = serde_json::from_str::<Value>(&text) else {
                return;
            };
            let missing_ranges = value
                .get("missing_ranges")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|v| {
                    let p = v.as_array()?;
                    Some((p.first()?.as_u64()?, p.get(1)?.as_u64()?))
                })
                .collect::<Vec<_>>();
            let data_path = if path.extension().is_some_and(|e| e == "json") {
                path.with_extension("partial")
            } else {
                path.to_path_buf()
            };
            if self.artifacts.iter().any(|a| a.path == data_path) {
                return;
            }
            self.artifacts.push(ArtifactRow {
                name: data_path
                    .file_name()
                    .and_then(|v| v.to_str())
                    .unwrap_or("残缺片段")
                    .to_owned(),
                category: "残缺片段".into(),
                kind,
                bytes: fs::metadata(&data_path).map(|m| m.len()).unwrap_or(0),
                sha256: value
                    .get("sha256")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                validation: format!(
                    "已捕获 {}/{} 字节",
                    value
                        .get("captured_size")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    value
                        .get("expected_size")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                ),
                path: data_path,
                complete: false,
                missing_ranges,
            });
        }

        fn refresh_artifacts(&mut self) {
            let root = PathBuf::from(self.output.trim());
            self.artifacts = scan_artifact_tree(&root);
            self.scan_message = format!(
                "{} 个文件 · 完整 {} · 修复 {} · 残缺 {}",
                self.artifacts.len(),
                self.artifacts
                    .iter()
                    .filter(|r| r.complete && r.category == "原始 DEX")
                    .count(),
                self.artifacts
                    .iter()
                    .filter(|r| r.complete && r.category == "修复 DEX")
                    .count(),
                self.artifacts.iter().filter(|r| !r.complete).count()
            );
        }

        fn request_stop_for_exit(&mut self) {
            self.stop_requested = true;
        }

        fn trim_events(&mut self) {
            if self.events.len() > MAX_LOG_LINES {
                let n = self.events.len() - MAX_LOG_LINES;
                self.events.drain(0..n);
            }
        }

        fn push_log(&mut self, message: &str) {
            self.events.push(EventRow {
                run_id: self.run_id.clone(),
                event: "log".into(),
                message: message.to_owned(),
                detail: "采集程序输出".into(),
                at: elapsed_label(self.run_started),
                path: None,
            });
            self.trim_events();
        }

        /// Inline picker listing installed packages. Selecting an entry writes the
        /// package name into `self.package`, which is exactly what the runner needs.
        fn app_picker(
            &mut self,
            ui: &mut egui::Ui,
            ink: Color32,
            muted: Color32,
            surface: Color32,
        ) {
            let mut close = false;
            let mut chosen: Option<String> = None;
            let mut toggle_system = false;
            let mut refresh = false;
            frosted(ui, surface, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("关闭").clicked() {
                        close = true;
                    }
                    if ui.button("刷新列表").clicked() {
                        refresh = true;
                    }
                    let mut system = self.show_system_apps;
                    if ui.checkbox(&mut system, "包含系统应用").changed() {
                        self.show_system_apps = system;
                        toggle_system = true;
                    }
                });
                ui.add(
                    egui::TextEdit::singleline(&mut self.app_query)
                        .hint_text("搜索应用名或包名")
                        .desired_width(f32::INFINITY),
                );
                if self.app_list_loading {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().size(14.0).color(muted));
                        ui.label(RichText::new("正在读取已安装应用…").color(muted));
                    });
                }
                if let Some(error) = &self.app_list_error {
                    ui.label(
                        RichText::new(format!("应用列表不可用：{error}"))
                            .size(12.0)
                            .color(Color32::from_rgb(178, 58, 38)),
                    );
                }
                let rows = self.apps_matching_query();
                if rows.is_empty() && !self.app_list_loading {
                    ui.label(
                        RichText::new(if self.apps.is_empty() {
                            "没有读到已安装应用。"
                        } else {
                            "没有匹配的应用。"
                        })
                        .size(12.0)
                        .color(muted),
                    );
                }
                let current = self.package.trim().to_owned();
                let scroll_target = self.picker_scroll_to_package.take();
                egui::ScrollArea::vertical()
                    .id_salt("installed-app-picker")
                    .max_height(300.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for app in &rows {
                            let selected = app.package == current;
                            let response = ui.add_sized(
                                [ui.available_width(), 54.0],
                                egui::Button::new(
                                    RichText::new(format!("{}\n{}", app.label, app.subtitle()))
                                        .size(12.5)
                                        .color(if selected { Color32::WHITE } else { ink }),
                                )
                                .fill(if selected {
                                    Color32::from_rgb(164, 75, 18)
                                } else {
                                    Color32::from_rgb(255, 248, 242)
                                })
                                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(255, 226, 205)))
                                .corner_radius(egui::CornerRadius::same(14)),
                            );
                            if scroll_target.as_deref() == Some(app.package.as_str()) {
                                response.scroll_to_me(Some(Align::Center));
                            }
                            if response.clicked() {
                                chosen = Some(app.package.clone());
                            }
                        }
                    });
            });
            if let Some(package) = chosen {
                self.package = package;
                self.picker_open = false;
            } else if close {
                self.picker_open = false;
            } else if refresh || toggle_system {
                self.refresh_app_list();
            }
        }

        fn dashboard(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
            let ink = Color32::from_rgb(96, 49, 15);
            let muted = Color32::from_rgb(139, 96, 61);
            let primary = Color32::from_rgb(164, 75, 18);
            let surface = Color32::from_rgba_unmultiplied(255, 255, 255, 210);
            let r = ui.max_rect();
            let mut mesh = egui::Mesh::default();
            mesh.colored_vertex(r.left_top(), Color32::from_rgb(255, 237, 223));
            mesh.colored_vertex(r.right_top(), Color32::from_rgb(192, 224, 251));
            mesh.colored_vertex(r.right_bottom(), Color32::from_rgb(229, 242, 252));
            mesh.colored_vertex(r.left_bottom(), Color32::from_rgb(255, 229, 216));
            mesh.add_triangle(0, 1, 2);
            mesh.add_triangle(0, 2, 3);
            ui.painter().add(egui::Shape::mesh(mesh));
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("DEX 采集概览").size(34.0).strong().color(ink));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                            .size(12.0)
                            .color(muted),
                    );
                });
            });
            ui.add_space(8.0);
            let total = self.artifacts.len();
            let dex_total = self
                .artifacts
                .iter()
                .filter(|a| matches!(a.kind.as_str(), "dex" | "dex-partial"))
                .count();
            let dex = self
                .artifacts
                .iter()
                .filter(|a| a.complete && a.kind == "dex")
                .count();
            let repaired = self
                .artifacts
                .iter()
                .filter(|a| a.category.contains("修复"))
                .count();
            let partial = self.artifacts.iter().filter(|a| !a.complete).count();
            frosted(ui, surface, |ui| {
                let hero = ui.available_rect_before_wrap();
                let center = egui::pos2(hero.right() - 58.0, hero.top() + 70.0);
                for (radius, alpha) in [(35.0, 82), (51.0, 62), (67.0, 42)] {
                    ui.painter().circle_stroke(
                        center,
                        radius,
                        Stroke::new(
                            1.2_f32,
                            Color32::from_rgba_unmultiplied(255, 255, 255, alpha),
                        ),
                    );
                }
                ui.horizontal(|ui| {
                    hero_value(ui, "DEX 文件", &dex_total.to_string(), primary);
                    ui.add_space(14.0);
                    hero_value(ui, "完整 DEX", &dex.to_string(), ink);
                });
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    stat(ui, "已修复", &repaired.to_string(), ink, muted);
                    stat(ui, "残缺片段", &partial.to_string(), primary, muted);
                    stat(
                        ui,
                        "原生 ELF",
                        &self
                            .artifacts
                            .iter()
                            .filter(|a| a.category == "原生 ELF")
                            .count()
                            .to_string(),
                        ink,
                        muted,
                    );
                    stat(ui, "本次事件", &self.event_count.to_string(), ink, muted);
                });
            });
            ui.add_space(12.0);
            section_heading(ui, "当前任务", ink);
            frosted(ui, surface, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(if self.runner.is_some() {
                            "采集中"
                        } else {
                            "空闲"
                        })
                        .size(14.0)
                        .strong()
                        .color(primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(if self.runner.is_some() {
                                &self.status
                            } else {
                                "未运行"
                            })
                            .size(12.0)
                            .color(muted),
                        );
                    });
                });
                ui.add_space(6.0);
                ui.label(
                    RichText::new(if self.package.is_empty() {
                        "尚未开始"
                    } else {
                        self.package.trim()
                    })
                    .size(21.0)
                    .strong()
                    .color(ink),
                );
                ui.label(
                    RichText::new(format!(
                        "Android ARM64 · {}",
                        ["完整探针", "生命周期探针", "maps 扫描"][self.mode]
                    ))
                    .size(12.0)
                    .color(muted),
                );
                ui.add_space(10.0);
                let phase = self
                    .events
                    .iter()
                    .rev()
                    .find(|event| event.event == "progress")
                    .map(|event| event.detail.as_str())
                    .map(chinese_stage)
                    .unwrap_or(if self.runner.is_some() {
                        "准备探针"
                    } else {
                        "等待开始"
                    });
                let (track, _) = ui.allocate_exact_size(
                    Vec2::new(ui.available_width(), 8.0),
                    egui::Sense::hover(),
                );
                ui.painter()
                    .rect_filled(track, 4.0, Color32::from_rgb(255, 224, 206));
                ui.horizontal(|ui| {
                    if self.runner.is_some() {
                        ui.add(egui::Spinner::new().size(13.0).color(primary));
                    }
                    ui.label(
                        RichText::new(if self.runner.is_some() {
                            format!("{phase} · {} 条事件", self.event_count)
                        } else {
                            self.status.clone()
                        })
                        .size(12.0)
                        .color(muted),
                    );
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("目标应用").size(12.0).color(muted));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let hint = if self.app_list_loading {
                            "正在读取应用列表".to_owned()
                        } else {
                            format!("{} 个已安装应用", self.apps.len())
                        };
                        ui.label(RichText::new(hint).size(11.0).color(muted));
                    });
                });
                let selected_label = self
                    .selected_app()
                    .map(|app| app.label.clone())
                    .unwrap_or_else(|| "选择已安装的应用".to_owned());
                let selected_hint = self
                    .selected_app()
                    .map(|app| app.package.clone())
                    .unwrap_or_else(|| {
                        if self.apps.is_empty() {
                            "点击后读取已安装应用".to_owned()
                        } else {
                            format!("共 {} 个应用可选", self.apps.len())
                        }
                    });
                if ui
                    .add_sized(
                        [ui.available_width(), 62.0],
                        egui::Button::new(
                            RichText::new(format!("{selected_label}\n{selected_hint}"))
                                .size(14.0)
                                .color(ink),
                        )
                        .fill(Color32::from_rgb(255, 243, 233))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(255, 217, 194)))
                        .corner_radius(egui::CornerRadius::same(18)),
                    )
                    .clicked()
                {
                    self.picker_open = !self.picker_open;
                    if self.picker_open && self.apps.is_empty() && !self.app_list_loading {
                        self.refresh_app_list();
                    }
                }
                if self.picker_open {
                    self.app_picker(ui, ink, muted, surface);
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    let gap = 10.0;
                    let half = (ui.available_width() - gap) / 2.0;
                    let label = if self.runner.is_some() {
                        "停止采集"
                    } else {
                        "开始采集"
                    };
                    if ui
                        .add_sized(
                            [half, 54.0],
                            egui::Button::new(
                                RichText::new(label)
                                    .size(17.0)
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(primary)
                            .corner_radius(egui::CornerRadius::same(26)),
                        )
                        .clicked()
                    {
                        if self.runner.is_some() {
                            self.request_stop()
                        } else {
                            self.start_run()
                        }
                    }
                    ui.add_space(gap);
                    if ui
                        .add_sized(
                            [half, 54.0],
                            egui::Button::new(RichText::new("快速状态").strong().color(ink))
                                .fill(Color32::from_rgb(255, 224, 206))
                                .corner_radius(egui::CornerRadius::same(26)),
                        )
                        .clicked()
                    {
                        self.show_quick = !self.show_quick;
                    }
                });
            });
            ui.add_space(12.0);
            section_heading(ui, "本次运行", ink);
            frosted(ui, surface, |ui| {
                ui.horizontal_wrapped(|ui| {
                    stat(ui, "事件", &self.event_count.to_string(), ink, muted);
                    stat(
                        ui,
                        "完整产物",
                        &self
                            .artifacts
                            .iter()
                            .filter(|a| a.complete)
                            .count()
                            .to_string(),
                        ink,
                        muted,
                    );
                    stat(
                        ui,
                        "错误",
                        &self
                            .events
                            .iter()
                            .filter(|e| e.event == "error")
                            .count()
                            .to_string(),
                        primary,
                        muted,
                    );
                });
                ui.label(
                    RichText::new(format!(
                        "自动修复 {} · 原生 ELF {} · 方法追踪 {}",
                        on_off(self.auto_fix),
                        on_off(self.native_elf),
                        on_off(self.trace)
                    ))
                    .size(12.0)
                    .color(muted),
                );
            });
            ui.add_space(12.0);
            section_heading(ui, "长期统计", ink);
            frosted(ui, surface, |ui| {
                ui.label(RichText::new(&self.scan_message).size(12.0).color(muted));
                ui.horizontal_wrapped(|ui| {
                    stat(ui, "原始 DEX", &dex.to_string(), ink, muted);
                    stat(ui, "修复件", &repaired.to_string(), ink, muted);
                    stat(ui, "残缺件", &partial.to_string(), primary, muted);
                    stat(ui, "全部文件", &total.to_string(), ink, muted);
                });
            });
            ui.add_space(12.0);
            section_heading(ui, "本次运行日志", ink);
            self.log_panel(ui, ctx, true);
        }

        fn results(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
            let ink = Color32::from_rgb(96, 49, 15);
            let muted = Color32::from_rgb(139, 96, 61);
            let surface = Color32::from_rgba_unmultiplied(255, 255, 255, 210);
            self.paint_ambient(ui);
            ui.add_space(14.0);
            ui.heading(RichText::new("产物明细").color(ink));
            ui.label(
                RichText::new("只显示所选输出目录中的真实文件。残缺片段与完整产物分开列出。")
                    .size(12.0)
                    .color(muted),
            );
            ui.horizontal(|ui| {
                if ui.button("重新扫描").clicked() {
                    self.refresh_artifacts();
                }
                ui.label(RichText::new(&self.scan_message).size(11.0).color(muted));
            });
            if let Some(path) = self.selected_artifact.clone() {
                if ui.button("‹ 返回列表").clicked() {
                    self.selected_artifact = None;
                }
                if let Some(a) = self.artifacts.iter().find(|a| a.path == path) {
                    frosted(ui, surface, |ui| {
                        ui.heading(RichText::new(&a.name).color(ink));
                        ui.label(format!("分类：{} · 类型：{}", a.category, a.kind));
                        ui.label(format!("大小：{} 字节 · 校验：{}", a.bytes, a.validation));
                        ui.label(format!("路径：{}", a.path.display()));
                        if let Some(hash) = &a.sha256 {
                            ui.monospace(format!("SHA-256  {hash}"));
                        }
                        if !a.complete {
                            ui.label(
                                RichText::new("不完整片段，不能视为完整 DEX。")
                                    .strong()
                                    .color(Color32::from_rgb(165, 70, 18)),
                            );
                            for (s, e) in &a.missing_ranges {
                                ui.monospace(format!("缺失字节 {s}..{e}"));
                            }
                        }
                        if ui.button("复制路径").clicked() {
                            ctx.copy_text(a.path.display().to_string());
                        }
                    });
                }
                return;
            }
            for category in [
                "原始 DEX",
                "修复 DEX",
                "最终 DEX",
                "残缺片段",
                "原生 ELF",
                "其他文件",
            ] {
                let rows = self
                    .artifacts
                    .iter()
                    .filter(|a| a.category == category)
                    .cloned()
                    .collect::<Vec<_>>();
                if rows.is_empty() {
                    continue;
                }
                section_heading(ui, category, ink);
                for a in rows {
                    frosted(ui, surface, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(RichText::new(&a.name).strong().color(ink));
                                ui.label(
                                    RichText::new(format!(
                                        "{} · {} 字节 · {}",
                                        a.kind, a.bytes, a.validation
                                    ))
                                    .size(11.0)
                                    .color(muted),
                                );
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.button("详情").clicked() {
                                    self.selected_artifact = Some(a.path.clone());
                                }
                            });
                        });
                        if let Some(hash) = &a.sha256 {
                            ui.monospace(RichText::new(hash).size(9.0).color(muted));
                        }
                    });
                }
            }
            if self.artifacts.is_empty() {
                frosted(ui, surface, |ui| {
                    ui.label(RichText::new("尚无产物").strong().color(ink));
                    ui.label(
                        RichText::new("开始采集并生成文件后，明细会显示在这里。").color(muted),
                    );
                });
            }
        }

        fn settings(&mut self, ui: &mut egui::Ui) {
            let ink = Color32::from_rgb(96, 49, 15);
            let muted = Color32::from_rgb(139, 96, 61);
            let surface = Color32::from_rgba_unmultiplied(255, 255, 255, 210);
            self.paint_ambient(ui);
            ui.add_space(14.0);
            ui.heading(RichText::new("设置").color(ink));
            frosted(ui, surface, |ui| {
                ui.label(RichText::new("输出目录").strong().color(ink));
                ui.add(egui::TextEdit::singleline(&mut self.output).desired_width(f32::INFINITY));
                ui.label(
                    RichText::new("仅扫描此目录下的产物文件。")
                        .size(11.0)
                        .color(muted),
                );
                if ui.button("重新扫描").clicked() {
                    self.refresh_artifacts();
                }
            });
            frosted(ui, surface, |ui| {
                ui.label(RichText::new("探针模式").strong().color(ink));
                ui.radio_value(&mut self.mode, 0, "完整探针（ART、生命周期与 libc）");
                ui.radio_value(&mut self.mode, 1, "生命周期探针");
                ui.radio_value(&mut self.mode, 2, "maps 扫描");
                ui.checkbox(&mut self.trace, "记录方法追踪");
                ui.checkbox(&mut self.auto_fix, "采集后自动修复 DEX");
                ui.checkbox(&mut self.native_elf, "采集 原生 ELF（实验性）");
            });
            frosted(ui, surface, |ui| {
                ui.label(RichText::new("设备环境").strong().color(ink));
                ui.label(format!("ABI：{}", std::env::consts::ARCH));
                let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
                    .unwrap_or_else(|_| "未知".into());
                ui.label(format!("内核：{}", kernel.trim()));
                ui.label("提权仅在启动采集程序时经 su 请求；本页不单独提权探测。");
                ui.label("采集程序复制到应用私有目录并核验 SHA-256 后启动。");
                ui.label("不支持启动目标应用、修改系统策略、挂载或清理 OAT。");
            });
            frosted(ui, surface, |ui| {
                ui.label(RichText::new("快速状态面板").strong().color(ink));
                ui.label(
                    RichText::new("应用内快速状态，不申请系统悬浮窗权限，也不在后台常驻。")
                        .size(12.0)
                        .color(muted),
                );
            });
        }

        fn records_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
            let ink = Color32::from_rgb(96, 49, 15);
            let muted = Color32::from_rgb(139, 96, 61);
            let surface = Color32::from_rgba_unmultiplied(255, 255, 255, 210);
            self.paint_ambient(ui);
            ui.add_space(14.0);
            ui.heading(RichText::new("本次运行记录").color(ink));
            ui.label(
                RichText::new("日志仅保留至应用关闭。")
                    .size(12.0)
                    .color(muted),
            );
            let ids = self
                .events
                .iter()
                .filter_map(|e| e.run_id.clone())
                .collect::<std::collections::BTreeSet<_>>();
            if let Some(id) = self.selected_run.clone() {
                if ui.button("‹ 返回").clicked() {
                    self.selected_run = None;
                }
                let rows = self
                    .events
                    .iter()
                    .filter(|e| e.run_id.as_ref() == Some(&id))
                    .cloned()
                    .collect::<Vec<_>>();
                frosted(ui, surface, |ui| {
                    ui.label(
                        RichText::new(format!("运行 {} · {} 条事件", short_id(&id), rows.len()))
                            .strong()
                            .color(ink),
                    );
                    if ui.button("复制本次日志").clicked() {
                        ctx.copy_text(
                            rows.iter()
                                .map(|e| {
                                    format!("{} [{}] {}", e.at, event_label(&e.event), e.message)
                                })
                                .collect::<Vec<_>>()
                                .join("\n"),
                        );
                    }
                });
                for e in rows.iter().rev() {
                    frosted(ui, surface, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&e.at).size(10.0).color(muted));
                            ui.label(RichText::new(event_label(&e.event)).strong().color(ink));
                        });
                        ui.label(&e.message);
                        ui.label(RichText::new(&e.detail).size(11.0).color(muted));
                        if let Some(path) = &e.path {
                            ui.monospace(path.display().to_string());
                        }
                    });
                }
                return;
            }
            if ids.is_empty() {
                frosted(ui, surface, |ui| {
                    ui.label(RichText::new("暂无本次运行记录").strong().color(ink));
                    ui.label(RichText::new("开始采集后，可在此查看每次运行的日志。").color(muted));
                });
            }
            for id in ids.iter().rev() {
                let rows = self
                    .events
                    .iter()
                    .filter(|e| e.run_id.as_ref() == Some(id))
                    .collect::<Vec<_>>();
                frosted(ui, surface, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(format!("运行 {}", short_id(id)))
                                    .strong()
                                    .color(ink),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} 条事件 · {} 个产物",
                                    rows.len(),
                                    rows.iter().filter(|e| e.event == "artifact").count()
                                ))
                                .size(11.0)
                                .color(muted),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("查看详情").clicked() {
                                self.selected_run = Some(id.clone());
                            }
                        });
                    });
                });
            }
            section_heading(ui, "事件流", ink);
            self.log_panel(ui, ctx, false);
        }

        fn paint_ambient(&self, ui: &mut egui::Ui) {
            let r = ui.max_rect();
            let mut m = egui::Mesh::default();
            m.colored_vertex(r.left_top(), Color32::from_rgb(255, 237, 223));
            m.colored_vertex(r.right_top(), Color32::from_rgb(192, 224, 251));
            m.colored_vertex(r.right_bottom(), Color32::from_rgb(229, 242, 252));
            m.colored_vertex(r.left_bottom(), Color32::from_rgb(255, 229, 216));
            m.add_triangle(0, 1, 2);
            m.add_triangle(0, 2, 3);
            ui.painter().add(egui::Shape::mesh(m));
        }

        fn log_panel(&self, ui: &mut egui::Ui, ctx: &egui::Context, current: bool) {
            let ink = Color32::from_rgb(96, 49, 15);
            let muted = Color32::from_rgb(139, 96, 61);
            let surface = Color32::from_rgba_unmultiplied(255, 255, 255, 210);
            let mut rows = self
                .events
                .iter()
                .filter(|e| {
                    !current
                        || self
                            .run_id
                            .as_ref()
                            .map_or(true, |id| e.run_id.as_ref() == Some(id))
                })
                .rev()
                .take(if current { 6 } else { MAX_LOG_LINES })
                .cloned()
                .collect::<Vec<_>>();
            rows.reverse();
            frosted(ui, surface, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(if current { "最近事件" } else { "事件流" })
                            .strong()
                            .color(ink),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("复制日志").clicked() {
                            ctx.copy_text(
                                rows.iter()
                                    .map(|e| {
                                        format!(
                                            "{} [{}] {}",
                                            e.at,
                                            event_label(&e.event),
                                            e.message
                                        )
                                    })
                                    .collect::<Vec<_>>()
                                    .join("\n"),
                            );
                        }
                    });
                });
                ui.separator();
                if rows.is_empty() {
                    ui.label(RichText::new("暂无日志").color(muted));
                } else {
                    egui::ScrollArea::vertical()
                        .max_height(if current { 160.0 } else { 480.0 })
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for e in &rows {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(&e.at).size(10.0).color(muted));
                                    ui.label(
                                        RichText::new(event_label(&e.event)).strong().color(ink),
                                    );
                                    ui.label(RichText::new(&e.message).size(12.0).color(ink));
                                });
                            }
                        });
                }
            });
        }
    }

    impl Drop for DexScopeApp {
        fn drop(&mut self) {
            self.request_stop_for_exit();
            self.runner.take();
        }
    }

    impl eframe::App for DexScopeApp {
        fn on_exit(&mut self, gl: Option<&eframe::glow::Context>) {
            self.request_stop_for_exit();
            if let Some(gl) = gl {
                self.liquid_glass.destroy(gl);
            }
        }

        fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
            self.poll_runner();
            self.poll_app_list();
            if self.app_list_loading {
                ctx.request_repaint_after(Duration::from_millis(120));
            }
            let has_focus = ctx.input(|input| input.focused);
            if !has_focus && self.runner.is_some() && !self.stop_requested {
                self.request_stop();
            }
            let background = Color32::from_rgb(255, 237, 225);
            let surface = Color32::from_rgba_unmultiplied(255, 255, 255, 215);
            let text = Color32::from_rgb(96, 49, 15);
            ctx.set_visuals(egui::Visuals::light());
            ctx.style_mut(|style| {
                style.visuals.panel_fill = background;
                style.visuals.window_fill = surface;
                style.visuals.override_text_color = Some(text);
                style.visuals.widgets.inactive.bg_fill = Color32::from_rgb(255, 248, 242);
                style.visuals.widgets.hovered.bg_fill = Color32::from_rgb(255, 230, 213);
                style.visuals.selection.bg_fill = Color32::from_rgb(255, 221, 198);
                style.spacing.item_spacing = Vec2::new(10.0, 9.0);
            });
            if self.show_quick {
                egui::Area::new(egui::Id::new("quick-state"))
                    .anchor(egui::Align2::RIGHT_TOP, egui::vec2(-14.0, 18.0))
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        egui::Frame::new()
                            .fill(Color32::from_rgba_unmultiplied(255, 255, 255, 230))
                            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(255, 255, 255)))
                            .corner_radius(egui::CornerRadius::same(18))
                            .inner_margin(egui::Margin::same(12))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new("快速状态").strong());
                                    if ui.small_button("收起").clicked() {
                                        self.show_quick = false;
                                    }
                                });
                                ui.label(&self.status);
                                ui.label(format!(
                                    "{} 条事件 · {} 个文件",
                                    self.event_count,
                                    self.artifacts.len()
                                ));
                            });
                    });
            }

            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(background))
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            match self.tab {
                                0 => self.dashboard(ui, ctx),
                                1 => self.results(ui, ctx),
                                2 => self.records_page(ui, ctx),
                                _ => self.settings(ui),
                            }
                            ui.add_space(91.0);
                        });
                });
            egui::Area::new(egui::Id::new("navigation"))
                .anchor(egui::Align2::CENTER_BOTTOM, egui::vec2(0.0, -10.0))
                .order(egui::Order::Foreground)
                .movable(false)
                .show(ctx, |ui| {
                    let (bar, response) = ui.allocate_exact_size(
                        Vec2::new((ctx.content_rect().width() - 36.0).clamp(1.0, 440.0), 70.0),
                        egui::Sense::click_and_drag(),
                    );
                    let delta = ctx.input(|i| i.stable_dt).clamp(0.0, 0.05);
                    self.bubble.advance(delta);
                    let bubble = liquid_glass::bubble_rect(
                        bar,
                        4,
                        self.bubble.position(),
                        8.0,
                        4.0,
                        58.0,
                        self.bubble.velocity(),
                    );
                    if self.liquid_glass.last_error().is_none() {
                        ui.painter().add(self.liquid_glass.paint_layers_callback(
                            bar,
                            liquid_glass::GlassStyle::navigation_bar(),
                            bubble.map(|r| (r, liquid_glass::GlassStyle::selected_bubble())),
                        ));
                    } else {
                        ui.painter().rect_filled(
                            bar,
                            35.0,
                            Color32::from_rgba_unmultiplied(255, 250, 246, 231),
                        );
                        if let Some(bubble) = bubble {
                            ui.painter().rect_filled(
                                bubble,
                                30.0,
                                Color32::from_rgb(255, 228, 207),
                            );
                        }
                    }
                    let slot = bar.width() / 4.0;
                    if let Some(pointer) = response.interact_pointer_pos() {
                        if response.clicked() {
                            let selected =
                                ((pointer.x - bar.left()) / slot).floor().clamp(0.0, 3.0) as usize;
                            self.tab = selected;
                            self.bubble.set_target(selected as f32);
                        } else if response.dragged() {
                            let target = ((pointer.x - bar.left()) / slot - 0.5).clamp(0.0, 3.0);
                            let speed = ctx.input(|input| {
                                input.pointer.delta().x / input.stable_dt.max(0.001) / slot.max(1.0)
                            });
                            self.bubble.drag_to(target, speed);
                            self.tab = target.round() as usize;
                        }
                    }
                    if response.drag_stopped() {
                        self.bubble.set_target(self.tab as f32);
                    }
                    for (index, label) in ["仪表盘", "明细", "记录", "设置"].iter().enumerate()
                    {
                        let center = egui::pos2(
                            bar.left() + slot * (index as f32 + 0.5),
                            bar.center().y - 7.0,
                        );
                        let color = if self.tab == index {
                            Color32::from_rgb(130, 62, 18)
                        } else {
                            Color32::from_rgb(139, 96, 61)
                        };
                        let p = ui.painter();
                        match index {
                            0 => {
                                p.line_segment(
                                    [
                                        center + egui::vec2(-9.0, 0.0),
                                        center + egui::vec2(0.0, -8.0),
                                    ],
                                    Stroke::new(2.0_f32, color),
                                );
                                p.line_segment(
                                    [
                                        center + egui::vec2(0.0, -8.0),
                                        center + egui::vec2(9.0, 0.0),
                                    ],
                                    Stroke::new(2.0_f32, color),
                                );
                                p.rect_stroke(
                                    egui::Rect::from_center_size(
                                        center + egui::vec2(0.0, 5.0),
                                        Vec2::new(14.0, 11.0),
                                    ),
                                    1.0,
                                    Stroke::new(2.0_f32, color),
                                    egui::StrokeKind::Inside,
                                );
                            }
                            1 => {
                                p.rect_stroke(
                                    egui::Rect::from_center_size(center, Vec2::new(15.0, 19.0)),
                                    2.0,
                                    Stroke::new(2.0_f32, color),
                                    egui::StrokeKind::Inside,
                                );
                                for dy in [-4.0, 0.0, 4.0] {
                                    p.line_segment(
                                        [
                                            center + egui::vec2(-4.0, dy),
                                            center + egui::vec2(4.0, dy),
                                        ],
                                        Stroke::new(1.6_f32, color),
                                    );
                                }
                            }
                            2 => {
                                for dy in [-5.0, 0.0, 5.0] {
                                    p.line_segment(
                                        [
                                            center + egui::vec2(-8.0, dy),
                                            center + egui::vec2(5.0, dy),
                                        ],
                                        Stroke::new(2.0_f32, color),
                                    );
                                }
                                p.line_segment(
                                    [center + egui::vec2(2.0, 2.0), center + egui::vec2(8.0, 7.0)],
                                    Stroke::new(2.0_f32, color),
                                );
                                p.line_segment(
                                    [
                                        center + egui::vec2(8.0, 7.0),
                                        center + egui::vec2(2.0, 12.0),
                                    ],
                                    Stroke::new(2.0_f32, color),
                                );
                            }
                            _ => {
                                for (dy, offset) in [(-6.0, -3.0), (0.0, 4.0), (6.0, -2.0)] {
                                    p.line_segment(
                                        [
                                            center + egui::vec2(-8.0, dy),
                                            center + egui::vec2(8.0, dy),
                                        ],
                                        Stroke::new(2.0_f32, color),
                                    );
                                    p.circle_filled(
                                        center + egui::vec2(offset, dy),
                                        2.7,
                                        Color32::from_rgb(255, 248, 242),
                                    );
                                    p.circle_stroke(
                                        center + egui::vec2(offset, dy),
                                        2.7,
                                        Stroke::new(1.7_f32, color),
                                    );
                                }
                            }
                        }
                        p.text(
                            egui::pos2(center.x, bar.bottom() - 12.0),
                            egui::Align2::CENTER_CENTER,
                            *label,
                            FontId::proportional(11.5),
                            color,
                        );
                    }
                    if self.bubble.velocity().abs() > 0.03
                        || (self.bubble.position() - self.tab as f32).abs() > 0.003
                    {
                        ctx.request_repaint();
                    }
                });
            if self.runner.is_some() {
                ctx.request_repaint_after(Duration::from_millis(120));
            }
        }
    }

    fn frosted(ui: &mut egui::Ui, surface: Color32, body: impl FnOnce(&mut egui::Ui)) {
        egui::Frame::new()
            .fill(surface)
            .stroke(Stroke::new(
                1.0_f32,
                Color32::from_rgba_unmultiplied(255, 255, 255, 225),
            ))
            .corner_radius(egui::CornerRadius::same(25))
            .inner_margin(egui::Margin::same(17))
            .show(ui, body);
    }

    fn section_heading(ui: &mut egui::Ui, text: &str, ink: Color32) {
        ui.add_space(4.0);
        ui.label(RichText::new(text).size(19.0).color(ink));
        ui.add_space(2.0);
    }

    fn hero_value(ui: &mut egui::Ui, label: &str, value: &str, color: Color32) {
        ui.vertical(|ui| {
            ui.label(
                RichText::new(label)
                    .size(14.0)
                    .color(Color32::from_rgb(139, 96, 61)),
            );
            ui.label(RichText::new(value).size(42.0).strong().color(color));
        });
    }

    fn stat(ui: &mut egui::Ui, label: &str, value: &str, ink: Color32, muted: Color32) {
        ui.vertical(|ui| {
            ui.label(RichText::new(value).size(22.0).color(ink));
            ui.label(RichText::new(label).size(11.0).color(muted));
        });
        ui.add_space(9.0);
    }

    fn on_off(value: bool) -> &'static str {
        if value {
            "开启"
        } else {
            "关闭"
        }
    }

    fn elapsed_label(start: Option<std::time::Instant>) -> String {
        start
            .map(|t| {
                let s = t.elapsed().as_secs();
                format!("{:02}:{:02}", s / 60, s % 60)
            })
            .unwrap_or_else(|| "--:--".into())
    }

    fn short_id(id: &str) -> &str {
        id.rsplit('-').next().unwrap_or(id)
    }

    fn artifact_category(path: &Path, kind: &str) -> String {
        if kind.contains("partial") || path.extension().is_some_and(|e| e == "partial") {
            return "残缺片段".into();
        }
        if kind.contains("native") || path.components().any(|c| c.as_os_str() == "native_elf") {
            return "原生 ELF".into();
        }
        let parent = path
            .parent()
            .and_then(Path::file_name)
            .and_then(|v| v.to_str())
            .unwrap_or("");
        match parent {
            "repair" | "fix" => "修复 DEX".into(),
            "final" => "最终 DEX".into(),
            _ if path.extension().is_some_and(|e| e == "dex") => "原始 DEX".into(),
            _ => "其他文件".into(),
        }
    }

    fn scan_artifact_tree(root: &Path) -> Vec<ArtifactRow> {
        fn walk(dir: &Path, depth: u8, out: &mut Vec<ArtifactRow>) {
            if depth > 5 {
                return;
            }
            let Ok(entries) = fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    walk(&path, depth + 1, out);
                    continue;
                }
                if !meta.is_file() {
                    continue;
                }
                let ext = path.extension().and_then(|v| v.to_str()).unwrap_or("");
                if !matches!(ext, "dex" | "partial" | "so" | "json" | "txt") {
                    continue;
                }
                if ext == "json"
                    && path
                        .file_name()
                        .and_then(|v| v.to_str())
                        .is_some_and(|n| n.ends_with("_missed.json"))
                {
                    continue;
                }
                let kind = match ext {
                    "dex" => "dex",
                    "partial" => "dex-partial",
                    "so" => "native-elf",
                    "json" => "manifest",
                    _ => "text",
                }
                .to_owned();
                let category = artifact_category(&path, &kind);
                let mut complete = ext != "partial";
                let mut missing = Vec::new();
                let mut sha = None;
                let mut validation = if complete {
                    "文件存在，未重新解析".to_owned()
                } else {
                    "不完整片段".to_owned()
                };
                if ext == "partial" {
                    complete = false;
                    let manifest = path.with_extension("json");
                    if let Ok(text) = fs::read_to_string(&manifest) {
                        if let Ok(v) = serde_json::from_str::<Value>(&text) {
                            sha = v.get("sha256").and_then(Value::as_str).map(str::to_owned);
                            missing = v
                                .get("missing_ranges")
                                .and_then(Value::as_array)
                                .into_iter()
                                .flatten()
                                .filter_map(|r| {
                                    let p = r.as_array()?;
                                    Some((p.first()?.as_u64()?, p.get(1)?.as_u64()?))
                                })
                                .collect();
                            validation = format!(
                                "已捕获 {}/{} 字节",
                                v.get("captured_size").and_then(Value::as_u64).unwrap_or(0),
                                v.get("expected_size").and_then(Value::as_u64).unwrap_or(0)
                            );
                        }
                    }
                }
                if sha.is_none() && meta.len() <= 64 * 1024 * 1024 {
                    if let Ok(bytes) = fs::read(&path) {
                        sha = Some(sha256_hex(&bytes));
                    }
                }
                out.push(ArtifactRow {
                    name: path
                        .file_name()
                        .and_then(|v| v.to_str())
                        .unwrap_or("未知文件")
                        .to_owned(),
                    path,
                    kind,
                    category,
                    bytes: meta.len(),
                    sha256: sha,
                    validation,
                    complete,
                    missing_ranges: missing,
                });
            }
        }
        let mut rows = Vec::new();
        walk(root, 0, &mut rows);
        rows.sort_by(|a, b| a.path.cmp(&b.path));
        rows
    }

    fn chinese_stage(stage: &str) -> &'static str {
        match stage {
            "ready" => "探针就绪",
            "capturing" => "采集中",
            "initialize" => "初始化",
            "shutdown" => "收尾",
            _ => "运行",
        }
    }

    #[no_mangle]
    pub fn android_main(app: AndroidApp) {
        android_logger::init_once(
            android_logger::Config::default().with_max_level(log::LevelFilter::Info),
        );
        let options = eframe::NativeOptions {
            android_app: Some(app.clone()),
            ..Default::default()
        };
        if let Err(error) = eframe::run_native(
            "eBPF DEX 脱壳",
            options,
            Box::new(move |creation| {
                let mut fonts = egui::FontDefinitions::default();
                for path in [
                    "/system/fonts/NotoSansCJK-Regular.ttc",
                    "/system/fonts/NotoSansSC-Regular.otf",
                    "/system/fonts/NotoSansSC-VF.ttf",
                ] {
                    if let Ok(font) = fs::read(path) {
                        let name = "android-cjk".to_owned();
                        fonts
                            .font_data
                            .insert(name.clone(), egui::FontData::from_owned(font).into());
                        for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace]
                        {
                            fonts.families.entry(family).or_default().push(name.clone());
                        }
                        creation.egui_ctx.set_fonts(fonts);
                        break;
                    }
                }
                Ok(Box::new(DexScopeApp::new(app)))
            }),
        ) {
            log::error!("NativeActivity 界面已停止：{error}");
        }
    }
}

#[cfg(not(target_os = "android"))]
#[allow(dead_code)]
fn main() {}

#[cfg(test)]
mod tests {
    use super::{is_valid_package_name, sha256_hex, ProtocolEvent};

    #[test]
    fn accepts_v1_runner_events_and_keeps_artifact_fields() {
        let event = ProtocolEvent::parse_jsonl(
            r#"{"schema_version":1,"run_id":"r-1","event":"artifact","path":"/data/out/classes.dex","kind":"dex","bytes":128,"sha256":"abc","validation":"valid"}"#,
        )
        .expect("valid protocol event");
        assert_eq!(event.run_id.as_deref(), Some("r-1"));
        assert_eq!(event.event, "artifact");
        assert_eq!(event.path.as_deref(), Some("/data/out/classes.dex"));
        assert_eq!(event.bytes, Some(128));
        assert_eq!(event.sha256.as_deref(), Some("abc"));
    }

    #[test]
    fn rejects_unknown_protocol_versions_and_malformed_lines() {
        assert!(ProtocolEvent::parse_jsonl(r#"{"schema_version":2,"event":"log"}"#).is_none());
        assert!(ProtocolEvent::parse_jsonl("not json").is_none());
        assert!(ProtocolEvent::parse_jsonl(r#"{"schema_version":1}"#).is_none());
    }

    #[test]
    fn validates_android_package_segments() {
        assert!(is_valid_package_name("com.example.app_2"));
        assert!(!is_valid_package_name("com..example"));
        assert!(!is_valid_package_name("com.example.2app"));
        assert!(!is_valid_package_name("com.example-app"));
    }

    #[test]
    fn sha256_matches_standard_vectors() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
