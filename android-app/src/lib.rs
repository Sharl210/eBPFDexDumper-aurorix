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
                "run_started" => "Runner started".into(),
                "run_finished" => "Runner finished".into(),
                "artifact" => "Artifact recorded".into(),
                event => event.replace('_', " "),
            })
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
mod android {
    use super::{is_valid_package_name, sha256_hex, ProtocolEvent};
    use android_activity::ndk::asset::AssetManager;
    use eframe::egui::{self, Align, Color32, FontId, Layout, RichText, Stroke, Vec2};
    use std::ffi::CString;
    use std::fs::{self, OpenOptions};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::path::{Path, PathBuf};
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::thread;
    use std::time::{Duration, Instant};
    use winit::platform::android::activity::AndroidApp;

    const RUNNER_ASSET: &str = "eBPFDexDumper";
    const RUNNER_CHECKSUM_ASSET: &str = "eBPFDexDumper.sha256";
    const MAX_RUNNER_BYTES: usize = 128 * 1024 * 1024;
    const MAX_EVENT_BYTES: usize = 1024 * 1024;
    const MAX_LOG_LINES: usize = 300;

    #[derive(Clone)]
    struct ArtifactRow {
        name: String,
        kind: String,
        bytes: Option<u64>,
        sha256: Option<String>,
        validation: String,
    }

    enum ProcessMessage {
        Stdout(String),
        Stderr(String),
    }

    struct RunnerSession {
        child: Child,
        control: ChildStdin,
        messages: Receiver<ProcessMessage>,
        runner_path: PathBuf,
        ready: bool,
        run_finished: bool,
    }

    impl RunnerSession {
        fn spawn(
            app: &AndroidApp,
            package: &str,
            output: &Path,
            trace: bool,
            probe_mode: &str,
        ) -> Result<Self, String> {
            let runner_path = materialize_runner(app)?;
            let mut args = vec![
                "--jsonl".to_owned(),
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
            let script = supervisor_script(&runner_path, &args);
            let mut child = Command::new("su")
                .arg("-c")
                .arg(script)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|error| format!("Could not start the privileged runner: {error}"))?;
            let control = child
                .stdin
                .take()
                .ok_or_else(|| "Runner control channel is unavailable".to_owned())?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| "Runner event stream is unavailable".to_owned())?;
            let stderr = child
                .stderr
                .take()
                .ok_or_else(|| "Runner diagnostic stream is unavailable".to_owned())?;
            let (sender, messages) = mpsc::channel();
            spawn_reader(stdout, sender.clone(), true);
            spawn_reader(stderr, sender, false);
            Ok(Self {
                child,
                control,
                messages,
                runner_path,
                ready: false,
                run_finished: false,
            })
        }

        fn request_stop(&mut self) -> Result<(), String> {
            self.control
                .write_all(b"stop\n")
                .and_then(|_| self.control.flush())
                .map_err(|error| format!("Could not signal the supervised runner: {error}"))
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
            if self.child.try_wait().ok().flatten().is_none() {
                let _ = self.request_stop();
                let deadline = Instant::now() + Duration::from_secs(15);
                while !self.ready && Instant::now() < deadline {
                    match self.messages.recv_timeout(Duration::from_millis(100)) {
                        Ok(ProcessMessage::Stdout(line)) => {
                            if let Some(event) = ProtocolEvent::parse_jsonl(&line) {
                                if event.event == "progress"
                                    && event.stage.as_deref() == Some("ready")
                                {
                                    self.ready = true;
                                }
                                if event.event == "run_finished" {
                                    self.run_finished = true;
                                }
                            }
                        }
                        Ok(ProcessMessage::Stderr(_)) | Err(_) => {}
                    }
                    if self.child.try_wait().ok().flatten().is_some() {
                        break;
                    }
                }
                if !self.ready && self.child.try_wait().ok().flatten().is_none() {
                    // The root supervisor owns the child PID and performs the signal/wait.
                    let _ = self.control.write_all(b"stop\n");
                }
                let _ = self.child.wait();
            }
            cleanup_runner(&self.runner_path);
        }
    }

    fn spawn_reader<R: Read + Send + 'static>(
        reader: R,
        sender: Sender<ProcessMessage>,
        stdout: bool,
    ) {
        thread::spawn(move || {
            let mut reader = BufReader::new(reader);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if line.len() > MAX_EVENT_BYTES {
                            let warning =
                                "Runner emitted an oversized event; it was dropped.".to_owned();
                            let _ = sender.send(ProcessMessage::Stderr(warning));
                            continue;
                        }
                        let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
                        if sender
                            .send(if stdout {
                                ProcessMessage::Stdout(trimmed)
                            } else {
                                ProcessMessage::Stderr(trimmed)
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
    }

    fn materialize_runner(app: &AndroidApp) -> Result<PathBuf, String> {
        let base = app
            .internal_data_path()
            .ok_or_else(|| "App-private storage is unavailable".to_owned())?;
        let runner_dir = base.join("runner");
        fs::create_dir_all(&runner_dir)
            .map_err(|error| format!("Could not prepare private runner storage: {error}"))?;
        let mut binary = read_asset(&app.asset_manager(), RUNNER_ASSET)?;
        if binary.len() > MAX_RUNNER_BYTES {
            binary.fill(0);
            return Err("Bundled runner exceeds the allowed size".into());
        }
        let checksum = String::from_utf8(read_asset(&app.asset_manager(), RUNNER_CHECKSUM_ASSET)?)
            .map_err(|_| "Bundled runner checksum metadata is not UTF-8".to_owned())?;
        let expected = checksum.split_whitespace().next().unwrap_or_default();
        if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            binary.fill(0);
            return Err("Bundled runner checksum metadata is malformed".into());
        }
        let actual = sha256_hex(&binary);
        if !actual.eq_ignore_ascii_case(expected) {
            binary.fill(0);
            return Err("Bundled runner SHA-256 did not match its manifest".into());
        }

        let path = runner_dir.join(RUNNER_ASSET);
        let staging = runner_dir.join("eBPFDexDumper.tmp");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&staging)
            .map_err(|error| format!("Could not stage the private runner: {error}"))?;
        file.write_all(&binary)
            .and_then(|_| file.sync_all())
            .map_err(|error| format!("Could not write the private runner: {error}"))?;
        drop(file);
        binary.fill(0);
        fs::rename(&staging, &path)
            .map_err(|error| format!("Could not publish the private runner: {error}"))?;
        Ok(path)
    }

    fn read_asset(manager: &AssetManager, name: &str) -> Result<Vec<u8>, String> {
        let name = CString::new(name).map_err(|_| "Invalid bundled asset path".to_owned())?;
        let mut asset = manager
            .open(&name)
            .ok_or_else(|| "Required runner asset is missing".to_owned())?;
        let length = asset.length();
        if length > MAX_RUNNER_BYTES {
            return Err("Bundled runner asset exceeds the allowed size".into());
        }
        let mut bytes = Vec::with_capacity(length);
        asset
            .read_to_end(&mut bytes)
            .map_err(|error| format!("Could not read bundled runner asset: {error}"))?;
        Ok(bytes)
    }

    fn shell_quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "'\\''"))
    }

    fn supervisor_script(runner: &Path, args: &[String]) -> String {
        let mut command = vec![
            "/system/bin/linker64".to_owned(),
            runner.display().to_string(),
        ];
        command.extend(args.iter().cloned());
        let quoted = command
            .iter()
            .map(|part| shell_quote(part))
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "set -u\n{quoted} &\nchild=$!\n(while IFS= read -r control; do case \"$control\" in stop) kill -TERM \"$child\" 2>/dev/null || true ;; esac; done; kill -TERM \"$child\" 2>/dev/null || true) &\nreader=$!\ntrap 'kill -TERM \"$child\" 2>/dev/null || true' HUP INT TERM\nwait \"$child\"\nstatus=$?\nkill \"$reader\" 2>/dev/null || true\nwait \"$reader\" 2>/dev/null || true\nexit $status\n"
        )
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
        status: String,
        logs: Vec<String>,
        artifacts: Vec<ArtifactRow>,
        runner: Option<RunnerSession>,
        stop_requested: bool,
        event_count: u64,
    }

    impl DexScopeApp {
        fn new(app: AndroidApp) -> Self {
            let output = app
                .internal_data_path()
                .map(|path| path.join("dumps").display().to_string())
                .unwrap_or_else(|| "App-private dumps".into());
            Self {
                app,
                tab: 0,
                package: String::new(),
                output,
                mode: 0,
                trace: false,
                status: "Ready".into(),
                logs: vec!["Connect a package name to begin a capture.".into()],
                artifacts: Vec::new(),
                runner: None,
                stop_requested: false,
                event_count: 0,
            }
        }

        fn start_run(&mut self) {
            let package = self.package.trim().to_owned();
            if !is_valid_package_name(&package) {
                self.status = "Check package name".into();
                self.push_log("Enter a valid Android package name.");
                return;
            }
            let output = PathBuf::from(self.output.trim());
            if output.as_os_str().is_empty() {
                self.status = "Choose an output folder".into();
                return;
            }
            let mode = ["full", "lifecycle", "maps-only"][self.mode];
            self.status = "Starting runner".into();
            self.push_log("Preparing the verified runner…");
            match RunnerSession::spawn(&self.app, &package, &output, self.trace, mode) {
                Ok(runner) => {
                    self.runner = Some(runner);
                    self.stop_requested = false;
                }
                Err(error) => {
                    self.status = "Runner unavailable".into();
                    self.push_log(&error);
                }
            }
        }

        fn request_stop(&mut self) {
            if let Some(runner) = &mut self.runner {
                if !runner.ready {
                    self.stop_requested = true;
                    self.status = "Waiting for safe stop point".into();
                    return;
                }
                match runner.request_stop() {
                    Ok(()) => {
                        self.status = "Stopping".into();
                        self.push_log("Stop requested; finishing and draining current events.");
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
                    ProcessMessage::Stdout(line) => {
                        self.event_count = self.event_count.saturating_add(1);
                        if let Some(event) = ProtocolEvent::parse_jsonl(&line) {
                            self.apply_event(event);
                        } else {
                            self.push_log("Ignored malformed or unsupported runner event.");
                        }
                    }
                    ProcessMessage::Stderr(line) => {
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
                    "Completed"
                } else {
                    "Runner stopped"
                }
                .into();
                self.push_log(if success {
                    "Runner exited successfully."
                } else {
                    "Runner exited with an error."
                });
                self.runner.take();
            }
        }

        fn apply_event(&mut self, event: ProtocolEvent) {
            if event.event == "progress" && event.stage.as_deref() == Some("ready") {
                if let Some(runner) = &mut self.runner {
                    runner.ready = true;
                }
                self.status = "Capturing".into();
                self.push_log("Capture is ready.");
                if self.stop_requested {
                    self.request_stop();
                }
                return;
            }
            if event.event == "run_started" {
                self.status = "Capturing".into();
            }
            if event.event == "run_finished" {
                if let Some(runner) = &mut self.runner {
                    runner.run_finished = true;
                }
                self.status = if event.success == Some(false) {
                    "Finished with errors"
                } else {
                    "Finishing"
                }
                .into();
            }
            if event.event == "artifact" {
                let path = event.path.clone().unwrap_or_else(|| event.display_text());
                self.artifacts.push(ArtifactRow {
                    name: Path::new(&path)
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or(&path)
                        .to_owned(),
                    kind: event.kind.clone().unwrap_or_else(|| "capture".into()),
                    bytes: event.bytes,
                    sha256: event.sha256.clone(),
                    validation: event
                        .validation
                        .clone()
                        .unwrap_or_else(|| "Recorded".into()),
                });
            }
            self.push_log(&format!(
                "{} · {}",
                event.event.replace('_', " "),
                event.display_text()
            ));
        }

        fn request_stop_for_exit(&mut self) {
            if let Some(runner) = &mut self.runner {
                let _ = runner.control.write_all(b"stop\n");
                let _ = runner.control.flush();
            }
        }

        fn push_log(&mut self, line: &str) {
            self.logs.push(line.to_owned());
            if self.logs.len() > MAX_LOG_LINES {
                let excess = self.logs.len() - MAX_LOG_LINES;
                self.logs.drain(0..excess);
            }
        }

        fn dashboard(&mut self, ui: &mut egui::Ui) {
            let muted = Color32::from_rgb(146, 160, 184);
            ui.add_space(12.0);
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Capture workspace").size(19.0).strong());
                        ui.label(RichText::new("Android · ARM64").size(12.0).color(muted));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let color = if self.runner.is_some() {
                            Color32::from_rgb(66, 220, 176)
                        } else {
                            Color32::from_rgb(135, 157, 255)
                        };
                        ui.label(RichText::new(&self.status).strong().color(color));
                    });
                });
                ui.add_space(15.0);
                ui.label(
                    RichText::new("TARGET PACKAGE")
                        .size(10.0)
                        .strong()
                        .color(muted),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.package)
                        .hint_text("com.example.application"),
                );
                ui.add_space(12.0);
                ui.label(
                    RichText::new("PROBE PROFILE")
                        .size(10.0)
                        .strong()
                        .color(muted),
                );
                egui::ComboBox::from_id_salt("probe-profile")
                    .selected_text(["Full capture", "Lifecycle", "Maps only"][self.mode])
                    .width(ui.available_width())
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.mode, 0, "Full capture");
                        ui.selectable_value(&mut self.mode, 1, "Lifecycle");
                        ui.selectable_value(&mut self.mode, 2, "Maps only");
                    });
                ui.checkbox(&mut self.trace, "Include method trace");
                ui.add_space(12.0);
                if self.runner.is_some() {
                    let ready = self.runner.as_ref().is_some_and(|runner| runner.ready);
                    let button = egui::Button::new(
                        RichText::new(if ready {
                            "Stop capture"
                        } else {
                            "Preparing…"
                        })
                        .strong(),
                    )
                    .fill(Color32::from_rgb(73, 103, 238));
                    if ui.add_enabled(ready, button).clicked() {
                        self.request_stop();
                    }
                } else if ui
                    .add_sized(
                        [ui.available_width(), 46.0],
                        egui::Button::new(
                            RichText::new("Start capture")
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(Color32::from_rgb(75, 107, 245)),
                    )
                    .clicked()
                {
                    self.start_run();
                }
            });
            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                metric(
                    ui,
                    "EVENTS",
                    &self.event_count.to_string(),
                    Color32::from_rgb(103, 151, 255),
                );
                metric(
                    ui,
                    "ARTIFACTS",
                    &self.artifacts.len().to_string(),
                    Color32::from_rgb(72, 219, 174),
                );
                metric(
                    ui,
                    "PROFILE",
                    ["FULL", "LIFE", "MAPS"][self.mode],
                    Color32::from_rgb(192, 152, 255),
                );
            });
            ui.add_space(12.0);
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Activity").size(15.0).strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(if self.runner.is_some() {
                                "LIVE"
                            } else {
                                "READY"
                            })
                            .size(9.0)
                            .strong()
                            .color(muted),
                        );
                    });
                });
                ui.add_space(8.0);
                if self.logs.is_empty() {
                    ui.label(RichText::new("Events will appear here.").color(muted));
                } else {
                    egui::ScrollArea::vertical()
                        .max_height(210.0)
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for line in self.logs.iter().rev().take(18).rev() {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new("•").color(Color32::from_rgb(100, 143, 255)),
                                    );
                                    ui.label(RichText::new(line).size(12.0));
                                });
                            }
                        });
                }
            });
        }

        fn results(&mut self, ui: &mut egui::Ui) {
            ui.add_space(12.0);
            ui.heading("Results");
            ui.label(
                RichText::new("Capture artifacts from the current workspace.")
                    .color(Color32::from_rgb(146, 160, 184)),
            );
            ui.add_space(10.0);
            if self.artifacts.is_empty() {
                card(ui, |ui| {
                    ui.label(RichText::new("No artifacts yet").strong());
                    ui.label(
                        RichText::new("Completed outputs will appear here.")
                            .color(Color32::from_rgb(146, 160, 184)),
                    );
                });
            }
            for artifact in &self.artifacts {
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("▰").color(Color32::from_rgb(93, 134, 255)));
                        ui.vertical(|ui| {
                            ui.label(RichText::new(&artifact.name).strong());
                            ui.label(
                                RichText::new(&artifact.kind)
                                    .size(11.0)
                                    .color(Color32::from_rgb(146, 160, 184)),
                            );
                        });
                    });
                    if let Some(bytes) = artifact.bytes {
                        ui.label(format!("{bytes} bytes · {}", artifact.validation));
                    } else {
                        ui.label(&artifact.validation);
                    }
                    if let Some(sha256) = &artifact.sha256 {
                        ui.monospace(sha256);
                    }
                });
                ui.add_space(8.0);
            }
        }

        fn settings(&mut self, ui: &mut egui::Ui) {
            ui.add_space(12.0);
            ui.heading("Settings");
            ui.add_space(10.0);
            card(ui, |ui| {
                ui.label(RichText::new("Output folder").strong());
                ui.add(egui::TextEdit::singleline(&mut self.output));
                ui.add_space(8.0);
                ui.label(RichText::new("Probe profile").strong());
                ui.label("Full, lifecycle, or maps-only probes.");
            });
            ui.add_space(10.0);
            card(ui, |ui| {
                ui.label(RichText::new("Runner integrity").strong());
                ui.label("The bundled runner is copied to app-private storage and SHA-256 checked before it starts.");
                ui.label("Capture results remain in the selected output folder. The temporary runner is removed when its process exits.");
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
        fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
            self.request_stop_for_exit();
        }

        fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
            self.poll_runner();
            let background = Color32::from_rgb(9, 13, 22);
            let surface = Color32::from_rgb(18, 25, 39);
            let text = Color32::from_rgb(236, 242, 252);
            let muted = Color32::from_rgb(146, 160, 184);
            ctx.set_visuals(egui::Visuals::dark());
            ctx.style_mut(|style| {
                style.visuals.panel_fill = background;
                style.visuals.window_fill = surface;
                style.visuals.override_text_color = Some(text);
                style.visuals.widgets.inactive.bg_fill = Color32::from_rgb(26, 36, 55);
                style.visuals.widgets.hovered.bg_fill = Color32::from_rgb(39, 53, 79);
                style.visuals.selection.bg_fill = Color32::from_rgb(72, 103, 231);
                style.visuals.widgets.noninteractive.bg_stroke =
                    Stroke::new(0.0_f32, Color32::TRANSPARENT);
                style.spacing.item_spacing = Vec2::new(10.0, 9.0);
            });

            egui::TopBottomPanel::top("app-header")
                .frame(
                    egui::Frame::new()
                        .fill(Color32::from_rgb(16, 24, 44))
                        .inner_margin(egui::Margin::symmetric(16, 13)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("eBPF DEX Dumper")
                                .font(FontId::proportional(18.0))
                                .strong(),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new("AURORIX")
                                    .size(9.0)
                                    .strong()
                                    .color(Color32::from_rgb(144, 165, 255)),
                            );
                        });
                    });
                });
            egui::TopBottomPanel::bottom("navigation")
                .frame(
                    egui::Frame::new()
                        .fill(Color32::from_rgb(12, 18, 29))
                        .inner_margin(egui::Margin::symmetric(14, 8)),
                )
                .show(ctx, |ui| {
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        for (index, title) in ["Overview", "Results", "Settings"].iter().enumerate()
                        {
                            if ui
                                .selectable_label(
                                    self.tab == index,
                                    RichText::new(*title).size(13.0),
                                )
                                .clicked()
                            {
                                self.tab = index;
                            }
                            ui.add_space(12.0);
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new("ARM64").size(9.0).color(muted));
                        });
                    });
                });
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(background))
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| match self.tab {
                            0 => self.dashboard(ui),
                            1 => self.results(ui),
                            _ => self.settings(ui),
                        });
                });
            if self.runner.is_some() {
                ctx.request_repaint_after(Duration::from_millis(120));
            }
        }
    }

    fn card(ui: &mut egui::Ui, body: impl FnOnce(&mut egui::Ui)) {
        egui::Frame::new()
            .fill(Color32::from_rgb(18, 25, 39))
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(34, 46, 68)))
            .corner_radius(egui::CornerRadius::same(16))
            .inner_margin(egui::Margin::same(15))
            .show(ui, body);
    }

    fn metric(ui: &mut egui::Ui, label: &str, value: &str, color: Color32) {
        let width = ((ui.available_width() - 16.0) / 3.0).max(82.0);
        egui::Frame::new()
            .fill(Color32::from_rgb(18, 25, 39))
            .corner_radius(egui::CornerRadius::same(13))
            .inner_margin(egui::Margin::same(11))
            .show(ui, |ui| {
                ui.set_min_width(width - 22.0);
                ui.label(
                    RichText::new(label)
                        .size(9.0)
                        .strong()
                        .color(Color32::from_rgb(146, 160, 184)),
                );
                ui.label(RichText::new(value).size(16.0).strong().color(color));
            });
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
            "eBPFDexDumper Aurorix",
            options,
            Box::new(move |_creation| Ok(Box::new(DexScopeApp::new(app)))),
        ) {
            log::error!("NativeActivity UI stopped: {error}");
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
