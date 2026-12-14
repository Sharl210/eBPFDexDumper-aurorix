use anyhow::{Context, Result};
use std::fs;
use std::process::Command;

/// Classifies a mapping path as part of the platform's own code base.
///
/// Only paths that cannot hold third-party app code qualify. `/apex/*/javalib/`
/// and `/system/framework/` are where the boot classpath lives — core-oj,
/// core-libart, framework.jar and the other platform jars are mapped from there
/// and from nowhere else — so a mapping under them is provably platform code,
/// not a guess based on which classes a file happens to contain.
///
/// Everything else, including `/data/app`, `/data/data` and anonymous mappings,
/// is left for the caller to decide: dropping an app's real code is worse than
/// keeping a file that turns out to be uninteresting.
pub fn is_system_dex_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    // `/apex/` covers both the platform jars under `javalib/` and the platform
    // native libraries; neither can hold third-party app code.
    path.starts_with("/apex/")
        || path.starts_with("/system/framework/")
        || path.starts_with("/system_ext/framework/")
        || path.starts_with("/product/framework/")
}

/// True when a mapping path belongs to the given package's own files.
///
/// Used to protect the app's code from any filtering: a path under its install
/// directory or its data directory is the app's own regardless of which classes
/// the DEX declares.
pub fn is_package_owned_path(path: &str, package: &str) -> bool {
    if path.is_empty() || package.is_empty() {
        return false;
    }
    let in_data = format!("/data/data/{package}/");
    let in_install = format!("/{package}-");
    path.starts_with(&in_data) || (path.starts_with("/data/app/") && path.contains(&in_install))
}

pub fn package_name_from_pid(pid: u32) -> Option<String> {
    let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let first = cmdline.split(|&b| b == 0).next()?;
    if first.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(first).into_owned())
}

/// Strict whitelist for Android package identifiers before passing package
/// names to privileged on-device commands.
/// Returns the on-device path of a package's base APK.
///
/// `pm path` prints `package:/data/app/.../base.apk`; only the first entry (the
/// base APK) is used, because split APKs carry no manifest of their own.
pub fn apk_path_for_package(pkg: &str) -> Option<String> {
    if !is_valid_android_package_name(pkg) {
        return None;
    }
    if let Ok(output) = run_command("pm", &["path", pkg]) {
        for line in output.lines() {
            if let Some(path) = line.strip_prefix("package:") {
                let path = path.trim();
                if path.ends_with(".apk") {
                    return Some(path.to_owned());
                }
            }
        }
    }
    None
}

pub fn is_valid_android_package_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    if name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

pub fn sanitize_path_component(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '_' | '-' | ':' => c,
            _ => '_',
        })
        .collect();
    if out.is_empty() || out.starts_with('.') {
        out.insert(0, '_');
    }
    out
}

pub fn lookup_uid_by_package_name(pkg: &str) -> Result<u32> {
    if !is_valid_android_package_name(pkg) {
        anyhow::bail!("rejecting suspicious package name: {pkg:?}");
    }

    if let Ok(contents) = fs::read_to_string("/data/system/packages.list") {
        if let Some(uid) = parse_packages_list_for_pkg(&contents, pkg) {
            return Ok(uid);
        }
    }

    if let Ok(output) = run_command("cmd", &["package", "list", "packages", "-U"]) {
        if let Some(uid) = parse_cmd_package_list_for_pkg(&output, pkg) {
            return Ok(uid);
        }
    }

    if let Ok(output) = run_command("dumpsys", &["package", pkg]) {
        if let Some(uid) = parse_dumpsys_user_id(&output) {
            return Ok(uid);
        }
    }

    anyhow::bail!("failed to resolve uid for package {pkg:?}")
}

/// Reads one entry out of a zip archive as raw bytes.
///
/// The runner is already privileged and the platform ships `unzip`, which is far
/// cheaper than linking an inflater into this binary: reading a manifest is a
/// one-off step, not a hot path. A path is passed as its own argv element so a
/// filename can never be split into extra arguments.
pub fn read_apk_entry(apk: &str, entry: &str) -> Option<Vec<u8>> {
    // Only a plain name is accepted; a path would let a caller read an arbitrary
    // file through the archive helper.
    if entry.is_empty() || entry.contains('/') || entry.contains('\\') || entry.starts_with('-') {
        return None;
    }
    let output = Command::new("unzip")
        .args(["-p", apk, entry])
        .output()
        .ok()?;
    if !output.status.success() || output.stdout.is_empty() {
        return None;
    }
    Some(output.stdout)
}

fn run_command(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to run command: {}", command_display(program, args)))?;
    if !output.status.success() {
        anyhow::bail!(
            "command failed ({}): {}",
            command_display(program, args),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn command_display(program: &str, args: &[&str]) -> String {
    std::iter::once(program)
        .chain(args.iter().copied())
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_packages_list_for_pkg(contents: &str, pkg: &str) -> Option<u32> {
    contents.lines().find_map(|line| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let mut fields = line.split_whitespace();
        let name = fields.next()?;
        let uid = fields.next()?;
        (name == pkg).then(|| uid.parse().ok()).flatten()
    })
}

fn parse_cmd_package_list_for_pkg(contents: &str, pkg: &str) -> Option<u32> {
    contents.lines().find_map(|line| {
        let line = line.trim();
        if !line.starts_with("package:") || !line.contains("uid:") {
            return None;
        }
        let mut package_name = None;
        let mut uid = None;
        for part in line.split_whitespace() {
            if let Some(value) = part.strip_prefix("package:") {
                package_name = Some(value);
            } else if let Some(value) = part.strip_prefix("uid:") {
                uid = value.parse::<u32>().ok();
            }
        }
        (package_name == Some(pkg)).then_some(uid).flatten()
    })
}

fn parse_dumpsys_user_id(contents: &str) -> Option<u32> {
    let start = contents.find("userId=")? + "userId=".len();
    let suffix = &contents[start..];
    let digits: String = suffix.chars().take_while(|c| c.is_ascii_digit()).collect();
    (!digits.is_empty()).then(|| digits.parse().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optimized_app_dex_cache_is_not_misclassified_as_system() {
        assert!(is_system_dex_path(
            "/apex/com.android.art/javalib/core-libart.jar"
        ));
        assert!(is_system_dex_path("/system/framework/framework.jar"));
        assert!(!is_system_dex_path(
            "/data/dalvik-cache/arm64/data@app@com.example@base.apk@classes.dex"
        ));
        assert!(!is_system_dex_path(
            "/data/app/~~token/com.example/base.apk"
        ));
    }

    #[test]
    fn parses_package_list_uid() {
        let data = "com.example.app 10244 0 /data/user/0/com.example.app\n";
        assert_eq!(
            parse_packages_list_for_pkg(data, "com.example.app"),
            Some(10244)
        );
    }

    #[test]
    fn parses_cmd_package_output() {
        let data = "package:com.example.one uid:10001\npackage:com.example.two uid:10002\n";
        assert_eq!(
            parse_cmd_package_list_for_pkg(data, "com.example.two"),
            Some(10002)
        );
    }

    #[test]
    fn parses_dumpsys_user_id() {
        assert_eq!(parse_dumpsys_user_id("  userId=10342\n"), Some(10342));
        assert_eq!(parse_dumpsys_user_id("missing"), None);
    }

    #[test]
    fn package_name_validator_accepts_real_apps() {
        assert!(is_valid_android_package_name("com.example.app"));
        assert!(is_valid_android_package_name("com.example.app2"));
        assert!(is_valid_android_package_name("a"));
        assert!(is_valid_android_package_name("Foo_bar.Baz"));
    }

    #[test]
    fn package_name_validator_rejects_shell_metacharacters() {
        assert!(!is_valid_android_package_name(""));
        assert!(!is_valid_android_package_name("com.example.app;rm -rf /"));
        assert!(!is_valid_android_package_name("com.example`whoami`"));
        assert!(!is_valid_android_package_name("com.example$(whoami)"));
        assert!(!is_valid_android_package_name("com.example|cat"));
        assert!(!is_valid_android_package_name("com.example&"));
        assert!(!is_valid_android_package_name("com.example app"));
        assert!(!is_valid_android_package_name(".com.example"));
        assert!(!is_valid_android_package_name("com.example."));
        assert!(!is_valid_android_package_name("com..example"));
        assert!(!is_valid_android_package_name("com.example.app\n"));
    }
}
