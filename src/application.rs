//! Finds `android.app.Application` subclasses inside dumped DEX files.
//!
//! A packed APK usually declares two applications: the packer's own one, which
//! runs first and does the unpacking, and the real application it later hands
//! control to through `attachBaseContext`. Both are subclasses of
//! `android.app.Application`, so the DEX alone cannot say which is which — that
//! distinction only exists at runtime, in which class the system actually
//! instantiated.
//!
//! This module therefore does what static analysis can do: it lists every
//! candidate with its inheritance chain and the DEX it came from, so the answer
//! is visible instead of buried in a log line. The chain also shows when a class
//! extends another app class (a packer wrapping the real one), which is the usual
//! shape of a protected APK.

use std::collections::BTreeMap;
use std::path::Path;

/// A class observed running at runtime that derives from Application.
///
/// Unlike a DEX-only scan, this records what the app actually instantiated: the
/// constructor of an Application subclass only runs when the framework creates
/// the object, so seeing it proves the class is live.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveApplication {
    /// Dotted class name.
    pub class_name: String,
    /// Superclass chain observed from the DEX that declared the class.
    pub chain: Vec<String>,
    /// True when the class wraps another Application subclass, which is how a
    /// packer delegates to the real app.
    pub wraps_application: bool,
}

/// One class that eventually derives from `android.app.Application`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationClass {
    /// DEX-readable name, e.g. `Lcom/example/App;`.
    pub descriptor: String,
    /// Human-readable name, e.g. `com.example.App`.
    pub class_name: String,
    /// Direct superclass descriptor, or empty for `java.lang.Object`.
    pub superclass: String,
    /// Full chain from this class up to `android.app.Application`, inclusive.
    pub chain: Vec<String>,
    /// DEX file the class was found in.
    pub source: String,
}

const APPLICATION_DESCRIPTOR: &str = "Landroid/app/Application;";
const MAX_CHAIN: usize = 64;

/// Recognises an Application subclass being constructed at runtime.
///
/// The app framework creates exactly one Application per process, and it does so
/// by calling the class's `<init>`. Watching method execution for an `<init>`
/// whose declaring class descends from `android.app.Application` therefore
/// answers the question a DEX scan cannot: which of the declared candidates was
/// actually instantiated.
pub fn is_live_application(
    descriptor: &str,
    method_name: &str,
    hierarchy: &BTreeMap<String, String>,
) -> bool {
    if method_name != "<init>" {
        return false;
    }
    walk_chain(descriptor, hierarchy).is_some()
}

/// Builds the runtime section of the report.
pub fn render_live_section(live: &[LiveApplication]) -> String {
    let mut out = String::new();
    out.push_str("\n## 运行时确认\n\n");
    if live.is_empty() {
        out.push_str("没有观察到任何 Application 子类的构造。\n");
        out.push_str("这通常意味着目标在采集窗口内没有启动，或探针挂上之前它已经完成初始化。\n");
        return out;
    }
    out.push_str("以下类在运行时被实际构造过，因此是进程里真正生效的 Application：\n\n");
    for (index, item) in live.iter().enumerate() {
        out.push_str(&format!("[{}] {}\n", index + 1, item.class_name));
        out.push_str(&format!("    继承链: {}\n", item.chain.join(" → ")));
        if item.wraps_application {
            out.push_str(
                "    形态:   壳把真实 Application 包在里面（继承链中有多级 Application 子类）\n",
            );
        }
        out.push('\n');
    }
    out
}

/// Scans every `.dex` file under `dir` (recursively) for Application subclasses.
///
/// Unreadable or damaged DEX files are skipped rather than aborting the scan: a
/// dump routinely contains partial files, and one bad file must not hide the rest.
pub fn scan_directory(dir: &Path) -> Vec<ApplicationClass> {
    let mut files = Vec::new();
    collect_dex_files(dir, 0, &mut files);
    files.sort();

    let mut candidates = Vec::new();
    let mut hierarchy: BTreeMap<String, String> = BTreeMap::new();
    let mut sources: BTreeMap<String, String> = BTreeMap::new();

    // First pass: read every class -> superclass edge, so a chain can be walked
    // even when the parent lives in a different DEX.
    for file in &files {
        let Ok(bytes) = std::fs::read(file) else {
            continue;
        };
        let Ok(parser) = crate::dex::DexParser::new(&bytes) else {
            continue;
        };
        let label = file
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("dex")
            .to_owned();
        for (descriptor, superclass) in parser.class_hierarchy() {
            sources.insert(descriptor.clone(), label.clone());
            hierarchy.insert(descriptor, superclass);
        }
    }

    for (descriptor, _) in hierarchy.iter() {
        if descriptor == APPLICATION_DESCRIPTOR {
            continue;
        }
        if let Some(chain) = walk_chain(descriptor, &hierarchy) {
            candidates.push(ApplicationClass {
                descriptor: descriptor.clone(),
                class_name: descriptor_to_class(descriptor),
                superclass: hierarchy.get(descriptor).cloned().unwrap_or_default(),
                chain: chain.iter().map(|d| descriptor_to_class(d)).collect(),
                source: sources.get(descriptor).cloned().unwrap_or_default(),
            });
        }
    }

    candidates.sort_by(|a, b| {
        // Deepest chains first: a packer's class wrapping the real one is deeper
        // than the plain app class, and is the more interesting row.
        b.chain
            .len()
            .cmp(&a.chain.len())
            .then_with(|| a.class_name.cmp(&b.class_name))
    });
    candidates
}

/// Renders the scan as the contents of `real_application.txt`.
///
/// The heading explains what this file can and cannot prove, because a reader
/// will otherwise assume the first row is "the real one".
pub fn render_report(
    candidates: &[ApplicationClass],
    live: &[LiveApplication],
    package: &str,
) -> String {
    let mut out = String::new();
    out.push_str("# android.app.Application 候选类\n");
    out.push_str(&format!("# 包名: {package}\n"));
    out.push_str("#\n");
    out.push_str("# 说明：一个加了壳的应用通常声明两个 Application —— 壳自己的一个，\n");
    out.push_str("# 和它解密后交还控制权的真实应用的那一个。两者在 DEX 里都是\n");
    out.push_str("# android.app.Application 的子类，静态分析无法判定运行时实例化的是谁，\n");
    out.push_str("# 所以这里按继承链深度排列，链越长越可能是壳把真实应用包在里面。\n");
    out.push_str("# 要确定哪一个真正生效，看系统实际创建的实例（运行时探针能给出答案）。\n");
    out.push_str("#\n");
    if candidates.is_empty() {
        out.push_str("# 没有在任何 DEX 里找到 android.app.Application 的子类。\n");
        out.push_str(
            "# 可能原因：只抓到了壳的启动 DEX、抓取不完整，或应用没有自定义 Application。\n",
        );
        return out;
    }
    out.push_str(&format!("# 共 {} 个候选\n\n", candidates.len()));
    for (index, item) in candidates.iter().enumerate() {
        out.push_str(&format!("[{}] {}\n", index + 1, item.class_name));
        out.push_str(&format!("    描述符: {}\n", item.descriptor));
        out.push_str(&format!("    来源:   {}\n", item.source));
        out.push_str(&format!("    继承链: {}\n", item.chain.join(" → ")));
        out.push('\n');
    }
    out.push_str(&render_live_section(live));
    out
}

fn walk_chain<'a>(start: &'a str, hierarchy: &'a BTreeMap<String, String>) -> Option<Vec<&'a str>> {
    // Both the class names and their parents live in `hierarchy` for the whole
    // scan, so every step can borrow from it instead of copying strings.
    let mut chain: Vec<&'a str> = Vec::new();
    let mut current: &'a str = start;
    for _ in 0..MAX_CHAIN {
        chain.push(current);
        if current == APPLICATION_DESCRIPTOR {
            return Some(chain);
        }
        let parent = hierarchy.get(current)?;
        if parent.is_empty() {
            return None;
        }
        // Reuse the key's own allocation so the chain borrows from the map.
        current = hierarchy
            .get_key_value(parent.as_str())
            .map(|(key, _)| key.as_str())?;
    }
    None
}

/// Returns the dotted inheritance chain from `descriptor` up to Application.
///
/// Empty when the class is not part of the Application hierarchy.
pub fn chain_for(descriptor: &str, hierarchy: &BTreeMap<String, String>) -> Vec<String> {
    walk_chain(descriptor, hierarchy)
        .map(|chain| chain.iter().map(|item| descriptor_to_class(item)).collect())
        .unwrap_or_default()
}

fn descriptor_to_class(descriptor: &str) -> String {
    descriptor
        .trim_start_matches('L')
        .trim_end_matches(';')
        .replace('/', ".")
}

fn collect_dex_files(dir: &Path, depth: u8, out: &mut Vec<std::path::PathBuf>) {
    if depth > 6 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_dex_files(&path, depth + 1, out);
            continue;
        }
        if path.extension().is_some_and(|ext| ext == "dex") {
            out.push(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{descriptor_to_class, render_report, walk_chain, ApplicationClass};
    use std::collections::BTreeMap;

    #[test]
    fn converts_descriptor_to_dotted_name() {
        assert_eq!(descriptor_to_class("Lcom/example/App;"), "com.example.App");
        assert_eq!(
            descriptor_to_class("Landroid/app/Application;"),
            "android.app.Application"
        );
    }

    #[test]
    fn walks_a_multi_level_chain() {
        let mut map = BTreeMap::new();
        map.insert(
            "Lcom/real/App;".to_string(),
            "Lcom/packer/Wrapper;".to_string(),
        );
        map.insert(
            "Lcom/packer/Wrapper;".to_string(),
            "Landroid/app/Application;".to_string(),
        );
        map.insert(
            "Landroid/app/Application;".to_string(),
            "Landroid/content/ContextWrapper;".to_string(),
        );
        let chain = walk_chain("Lcom/real/App;", &map).expect("chain reaches Application");
        assert_eq!(
            chain,
            vec![
                "Lcom/real/App;",
                "Lcom/packer/Wrapper;",
                "Landroid/app/Application;"
            ]
        );
    }

    #[test]
    fn ignores_classes_outside_the_application_hierarchy() {
        let mut map = BTreeMap::new();
        map.insert(
            "Lcom/plain/Thing;".to_string(),
            "Ljava/lang/Object;".to_string(),
        );
        map.insert("Ljava/lang/Object;".to_string(), String::new());
        assert!(walk_chain("Lcom/plain/Thing;", &map).is_none());
    }

    #[test]
    fn report_states_that_static_analysis_cannot_pick_the_live_one() {
        let report = render_report(&[], &[], "com.example");
        assert!(report.contains("静态分析无法判定"));
        assert!(report.contains("没有在任何 DEX 里找到"));
    }

    #[test]
    fn report_lists_each_candidate_with_its_chain() {
        let rows = vec![ApplicationClass {
            descriptor: "Lcom/real/App;".into(),
            class_name: "com.real.App".into(),
            superclass: "Landroid/app/Application;".into(),
            chain: vec!["com.real.App".into(), "android.app.Application".into()],
            source: "classes.dex".into(),
        }];
        let report = render_report(&rows, &[], "com.example");
        assert!(report.contains("com.real.App"));
        assert!(report.contains("com.real.App → android.app.Application"));
    }
}
