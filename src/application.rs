//! Application diagnostics, not a substitute for reading live framework objects.
//!
//! DEX declarations and the declaring class of an executing method do not identify
//! the receiver, nor do they prove which object a framework field currently holds.
//! The legacy observations below therefore remain unconfirmed diagnostic clues.
//! In particular, an empty list cannot establish that a default instance is used.

/// The declaring class of an observed AppComponentFactory-related method.
///
/// This does not identify the object stored in LoadedApk.mAppComponentFactory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveComponentFactory {
    pub class_name: String,
}

/// Legacy class/method evidence retained for diagnostics.
///
/// The historical name is retained for callers; this is not a confirmed live
/// Application instance. No object identity or framework field read is present.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveApplication {
    /// Observer-provided sequence. Historical producers deduplicated by class,
    /// so this cannot be used as the order of instance replacement.
    pub order: u64,
    /// Method declaring class or DEX declaration, not the receiver's runtime type.
    pub class_name: String,
    /// DEX-declared inheritance, which may be incomplete across multiple DEXes.
    pub chain: Vec<String>,
    /// Historical hierarchy hint; not evidence that an object wraps another.
    pub wraps_application: bool,
    /// Method-name clues. attachBaseContext may be inherited or called manually;
    /// observing its declaring class does not prove a framework attachment.
    pub lifecycle: Vec<String>,
    /// True for a class that lives outside the target's package.
    ///
    /// A packed app's shell registers its own Application under the shell's
    /// package, so it inherits `android.app.Application` exactly like the real
    /// one does. Package membership is what separates the stand-in from the
    /// application's own class; dropping the stand-in would hide what the packer
    /// did, and keeping it without a marker would present it as the answer.
    pub belongs_to_shell: bool,
}

/// Recognizes a constructor declaration in a supplied class hierarchy.
///
/// This classifies method metadata only; it does not identify a live instance.
pub fn is_application_constructor(descriptor: &str, method_name: &str, chain: &[String]) -> bool {
    method_name == "<init>"
        && !descriptor.is_empty()
        && chain.iter().any(|link| link == "android.app.Application")
}

/// What the package's own `AndroidManifest.xml` states about these two objects.
///
/// This is a declaration, not an observation: the platform reads it at install
/// time, so it says which classes the app asks the framework to build. It stays
/// useful beside a runtime finding because the two can disagree, and a
/// disagreement is the interesting case — a packer that swaps the Application at
/// runtime cannot change what the manifest says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Declared {
    pub application_class: Option<String>,
    pub component_factory: Option<String>,
}

/// Renders legacy evidence without promoting it to runtime-instance truth.
///
/// A confirmed report requires actual reads of the framework-held Application
/// and AppComponentFactory objects, including object identity and observation
/// time. None of this function's inputs contains such evidence.
pub fn render_report(
    live: &[LiveApplication],
    factories: &[LiveComponentFactory],
    package: &str,
    dexes_seen: u64,
    declared: Option<&Declared>,
) -> String {
    let mut out = String::new();
    out.push_str("# Application 观测\n");
    out.push_str(&format!("# 包名: {package}\n\n"));

    // The verdict comes first: which class is the application's own entry, and
    // whether the shell's stand-in was declared instead. Everything after the
    // divider is evidence for that verdict, for the reader who wants it.
    let (own, stand_ins): (Vec<_>, Vec<_>) = live.iter().partition(|item| !item.belongs_to_shell);
    // The entry is the class that ran first, not the first in any list: the
    // report's verdict must not depend on caller-side ordering.
    let own_entry = own
        .iter()
        .min_by_key(|item| item.order)
        .or_else(|| own.first());
    match (own_entry, declared) {
        (Some(entry), _) => {
            out.push_str(&format!("\n应用的 Application：**{}**\n", entry.class_name));
            if let Some(factory) = factories
                .iter()
                .find(|f| !f.class_name.starts_with("com.AppGuard."))
            {
                out.push_str(&format!("应用的工厂：{}\n", factory.class_name));
            }
        }
        (None, Some(declared))
            if declared.application_class.is_some() || declared.component_factory.is_some() =>
        {
            out.push_str("\n应用的 Application：未在运行数据中确认。\n");
            out.push_str(&format!(
                "清单声明的是 {}（这是壳的替身，不是应用的入口）。\n",
                declared.application_class.as_deref().unwrap_or("默认")
            ));
        }
        _ => {
            out.push_str("\n应用的 Application：未观测到。\n");
        }
    }
    if let Some(declared) = declared {
        if let Some(shell) = declared.application_class.as_deref() {
            if own.iter().any(|item| item.class_name == shell) {
                // The declared class also ran as an own class — possible when the
                // app deliberately ships without a shell.
                out.push_str(&format!("（清单声明的 {} 属于应用包名，未见壳）\n", shell));
            }
        }
    }
    out.push_str("\n---\n\n以下是证据与细节。\n");

    out.push_str("\n## 应用清单声明的值\n\n");
    match declared {
        Some(declared) => {
            match declared.application_class.as_deref() {
                Some(name) => out.push_str(&format!("- android:name = {name}\n")),
                None => out.push_str("- android:name 未声明，平台会使用 android.app.Application\n"),
            }
            match declared.component_factory.as_deref() {
                Some(name) => out.push_str(&format!("- android:appComponentFactory = {name}\n")),
                None => out.push_str("- android:appComponentFactory 未声明，平台会使用默认工厂\n"),
            }
        }
        None => {
            out.push_str("未能读到应用清单（APK 不可读或清单格式无法解析）。以下只有运行期观测。\n")
        }
    }

    out.push_str("\n## 运行期观测\n\n");
    out.push_str(&format!(
        "观测到的 DEX 注册数量: {dexes_seen}。此数量不证明任何实例的存在或缺失。\n"
    ));
    if live.is_empty() && factories.is_empty() {
        out.push_str(
            "\n本次没有观测到 Application 或工厂的方法执行。常见原因是它们在任何探针挂上之前就跑完了：\n             加固应用通常在进程最早期完成装配，探针来不及覆盖。\n",
        );
        // Even with no runtime observation the declaration stands on its own, so
        // the report must not read as if nothing is known.
        if declared.is_some_and(|d| d.application_class.is_some() || d.component_factory.is_some())
        {
            out.push_str("上面清单声明的值仍然成立；它只是没有运行期证据相互印证。\n");
        }
        return out;
    }

    // Compare what ran against what was declared. A class that ran and was not
    // declared is the one case a reader must not miss: it means the instance was
    // replaced after install. Without a declaration there is nothing to compare,
    // so the section is omitted rather than printed empty — an empty heading
    // reads as "compared, found nothing".
    // The declaration names what the package asks the platform to build. For a
    // packed app that is the shell's stand-in, so "matches the declaration" is
    // not the success case — it identifies the shell. The application's own
    // classes are the ones under the target's package, and they are reported
    // first; the stand-in follows, labelled as what it is.
    let own_factories: Vec<_> = factories.iter().collect();

    out.push_str("\n## 应用自己的类\n\n");
    if own.is_empty() && own_factories.is_empty() {
        out.push_str(
            "没有在运行数据里找到属于应用包名的 Application 或工厂类。\n             如果清单声明的是壳的类（见上），说明真正的应用类还没有被加载，\n             或者解密后的 DEX 没有被本次采集抓到。\n",
        );
    } else {
        for item in &own {
            out.push_str(&format!(
                "- {}（继承链: {}）\n",
                item.class_name,
                if item.chain.is_empty() {
                    "未解析".to_owned()
                } else {
                    item.chain.join(" → ")
                }
            ));
        }
        for item in &own_factories {
            out.push_str(&format!("- 工厂 {}\n", item.class_name));
        }
    }

    if !stand_ins.is_empty() {
        out.push_str("\n## 壳的替身\n\n");
        for item in &stand_ins {
            let declared_note = declared
                .and_then(|d| d.application_class.as_deref())
                .map(|name| {
                    if name == item.class_name.as_str() {
                        "（清单声明的正是它）".to_owned()
                    } else {
                        format!("（清单声明的是 {}）", name)
                    }
                })
                .unwrap_or_default();
            out.push_str(&format!("- {}{}\n", item.class_name, declared_note));
        }
    }

    out.push_str("\n## 运行期证据\n\n");
    out.push_str("按首次执行的先后排列；执行过不代表框架最终持有它。\n\n");
    let mut clues: Vec<_> = live.iter().collect();
    clues.sort_by_key(|item| item.order);
    for item in clues {
        let methods = if item.lifecycle.is_empty() {
            String::new()
        } else {
            format!("（{}）", item.lifecycle.join(", "))
        };
        out.push_str(&format!("- {}{}\n", item.class_name, methods));
    }
    for item in factories {
        out.push_str(&format!("- 工厂 {}\n", item.class_name));
    }
    out
}

/// Walks a DEX-declared hierarchy up to android.app.Application.
///
/// Missing parents mean incomplete metadata, not proof that a class is unrelated.
pub fn chain_for(
    descriptor: &str,
    hierarchy: &std::collections::BTreeMap<String, String>,
) -> Vec<String> {
    let mut chain = Vec::new();
    let mut visited = std::collections::BTreeSet::new();
    let mut current = descriptor.to_owned();
    while visited.insert(current.clone()) {
        chain.push(descriptor_to_class(&current));
        if current == "Landroid/app/Application;" {
            return chain;
        }
        let Some(parent) = hierarchy.get(&current) else {
            return Vec::new();
        };
        if parent.is_empty() {
            return Vec::new();
        }
        current = parent.clone();
    }
    Vec::new()
}

/// True when available DEX metadata reaches target; false also includes unknown.
pub fn inherits(
    descriptor: &str,
    target: &str,
    hierarchy: &std::collections::BTreeMap<String, String>,
) -> bool {
    let mut visited = std::collections::BTreeSet::new();
    let mut current = descriptor.to_owned();
    while visited.insert(current.clone()) {
        if current == target {
            return true;
        }
        let Some(parent) = hierarchy.get(&current) else {
            return false;
        };
        if parent.is_empty() {
            return false;
        }
        current = parent.clone();
    }
    false
}

pub fn descriptor_to_class(descriptor: &str) -> String {
    descriptor
        .trim_start_matches('L')
        .trim_end_matches(';')
        .replace('/', ".")
}

/// Converts a dotted class name back to its DEX descriptor.
pub fn class_to_descriptor(class_name: &str) -> String {
    format!("L{};", class_name.replace('.', "/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clue(order: u64, name: &str) -> LiveApplication {
        LiveApplication {
            order,
            class_name: name.into(),
            chain: vec![name.into(), "android.app.Application".into()],
            wraps_application: false,
            lifecycle: vec!["attachBaseContext".into()],
            belongs_to_shell: false,
        }
    }

    #[test]
    fn converts_between_dotted_and_descriptor_forms() {
        assert_eq!(descriptor_to_class("Lcom/example/App;"), "com.example.App");
        assert_eq!(class_to_descriptor("com.example.App"), "Lcom/example/App;");
    }

    #[test]
    fn accepts_constructor_metadata_of_a_subclass() {
        let chain = vec!["com.example.App".into(), "android.app.Application".into()];
        assert!(is_application_constructor(
            "Lcom/example/App;",
            "<init>",
            &chain
        ));
        assert!(!is_application_constructor(
            "Lcom/example/App;",
            "onCreate",
            &chain
        ));
        assert!(!is_application_constructor("", "<init>", &chain));
        assert!(!is_application_constructor(
            "Lcom/example/Helper;",
            "<init>",
            &["java.lang.Object".into()]
        ));
    }

    #[test]
    fn empty_observation_cannot_establish_a_default_instance() {
        for count in [0, 12, u64::MAX] {
            let report = render_report(&[], &[], "com.example", count, None);
            // No observation with no declaration must still say why it is empty
            // and that the emptiness proves nothing about a default instance.
            assert!(report.contains("未能读到应用清单"));
            assert!(report.contains("没有观测到 Application 或工厂的方法执行"));
            assert!(report.contains(&format!("DEX 注册数量: {count}")));
            assert!(!report.contains("结果：应用使用的是系统默认"));
            assert!(!report.contains("这是一个确定的结论"));
        }
    }

    #[test]
    fn lifecycle_declaring_class_is_not_a_framework_instance() {
        let report = render_report(
            &[clue(1, "com.example.BaseApp")],
            &[],
            "com.example",
            1,
            None,
        );
        // The section that used to read "未确认" now states what the evidence is:
        // a class that ran, not the framework-held object.
        assert!(report.contains("执行过不代表框架最终持有它"));
        assert!(!report.contains("★ 框架实际挂载"));
        assert!(!report.contains("收到过 attachBaseContext，是框架创建"));
    }

    #[test]
    fn multiple_classes_do_not_prove_replacement_or_last_instance() {
        let report = render_report(
            &[clue(2, "com.example.Second"), clue(1, "com.example.First")],
            &[],
            "com.example",
            2,
            None,
        );
        let first_pos = report.find("com.example.First").unwrap();
        let second_pos = report.find("com.example.Second").unwrap();
        assert!(first_pos < second_pos, "execution order must be kept");
        assert!(!report.contains("最后出现的那一个才是"));
        assert!(!report.contains("更接近真实应用"));
        // The closing note must carry the caveat; match the phrase actually used.
        assert!(report.contains("执行过不代表框架最终持有它"));
    }

    #[test]
    fn factory_constructor_does_not_prove_installed_factory() {
        let report = render_report(
            &[],
            &[LiveComponentFactory {
                class_name: "com.example.UnusedFactory".into(),
            }],
            "com.example",
            1,
            None,
        );
        assert!(report.contains("工厂 com.example.UnusedFactory"));
        assert!(!report.contains("这个类接管了组件的创建过程"));
    }

    #[test]
    fn a_declared_application_is_stated_before_any_runtime_finding() {
        // The declaration is what the platform reads at install time. Stating it
        // first keeps a report that observed nothing from reading as if the app
        // had no Application at all.
        let declared = Declared {
            application_class: Some("com.example.PackedApplication".into()),
            component_factory: Some("com.example.PackedFactory".into()),
        };
        let report = render_report(&[], &[], "com.example", 0, Some(&declared));
        assert!(report.contains("android:name = com.example.PackedApplication"));
        assert!(report.contains("android:appComponentFactory = com.example.PackedFactory"));
        assert!(report.contains("清单声明的值仍然成立"));
        assert!(
            report.find("应用清单声明的值").unwrap() < report.find("运行期观测").unwrap(),
            "the declaration must come first"
        );
    }

    #[test]
    fn a_shell_stand_in_is_labelled_as_the_shell_not_as_the_answer() {
        // The manifest names the stand-in a packer registered; presenting it as
        // "matching the declaration" would make the shell look like the answer.
        // It must appear under its own heading, tied back to the declaration.
        let declared = Declared {
            application_class: Some("com.AppGuard.AppGuard.AGApplication".into()),
            component_factory: None,
        };
        let mut shell = clue(1, "com.AppGuard.AppGuard.AGApplication");
        shell.belongs_to_shell = true;
        let report = render_report(&[shell], &[], "com.dji.mimo", 1, Some(&declared));
        assert!(report.contains("壳的替身"));
        assert!(report.contains("清单声明的正是它"));
    }

    #[test]
    fn the_application_s_own_class_is_reported_first() {
        // `DJIApplication` lives under the target's package: it is what the
        // report exists to name, and the stand-in must not bury it.
        let declared = Declared {
            application_class: Some("com.AppGuard.AppGuard.AGApplication".into()),
            component_factory: None,
        };
        let mut shell = clue(2, "com.AppGuard.AppGuard.AGApplication");
        shell.belongs_to_shell = true;
        let own = clue(1, "com.dji.mimo.main.DJIApplication");
        let report = render_report(&[shell, own], &[], "com.dji.mimo", 2, Some(&declared));
        assert!(report.contains("com.dji.mimo.main.DJIApplication"));
        let own_pos = report.find("应用自己的类").unwrap();
        let shell_pos = report.find("壳的替身").unwrap();
        assert!(
            own_pos < shell_pos,
            "own classes must come before the stand-in"
        );
    }

    #[test]
    fn an_unreadable_manifest_is_stated_rather_than_assumed() {
        let report = render_report(&[clue(1, "com.example.App")], &[], "com.example", 1, None);
        assert!(report.contains("未能读到应用清单"));
        // With no declaration there is nothing to compare, so the comparison
        // section must not appear and silently imply agreement.
        assert!(!report.contains("与声明对照"));
    }

    #[test]
    fn inheritance_walk_handles_cycles_and_has_no_arbitrary_depth_limit() {
        let mut hierarchy = std::collections::BTreeMap::new();
        for i in 0..100 {
            hierarchy.insert(format!("LA{i};"), format!("LA{};", i + 1));
        }
        hierarchy.insert("LA100;".into(), "Landroid/app/Application;".into());
        assert_eq!(chain_for("LA0;", &hierarchy).len(), 102);
        assert!(inherits("LA0;", "Landroid/app/Application;", &hierarchy));
        hierarchy.insert("LA100;".into(), "LA0;".into());
        assert!(chain_for("LA0;", &hierarchy).is_empty());
        assert!(!inherits("LA0;", "Landroid/app/Application;", &hierarchy));
    }
}
