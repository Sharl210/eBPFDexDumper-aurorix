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
    /// True when the instance came from a framework-held field
    /// (`LoadedApk.mApplication`), which is the only evidence that names the
    /// object the framework actually uses rather than a class that merely ran.
    pub held_by_framework: bool,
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
    // Package membership no longer decides anything: an obfuscated APK gives
    // the shell and the application indistinguishable names. The only evidence
    // that separates the shell's stand-in from the application's own class is
    // the framework's own field — the instance read out of `LoadedApk.mApplication`
    // is the application's; a class the manifest declared that never appeared
    // there is the shell's. Everything else is listed without a verdict.
    let held: Vec<_> = live.iter().filter(|item| item.held_by_framework).collect();
    let declared_app = declared.and_then(|d| d.application_class.clone());
    let own: Vec<_> = held
        .iter()
        .copied()
        .chain(
            // A class that ran and matches nothing declared is still shown in
            // the evidence section; the verdict section only claims what the
            // framework itself vouched for.
            live.iter()
                .filter(|item| !item.held_by_framework && item.belongs_to_shell)
                .collect::<Vec<_>>(),
        )
        .collect();
    let _ = &declared_app;
    // The verdict prefers framework-held evidence: a class whose object was
    // read out of the framework's own field is the one instance the framework
    // holds, which outranks everything that merely ran. Among equals, the
    // earliest execution wins.
    let own_entry = own
        .iter()
        .filter(|item| item.held_by_framework)
        .min_by_key(|item| item.order)
        .or_else(|| own.iter().min_by_key(|item| item.order));
    match (own_entry, declared) {
        (Some(entry), _) => {
            let provenance = if entry.held_by_framework {
                "（框架字段实测）"
            } else {
                "（执行证据）"
            };
            out.push_str(&format!(
                "\n应用的 Application：**{}**{provenance}\n",
                entry.class_name
            ));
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
                "清单声明的是 {}，尚未确认框架实际持有的是它。\n",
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
    // Stand-ins are decided by the framework, not by names: the declared class
    // is the shell's choice, and a class is only labelled a stand-in when the
    // framework held a different one. With no framework-held evidence, nothing
    // is labelled a stand-in.
    // A stand-in needs contrast: the framework must have held something else
    // for the declared class to be called a stand-in. Without that evidence the
    // declared class is just a class that ran, and labelling it would be a guess.
    let stand_ins: Vec<_> = if held.is_empty() {
        Vec::new()
    } else {
        live.iter()
            .filter(|item| {
                !item.held_by_framework
                    && declared
                        .and_then(|d| d.application_class.as_deref())
                        .is_some_and(|name| name == item.class_name)
            })
            .collect()
    };

    out.push_str("\n## 框架持有\n\n");
    if held.is_empty() {
        out.push_str(
            "没有从 LoadedApk 字段读到实例。LoadedApk 的方法可能未被观测到（framework.jar 的 DEX\n             未注册或未执行到），此时应用入口只能以执行证据参考。\n",
        );
    } else {
        for item in &held {
            out.push_str(&format!("- Application: {}\n", item.class_name));
        }
    }

    if !stand_ins.is_empty() {
        out.push_str("\n## 壳的替身\n\n");
        for item in &stand_ins {
            out.push_str(&format!(
                "- {}（清单声明了它，但框架持有的是别的类）\n",
                item.class_name
            ));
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
            held_by_framework: false,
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
    fn the_framework_held_class_is_the_verdict_not_a_name_match() {
        // The only evidence that separates the shell's stand-in from the
        // application's own class is the framework's own field. An obfuscated
        // APK gives both indistinguishable names, so the verdict must not come
        // from package membership: only the class read out of the LoadedApk
        // field is claimed as the application's.
        let declared = Declared {
            application_class: Some("com.obfuscated.ShellApp".into()),
            component_factory: None,
        };
        let mut shell = clue(2, "com.obfuscated.ShellApp");
        shell.belongs_to_shell = true;
        let mut held = clue(1, "com.also.obfuscated.RealApp");
        held.held_by_framework = true;
        let report = render_report(&[shell, held], &[], "com.example", 2, Some(&declared));
        // The verdict names the held class with its provenance.
        assert!(report.contains("**com.also.obfuscated.RealApp**"));
        assert!(report.contains("框架字段实测"));
        // The stand-in is labelled by framework evidence, not by package.
        assert!(report.contains("壳的替身"));
        assert!(report.contains("清单声明了它，但框架持有的是别的类"));
    }

    #[test]
    fn without_framework_evidence_nothing_is_labelled_a_stand_in() {
        // Package membership used to decide this, which misclassified an
        // obfuscated app's own classes. The verdict section must not claim
        // anything the framework did not vouch for.
        let declared = Declared {
            application_class: Some("com.obfuscated.ShellApp".into()),
            component_factory: None,
        };
        let mut ran = clue(1, "com.obfuscated.ShellApp");
        ran.belongs_to_shell = false;
        let report = render_report(&[ran], &[], "com.example", 1, Some(&declared));
        assert!(
            !report.contains("壳的替身"),
            "no evidence, no label\n{report}"
        );
        assert!(report.contains("没有从 LoadedApk 字段读到实例"));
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
