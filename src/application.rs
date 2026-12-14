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
    out.push_str("# Application 与 AppComponentFactory 观测报告\n");
    out.push_str(&format!("# 包名: {package}\n\n"));

    // The manifest is read first because it states what the package asks the
    // platform to build. Everything after it is what running code actually
    // showed, and the comparison between the two is the point of the report.
    out.push_str("## 应用清单声明的值\n\n");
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
            out.push_str(
                "\n这是安装时由平台读取的声明，不是运行中读到的对象。加固或换壳可以在运行期替换实例，\n                 但它无法改变这里写下的一行——两者不一致本身就说明运行期被替换过。\n",
            );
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
    let (own, stand_ins): (Vec<_>, Vec<_>) = live.iter().partition(|item| !item.belongs_to_shell);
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
        out.push_str(
            "\n这些类在目标进程实际携带的字节里，且包名属于应用自己。\n             壳解密出应用代码之后，框架真正持有的实例应当从这里产生。\n",
        );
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
        out.push_str(
            "\n这些类不属于应用包名。壳用自己的 Application 接管进程，等解密完成后再让应用代码运行；\n             它出现在这里是壳存在的直接证据，不是应用的入口。\n",
        );
    }

    out.push_str("\n## 运行期证据\n\n");
    out.push_str(
        "以下来自实际执行到的代码：类名是该方法的声明类。构造方法与生命周期方法都会出现在这里，\n         说明这个类确实被实例化并跑过，而不只是某个 DEX 里写着它。\n\n",
    );
    // Order is the order the methods were first executed, which is the order the
    // classes actually ran in. It is not a claim about which instance the
    // framework later held: a class that ran could be replaced afterwards.
    let mut clues: Vec<_> = live.iter().collect();
    clues.sort_by_key(|item| item.order);
    for item in clues {
        out.push_str(&format!("- 序号 {}: {}\n", item.order, item.class_name));
        if !item.chain.is_empty() {
            out.push_str(&format!("  继承链: {}\n", item.chain.join(" → ")));
        }
        if !item.lifecycle.is_empty() {
            out.push_str(&format!("  执行到的方法: {}\n", item.lifecycle.join(", ")));
        }
    }
    for item in factories {
        out.push_str(&format!("- 工厂类: {}\n", item.class_name));
    }
    out.push_str(
        "\n这些类确实被执行过，但它不等于\u{201c}框架最终持有的那个对象\u{201d}：\n         一个类跑过之后仍可能被替换掉。要断定最终持有者，需要读取框架字段本身，本工具没有做。\n",
    );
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
        assert!(report.contains("一个类跑过之后仍可能被替换掉"));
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
        assert!(report.find("序号 1").unwrap() < report.find("序号 2").unwrap());
        assert!(!report.contains("最后出现的那一个才是"));
        assert!(!report.contains("更接近真实应用"));
        // The closing note must carry the caveat; match the phrase actually used.
        assert!(report.contains("一个类跑过之后仍可能被替换掉"));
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
        assert!(report.contains("工厂类: com.example.UnusedFactory"));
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
