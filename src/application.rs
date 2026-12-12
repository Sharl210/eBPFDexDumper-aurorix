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
}

/// Recognizes a constructor declaration in a supplied class hierarchy.
///
/// This classifies method metadata only; it does not identify a live instance.
pub fn is_application_constructor(descriptor: &str, method_name: &str, chain: &[String]) -> bool {
    method_name == "<init>"
        && !descriptor.is_empty()
        && chain.iter().any(|link| link == "android.app.Application")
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
) -> String {
    let mut out = String::new();
    out.push_str("# Application 与 AppComponentFactory 观测报告\n");
    out.push_str(&format!("# 包名: {package}\n\n"));
    out.push_str("## 实际实例读取状态：未确认\n\n");
    out.push_str(
        "当前证据不包含框架所持对象的读取结果，不能确定实际 Application 或 AppComponentFactory。\n",
    );
    out.push_str("不能据此判断使用系统默认实例，也不能把类声明、构造方法或生命周期方法的声明类当成实际对象类型。\n");
    out.push_str(&format!(
        "\n观测到的 DEX 注册数量: {dexes_seen}。此数量不证明任何实例的存在或缺失。\n"
    ));
    out.push_str("\n## 尚未确认的类与方法线索\n\n");
    if live.is_empty() && factories.is_empty() {
        out.push_str("没有记录到类与方法线索；实际实例仍未测得。\n");
        return out;
    }
    // Sorting only makes historical observer sequence deterministic. It does
    // not reconstruct constructor order or assert an object replacement event.
    let mut clues: Vec<_> = live.iter().collect();
    clues.sort_by_key(|item| item.order);
    for item in clues {
        out.push_str(&format!("- 线索序号 {}: {}\n", item.order, item.class_name));
        if !item.chain.is_empty() {
            out.push_str(&format!("  DEX 声明继承链: {}\n", item.chain.join(" → ")));
        }
        if !item.lifecycle.is_empty() {
            out.push_str(&format!(
                "  方法名线索: {}；未读取 receiver 或框架实例字段。\n",
                item.lifecycle.join(", ")
            ));
        }
    }
    for item in factories {
        out.push_str(&format!(
            "- AppComponentFactory 方法声明类线索: {}；未读取实际工厂实例。\n",
            item.class_name
        ));
    }
    out.push_str(
        "\n以上线索不是实际实例的时序记录，不表示框架挂载、组件创建接管或 Application 替换。\n",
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
            let report = render_report(&[], &[], "com.example", count);
            assert!(report.contains("实际实例读取状态：未确认"));
            assert!(report.contains("实际实例仍未测得"));
            assert!(report.contains(&format!("DEX 注册数量: {count}")));
            assert!(!report.contains("结果：应用使用的是系统默认"));
            assert!(!report.contains("这是一个确定的结论"));
        }
    }

    #[test]
    fn lifecycle_declaring_class_is_not_a_framework_instance() {
        let report = render_report(&[clue(1, "com.example.BaseApp")], &[], "com.example", 1);
        assert!(report.contains("实际实例读取状态：未确认"));
        assert!(report.contains("未读取 receiver"));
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
        );
        assert!(report.find("线索序号 1").unwrap() < report.find("线索序号 2").unwrap());
        assert!(!report.contains("最后出现的那一个才是"));
        assert!(!report.contains("更接近真实应用"));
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
        );
        assert!(report.contains("未读取实际工厂实例"));
        assert!(report.contains("实际实例读取状态：未确认"));
        assert!(!report.contains("这个类接管了组件的创建过程"));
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
