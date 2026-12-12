//! Runtime identification of the live `android.app.Application` instance.
//!
//! Only runtime observation is recorded here, because a packer's whole job is to
//! make the DEX disagree with what actually runs: the manifest names one class,
//! the DEX may contain several, and the one that matters is whichever the
//! framework actually instantiated. Static analysis cannot answer that, and an
//! answer derived from static inspection would be the packer's own decoy.
//!
//! The signal is the constructor. The framework creates exactly one Application
//! per process by calling that class's `<init>`, so observing an `<init>` call
//! whose declaring class descends from `android.app.Application` identifies the
//! instance that is really live.

/// One Application class observed being constructed at runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveApplication {
    /// Dotted class name, exactly as the executing method reported it.
    pub class_name: String,
    /// Inheritance chain from this class up to `android.app.Application`.
    pub chain: Vec<String>,
    /// True when another Application subclass appears in the chain, which is how
    /// a packer wraps the real app and delegates to it.
    pub wraps_application: bool,
}

/// Decides whether an observed `<init>` belongs to an Application subclass.
pub fn is_application_constructor(descriptor: &str, method_name: &str, chain: &[String]) -> bool {
    if method_name != "<init>" {
        return false;
    }
    if descriptor.is_empty() {
        return false;
    }
    chain.iter().any(|link| link == "android.app.Application")
}

/// Renders `real_application.txt` from runtime observations only.
///
/// When nothing was observed the file says so and lists what would prevent it;
/// it never substitutes a static guess for the missing measurement.
pub fn render_report(live: &[LiveApplication], package: &str) -> String {
    let mut out = String::new();
    out.push_str("# 运行时确认的 Application\n");
    out.push_str(&format!("# 包名: {package}\n#\n"));
    out.push_str("# 本文件只记录运行时观测到的结果，不做静态推断。\n");
    out.push_str("# 依据：android.app.Application 的实例由系统在进程启动时构造，\n");
    out.push_str("# 因此捕获到某个 Application 子类的构造，就等于证明了进程里真正生效的是它。\n");
    out.push_str("#\n\n");

    if live.is_empty() {
        out.push_str("## 结果：没有观测到 Application 的构造\n\n");
        out.push_str("这不是“应用没有 Application”的结论，而是本次没有测到。常见原因：\n\n");
        out.push_str("1. 探针挂上的时刻晚于进程启动，构造已经完成；\n");
        out.push_str("2. 目标进程在采集窗口内从未启动；\n");
        out.push_str("3. 该 ROM 的 ART 实现里，构造走的路径没有被现有探针覆盖。\n\n");
        out.push_str("要拿到答案，请让应用在探针就绪之后再启动。\n");
        return out;
    }

    out.push_str("## 结果：运行时生效的 Application\n\n");
    for (index, item) in live.iter().enumerate() {
        out.push_str(&format!("[{}] {}\n", index + 1, item.class_name));
        out.push_str(&format!("    继承链: {}\n", item.chain.join(" → ")));
        if item.wraps_application {
            out.push_str("    形态:   壳在链上包了一层，真实应用是它下面那一级\n");
        }
        out.push(' ');
        out.push('\n');
    }
    if live.len() > 1 {
        out.push_str(
            "> 观测到多个 Application 构造：壳通常先构造自己的一层，再把控制权交给真实应用，\n",
        );
        out.push_str("> 因此最后出现的那一个更接近真实应用。\n");
    }
    out
}

/// Walks a class's DEX inheritance chain up to `android.app.Application`.
///
/// The chain is supplied by the observer from the DEX that declared the class and
/// is used only to confirm the hierarchy; the fact that the constructor ran is
/// what proves the class is live.
pub fn chain_for(
    descriptor: &str,
    hierarchy: &std::collections::BTreeMap<String, String>,
) -> Vec<String> {
    let mut chain = Vec::new();
    let mut current = descriptor.to_owned();
    for _ in 0..64 {
        chain.push(descriptor_to_class(&current));
        if current == "Landroid/app/Application;" {
            return chain;
        }
        let Some(parent) = hierarchy.get(&current) else {
            return Vec::new();
        };
        if parent.is_empty() || *parent == current {
            return Vec::new();
        }
        current = parent.clone();
    }
    Vec::new()
}

fn descriptor_to_class(descriptor: &str) -> String {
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
    use super::{
        class_to_descriptor, descriptor_to_class, is_application_constructor, render_report,
        LiveApplication,
    };

    #[test]
    fn converts_between_dotted_and_descriptor_forms() {
        assert_eq!(descriptor_to_class("Lcom/example/App;"), "com.example.App");
        assert_eq!(class_to_descriptor("com.example.App"), "Lcom/example/App;");
    }

    #[test]
    fn accepts_constructor_of_a_subclass() {
        let chain = vec![
            "com.example.App".to_string(),
            "android.app.Application".to_string(),
        ];
        assert!(is_application_constructor(
            "Lcom/example/App;",
            "<init>",
            &chain
        ));
    }

    #[test]
    fn rejects_methods_that_are_not_constructors() {
        let chain = vec![
            "com.example.App".to_string(),
            "android.app.Application".to_string(),
        ];
        assert!(!is_application_constructor(
            "Lcom/example/App;",
            "onCreate",
            &chain
        ));
    }

    #[test]
    fn rejects_classes_outside_the_application_hierarchy() {
        let chain = vec![
            "com.example.Helper".to_string(),
            "java.lang.Object".to_string(),
        ];
        assert!(!is_application_constructor(
            "Lcom/example/Helper;",
            "<init>",
            &chain
        ));
    }

    #[test]
    fn empty_observation_states_it_was_not_measured() {
        let report = render_report(&[], "com.example");
        assert!(report.contains("没有观测到"));
        assert!(report.contains("不是“应用没有 Application”的结论"));
        assert!(!report.contains("android.app.Application 本身"));
    }

    #[test]
    fn report_marks_a_wrapping_chain() {
        let live = vec![LiveApplication {
            class_name: "com.real.App".into(),
            chain: vec![
                "com.real.App".into(),
                "com.packer.Wrapper".into(),
                "android.app.Application".into(),
            ],
            wraps_application: true,
        }];
        let report = render_report(&live, "com.example");
        assert!(report.contains("com.real.App"));
        assert!(report.contains("壳在链上包了一层"));
    }
}
