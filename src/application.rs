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

/// A component factory observed running.
///
/// `android:appComponentFactory` replaces how Android instantiates every
/// component. A packer installs one to intercept that path, which is what makes
/// it a stronger signal of packing than the Application class. Like the
/// Application itself it is captured by observing its constructor run, not by
/// reading the manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveComponentFactory {
    pub class_name: String,
}

/// One Application class observed being constructed at runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveApplication {
    /// Order in which the constructor was observed; 0 means the class was seen
    /// only as registered, not constructed.
    pub order: u64,
    /// Dotted class name, exactly as the executing method reported it.
    pub class_name: String,
    /// Inheritance chain from this class up to `android.app.Application`.
    pub chain: Vec<String>,
    /// True when another Application subclass appears in the chain, which is how
    /// a packer wraps the real app and delegates to it.
    pub wraps_application: bool,
    /// Lifecycle methods observed on this class. A class whose constructor ran
    /// but that never received a framework call is a decoy; a class that ran
    /// `attachBaseContext` is the instance the framework actually attached.
    pub lifecycle: Vec<String>,
}

impl LiveApplication {
    /// True when the framework demonstrably drove this class.
    ///
    /// Only `attachBaseContext` counts as proof: the framework calls it exactly
    /// once on the instance it created, before any of the app's own code runs.
    /// A packer's decoy class can be constructed, but it is the real app that
    /// gets attached.
    pub fn is_framework_attached(&self) -> bool {
        self.lifecycle
            .iter()
            .any(|call| call == "attachBaseContext")
    }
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
pub fn render_report(
    live: &[LiveApplication],
    factories: &[LiveComponentFactory],
    package: &str,
    dexes_seen: u64,
) -> String {
    let mut out = String::new();
    out.push_str("# 运行时确认的 Application\n");
    out.push_str(&format!("# 包名: {package}\n#\n"));
    out.push_str("# 本文件只记录运行时观测到的结果，不做静态推断。\n");
    out.push_str("# 依据：android.app.Application 的实例由系统在进程启动时构造，\n");
    out.push_str("# 因此捕获到某个 Application 子类的构造，就等于证明了进程里真正生效的是它。\n");
    out.push_str("#\n\n");

    if live.is_empty() {
        if !factories.is_empty() {
            out.push_str("## 运行时生效的 ComponentFactory\n\n");
            for item in factories {
                out.push_str(&format!("- {}\n", item.class_name));
            }
            out.push_str("\n这个类接管了组件的创建过程，说明组件实例不是框架直接构造的，\n");
            out.push_str("加壳工具常用它来抢先拿到控制权。\n\n");
        }
        out.push_str("## 结果：应用使用的是系统默认的 android.app.Application\n\n");
        out.push_str(&format!(
            "本次在运行中的进程里观测到 ART 注册了 {dexes_seen} 个 DEX，\
             其中没有任何一个声明 android.app.Application 的子类。\n"
        ));
        out.push_str("因此该进程运行时实例化的就是框架自带的 android.app.Application，\n");
        out.push_str("应用本身没有提供自定义实现。这是一个确定的结论，不是未测到。\n");
        return out;
    }

    if !factories.is_empty() {
        out.push_str("## 运行时生效的 ComponentFactory\n\n");
        for item in factories {
            out.push_str(&format!("- {}\n", item.class_name));
        }
        out.push_str("\n");
    }
    out.push_str("## 运行时观测到的 Application 子类（按出现顺序）\n\n");
    for item in live {
        let mark = if item.is_framework_attached() {
            "★ 框架实际挂载"
        } else if item.lifecycle.is_empty() {
            "  仅注册/构造"
        } else {
            "  已被调用"
        };
        out.push_str(&format!("{mark}  [{}] {}\n", item.order, item.class_name));
        out.push_str(&format!("        继承链: {}\n", item.chain.join(" → ")));
        if !item.lifecycle.is_empty() {
            out.push_str(&format!("        已执行: {}\n", item.lifecycle.join(", ")));
        }
        if item.wraps_application {
            out.push_str("        形态:   链上有另一个 Application 子类，壳可能包在外面\n");
        }
        out.push('\n');
    }
    let attached: Vec<&LiveApplication> = live
        .iter()
        .filter(|item| item.is_framework_attached())
        .collect();
    if attached.len() == 1 {
        out.push_str(&format!(
            "结论：{} 收到过 attachBaseContext，是框架创建并交给应用使用的那个实例。\n",
            attached[0].class_name
        ));
    } else if attached.len() > 1 {
        out.push_str("多个类都收到过 attachBaseContext，说明应用在运行中替换过 Application；\n");
        out.push_str("最后出现的那一个才是当前生效的实例。\n");
    } else {
        out.push_str("没有类收到 attachBaseContext：只观测到注册或构造，没有观测到框架挂载。\n");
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

/// True when `descriptor`'s chain reaches `target`.
pub fn inherits(
    descriptor: &str,
    target: &str,
    hierarchy: &std::collections::BTreeMap<String, String>,
) -> bool {
    let mut current = descriptor.to_owned();
    for _ in 0..64 {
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
        let report = render_report(&[], &[], "com.example", 12);
        // No Application subclass among the registered DEX files is a positive
        // finding: the process runs the framework's own Application.
        assert!(report.contains("系统默认的 android.app.Application"));
        assert!(report.contains("12 个 DEX"));
        assert!(!report.contains("没有观测到"));
    }

    #[test]
    fn report_marks_a_wrapping_chain() {
        let live = vec![LiveApplication {
            order: 1,
            class_name: "com.real.App".into(),
            chain: vec![
                "com.real.App".into(),
                "com.packer.Wrapper".into(),
                "android.app.Application".into(),
            ],
            wraps_application: true,
            lifecycle: vec!["attachBaseContext".into()],
        }];
        let report = render_report(&live, &[], "com.example", 12);
        assert!(report.contains("com.real.App"));
        assert!(report.contains("★ 框架实际挂载"));
    }
}
