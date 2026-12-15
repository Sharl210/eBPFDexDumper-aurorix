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
    /// Whether this class belongs to the target's own package.
    ///
    /// A factory the packer supplies is not the target's factory; listing both
    /// under one label is how "the shell's factory exists" gets read as "we
    /// found the app's factory".
    pub belongs_to_shell: bool,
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
    /// Why this class was promoted beyond "it ran", if it was.
    ///
    /// `Unpacked` — a lifecycle execution from a memory-only mapping: the
    /// installer never shipped that mapping, so its code is what the packer
    /// unpacked. `FrameworkField` — the object pointer read from the
    /// framework's own field. Both outrank bare execution; neither depends on
    /// class names, so obfuscation changes nothing.
    pub provenance: Provenance,
}

/// The evidence that promoted a class beyond mere execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Provenance {
    /// Bare execution, no promotion.
    Ran,
    /// Lifecycle execution from a memory-only mapping (unpacked payload).
    Unpacked,
    /// Object pointer paired with the framework's own field.
    FrameworkField,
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
/// Everything the report renders from.
///
/// Grouped rather than passed positionally: the runtime evidence, the table
/// evidence, and the absence verdicts are different kinds of claim, and a
/// caller that mixes them up should have to name the field.
pub struct ReportInputs<'a> {
    pub live: &'a [LiveApplication],
    pub factories: &'a [LiveComponentFactory],
    pub package: &'a str,
    pub dexes_seen: u64,
    pub declared: Option<&'a Declared>,
    pub no_custom_application: bool,
    pub table_factories: &'a [LiveComponentFactory],
    pub table_applications: &'a [LiveApplication],
}

pub fn render_report(inputs: ReportInputs<'_>) -> String {
    let ReportInputs {
        live,
        factories,
        package,
        dexes_seen,
        declared,
        no_custom_application,
        table_factories,
        table_applications,
    } = inputs;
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
    // The manifest is not consulted at all: a declaration is static text the
    // packer wrote, and the user has rejected it as evidence. Everything in
    // this report comes from what executed.
    //
    // Evidence ranks, strongest first:
    //   1. 解密证据 — an Application subclass executing a lifecycle method from
    //      a memory-only mapping: the installer never shipped that mapping, so
    //      its code is what the packer unpacked. Name-independent.
    //   2. 框架字段实测 — the object pointer read from the framework's own
    //      field, paired with a receiver event. Unused on stock devices (the
    //      framework is precompiled), kept for when it fires.
    //   3. 执行证据 — the class merely ran. Shown, never claimed.
    // The verdict names only rank-1 or rank-2 evidence; if neither fired, it
    // says so instead of promoting a rank-3 class.
    let verdict: Option<&LiveApplication> = live
        .iter()
        .filter(|item| item.provenance != Provenance::Ran)
        .min_by_key(|item| (item.provenance, item.order));
    match verdict {
        Some(entry) => {
            let provenance = match entry.provenance {
                Provenance::FrameworkField => "（框架字段实测）",
                Provenance::Unpacked => "（解密证据）",
                Provenance::Ran => "",
            };
            out.push_str(&format!(
                "\n应用的 Application：**{}**{provenance}\n",
                entry.class_name
            ));
        }
        None => {
            // Two very different reasons share this branch; the captured class
            // tables separate them. A package that defines no Application
            // subclass anywhere has no custom entry by construction — the
            // framework's default android.app.Application is the answer, and
            // "insufficient data" would be wrong. A package that does define
            // one but showed no unpacked-lifecycle execution gets the honest
            // insufficient-data verdict.
            if no_custom_application {
                out.push_str(
                    "\n应用的 Application：**android.app.Application**（系统默认）\n                     目标自带 DEX 的类表中没有任何继承 Application 的类——\n                     这个包本身没有自定义 Application，框架使用系统默认实现。\n",
                );
            } else {
                out.push_str(
                    "\n应用的 Application：运行数据不足以唯一确定。\n                     观测到的执行里没有「来自解密映射且执行过生命周期方法」的类。\n                     可能是解密 DEX 未被本次采集捕获，或其生命周期方法执行早于探针挂载。\n",
                );
            }
        }
    }
    // The factory verdict needs provenance per factory, which the capture does
    // not carry yet; claiming one would repeat the mistake of promoting a class
    // on bare execution. The evidence section lists what ran.
    out.push_str("\n---\n\n以下是证据与细节。\n");

    out.push_str("\n## 运行期观测\n\n");
    out.push_str(&format!(
        "观测到的 DEX 注册数量: {dexes_seen}。此数量不证明任何实例的存在或缺失。\n"
    ));
    if live.is_empty() && factories.is_empty() {
        out.push_str(
            "\n本次没有观测到 Application 或工厂的方法执行。常见原因是它们在任何探针挂上之前就跑完了：\n             加固应用通常在进程最早期完成装配，探针来不及覆盖。\n",
        );
        push_table_section(&mut out, table_factories, table_applications);
        push_factory_verdict(&mut out, factories, table_factories);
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
    out.push_str("\n## 框架持有\n\n");
    let held_list: Vec<_> = live
        .iter()
        .filter(|item| item.provenance == Provenance::FrameworkField)
        .collect();
    if held_list.is_empty() {
        out.push_str("没有从 LoadedApk 字段读到实例（framework 已预编译，其方法不走解释器）。\n");
    } else {
        for item in &held_list {
            out.push_str(&format!("- Application: {}\n", item.class_name));
        }
    }

    out.push_str("\n## 运行期证据\n\n");
    out.push_str(
        "按首次执行的先后排列；执行过不代表框架最终持有它。\n\n         工厂（AppComponentFactory）如果没出现在这里，通常是壳代码不走解释器执行\n         （JIT 或预编译路径不产生方法事件），观测覆盖不到它的执行方式。\n\n",
    );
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
    for item in factories.iter().filter(|f| !f.belongs_to_shell) {
        out.push_str(&format!("- 工厂 {}\n", item.class_name));
    }
    for item in factories.iter().filter(|f| f.belongs_to_shell) {
        out.push_str(&format!("- 壳的工厂 {}\n", item.class_name));
    }

    push_table_section(&mut out, table_factories, table_applications);
    push_factory_verdict(&mut out, factories, table_factories);
    out
}

/// States the factory answer plainly, including whose factory it is.
///
/// A report that lists only the packer's factory reads as if the app's was
/// found; a report that lists nothing under "factory" loses the fact that the
/// packer supplies one. Both facts belong in one place, labelled.
fn push_factory_verdict(
    out: &mut String,
    factories: &[LiveComponentFactory],
    table_factories: &[LiveComponentFactory],
) {
    let own = factories.iter().any(|f| !f.belongs_to_shell)
        || table_factories.iter().any(|f| !f.belongs_to_shell);
    let shell: Vec<&str> = factories
        .iter()
        .chain(table_factories.iter())
        .filter(|f| f.belongs_to_shell)
        .map(|f| f.class_name.as_str())
        .collect();
    if own {
        return;
    }
    out.push_str("\n## 工厂\n\n目标自己的 AppComponentFactory：没有观测到，捕获到的 DEX 类表中也没有声明。\n");
    if !shell.is_empty() {
        out.push_str(&format!(
            "只看到壳提供的工厂：{}。它是加固方案自己的组件，不是这个应用的工厂。\n",
            shell.join("、")
        ));
    }
}

/// What the captured DEX tables declare, kept apart from what ran.
///
/// A table entry proves the class exists in code the process has in memory; it
/// does not prove the framework built one. Mixing the two is how a scan gets
/// read as a capture.
fn push_table_section(
    out: &mut String,
    table_factories: &[LiveComponentFactory],
    table_applications: &[LiveApplication],
) {
    if table_factories.is_empty() && table_applications.is_empty() {
        return;
    }
    out.push_str("\n## DEX 表声明\n\n");
    out.push_str(
        "以下类来自捕获到的 DEX 类表：它们确实存在于进程内存里的代码中，\n         但本次没有观测到它们的执行，不能据此断言框架实例化了它们。\n\n",
    );
    for item in table_applications {
        out.push_str(&format!("- {}\n", item.class_name));
    }
    for item in table_factories.iter().filter(|f| !f.belongs_to_shell) {
        out.push_str(&format!("- 工厂 {}\n", item.class_name));
    }
    for item in table_factories.iter().filter(|f| f.belongs_to_shell) {
        out.push_str(&format!("- 壳的工厂 {}\n", item.class_name));
    }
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
            provenance: Provenance::Ran,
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
        // No unpacked-mapping execution, no framework-held pointer: the report
        // must say the evidence is insufficient rather than promote a class
        // that merely ran.
        let report = render_report(ReportInputs {
            live: &[clue(1, "com.example.RanOnly")],
            factories: &[],
            package: "com.example",
            dexes_seen: 1,
            declared: None,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(report.contains("运行数据不足以唯一确定"));
        assert!(!report.contains("**com.example.RanOnly**"));
    }

    #[test]
    fn lifecycle_declaring_class_is_not_a_framework_instance() {
        let report = render_report(ReportInputs {
            live: &[clue(1, "com.example.BaseApp")],
            factories: &[],
            package: "com.example",
            dexes_seen: 1,
            declared: None,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        // The section that used to read "未确认" now states what the evidence is:
        // a class that ran, not the framework-held object.
        assert!(report.contains("执行过不代表框架最终持有它"));
        assert!(!report.contains("★ 框架实际挂载"));
        assert!(!report.contains("收到过 attachBaseContext，是框架创建"));
    }

    #[test]
    fn multiple_classes_do_not_prove_replacement_or_last_instance() {
        let report = render_report(ReportInputs {
            live: &[clue(2, "com.example.Second"), clue(1, "com.example.First")],
            factories: &[],
            package: "com.example",
            dexes_seen: 2,
            declared: None,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        let first_pos = report.find("com.example.First").unwrap();
        let second_pos = report.find("com.example.Second").unwrap();
        assert!(first_pos < second_pos, "execution order must be kept");
        assert!(!report.contains("最后出现的那一个才是"));
        assert!(!report.contains("更接近真实应用"));
        // The closing note must carry the caveat; match the phrase actually used.
        assert!(report.contains("执行过不代表框架最终持有它"));
    }

    #[test]
    fn a_table_entry_is_reported_as_declared_not_observed() {
        // The scan reads classes out of DEX tables. That proves the class exists
        // in code the process holds; it does not prove the framework built one.
        // The user rejected static declaration as evidence once already, so the
        // two must appear in different sections with different wording.
        let noticed = LiveApplication {
            order: 1,
            class_name: "com.shell.AppComponentFactory".into(),
            chain: vec!["com.shell.AppComponentFactory".into()],
            wraps_application: false,
            lifecycle: Vec::new(),
            belongs_to_shell: true,
            provenance: Provenance::Ran,
        };
        let factory = LiveComponentFactory {
            class_name: "com.shell.AppComponentFactory".into(),
            belongs_to_shell: true,
        };
        let report = render_report(ReportInputs {
            live: &[],
            factories: &[],
            package: "com.example",
            dexes_seen: 1,
            declared: None,
            no_custom_application: false,
            table_factories: &[factory],
            table_applications: &[noticed],
        });
        let table_at = report.find("## DEX 表声明").expect("table section");
        assert!(report[table_at..].contains("不能据此断言框架实例化了它们"));
        // And nothing before that divider claims it ran.
        assert!(!report[..table_at].contains("工厂 com.shell.AppComponentFactory"));
    }

    #[test]
    fn a_shell_factory_is_never_reported_as_the_apps_factory() {
        // The packer supplies a component factory that the framework really
        // does instantiate — it is still not the app's factory. Listing it
        // without saying whose it is made a real report read as if the target's
        // factory had been found.
        let shell = LiveComponentFactory {
            class_name: "com.shell.AGComponentFactory".into(),
            belongs_to_shell: true,
        };
        let report = render_report(ReportInputs {
            live: &[],
            factories: &[],
            package: "com.example",
            dexes_seen: 1,
            declared: None,
            no_custom_application: false,
            table_factories: std::slice::from_ref(&shell),
            table_applications: &[],
        });
        assert!(report.contains("目标自己的 AppComponentFactory：没有观测到"));
        assert!(report.contains("不是这个应用的工厂"));
        assert!(!report.contains("- 工厂 com.shell.AGComponentFactory"));
        assert!(report.contains("- 壳的工厂 com.shell.AGComponentFactory"));
    }

    #[test]
    fn factory_constructor_does_not_prove_installed_factory() {
        let report = render_report(ReportInputs {
            live: &[],
            factories: &[LiveComponentFactory {
                class_name: "com.example.UnusedFactory".into(),
                belongs_to_shell: false,
            }],
            package: "com.example",
            dexes_seen: 1,
            declared: None,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(report.contains("工厂 com.example.UnusedFactory"));
        assert!(!report.contains("这个类接管了组件的创建过程"));
    }

    #[test]
    fn the_unpacked_lifecycle_class_is_the_verdict() {
        // Rank 1: a lifecycle execution from a memory-only mapping. The mapping
        // provenance — not any name — is what makes this the application's own
        // entry, so an obfuscated name changes nothing.
        let mut real = clue(1, "com.also.obfuscated.RealApp");
        real.provenance = Provenance::Unpacked;
        let ran = clue(2, "com.obfuscated.ShellApp");
        let report = render_report(ReportInputs {
            live: &[ran, real],
            factories: &[],
            package: "com.example",
            dexes_seen: 2,
            declared: None,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(report.contains("**com.also.obfuscated.RealApp**"));
        assert!(report.contains("（解密证据）"));
        assert!(!report.contains("（执行证据）"));
        // The shell's class appears only as execution evidence, never claimed.
        let verdict_pos = report.find("应用的 Application").unwrap();
        assert!(verdict_pos < report.find("## 运行期证据").unwrap());
    }

    #[test]
    fn a_package_without_any_application_subclass_gets_the_default() {
        // A sample package of this shape defines no Application subclass anywhere.
        // The captured class tables prove the absence by construction; the
        // verdict must be the framework default, not "insufficient data" —
        // that verdict is for packages that DO define an entry but whose
        // execution escaped observation, and the two must not be confused.
        let report = render_report(ReportInputs {
            live: &[],
            factories: &[],
            package: "com.example.boost",
            dexes_seen: 4,
            declared: None,
            no_custom_application: true,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(report.contains("**android.app.Application**（系统默认）"));
        assert!(report.contains("没有自定义 Application"));
        assert!(!report.contains("运行数据不足以唯一确定"));
    }

    #[test]
    fn a_package_that_defines_one_but_was_not_observed_stays_insufficient() {
        // The distinguishing case: class tables show a custom Application
        // exists, no unpacked-lifecycle execution was seen. Claiming the
        // default here would be wrong; the honest verdict is insufficient.
        let report = render_report(ReportInputs {
            live: &[clue(1, "com.example.SomeApp")],
            factories: &[],
            package: "com.example",
            dexes_seen: 4,
            declared: None,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(report.contains("运行数据不足以唯一确定"));
        assert!(!report.contains("android.app.Application**"));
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
        let report = render_report(ReportInputs {
            live: &[ran],
            factories: &[],
            package: "com.example",
            dexes_seen: 1,
            declared: Some(&declared),
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(
            !report.contains("壳的替身"),
            "no evidence, no label\n{report}"
        );
        assert!(report.contains("没有从 LoadedApk 字段读到实例"));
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
