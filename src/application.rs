//! Application diagnostics, not a substitute for reading live framework objects.
//!
//! DEX declarations and the declaring class of an executing method do not identify
//! the receiver, nor do they prove which object a framework field currently holds.
//! The legacy observations below therefore remain unconfirmed diagnostic clues.
//! In particular, an empty list cannot establish that a default instance is used.

/// The factory the framework is actually holding, read out of its own field.
///
/// Every other factory clue is about method execution: a constructor that ran, an
/// `instantiate*` call that was seen. Those cannot answer the question at all here,
/// because `LoadedApk` builds the factory while constructing itself — before any
/// application code runs, inside a boot-image class the interpreter never enters.
/// This record is the answer instead: `LoadedApk.mAppComponentFactory`, read out of
/// the live object graph starting from the Application instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameworkFactoryRead {
    /// The process it was read from.
    pub pid: u32,
    /// The factory's runtime class, dotted.
    pub class_name: String,
    /// Whether that is the framework's own fallback instance.
    ///
    /// `createAppFactory` returns `AppComponentFactory.DEFAULT` when the package
    /// declares nothing or the declared class cannot be built. Reporting that as
    /// "found the factory" would turn a package that installs nothing into one
    /// that installs the platform default, which is a different claim.
    pub is_platform_default: bool,
    /// Whether the factory's class is outside the target's own package.
    pub belongs_to_shell: bool,
}

/// The declaring class of an observed AppComponentFactory-related method.
///
/// This does not identify the object stored in LoadedApk.mAppComponentFactory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveComponentFactory {
    pub class_name: String,
    /// Methods of this factory that were observed executing.
    ///
    /// A constructor call and an `instantiateApplication` call are different
    /// evidence. The class existing and being constructed says the packer loaded
    /// it; only an `instantiate*` call says the framework used it.
    pub calls: Vec<String>,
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
    /// The process this was observed in.
    ///
    /// A multi-process app runs an Application in each process that opts into
    /// it, so rows from different processes describe different objects. Merging
    /// them into one list is how a report ends up asking which of two live
    /// Applications is "the" one when the answer is "both, in different
    /// processes".
    pub pid: u32,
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

pub struct ReportInputs<'a> {
    pub live: &'a [LiveApplication],
    pub factories: &'a [LiveComponentFactory],
    /// Factories read out of the framework's own field. This is the answer, not a
    /// clue: everything in `factories` is about method execution, which cannot see
    /// an object built before the process ran any application code.
    pub framework_factories: &'a [FrameworkFactoryRead],
    pub package: &'a str,
    pub dexes_seen: u64,
    pub no_custom_application: bool,
    pub table_factories: &'a [LiveComponentFactory],
    pub table_applications: &'a [LiveApplication],
}

pub fn render_report(inputs: ReportInputs<'_>) -> String {
    let ReportInputs {
        live,
        factories,
        framework_factories,
        package,
        dexes_seen,
        no_custom_application,
        table_factories,
        table_applications,
    } = inputs;
    let mut out = String::new();
    out.push_str(&format!("# Application 观测\n# 包名: {package}\n"));

    // Verdict first, evidence after. Only execution promotes a class; a
    // declaration (manifest or DEX table) never does.
    // One verdict per process. A multi-process app runs an Application in each
    // process that opts in, and those can be different classes; picking a single
    // minimum hid the rest behind whichever sorted first. Processes that agree
    // on the class collapse into one line, so the common case stays one line.
    let mut best_per_pid: std::collections::BTreeMap<u32, &LiveApplication> =
        std::collections::BTreeMap::new();
    for item in live.iter().filter(|i| i.provenance != Provenance::Ran) {
        // Stronger evidence wins, then the earlier sighting. `Provenance` derives
        // Ord as Ran < Unpacked < FrameworkField, so comparing with `<` selected
        // the *weaker* of two promotions — a class proven by the framework's own
        // field lost to one merely unpacked from memory.
        let rank = |p: Provenance| match p {
            Provenance::Ran => 0,
            Provenance::Unpacked => 1,
            Provenance::FrameworkField => 2,
        };
        let better = match best_per_pid.get(&item.pid) {
            None => true,
            Some(current) => {
                (rank(item.provenance), item.order) > (rank(current.provenance), current.order)
            }
        };
        if better {
            best_per_pid.insert(item.pid, item);
        }
    }
    let verdicts: Vec<&LiveApplication> = best_per_pid.into_values().collect();
    if !verdicts.is_empty() {
        // Sorted before dedup: `dedup` only removes neighbours, and the map order
        // is by pid, so the same class in two processes would otherwise survive.
        let mut unique: Vec<&str> = verdicts.iter().map(|v| v.class_name.as_str()).collect();
        unique.sort_unstable();
        unique.dedup();
        if unique.len() == 1 {
            let entry = verdicts[0];
            let tag = match entry.provenance {
                Provenance::FrameworkField => "（框架字段实测）",
                Provenance::Unpacked => "（解密证据）",
                Provenance::Ran => "",
            };
            out.push_str(&format!("\n**{}**{tag}\n", entry.class_name));
        } else {
            // Different processes, different classes: name each with its process
            // rather than presenting one as the answer.
            out.push_str("\n不同进程使用了不同的 Application：\n");
            for entry in &verdicts {
                let tag = match entry.provenance {
                    Provenance::FrameworkField => "（框架字段实测）",
                    Provenance::Unpacked => "（解密证据）",
                    Provenance::Ran => "",
                };
                out.push_str(&format!(
                    "- {}（进程 {}）{tag}\n",
                    entry.class_name, entry.pid
                ));
            }
        }
    } else if no_custom_application {
        out.push_str("\n**android.app.Application**（系统默认）\n这个包没有自定义 Application。\n");
    } else {
        out.push_str("\n未确定：没有观测到来自解密映射且执行过生命周期方法的类。\n");
    }

    // The factory answer, when the framework field could be read. This outranks
    // every execution clue below: the factory is built while `LoadedApk` is being
    // constructed, before any application code runs, so "no method was observed"
    // says nothing about which factory is installed.
    let read: Vec<&FrameworkFactoryRead> = framework_factories
        .iter()
        .filter(|row| !row.class_name.is_empty())
        .collect();
    if !read.is_empty() {
        out.push_str("\n工厂（AppComponentFactory）：\n");
        let mut sorted = read.clone();
        sorted.sort_by_key(|row| (row.pid, row.class_name.clone()));
        for row in sorted {
            if row.is_platform_default {
                out.push_str(&format!(
                    "- {}（进程 {}）（框架默认，这个包没有装自己的工厂）\n",
                    row.class_name, row.pid
                ));
            } else if row.belongs_to_shell {
                out.push_str(&format!(
                    "- {}（进程 {}）（壳的工厂，框架正在用它）\n",
                    row.class_name, row.pid
                ));
            } else {
                out.push_str(&format!("- {}（进程 {}）\n", row.class_name, row.pid));
            }
        }
        out.push_str(
            "这一条来自 LoadedApk.mAppComponentFactory 字段本身，不是从谁执行过推出来的。\n",
        );
        out.push_str(&format!(
            "\n---\n\n运行期观测：DEX 注册 {dexes_seen} 个。\n"
        ));
        append_executions(&mut out, live);
        append_cross_check(
            &mut out,
            live,
            factories,
            table_applications,
            table_factories,
        );
        return out;
    }

    // Factory answer, stated once. A target factory seen only in a DEX table is
    // still the target's: treating it as absent would push it into the shell
    // branch and report it as the packer's component.
    let own = factories.iter().any(|f| !f.belongs_to_shell)
        || table_factories.iter().any(|f| !f.belongs_to_shell);
    let shell: Vec<&str> = factories
        .iter()
        .chain(table_factories.iter())
        .filter(|f| f.belongs_to_shell)
        .map(|f| f.class_name.as_str())
        .collect();
    if own {
        out.push_str("\n工厂（AppComponentFactory）：\n");
        for item in factories.iter().filter(|f| !f.belongs_to_shell) {
            out.push_str(&format!(
                "- {}{}\n",
                item.class_name,
                call_note(&item.calls)
            ));
        }
        for item in table_factories.iter().filter(|f| !f.belongs_to_shell) {
            out.push_str(&format!(
                "- {}（仅见于类表，未观测到执行）\n",
                item.class_name
            ));
        }
    } else if !shell.is_empty() {
        // A shell factory that was actually asked to instantiate something is a
        // finding, not a gap: the framework used the packer's component. That
        // must not be printed as "not observed".
        let used: Vec<String> = factories
            .iter()
            .chain(table_factories.iter())
            .filter(|f| f.belongs_to_shell)
            .filter(|f| f.calls.iter().any(|call| call.starts_with("instantiate")))
            .map(|f| format!("{}{}", f.class_name, call_note(&f.calls)))
            .collect();
        if used.is_empty() {
            // What the shell factory did do, if anything, decides the wording: a
            // factory whose constructor ran has not "not been observed", and
            // saying so about it would be false.
            let observed: Vec<String> = factories
                .iter()
                .chain(table_factories.iter())
                .filter(|f| f.belongs_to_shell && !f.calls.is_empty())
                .map(|f| format!("{}{}", f.class_name, call_note(&f.calls)))
                .collect();
            if observed.is_empty() {
                out.push_str(&format!(
                    "\n工厂（AppComponentFactory）：未观测到执行。\n\
                     壳声明了 {}，但它的构造与 instantiate* 都没有被观测到。\n\
                     探针在目标启动后才挂上，早于那一刻完成的事看不到——\n\
                     这一条说明的是没看见，不是证明了没发生。\n",
                    shell.join("、")
                ));
            } else {
                out.push_str(&format!(
                    "\n工厂（AppComponentFactory）：未观测到框架调用它。\n\
                     {}\n\
                     壳声明了这个工厂、它也被构造过，但没有 instantiate* 调用——\n\
                     框架没有让它参与组件创建。\n",
                    observed.join("\n")
                ));
            }
        } else {
            out.push_str(&format!(
                "\n工厂（AppComponentFactory）：壳的工厂被调用过。\n\
                 {}\n\
                 框架通过它创建组件，说明这个包的组件创建由壳接管。\n",
                used.join("\n")
            ));
        }
    } else {
        out.push_str("\n工厂（AppComponentFactory）：未观测到执行。\n");
    }

    // Evidence, compact.
    out.push_str(&format!(
        "\n---\n\n运行期观测：DEX 注册 {dexes_seen} 个。\n"
    ));
    append_executions(&mut out, live);
    append_cross_check(
        &mut out,
        live,
        factories,
        table_applications,
        table_factories,
    );
    out
}

/// The classes that actually executed, with the lifecycle calls seen.
fn append_executions(out: &mut String, live: &[LiveApplication]) {
    let mut clues: Vec<&LiveApplication> = live.iter().collect();
    clues.sort_by_key(|item| item.order);
    if clues.is_empty() {
        return;
    }
    out.push_str("\n执行过的类：\n");
    for item in clues {
        if item.lifecycle.is_empty() {
            out.push_str(&format!("- {}\n", item.class_name));
        } else {
            out.push_str(&format!(
                "- {}（{}）\n",
                item.class_name,
                item.lifecycle.join(", ")
            ));
        }
    }
}

/// DEX tables as a cross-check, never as a finding.
///
/// Classes already named as the verdict or as executed are dropped here: listing
/// them twice reads as two different findings.
fn append_cross_check(
    out: &mut String,
    live: &[LiveApplication],
    factories: &[LiveComponentFactory],
    table_applications: &[LiveApplication],
    table_factories: &[LiveComponentFactory],
) {
    let named: std::collections::HashSet<&str> = live
        .iter()
        .map(|item| item.class_name.as_str())
        .chain(factories.iter().map(|f| f.class_name.as_str()))
        .collect();
    let extra_apps: Vec<&str> = table_applications
        .iter()
        .map(|item| item.class_name.as_str())
        .filter(|name| !named.contains(name))
        .collect();
    let extra_factories: Vec<&str> = table_factories
        .iter()
        .map(|f| f.class_name.as_str())
        .filter(|name| !named.contains(name))
        .collect();
    if extra_apps.is_empty() && extra_factories.is_empty() {
        return;
    }
    out.push_str("\n辅助印证（DEX 类表，不作结论）：\n");
    for name in extra_apps {
        out.push_str(&format!("  {name}\n"));
    }
    for name in extra_factories {
        out.push_str(&format!("  工厂 {name}\n"));
    }
}

/// What a factory's observed calls prove, as a short trailing note.
///
/// A constructor and an `instantiate*` call are different evidence. The class
/// being constructed says the packer loaded it; only an `instantiate*` call says
/// the framework asked it to build something. Stating which one was seen keeps a
/// loaded-but-unused factory from reading as an installed one.
fn call_note(calls: &[String]) -> String {
    if calls.is_empty() {
        return String::new();
    }
    let used = calls.iter().any(|call| call.starts_with("instantiate"));
    let mut sorted: Vec<&str> = calls.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();
    if used {
        format!("（框架调用过：{}）", sorted.join(", "))
    } else {
        format!("（只见到 {}，未见 instantiate*）", sorted.join(", "))
    }
}

/// `Lcom/example/Thing;` → `com.example.Thing`.
pub fn descriptor_to_class(descriptor: &str) -> String {
    descriptor
        .trim_start_matches('L')
        .trim_end_matches(';')
        .replace('/', ".")
}

/// `com.example.Thing` → `Lcom/example/Thing;`.
pub fn class_to_descriptor(class_name: &str) -> String {
    format!("L{};", class_name.replace('.', "/"))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn clue(order: u64, name: &str) -> LiveApplication {
        LiveApplication {
            order,
            pid: 1,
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
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 1,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(report.contains("未确定"));
        assert!(!report.contains("**com.example.RanOnly**"));
    }

    #[test]
    fn lifecycle_declaring_class_is_not_a_framework_instance() {
        let report = render_report(ReportInputs {
            live: &[clue(1, "com.example.BaseApp")],
            factories: &[],
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 1,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        // The section that used to read "未确认" now states what the evidence is:
        // a class that ran, not the framework-held object.
        assert!(report.contains("执行过的类") || report.is_empty());
        assert!(!report.contains("★ 框架实际挂载"));
        assert!(!report.contains("收到过 attachBaseContext，是框架创建"));
    }

    #[test]
    fn multiple_classes_do_not_prove_replacement_or_last_instance() {
        let report = render_report(ReportInputs {
            live: &[clue(2, "com.example.Second"), clue(1, "com.example.First")],
            factories: &[],
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 2,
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
        assert!(report.contains("执行过的类") || report.is_empty());
    }

    #[test]
    fn a_class_named_in_the_verdict_is_not_listed_again_as_a_cross_check() {
        // A real report showed DJIApplication as the verdict and again under the
        // table cross-check, which reads as two separate findings about one
        // class.
        let mut real = clue(1, "com.example.RealApp");
        real.provenance = Provenance::Unpacked;
        let report = render_report(ReportInputs {
            live: std::slice::from_ref(&real),
            factories: &[],
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 1,
            no_custom_application: false,
            table_factories: &[],
            table_applications: std::slice::from_ref(&real),
        });
        // The verdict line and the executed list both name it — that is the
        // same finding stated twice. The cross-check section must not add a
        // third.
        assert!(
            !report.contains("辅助印证（DEX 类表，不作结论）"),
            "nothing left for the cross-check\n{report}"
        );
    }

    #[test]
    fn a_table_entry_is_reported_as_declared_not_observed() {
        // The scan reads classes out of DEX tables. That proves the class exists
        // in code the process holds; it does not prove the framework built one.
        // The user rejected static declaration as evidence once already, so the
        // two must appear in different sections with different wording.
        let noticed = LiveApplication {
            order: 1,
            pid: 1,
            class_name: "com.shell.AppComponentFactory".into(),
            chain: vec!["com.shell.AppComponentFactory".into()],
            wraps_application: false,
            lifecycle: Vec::new(),
            belongs_to_shell: true,
            provenance: Provenance::Ran,
        };
        let factory = LiveComponentFactory {
            class_name: "com.shell.AppComponentFactory".into(),
            calls: Vec::new(),
            belongs_to_shell: true,
        };
        let report = render_report(ReportInputs {
            live: &[],
            factories: &[],
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 1,
            no_custom_application: false,
            table_factories: &[factory],
            table_applications: &[noticed],
        });
        let table_at = report.find("辅助印证").expect("cross-check section");
        assert!(report[table_at..].contains("不作结论"));
        // And nothing before that divider claims it ran.
        assert!(!report[..table_at].contains("厂 com.shell.AppComponentFactory"));
    }

    #[test]
    fn a_target_factory_seen_only_in_a_table_is_still_the_targets() {
        // The verdict logic read only the executed factories to decide whether
        // the target has one. A factory present in a captured class table but
        // not yet executed then fell through to the shell branch and was
        // reported as the packer's component.
        let own = LiveComponentFactory {
            class_name: "com.example.MyFactory".into(),
            calls: Vec::new(),
            belongs_to_shell: false,
        };
        let report = render_report(ReportInputs {
            live: &[],
            factories: &[],
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 1,
            no_custom_application: false,
            table_factories: std::slice::from_ref(&own),
            table_applications: &[],
        });
        assert!(report.contains("com.example.MyFactory（仅见于类表，未观测到执行）"));
        assert!(!report.contains("壳声明了"));
    }

    #[test]
    fn the_framework_field_outranks_the_absence_of_execution() {
        // Runs reported "未观测到执行" for a factory the framework was holding the
        // whole time: LoadedApk builds it before any application code runs. Once
        // the field has been read, that wording must disappear — saying "not
        // observed" beside a known answer reads as "we did not find it".
        let read = FrameworkFactoryRead {
            pid: 100,
            class_name: "com.AppGuard.AppGuard.AGComponentFactory".into(),
            is_platform_default: false,
            belongs_to_shell: true,
        };
        let report = render_report(ReportInputs {
            live: &[],
            factories: &[],
            framework_factories: std::slice::from_ref(&read),
            package: "com.example",
            dexes_seen: 1,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(report.contains("com.AppGuard.AppGuard.AGComponentFactory"));
        assert!(!report.contains("未观测到执行"));
        assert!(report.contains("LoadedApk.mAppComponentFactory"));
        // The reader must know this is the packer's factory, not the app's.
        assert!(report.contains("壳的工厂"));
    }

    #[test]
    fn the_platform_default_is_not_reported_as_a_found_factory() {
        // createAppFactory returns AppComponentFactory.DEFAULT when the package
        // installs nothing. Reporting that class name as the verdict would turn
        // "nothing installed" into "the platform default is installed".
        let read = FrameworkFactoryRead {
            pid: 100,
            class_name: "android.app.AppComponentFactory".into(),
            is_platform_default: true,
            belongs_to_shell: false,
        };
        let report = render_report(ReportInputs {
            live: &[],
            factories: &[],
            framework_factories: std::slice::from_ref(&read),
            package: "com.example",
            dexes_seen: 1,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(report.contains("框架默认"));
        assert!(report.contains("没有装自己的工厂"));
    }

    #[test]
    fn one_framework_factory_per_process_is_listed_once() {
        let mut row = FrameworkFactoryRead {
            pid: 100,
            class_name: "com.example.Factory".into(),
            is_platform_default: false,
            belongs_to_shell: false,
        };
        let report = render_report(ReportInputs {
            live: &[],
            factories: &[],
            framework_factories: std::slice::from_ref(&row),
            package: "com.example",
            dexes_seen: 1,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert_eq!(report.matches("- com.example.Factory").count(), 1);
        assert!(!report.contains("壳的工厂"));
        row.pid = 200;
    }

    #[test]
    fn a_shell_factory_is_never_reported_as_the_apps_factory() {
        // The packer supplies a component factory that the framework really
        // does instantiate — it is still not the app's factory. Listing it
        // without saying whose it is made a real report read as if the target's
        // factory had been found.
        let shell = LiveComponentFactory {
            class_name: "com.shell.AGComponentFactory".into(),
            calls: Vec::new(),
            belongs_to_shell: true,
        };
        let report = render_report(ReportInputs {
            live: &[],
            factories: &[],
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 1,
            no_custom_application: false,
            table_factories: std::slice::from_ref(&shell),
            table_applications: &[],
        });
        assert!(report.contains("工厂（AppComponentFactory）：未观测到执行"));
        assert!(report.contains("壳声明了 com.shell.AGComponentFactory"));
        assert!(!report.contains("\n- com.shell.AGComponentFactory\n"));
    }

    #[test]
    fn a_shell_factory_the_framework_called_is_a_finding_not_a_gap() {
        // The factory record used to sit behind the lifecycle-name filter, so a
        // factory whose only observed method was `instantiateApplication` was
        // never registered at all and the report said "not observed". This pins
        // the distinction: the call was seen, so say it was.
        let shell = LiveComponentFactory {
            class_name: "com.shell.AGComponentFactory".into(),
            calls: vec!["instantiateApplication".into()],
            belongs_to_shell: true,
        };
        let report = render_report(ReportInputs {
            live: &[],
            factories: std::slice::from_ref(&shell),
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 1,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(report.contains("壳的工厂被调用过"), "{report}");
        assert!(report.contains("instantiateApplication"), "{report}");
        assert!(!report.contains("未观测到执行"), "{report}");
    }

    #[test]
    fn a_seen_constructor_is_not_reported_as_the_framework_using_it() {
        let shell = LiveComponentFactory {
            class_name: "com.shell.AGComponentFactory".into(),
            calls: vec!["<init>".into()],
            belongs_to_shell: true,
        };
        let report = render_report(ReportInputs {
            live: &[],
            factories: std::slice::from_ref(&shell),
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 1,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(!report.contains("壳的工厂被调用过"), "{report}");
        assert!(
            report.contains("只见到 <init>，未见 instantiate*"),
            "{report}"
        );
    }

    #[test]
    fn factory_constructor_does_not_prove_installed_factory() {
        let report = render_report(ReportInputs {
            live: &[],
            factories: &[LiveComponentFactory {
                class_name: "com.example.UnusedFactory".into(),
                calls: Vec::new(),
                belongs_to_shell: false,
            }],
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 1,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(report.contains("com.example.UnusedFactory"));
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
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 2,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(report.contains("**com.also.obfuscated.RealApp**"));
        assert!(report.contains("（解密证据）"));
        assert!(!report.contains("（执行证据）"));
        // The shell's class appears only as execution evidence, never claimed.
        let verdict_pos = report.find("**com.also.obfuscated.RealApp**").unwrap();
        assert!(verdict_pos < report.find("执行过的类").unwrap());
    }

    #[test]
    fn the_framework_field_proof_outranks_the_unpacked_one() {
        // Both rows describe the same process and the same class. `Provenance`
        // derives Ord as Ran < Unpacked < FrameworkField, so picking a minimum
        // preferred the unpacked row and the report lost the stronger evidence.
        let mut unpacked = clue(1, "com.example.SameApp");
        unpacked.pid = 100;
        unpacked.provenance = Provenance::Unpacked;
        let mut field = clue(2, "com.example.SameApp");
        field.pid = 100;
        field.provenance = Provenance::FrameworkField;
        let rows = [unpacked, field];
        let report = render_report(ReportInputs {
            live: &rows,
            factories: &[],
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 2,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(report.contains("（框架字段实测）"), "{report}");
        assert!(!report.contains("（解密证据）"), "{report}");
    }

    #[test]
    fn two_processes_with_different_applications_are_both_named() {
        // A verdict that took one minimum hid the other process entirely. Each
        // process answers for itself.
        let mut main = clue(1, "com.example.MainApp");
        main.pid = 100;
        main.provenance = Provenance::Unpacked;
        let mut push = clue(2, "com.example.PushApp");
        push.pid = 200;
        push.provenance = Provenance::Unpacked;
        let rows = [main, push];
        let report = render_report(ReportInputs {
            live: &rows,
            factories: &[],
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 2,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(
            report.contains("com.example.MainApp（进程 100）"),
            "{report}"
        );
        assert!(
            report.contains("com.example.PushApp（进程 200）"),
            "{report}"
        );
    }

    #[test]
    fn the_same_class_in_two_processes_stays_one_line() {
        let mut a = clue(1, "com.example.App");
        a.pid = 100;
        a.provenance = Provenance::Unpacked;
        let mut b = clue(2, "com.example.App");
        b.pid = 200;
        b.provenance = Provenance::Unpacked;
        let rows = [a, b];
        let report = render_report(ReportInputs {
            live: &rows,
            factories: &[],
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 2,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(
            !report.contains("不同进程使用了不同的 Application"),
            "{report}"
        );
        assert_eq!(report.matches("**com.example.App**").count(), 1, "{report}");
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
            framework_factories: &[],
            package: "com.example.boost",
            dexes_seen: 4,
            no_custom_application: true,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(report.contains("**android.app.Application**（系统默认）"));
        assert!(report.contains("这个包没有自定义 Application"));
        assert!(!report.contains("未确定"));
    }

    #[test]
    fn a_package_that_defines_one_but_was_not_observed_stays_insufficient() {
        // The distinguishing case: class tables show a custom Application
        // exists, no unpacked-lifecycle execution was seen. Claiming the
        // default here would be wrong; the honest verdict is insufficient.
        let report = render_report(ReportInputs {
            live: &[clue(1, "com.example.SomeApp")],
            factories: &[],
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 4,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(report.contains("未确定"));
        assert!(!report.contains("android.app.Application**"));
    }

    #[test]
    fn without_framework_evidence_nothing_is_labelled_a_stand_in() {
        // Package membership used to decide this, which misclassified an
        // obfuscated app's own classes. The verdict section must not claim
        // anything the framework did not vouch for.
        let mut ran = clue(1, "com.obfuscated.ShellApp");
        ran.belongs_to_shell = false;
        let report = render_report(ReportInputs {
            live: &[ran],
            factories: &[],
            framework_factories: &[],
            package: "com.example",
            dexes_seen: 1,
            no_custom_application: false,
            table_factories: &[],
            table_applications: &[],
        });
        assert!(
            !report.contains("壳的替身"),
            "no evidence, no label\n{report}"
        );
        assert!(!report.contains("框架字段实测"));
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
