//! Pure-Rust parts of the installed-application picker.
//!
//! Kept free of JNI so the sorting and filtering rules are unit-testable on the
//! host, where no Android runtime exists.

/// One entry of the installed-application list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledApp {
    /// Android package name, which is what the runner resolves to a UID.
    pub package: String,
    /// Display label resolved by PackageManager, falling back to the package name.
    pub label: String,
    pub version_name: Option<String>,
    pub uid: Option<u32>,
    /// True for pre-installed packages; the picker hides them by default.
    pub system: bool,
}

impl InstalledApp {
    /// Case-insensitive match used by the picker's search field.
    pub fn matches(&self, needle: &str) -> bool {
        let needle = needle.trim();
        if needle.is_empty() {
            return true;
        }
        let needle = needle.to_lowercase();
        self.label.to_lowercase().contains(&needle) || self.package.to_lowercase().contains(&needle)
    }

    /// Second line of a picker row: package name plus whatever identity is known.
    pub fn subtitle(&self) -> String {
        match (&self.version_name, self.uid) {
            (Some(version), Some(uid)) => format!("{} · {} · UID {}", self.package, version, uid),
            (Some(version), None) => format!("{} · {}", self.package, version),
            (None, Some(uid)) => format!("{} · UID {}", self.package, uid),
            (None, None) => self.package.clone(),
        }
    }
}

/// Sort key: user apps first, alphabetical inside each group.
pub fn sort_apps(apps: &mut [InstalledApp]) {
    apps.sort_by(|a, b| {
        a.system
            .cmp(&b.system)
            .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
            .then_with(|| a.package.cmp(&b.package))
    });
}

#[cfg(test)]
mod tests {
    use super::{sort_apps, InstalledApp};

    fn app(package: &str, label: &str, system: bool) -> InstalledApp {
        InstalledApp {
            package: package.into(),
            label: label.into(),
            version_name: None,
            uid: None,
            system,
        }
    }

    #[test]
    fn sorts_user_apps_before_system_apps_by_label() {
        let mut apps = vec![
            app("com.z.sys", "Zeta", true),
            app("com.b.uid", "beta", false),
            app("com.a.uid", "Alpha", false),
        ];
        sort_apps(&mut apps);
        let order = apps
            .iter()
            .map(|entry| entry.package.as_str())
            .collect::<Vec<_>>();
        assert_eq!(order, ["com.a.uid", "com.b.uid", "com.z.sys"]);
    }

    #[test]
    fn matches_label_and_package_case_insensitively() {
        let entry = app("com.example.target", "示例应用", false);
        assert!(entry.matches(""));
        assert!(entry.matches("   "));
        assert!(entry.matches("示例"));
        assert!(entry.matches("EXAMPLE"));
        assert!(!entry.matches("missing"));
    }

    #[test]
    fn subtitle_omits_missing_identity_fields() {
        let mut entry = app("com.example.target", "示例", false);
        assert_eq!(entry.subtitle(), "com.example.target");
        entry.version_name = Some("1.2.3".into());
        assert_eq!(entry.subtitle(), "com.example.target · 1.2.3");
        entry.uid = Some(10123);
        assert_eq!(entry.subtitle(), "com.example.target · 1.2.3 · UID 10123");
    }
}
