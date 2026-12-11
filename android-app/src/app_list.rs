//! Installed-application enumeration for the target picker.
//!
//! The dumper works on a running process, so the target is always an installed
//! package; a file-manager APK picker would only produce a file path that the
//! privileged runner cannot turn into a UID. This module asks the running
//! Android runtime for the launchable 3rd-party packages and their labels.
//!
//! PackageManager is the only source for display labels: `pm list packages` and
//! `dumpsys package` expose names, paths and UIDs but never the resolved label,
//! because that needs resource lookup against each APK.
//!
//! All Java work happens inside one attached-thread scope on a worker thread;
//! local references stay inside that scope and the returned rows are plain Rust
//! data, so no JNI reference outlives the call.

use std::sync::mpsc::{self, Receiver};
use std::thread;

use jni::objects::{JObject, JString, JValue};
use jni::strings::JNIString;
use jni::sys::jobject;
use jni::Env;
use jni::{jni_sig, jni_str};
use winit::platform::android::activity::AndroidApp;

use super::app_index::sort_apps;
pub use super::app_index::InstalledApp;

pub struct AppListRequest {
    receiver: Receiver<Result<Vec<InstalledApp>, String>>,
}

impl AppListRequest {
    /// Returns `Some` once the worker has finished; the receiver is drained so the
    /// caller polls on the UI thread without blocking.
    pub fn try_take(&self) -> Option<Result<Vec<InstalledApp>, String>> {
        self.receiver.try_recv().ok()
    }
}

/// Enumerate installed packages on a worker thread.
///
/// `include_system` is passed through to PackageManager; the picker defaults to
/// user apps because system packages are rarely the target of a DEX dump.
pub fn request_installed_apps(app: &AndroidApp, include_system: bool) -> AppListRequest {
    let runtime = JniHandles {
        vm: app.vm_as_ptr() as *mut jni::sys::JavaVM,
        activity: app.activity_as_ptr() as jobject,
    };
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let result = enumerate_on_worker(&runtime, include_system);
        let _ = sender.send(result);
    });
    AppListRequest { receiver }
}

/// Raw JNI handles for one enumeration call.
///
/// The handles are owned by the android-activity crate for the whole process
/// lifetime, so moving them to a worker thread is safe; the manual `Send` impl
/// exists only because raw pointers are `!Send` by default and the closure type
/// must cross a thread boundary.
struct JniHandles {
    vm: *mut jni::sys::JavaVM,
    activity: jobject,
}

// SAFETY: both pointers reference process-lifetime structures owned by the
// Android runtime and the NativeActivity; the worker never frees them and only
// uses them inside an attached-thread scope.
unsafe impl Send for JniHandles {}

fn enumerate_on_worker(
    runtime: &JniHandles,
    include_system: bool,
) -> Result<Vec<InstalledApp>, String> {
    let (vm, activity) = (runtime.vm, runtime.activity);
    if vm.is_null() {
        return Err("Java VM 指针为空，无法读取已安装应用".to_owned());
    }
    // SAFETY: `vm` came from `AndroidApp::vm_as_ptr`, which documents it as the
    // process-wide JavaVM handle. `JavaVM::from_raw` caches a clone and never
    // frees the VM, so the worker cannot invalidate the app's runtime.
    let vm = unsafe { jni::JavaVM::from_raw(vm) };
    let attached = vm.attach_current_thread(|env| -> jni::errors::Result<_> {
        // SAFETY: `activity` is the global reference the android-activity crate
        // holds for this NativeActivity; it stays valid for the app lifetime.
        let activity = unsafe { JObject::from_raw(env, activity) };
        Ok(enumerate_with_env(env, &activity, include_system))
    });
    match attached {
        Ok(result) => result,
        Err(error) => Err(format!("无法连接 Java 运行时：{error}")),
    }
}

const FLAG_SYSTEM: i32 = 0x0000_0001;
const FLAG_INSTALLED: i32 = 0x0080_0000;

fn enumerate_with_env(
    env: &mut Env,
    activity: &JObject,
    include_system: bool,
) -> Result<Vec<InstalledApp>, String> {
    let context = env
        .call_method(
            activity,
            jni_str!("getApplicationContext"),
            jni_sig!(() -> android.content.Context),
            &[],
        )
        .map_err(|error| format!("无法获取应用上下文：{error}"))?;
    let context = context
        .l()
        .map_err(|error| format!("应用上下文类型异常：{error}"))?;
    if context.is_null() {
        return Err("应用上下文为空".to_owned());
    }
    let manager = env
        .call_method(
            &context,
            jni_str!("getPackageManager"),
            jni_sig!(() -> android.content.pm.PackageManager),
            &[],
        )
        .map_err(|error| format!("无法获取 PackageManager：{error}"))?;
    let manager = manager
        .l()
        .map_err(|error| format!("PackageManager 类型异常：{error}"))?;

    // ApplicationInfo.FLAG_INSTALLED marks packages actually present for this user.
    // System packages are included only when the caller asks for them.
    let mut flags = FLAG_INSTALLED;
    if include_system {
        flags |= FLAG_SYSTEM;
    }
    let packages = env
        .call_method(
            &manager,
            jni_str!("getInstalledPackages"),
            jni_sig!((flags: jint) -> java.util.List),
            &[jint_of(flags)],
        )
        .map_err(|error| format!("读取应用列表失败：{error}"))?
        .l()
        .map_err(|error| format!("应用列表类型异常：{error}"))?;
    if packages.is_null() {
        return Err("系统返回了空的应用列表".to_owned());
    }
    let count = env
        .call_method(&packages, jni_str!("size"), jni_sig!(() -> jint), &[])
        .map_err(|error| format!("应用列表长度读取失败：{error}"))?
        .i()
        .map_err(|error| format!("应用列表长度类型异常：{error}"))?;

    let mut apps = Vec::new();
    for index in 0..count {
        let info = env
            .call_method(
                &packages,
                jni_str!("get"),
                jni_sig!((index: jint) -> java.lang.Object),
                &[jint_of(index)],
            )
            .map_err(|error| format!("读取第 {index} 项失败：{error}"))?
            .l()
            .map_err(|error| format!("第 {index} 项类型异常：{error}"))?;
        if info.is_null() {
            continue;
        }
        let Some(package_name) = string_field(env, &info, "packageName") else {
            continue;
        };
        if package_name.is_empty() {
            continue;
        }
        let version_name = string_field(env, &info, "versionName").unwrap_or_default();
        let uid = env
            .get_field(&info, jni_str!("uid"), jni_sig!(jint))
            .ok()
            .and_then(|value| value.i().ok())
            .and_then(|uid| u32::try_from(uid).ok());
        let app_flags = env
            .get_field(&info, jni_str!("flags"), jni_sig!(jint))
            .ok()
            .and_then(|value| value.i().ok())
            .unwrap_or(0);
        // `getInstalledPackages` returns PackageInfo, whose label lives on its
        // `applicationInfo` field. Passing the PackageInfo itself would hand ART a
        // mismatched receiver and crash inside GetObjectClass.
        let label = env
            .get_field(
                &info,
                jni_str!("applicationInfo"),
                jni_sig!(android.content.pm.ApplicationInfo),
            )
            .ok()
            .and_then(|value| value.l().ok())
            .filter(|application| !application.is_null())
            .and_then(|application| resolve_label(env, &manager, &application))
            .filter(|label| !label.trim().is_empty())
            .unwrap_or_else(|| package_name.clone());
        apps.push(InstalledApp {
            package: package_name,
            label,
            version_name: (!version_name.is_empty()).then_some(version_name),
            uid,
            system: app_flags & FLAG_SYSTEM != 0,
        });
    }
    sort_apps(&mut apps);
    Ok(apps)
}

fn jint_of(value: i32) -> JValue<'static> {
    JValue::Int(value)
}

/// Resolves the display label for one `ApplicationInfo`.
///
/// `PackageManager.getApplicationLabel` returns a `CharSequence`, not a String,
/// so the value is converted through `toString` after a null check: a null
/// receiver must never reach ART.
fn resolve_label(env: &mut Env, manager: &JObject, application: &JObject) -> Option<String> {
    let label = env
        .call_method(
            manager,
            jni_str!("getApplicationLabel"),
            jni_sig!((info: android.content.pm.ApplicationInfo) -> java.lang.CharSequence),
            &[JValue::Object(application)],
        )
        .ok()?
        .l()
        .ok()?;
    if label.is_null() {
        return None;
    }
    char_sequence_to_string(env, &label)
}

/// Converts a non-null `CharSequence` to a Rust string via `toString`.
fn char_sequence_to_string(env: &mut Env, sequence: &JObject) -> Option<String> {
    if sequence.is_null() {
        return None;
    }
    let text = env
        .call_method(
            sequence,
            jni_str!("toString"),
            jni_sig!(() -> java.lang.String),
            &[],
        )
        .ok()?
        .l()
        .ok()?;
    string_of_object(env, &text)
}

/// Reads a `Ljava/lang/String;` field and converts it.
///
/// Returns the owned Rust string; a null field yields `None` instead of an empty
/// string, so callers can distinguish "absent" from "empty".
fn string_field(env: &mut Env, object: &JObject, name: &str) -> Option<String> {
    let value = env
        .get_field(object, JNIString::from(name), jni_sig!(java.lang.String))
        .ok()?
        .l()
        .ok()?;
    string_of_object(env, &value)
}

/// Converts a reference already known to be a `java.lang.String`.
///
/// No method is called on the reference, so a null or non-String value can never
/// reach ART as a bogus receiver. `try_to_string` reads the string contents
/// directly through GetStringUTFChars.
fn string_of_object(env: &mut Env, object: &JObject) -> Option<String> {
    if object.is_null() {
        return None;
    }
    // SAFETY: every caller passes the result of a `Ljava/lang/String;` field read
    // or a verified String-returning call, so the reference is a String instance.
    let text = unsafe { env.as_cast_unchecked::<JString>(object) };
    text.try_to_string(env).ok()
}
