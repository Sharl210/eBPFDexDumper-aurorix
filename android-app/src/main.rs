#[cfg(not(target_os = "android"))]
fn main() {
    eprintln!("This crate builds as an Android NativeActivity library.");
}

#[cfg(target_os = "android")]
fn main() {}
