# Third-party notices and acknowledgements

## Core source

`eBPFDexDumper-aurorix` incorporates the Rust/eBPF DEX dumper core from `chinleez/eBPFDexDumper-rs`, baseline release v0.2.8 (source commit `ad0e77677bff834a963aac7f15434fd73f085674`). Copyright and contributor notices in the upstream source are retained. The combined project is distributed under GPL-3.0-or-later; see `LICENSE`.

## Independent regression requirements

The Go project `LLeavesG/eBPFDexDumper` has no LICENSE file in the inspected repository. No source code from it is copied into this project. Publicly described correctness issues and tests motivated independently written behavior requirements for chunk interval completeness, short reads/page holes, DEX bounds and ELF program-header validation. The implementations and tests here were written for this Rust codebase.

## UI visual reference

The user supplied an Android native UI project as a design reference. Only general visual ideas (dark background, blue-violet accent, gradient header, rounded data cards and bottom navigation) are used. No source file, package name, app name, business logic, keystore, signing identity or project history from that app is incorporated.

## Rust Android and UI dependencies

- `eframe` / `egui`: MIT OR Apache-2.0, https://github.com/emilk/egui
- `winit`: Apache-2.0, https://github.com/rust-windowing/winit
- `android-activity`: MIT OR Apache-2.0, https://github.com/rust-mobile/android-activity
- `cargo-apk`: MIT OR Apache-2.0, https://github.com/rust-mobile/cargo-apk (build tool only)

The exact resolved crate versions and checksums are recorded in `Cargo.lock`; their license texts remain in the downloaded crates and binary notices are generated during CI.
