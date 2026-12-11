# eBPFDexDumper Aurorix

Rust Android ARM64 eBPF DEX capture/repair toolkit. The CLI/UI runner is a Rust `cdylib` Android NativeActivity, using egui. The APK is built and signed only by GitHub Actions.

## APK delivery

No local APK build is used. Pull requests and pushes to `main` run checks, Rust tests, BPF/ARM64 builds and APK signing/verification in GitHub Actions, then upload the APK artifact. A `v*` tag publishes `eBPFDexDumper-aurorix-<version>-arm64.apk` and its SHA-256 file.

The release keystore and password are committed to this public repository because a fixed public signing identity was explicitly requested. Anyone can create an APK signed with that same certificate; the certificate proves continuity only, not publisher authenticity. Verify the Actions run, certificate fingerprint and SHA-256 before installing.

## Device state

Android ARM64 with BPF ring-buffer/uprobe support and existing root access is required. The app does not change SELinux policy/enforcing state, mounts, root-hide settings, modules or system partitions. It does not delete target OAT files or app data. If policy denies an attach/read, the tool reports the original error and stops that path rather than changing device policy.

## Integrity

DEX chunks are merged by byte coverage, not maximum offset. Overlap conflicts, invalid ranges and address reuse are detected. Short `process_vm_readv` reads retain per-range coverage; a gap cannot be called a complete file. Raw, repaired and partial data are kept separately; partial data is excluded from automatic repair. Rebuilt code items cannot restore uncaptured try/catch tables or debug information, and the limitation is reported.

## Lineage and acknowledgements

The core is based on **Praise / chinleez/eBPFDexDumper-rs**, licensed GPL-3.0-or-later. The **LLeavesG/eBPFDexDumper** project inspired independent regression requirements for chunk completeness, page reads and DEX/ELF validation; its unlicensed source files are not copied. UI visual structure was inspired by an Android native UI example supplied by the user; its code, branding, package identity, business logic and signing materials are not included.

See `THIRD_PARTY_NOTICES.md` and `LICENSE`.
