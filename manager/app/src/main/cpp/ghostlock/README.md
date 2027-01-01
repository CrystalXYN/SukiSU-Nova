# ghostlock (LSPrivilege) integration

Source copied from https://github.com/YuKongA/ghostlock-app.

- `core/`: C++23 `liblsprivilege.so` (CVE-2026-43499 / DirtyWrap backend), built by
  `CMakeLists.txt` as an executable named `liblsprivilege.so` for arm64-v8a.
- `extract_rs/`: Rust source of the OTA/boot profile extractor.
- `libextract.so` is shipped prebuilt at `app/src/main/jniLibs/arm64-v8a/libextract.so`
  (built from `extract_rs` with `--features http` for aarch64-linux-android);
  rebuild it with `python3 build.py extract --android --features http` in the
  ghostlock-app repository if you change the extractor source.
- Profiles/assets are under `app/src/main/assets/kernel_profiles/`.
- Kotlin profile-core and data helpers live under
  `app/src/main/java/org/lsposed/lsprivilege/`; `GhostlockRunner.kt` drives the
  OTA -> profile -> native flow from the temporary-root screen.
