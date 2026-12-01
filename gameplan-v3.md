# KestrelVM v0.3 — Verified Status & Re-Planned Roadmap
## Full Virtual Android Device & Native APK Execution Gameplan

This document is the authoritative engineering and local-build blueprint for KestrelVM. It consolidates verified status (2026-11-21) and the re-planned roadmap, superseding all previous versions.

> **Important Scope & Distribution Notice**
> Building a true Android-on-Android container that pulls host APKs and executes third-party `.apk` / `.dex` / `.so` binaries at runtime is intended **strictly for local sideloaded builds (`assembleDebug` / personal APK)** on your own hardware.
> - **Google Play Store Policy:** Dynamic Code Loading, `REQUEST_INSTALL_PACKAGES`, and `QUERY_ALL_PACKAGES` are restricted/prohibited on Google Play.
> - **Android OS Security (`targetSdk 36`):** Android 10+ marks app data directories (`filesDir`) as **`noexec`** under SELinux. Running real guest ELF binaries requires specific local packaging strategies detailed in **Phase 1**.
> - **AI Studio is retired from this project permanently** — KestrelVM's scope is prohibited by Google Play Store policy. **Distribution is an open-source `.apk` on GitHub, sideloaded by the user.**

---

## 0. Verified v0.2.0 Baseline (Already Working in Repo)
| Component | Path | Verified Status |
| :--- | :--- | :--- |
| **Rust Sandbox Engine** | `native/kestrel_sandbox_rust/` | Built to `0.2.0` across `arm64-v8a`, `armeabi-v7a`, `x86_64`. Exports all **6** JNI functions. Multi-arch `seccomp-bpf`, `fork+ptrace` scaffold, and `BinderRouter` working. |
| **C++17 Virtual HAL** | `native/kestrel_hal_cpp/` | Built to `0.2.0` across all 3 ABIs with 16 KB page alignment. Exports all **10** JNI functions. |
| **Rootfs Provisioner** | `app/src/main/java/com/example/data/rootfs/RootfsProvisioner.kt` | ZipSlip/TarSlip-safe extraction, SHA-256 verification, and `init.rc`/`build.prop`/`su` seeding. |
| **Host Hypervisor UI** | `app/src/main/java/com/example/` | VM chooser, PiP & fullscreen modes, two-way SAF file vault, real EGL/IMU/CPU/RAM telemetry, and APK metadata staging. |
| **Phase 1 Bootstrap Launcher** | `native/kestrel_hal_cpp/kestrel_init.c` | **NEW, verified on device 2026-11-21.** 161-line C launcher emitted as **`libkestrel_init.so`** (an `ET_DYN`/PIE *executable*, not a JNI lib). Re-establishes `PR_SET_PDEATHSIG`, validates argv, surveys rootfs (driving `Syscall Traps`), closes fds 3–1023, then `pause()`s forever. **Variant A (safer): no guest-authored ELF is ever executed.** |

### 0.1 Survey Corrections (verified against source, 2026-11-21)
*   **Supervisor Syscall Rewriting:** **No.** `supervisor.rs` only *reads* `nr`/`arg0`, logs a trace line, and calls `ptrace::cont()`. No path rewriting occurs. **Phase 2 is genuinely unimplemented.**
*   **Process Tree Tracking:** **No.** Single `waitpid(pid, __WALL)` against one child.
*   **`libkestrel_init.so`:** **Exists** (new file, not a legacy assumption).
*   **`extractNativeLibs`:** **Not set** by default; must be added to `AndroidManifest.xml` for Phase 1 to work.
*   **`useLegacyPackaging`:** **Not set** by default; must be added to `app/build.gradle.kts` for Phase 1 to work.
*   **`bootSandbox` signature:** Must be updated to accept `nativeLibDir: String` (4-arg form).
*   **Tar Extraction:** `extractTarStreamSafe` **silently skips** symlinks (`'2'`) and hardlinks (`'1'`) and never applies executable bits (`+x`). **Blocks Phase 4.**

### 0.2 Deviations found during Phase 1 implementation (D1–D11)
| ID | Deviation | Status |
| :-- | :--- | :--- |
| D1 | `CMakeLists.txt` lacked `C` language support. | ✅ fixed |
| D2 | `find_guest_init()` already existed in `supervisor.rs`. | ✅ fixed |
| D3 | `execve` argv must be built **before `libc::fork()`**. | ✅ fixed |
| D4 | `find_guest_init` only searched rootfs; required `<nativeLibDir>/libkestrel_init.so` to pass exit check. | ✅ fixed |
| D5 | **Seccomp filter lacked `LAUNCHER_ALLOW`**; launcher would have been SIGSYS-killed. | ✅ fixed |
| D6 | `pause()` is not a syscall on `arm64`; must use `rt_sigsuspend`. | ✅ fixed |
| D7 | `libkestrel_init.so` is an executable, **not** loaded by `nativeloader`. | ✅ §8 item 1 reworded |
| D8 | `Syscall Traps` counter **freezes** during Phase 1 (Variant A). | ⚠️ expected behavior |
| D9 | Provisioned rootfs is a **stub** (missing `init`, `sh`, `toybox`, etc.). | ⛔ blocks Phase 4+ |
| D10 | Telemetry copy/paste bug in Kotlin fallback. | 🔲 backlog |
| D11 | UI label reads JNI probe counter, **not** supervisor syscall rewriting. | 🔲 backlog |

---

## 1. Local Toolchain & Prerequisites
*   **Toolchain:** NDK **r27** (`27.2.12479018`), CMake **3.22.1**, cargo-ndk **4.1.2**, Rust stable.
*   **Build:** Use **`assembleDebug` / `installDebug`**, never `assembleRelease`.
*   **Alignment:** 16 KB page alignment (`0x4000`) is correctly applied via `CMakeLists.txt` and Rust flags for 64-bit ABIs.
*   **Tooling:** Use `cargo ndk -P 24` (not `-p 24`) for Android API 24.

## 2. Phase 1 — Solve Android 10+ `noexec`
*   **Blocker:** SELinux denies `execute` on `filesDir` (`vm_sandboxes/<vmId>/`).
*   **Solution:** The bootstrap launcher (`libkestrel_init.so`) must be packaged in `app/src/main/jniLibs/<abi>/` with executable SELinux labels, achieved by setting `android:extractNativeLibs="true"` and `useLegacyPackaging = true`.
*   **Decision:** Launcher is **C**, built via existing NDK CMake loop (reusing `native/kestrel_hal_cpp/`).
*   **Status:** **✅ IMPLEMENTED & VERIFIED ON DEVICE 2026-11-21.** (Full record in **§2.6**).

## 3. Phase 2 — Full `ptrace` Syscall Rewrite Engine
> **⚠️ RE-PLANNED 2026-11-21 — §9.7 is the authoritative Phase 2 plan.**
*   **Current State:** `supervisor.rs` `SECCOMP_RET_TRACE` handler rewrites guest paths via `translate_guest_path` (neutralising `..` traversal and isolating binder nodes) and spoofs UID/GID=0 return values for identity syscalls (`setreuid`/`setregid`/`setresuid`). The seccomp BPF filter already operates deny-by-default (unmatched syscalls killed at tail); S3 wires the supervisor to intercept, translate, and resume with modified registers. S1 and S2 provide the register-decoding and guest-memory foundations.
*   **Goal:** Close the **§2.5 containment gap** by rewriting guest paths and spoofing identity through the seccomp trace loop.
*   **Completed Slices:**
  *   **S1** (`regs.rs`): Full 6-argument `SyscallRegs` decode/encode across aarch64/arm/x86_64, with unit tests exercising round-trip decode/encode and slot pinning. Enables argument inspection and rewriting at syscall entry/exit.
  *   **S2** (`ptrace_mem.rs`): Guest memory read/write helpers (`process_vm_readv` primary, `PTRACE_PEEKDATA/POKEDATA` fallback), `read_guest_cstring`, `write_guest_scratch_cstring` for pathname manipulation, and unit tests exercising both primary and fallback paths plus scratch-slot allocation below the stopped thread's `sp`.
  *   **S3** (`supervisor.rs`): `SECCOMP_RET_TRACE` handler rewrites guest paths via `translate_guest_path` and spoofs UID/GID=0 return values for identity syscalls. Wires the supervisor to intercept, translate, and resume with modified registers. The `path_rewrites` atomic counter tracks each rewrite; identity spoofing writes `ret=0` so the guest sees unprivileged identity.
  *   **S4** (`binder_daemon.rs`): Live binder daemon with Unix domain socket proxy at `<rootfs>/dev/binder_proxy.sock` that routes `BC_TRANSACTION` packets through the `BinderRouter`. Supports `BC_PING`, `BC_CHECK_SERVICE`, `BC_LIST_SERVICES`, `BC_GET_METRICS`, and `BC_ADD_SERVICE` transaction codes. Includes `start()`/`stop()` methods and a client handler thread.
*   **Remaining Work:**
  *   **S5** (`binder_daemon.rs`): Live binder daemon with service name resolution via `CHECK_SERVICE` and `BC_TRANSACTION` ioctl support. Routes `servicemanager`/`SurfaceFlinger` packets. **Complete** — S8 follows in order.
*   **Next Focus:** **Phase 3** — Live userspace binder daemon shim (`libbinder_kestrel.so`) to intercept guest `open("/dev/binder")` and route `BC_TRANSACTION` packets through the Unix domain socket proxy at `<rootfs>/dev/binder_proxy.sock` for `servicemanager`, `SurfaceFlinger`, `IPackageManager`, etc.

## 4. Phase 3 — Live Userspace Binder Daemon & `servicemanager`
*   **Goal:** Replace synchronous JNI routing with continuous, per-VM Unix Domain Socket Server (`binder_daemon.rs`) at `<rootfs>/dev/binder_proxy.sock`.
*   **Work:** Implement `libbinder_kestrel.so` shim to intercept guest `open("/dev/binder")` and route `BC_TRANSACTION` packets for `servicemanager`, `SurfaceFlinger`, `IPackageManager`, etc.

## 5. Phase 4 — Bootable Stripped AOSP Guest Rootfs
*   **Prerequisite (CRITICAL):** Fix `RootfsProvisioner.kt`'s `extractTarStreamSafe` to correctly parse **POSIX Permissions** (mode field) and handle **Symlinks/Hardlinks** (`'2'`, `'1'`).
*   **Action:** Build a minimal bootable AOSP archive (`aosp14-arm64-rootfs.tar.gz`) locally from a vanilla, no-GAPPS GSI (e.g., LineageOS A-B GSI).
*   **Import:** Use **Hardware tab -> Guest AOSP Rootfs Provisioning -> Import Archive**.

## 6. Phase 5 — Zero-Copy Framebuffer Compositor & Input Injection
*   **Goal:** Render real guest app UIs.
*   **Work:** Implement shared framebuffer transport (`memfd`/`ashmem`) between guest `hwcomposer.kestrel.so` and host `libkestrel_hal.so`. Add JNI functions for `nativeInjectTouchEvent` and `nativeInjectKeyEvent` to forward input into the guest `/dev/input/event0` socket.

## 7. Phase 6 — Host APK Puller, Real `pm install`, and Launching APKs
*   **Work:** Update `SandboxFileStorage.kt` to **unpack native `.so` libraries** from `base.apk` into the VM's `data/app/<pkg>/lib/<abi>/`. Parse `AndroidManifest.xml` to resolve the `MAIN`/`LAUNCHER` activity and register the package in the guest `/data/system/packages.xml`.
*   **Launch:** When AOSP is running, dispatch `am start -n <packageName>/<launchActivity>` over the guest `binder_proxy`.

## 8. Phase 7 — Local Build & Verification
*   **Sequence:** 1. Build Rust/C++ (`cargo ndk` / CMake) -> 2. Strip -> 3. Run Tests -> 4. `installDebug` -> 5. `adb shell am start`.
*   **Checklist:** Verify JNI Bridge status in **Hardware** tab (must show `kestrel_sandbox-rs/0.2.0` and `kestrel_hal-cpp17/0.2.0`).

---
### 9. Open Decisions & Next Steps
*   **Status:** **PHASE 1 IS COMPLETE.** (See **§2.6** for full record).
*   **Phase 2 Slices (S1–S8):** S1 (`regs.rs`) and S2 (`ptrace_mem.rs`) are implemented and tested. S3 is complete: path rewriting and identity spoofing in the `SECCOMP_RET_TRACE` handler of `supervisor.rs` — `arg0` paths are translated via `translate_guest_path` (neutralising `..` traversal and isolating binder nodes), and UID/GID=0 is spoofed for `setreuid`/`setregid`/`setresuid` syscalls. The seccomp BPF filter already enforces deny-by-default (unmatched syscalls killed at the tail); S3 wires the supervisor to intercept, translate, and resume with modified registers. **S4** is complete: live binder daemon with Unix domain socket proxy. **S8** is complete: guest execve path normalization with full guest memory read/write. S5–S7 remain as reference for the daemon integration.
*   **Backlog:** D10 (Telemetry copy/paste), D11 (UI label misattribution).
*   **AOSP Rootfs:** A vanilla, no-GAPPS, arm64 A-B GSI is the recommended source for Phase 4.
*   **Next Work Item:** **Phase 3** — Live userspace binder daemon shim (`libbinder_kestrel.so`) to intercept guest `open("/dev/binder")` and route `BC_TRANSACTION` packets through the Unix domain socket proxy at `<rootfs>/dev/binder_proxy.sock` for `servicemanager`, `SurfaceFlinger`, `IPackageManager`, etc.

**Reference:** For the full, verified status, test output, and deviation log, read **`gameplan-v0.2.md` §2.6** (or the detailed record in this document).