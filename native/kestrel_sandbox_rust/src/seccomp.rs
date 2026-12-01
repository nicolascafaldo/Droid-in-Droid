// Test builds compile every architecture's table (for cross-arch coverage) but
// only the active arch's constants are referenced by production code, so the
// remaining table constants would trip `dead_code` under `cfg(test)` only.
// A normal (non-test) build compiles just the active module and stays warning-
// free without any allowance.
#![cfg_attr(test, allow(dead_code))]

use std::os::raw::{c_int, c_ulong};

// Classic BPF opcodes & seccomp return actions
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_TRACE: u32 = 0x7FF0_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

// Per-architecture syscall tables. Each module is compiled for its own
// `target_arch` AND under `cfg(test)`, so the unit tests can cover all
// architectures from a single host while a normal (non-test) build only
// compiles the active one (avoids `dead_code` on the unused modules). The
// `arch` alias at the bottom selects the one matching `target_arch`;
// production code only ever references `arch::...`, exactly as before.
//
// All syscall numbers were verified against the NDK r27 headers by running
// them through the preprocessor:
//   aarch64: sysroot/usr/include/asm-generic/unistd.h (included by
//            aarch64-linux-android/asm/unistd.h)
//   arm:     sysroot/usr/include/arm-linux-androideabi/asm/unistd-eabi.h
//   x86_64:  sysroot/usr/include/x86_64-linux-android/asm/unistd_64.h
#[cfg(any(test, target_arch = "aarch64"))]
pub mod arch_aarch64 {
    pub const AUDIT_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64
    pub const ARCH_NAME: &str = "aarch64";
    pub const ALLOW_FAST: &[u32] = &[63, 64, 57, 98, 113, 222, 215, 214, 22]; // read, write, close, futex, clock_gettime, mmap, munmap, brk, epoll_pwait

    /// Phase 1 launcher + bionic libc runtime + liblog allow-list.
    ///
    /// Covers bionic process startup (which runs before `main`), the
    /// `kestrel_init` launcher itself, and liblog's logd socket traffic.
    /// Deny-by-default is preserved for process-control and privileged
    /// syscalls: `ptrace`, `mount`/`umount2`, `pivot_root`, `chroot`,
    /// `kexec_load`, `delete_module`, `init_module`, `bpf`,
    /// `perf_event_open`, `userfaultfd` and `seccomp` are never allowed.
    /// Process creation (`clone`/`clone3`) and the identity syscalls live in
    /// `TRACE_CORE`, so they are trapped rather than allowed. Filesystem-
    /// navigation and stat syscalls are likewise left in `TRACE_CORE` so
    /// Phase 2 can rewrite/spoof them.
    ///
    /// Numbers verified against NDK r27 `asm-generic/unistd.h` (aarch64).
    pub const LAUNCHER_ALLOW: &[u32] = &[
        // process: prctl, getppid, getpid, gettid, tgkill, exit, exit_group,
        //          set_tid_address, set_robust_list, restart_syscall
        167, 173, 172, 178, 131, 93, 94, 96, 99, 128,
        // signals: rt_sigaction, rt_sigprocmask, rt_sigreturn, rt_sigsuspend
        134, 135, 139, 133,
        // memory: mprotect, madvise, mremap
        226, 233, 216,
        // stdio/io: writev, readv, pread64, lseek, fcntl, fstat
        66, 65, 67, 62, 25, 80,
        // liblog -> logd unix socket: socket, sendto, sendmsg, setsockopt,
        // getsockopt
        198, 206, 211, 208, 209,
        // misc (bionic startup/allocator): getrandom, sched_getaffinity, ppoll,
        //                                  rseq, sched_yield
        278, 123, 73, 293, 124,
    ];

    pub const TRACE_CORE: &[u32] = &[
        56, 48, 78, 34, 35, 38, 276, 221, 29, 203, 200, 49, 50, 17, 79, 291, 220, 435, 174, 175,
        176, 177, 148, 150, 158, 160, 90, 439, 281, 437,
    ]; // openat, faccessat, readlinkat, mkdirat, unlinkat, renameat, renameat2, execve, ioctl, connect, bind, chdir, fchdir, getcwd, newfstatat, statx, clone, clone3, getuid, geteuid, getgid, getegid, getresuid, getresgid, getgroups, uname, capget, faccessat2, execveat, openat2

    /// Index-parallel to `TRACE_CORE`: `TRACE_NAMES[i]` names `TRACE_CORE[i]`,
    /// so appending to one requires appending to the other at the same index.
    pub const TRACE_NAMES: &[&str] = &[
        "openat",
        "faccessat",
        "readlinkat",
        "mkdirat",
        "unlinkat",
        "renameat",
        "renameat2",
        "execve",
        "ioctl",
        "connect",
        "bind",
        "chdir",
        "fchdir",
        "getcwd",
        "newfstatat",
        "statx",
        "clone",
        "clone3",
        "getuid",
        "geteuid",
        "getgid",
        "getegid",
        "getresuid",
        "getresgid",
        "getgroups",
        "uname",
        "capget",
        "faccessat2",
        "execveat",
        "openat2",
    ];
}

#[cfg(any(test, target_arch = "arm"))]
pub mod arch_arm {
    pub const AUDIT_ARCH: u32 = 0x4000_0028; // AUDIT_ARCH_ARM
    pub const ARCH_NAME: &str = "arm";
    pub const ALLOW_FAST: &[u32] = &[3, 4, 6, 240, 263, 192, 91, 45, 346]; // read, write, close, futex, clock_gettime, mmap2, munmap, brk, epoll_pwait

    /// Phase 1 launcher + bionic libc runtime + liblog allow-list.
    ///
    /// Covers bionic process startup (which runs before `main`), the
    /// `kestrel_init` launcher itself, and liblog's logd socket traffic.
    /// Deny-by-default is preserved for process-control and privileged
    /// syscalls: `ptrace`, `mount`/`umount2`, `pivot_root`, `chroot`,
    /// `kexec_load`, `delete_module`, `init_module`, `bpf`,
    /// `perf_event_open`, `userfaultfd` and `seccomp` are never allowed.
    /// Process creation (`clone`/`clone3`/`fork`/`vfork`) and the identity
    /// syscalls live in `TRACE_CORE`, so they are trapped rather than allowed.
    /// Filesystem-navigation and stat syscalls are likewise left in
    /// `TRACE_CORE` so Phase 2 can rewrite/spoof them.
    ///
    /// lp32 keeps both the plain and 64-bit variants where bionic's
    /// `SYSCALLS.TXT` can emit either (`fcntl`/`fcntl64`, `fstat`/`fstat64`,
    /// `lseek`/`_llseek`). Numbers verified against NDK r27
    /// `arm-linux-androideabi/asm/unistd-eabi.h`.
    pub const LAUNCHER_ALLOW: &[u32] = &[
        // process: prctl, getppid, getpid, gettid, tgkill, exit, exit_group,
        //          set_tid_address, set_robust_list, restart_syscall
        172, 64, 20, 224, 268, 1, 248, 256, 338, 0,
        // signals: rt_sigaction, rt_sigprocmask, rt_sigreturn, rt_sigsuspend
        174, 175, 173, 179,
        // memory: mprotect, madvise, mremap
        125, 220, 163,
        // stdio/io: writev, readv, pread64, lseek + _llseek, fcntl + fcntl64,
        //           fstat + fstat64 (bionic lp32 issues the 64-bit variants)
        146, 145, 180, 19, 140, 55, 221, 108, 197,
        // liblog -> logd unix socket: socket, sendto, sendmsg, setsockopt,
        // getsockopt
        281, 290, 296, 294, 295,
        // misc (bionic startup/allocator): getrandom, sched_getaffinity, ppoll,
        //                                  rseq, sched_yield
        384, 242, 336, 398, 158,
        // ARM-private kernel helpers: __ARM_NR_set_tls, __ARM_NR_cacheflush
        0x000f_0005, 0x000f_0002,
    ];

    pub const TRACE_CORE: &[u32] = &[
        322, 334, 332, 323, 328, 329, 382, 11, 54, 283, 282, 12, 133, 183, 327, 397, 120, 435, 2,
        190, 199, 24, 201, 49, 200, 47, 202, 50, 209, 165, 211, 171, 205, 80, 122, 184, 439, 387,
        437,
    ]; // openat, faccessat, readlinkat, mkdirat, unlinkat, renameat, renameat2, execve, ioctl, connect, bind, chdir, fchdir, getcwd, fstatat64, statx, clone, clone3, fork, vfork, getuid32, getuid, geteuid32, geteuid, getgid32, getgid, getegid32, getegid, getresuid32, getresuid, getresgid32, getresgid, getgroups32, getgroups, uname, capget, faccessat2, execveat, openat2

    /// Index-parallel to `TRACE_CORE`: `TRACE_NAMES[i]` names `TRACE_CORE[i]`,
    /// so appending to one requires appending to the other at the same index.
    /// lp32 carries both the 32-bit (`getuid32`) and plain (`getuid`) identity
    /// variants because bionic may emit either.
    pub const TRACE_NAMES: &[&str] = &[
        "openat",
        "faccessat",
        "readlinkat",
        "mkdirat",
        "unlinkat",
        "renameat",
        "renameat2",
        "execve",
        "ioctl",
        "connect",
        "bind",
        "chdir",
        "fchdir",
        "getcwd",
        "fstatat64",
        "statx",
        "clone",
        "clone3",
        "fork",
        "vfork",
        "getuid32",
        "getuid",
        "geteuid32",
        "geteuid",
        "getgid32",
        "getgid",
        "getegid32",
        "getegid",
        "getresuid32",
        "getresuid",
        "getresgid32",
        "getresgid",
        "getgroups32",
        "getgroups",
        "uname",
        "capget",
        "faccessat2",
        "execveat",
        "openat2",
    ];
}

#[cfg(any(test, target_arch = "x86_64"))]
pub mod arch_x86_64 {
    pub const AUDIT_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
    pub const ARCH_NAME: &str = "x86_64";
    pub const ALLOW_FAST: &[u32] = &[0, 1, 3, 202, 228, 9, 11, 12, 281]; // read, write, close, futex, clock_gettime, mmap, munmap, brk, epoll_pwait

    /// Phase 1 launcher + bionic libc runtime + liblog allow-list.
    ///
    /// Covers bionic process startup (which runs before `main`), the
    /// `kestrel_init` launcher itself, and liblog's logd socket traffic.
    /// Deny-by-default is preserved for process-control and privileged
    /// syscalls: `ptrace`, `mount`/`umount2`, `pivot_root`, `chroot`,
    /// `kexec_load`, `delete_module`, `init_module`, `bpf`,
    /// `perf_event_open`, `userfaultfd` and `seccomp` are never allowed.
    /// Process creation (`clone`/`clone3`/`fork`/`vfork`) and the identity
    /// syscalls live in `TRACE_CORE`, so they are trapped rather than allowed.
    /// Filesystem-navigation and stat syscalls are likewise left in
    /// `TRACE_CORE` so Phase 2 can rewrite/spoof them.
    ///
    /// Numbers verified against NDK r27 `x86_64-linux-android/asm/unistd_64.h`.
    pub const LAUNCHER_ALLOW: &[u32] = &[
        // process: prctl, getppid, getpid, gettid, tgkill, exit, exit_group,
        //          set_tid_address, set_robust_list, restart_syscall
        157, 110, 39, 186, 234, 60, 231, 218, 273, 219,
        // signals: rt_sigaction, rt_sigprocmask, rt_sigreturn, rt_sigsuspend
        13, 14, 15, 130,
        // memory: mprotect, madvise, mremap
        10, 28, 25,
        // stdio/io: writev, readv, pread64, lseek, fcntl, fstat
        20, 19, 17, 8, 72, 5,
        // liblog -> logd unix socket: socket, sendto, sendmsg, setsockopt,
        // getsockopt
        41, 44, 46, 54, 55,
        // misc (bionic startup/allocator): getrandom, sched_getaffinity, ppoll,
        //                                  rseq, sched_yield
        318, 204, 271, 334, 24,
        // TLS: arch_prctl
        158,
    ];

    pub const TRACE_CORE: &[u32] = &[
        257, 269, 267, 258, 263, 264, 316, 59, 16, 42, 49, 80, 81, 79, 262, 332, 56, 435, 57, 58,
        102, 107, 104, 108, 118, 120, 115, 63, 125, 439, 322, 437,
    ]; // openat, faccessat, readlinkat, mkdirat, unlinkat, renameat, renameat2, execve, ioctl, connect, bind, chdir, fchdir, getcwd, newfstatat, statx, clone, clone3, fork, vfork, getuid, geteuid, getgid, getegid, getresuid, getresgid, getgroups, uname, capget, faccessat2, execveat, openat2

    /// Index-parallel to `TRACE_CORE`: `TRACE_NAMES[i]` names `TRACE_CORE[i]`,
    /// so appending to one requires appending to the other at the same index.
    pub const TRACE_NAMES: &[&str] = &[
        "openat",
        "faccessat",
        "readlinkat",
        "mkdirat",
        "unlinkat",
        "renameat",
        "renameat2",
        "execve",
        "ioctl",
        "connect",
        "bind",
        "chdir",
        "fchdir",
        "getcwd",
        "newfstatat",
        "statx",
        "clone",
        "clone3",
        "fork",
        "vfork",
        "getuid",
        "geteuid",
        "getgid",
        "getegid",
        "getresuid",
        "getresgid",
        "getgroups",
        "uname",
        "capget",
        "faccessat2",
        "execveat",
        "openat2",
    ];
}

// The generic fallback mirrors the x86_64-shaped numbers, consistent with its
// pre-existing ALLOW_FAST = [0, 1, 3] and TRACE_CORE = [257, 59, 16].
#[cfg(any(
    test,
    not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "x86_64"))
))]
pub mod arch_generic {
    pub const AUDIT_ARCH: u32 = 0xC000_003E;
    pub const ARCH_NAME: &str = "generic";
    pub const ALLOW_FAST: &[u32] = &[0, 1, 3];

    /// Phase 1 launcher + bionic libc runtime + liblog allow-list (x86_64-
    /// shaped numbers, like the rest of this fallback table). Process creation
    /// (`clone`/`clone3`/`fork`/`vfork`) and the identity syscalls live in
    /// `TRACE_CORE`, so they are trapped rather than allowed.
    pub const LAUNCHER_ALLOW: &[u32] = &[
        // process: prctl, getppid, getpid, gettid, tgkill, exit, exit_group,
        //          set_tid_address, set_robust_list, restart_syscall
        157, 110, 39, 186, 234, 60, 231, 218, 273, 219,
        // signals: rt_sigaction, rt_sigprocmask, rt_sigreturn, rt_sigsuspend
        13, 14, 15, 130,
        // memory: mprotect, madvise, mremap
        10, 28, 25,
        // stdio/io: writev, readv, pread64, lseek, fcntl, fstat
        20, 19, 17, 8, 72, 5,
        // liblog -> logd unix socket: socket, sendto, sendmsg, setsockopt,
        // getsockopt
        41, 44, 46, 54, 55,
        // misc (bionic startup/allocator): getrandom, sched_getaffinity, ppoll,
        //                                  rseq, sched_yield
        318, 204, 271, 334, 24,
        // TLS: arch_prctl
        158,
    ];

    pub const TRACE_CORE: &[u32] = &[257, 59, 16];

    /// Index-parallel to `TRACE_CORE`: `TRACE_NAMES[i]` names `TRACE_CORE[i]`,
    /// so appending to one requires appending to the other at the same index.
    pub const TRACE_NAMES: &[&str] = &["openat", "execve", "ioctl"];
}

// Select the active architecture's table; every production path keeps using
// `arch::...` unchanged.
#[cfg(target_arch = "aarch64")]
pub use arch_aarch64 as arch;
#[cfg(target_arch = "arm")]
pub use arch_arm as arch;
#[cfg(target_arch = "x86_64")]
pub use arch_x86_64 as arch;
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "x86_64")))]
pub use arch_generic as arch;

#[inline]
const fn bpf_stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

#[inline]
const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

pub fn current_arch_name() -> &'static str {
    arch::ARCH_NAME
}

pub fn seccomp_mode_label(mode: i32) -> &'static str {
    match mode {
        0 => "PTRACE_SYSCALL",
        2 => "USER_LAND_NS",
        _ => "SECCOMP_BPF + PTRACE",
    }
}

/// Emits the shared BPF layout for one architecture's tables. Kept separate
/// from `build_filter` so tests can drive a non-active arch's tables through
/// the exact same program instead of a re-implementation.
fn build_filter_tables(
    audit_arch: u32,
    allow_fast: &[u32],
    launcher_allow: &[u32],
    trace_core: &[u32],
) -> Vec<libc::sock_filter> {
    let mut allow_list: Vec<u32> = Vec::with_capacity(allow_fast.len() + launcher_allow.len());
    allow_list.extend_from_slice(allow_fast);
    allow_list.extend_from_slice(launcher_allow);

    let a_len = allow_list.len();
    let t_len = trace_core.len();
    let mut prog = Vec::with_capacity(7 + a_len + t_len);

    // 0: Load seccomp_data.arch (offset 4)
    prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 4));
    // 1: Jump over KILL if arch == audit_arch
    prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, audit_arch, 1, 0));
    // 2: Kill if foreign syscall ABI detected
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    // 3: Load seccomp_data.nr (offset 0)
    prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0));

    // 4 .. 4+A-1: Fast-path allows; jt targets the ALLOW return.
    for (i, &nr) in allow_list.iter().enumerate() {
        let jump_dist = (a_len + t_len - i) as u8;
        prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, jump_dist, 0));
    }

    // 4+A .. 4+A+T-1: Ptrace-monitored syscalls; jt targets the TRACE return
    // and jf stays 0, so the last trace jump falls through into KILL.
    for (j, &nr) in trace_core.iter().enumerate() {
        let jump_dist = (t_len + 1 - j) as u8;
        prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, jump_dist, 0));
    }

    // Tail: unmatched syscalls are killed (deny-by-default).
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    // ALLOW target
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    // TRACE target
    prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_TRACE));

    prog
}

/// Builds a classic BPF filter (`struct sock_filter`) for Android Linux seccomp-bpf.
/// - Verifies `AUDIT_ARCH` first to prevent ABI confusion / 32-on-64 syscall smuggling.
/// - Fast-paths hot I/O & futex syscalls plus the Phase 1 launcher/bionic/liblog
///   `LAUNCHER_ALLOW` set with `SECCOMP_RET_ALLOW`.
/// - Traps filesystem, process-creation, identity, socket, and Binder `ioctl`
///   syscalls with `SECCOMP_RET_TRACE`.
/// - Everything not listed above falls through to `SECCOMP_RET_KILL_PROCESS`
///   (deny-by-default).
///
/// `_mode` is kept for the supervisor's call sites: mode 2 is filter-identical
/// to mode 1 until S7 introduces live uid spoofing, so the tables no longer
/// vary with the mode.
pub fn build_filter(_mode: i32) -> Vec<libc::sock_filter> {
    build_filter_tables(
        arch::AUDIT_ARCH,
        arch::ALLOW_FAST,
        arch::LAUNCHER_ALLOW,
        arch::TRACE_CORE,
    )
}

/// Installs a pre-built BPF filter slice on the calling child process (async-signal-safe: zero heap allocations).
pub fn install_prebuilt_seccomp(filter: &mut [libc::sock_filter]) -> Result<usize, c_int> {
    let len = filter.len();
    let res_nnp = unsafe {
        libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
        )
    };
    if res_nnp != 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EPERM));
    }
    let fprog = libc::sock_fprog {
        len: len as libc::c_ushort,
        filter: filter.as_mut_ptr(),
    };
    let res_sec = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER as c_ulong,
            &fprog as *const libc::sock_fprog as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
        )
    };
    if res_sec != 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL));
    }
    Ok(len)
}

/// Maps a traced syscall number to a human-readable name by locating it in
/// `arch::TRACE_CORE` and returning the parallel `arch::TRACE_NAMES` entry.
/// Unknown numbers report `"syscall"`.
pub fn syscall_name_for_nr(nr: u64) -> &'static str {
    let code = nr as u32;
    match arch::TRACE_CORE.iter().position(|&x| x == code) {
        Some(i) => arch::TRACE_NAMES[i],
        None => "syscall",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bpf_filter_tail_is_kill_allow_trace() {
        let prog = build_filter(1);
        let len = prog.len();
        assert!(len >= 3);
        assert_eq!(prog[len - 3].k, SECCOMP_RET_KILL_PROCESS);
        assert_eq!(prog[len - 2].k, SECCOMP_RET_ALLOW);
        assert_eq!(prog[len - 1].k, SECCOMP_RET_TRACE);

        // Every conditional branch, taken or not, must stay inside the program.
        for (pc, ins) in prog.iter().enumerate() {
            if ins.code == BPF_JMP | BPF_JEQ | BPF_K {
                let jt = pc + 1 + ins.jt as usize;
                let jf = pc + 1 + ins.jf as usize;
                assert!(jt < len, "jt target {jt} out of bounds at pc {pc}");
                assert!(jf < len, "jf target {jf} out of bounds at pc {pc}");
            }
        }
    }

    #[test]
    fn mode_two_is_filter_identical_to_mode_one() {
        let one = build_filter(1);
        let two = build_filter(2);
        assert_eq!(one.len(), two.len());
        for (i, (a, b)) in one.iter().zip(two.iter()).enumerate() {
            assert_eq!(
                (a.code, a.jt, a.jf, a.k),
                (b.code, b.jt, b.jf, b.k),
                "instruction {i} differs between mode 1 and mode 2"
            );
        }
    }

    #[test]
    fn trace_names_parallel_to_trace_core() {
        for (label, trace, names) in [
            (
                "aarch64",
                arch_aarch64::TRACE_CORE,
                arch_aarch64::TRACE_NAMES,
            ),
            ("arm", arch_arm::TRACE_CORE, arch_arm::TRACE_NAMES),
            (
                "x86_64",
                arch_x86_64::TRACE_CORE,
                arch_x86_64::TRACE_NAMES,
            ),
        ] {
            assert_eq!(
                names.len(),
                trace.len(),
                "{label}: TRACE_NAMES and TRACE_CORE length mismatch"
            );

            let mut sorted = trace.to_vec();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(
                sorted.len(),
                trace.len(),
                "{label}: duplicate syscall number in TRACE_CORE"
            );

            let mut sorted_names = names.to_vec();
            sorted_names.sort_unstable();
            sorted_names.dedup();
            assert_eq!(
                sorted_names.len(),
                names.len(),
                "{label}: duplicate name in TRACE_NAMES"
            );
            for name in names {
                assert!(!name.is_empty(), "{label}: empty name in TRACE_NAMES");
            }
        }

        // The active arch must resolve every entry through the production
        // resolver to exactly its parallel name.
        for (i, &nr) in arch::TRACE_CORE.iter().enumerate() {
            assert_eq!(
                syscall_name_for_nr(u64::from(nr)),
                arch::TRACE_NAMES[i],
                "TRACE_CORE[{i}] ({nr}) resolved to the wrong name"
            );
        }
        assert_eq!(syscall_name_for_nr(0xdead_beef), "syscall");
    }

    /// The Phase 1 audit requires `ALLOW_FAST ∪ LAUNCHER_ALLOW` to cover
    /// bionic's pre-`main` startup, the launcher itself, and liblog on every
    /// architecture. Every number below was verified against the NDK r27
    /// headers by preprocessing them with
    /// `clang --target=<abi> -E -include asm/unistd.h`:
    ///   aarch64: sysroot/usr/include/asm-generic/unistd.h (pulled in by
    ///            aarch64-linux-android/asm/unistd.h)
    ///   arm:     sysroot/usr/include/arm-linux-androideabi/asm/unistd-eabi.h
    ///   x86_64:  sysroot/usr/include/x86_64-linux-android/asm/unistd_64.h
    ///
    /// Entries with more than one acceptable number mean the header defines
    /// several variants and bionic may issue either: on arm (lp32) bionic's
    /// `SYSCALLS.TXT` maps `fcntl -> fcntl64`, `fstat -> fstat64`, and ships
    /// both `lseek` and `_llseek`.
    ///
    /// Exceptions (symbols genuinely absent from an arch's headers): NONE.
    /// Every required symbol is defined on all three arches — notably
    /// `rt_sigsuspend` (bionic's `pause()` is `sigsuspend64()`, and bionic
    /// has no `pause` syscall stub at all).
    #[test]
    fn launcher_allow_set_covers_required_syscalls() {
        const AARCH64_REQ: &[(&str, &[u32])] = &[
            ("prctl", &[167]),
            ("getppid", &[173]),
            ("getpid", &[172]),
            ("gettid", &[178]),
            ("tgkill", &[131]),
            ("exit", &[93]),
            ("exit_group", &[94]),
            ("rt_sigaction", &[134]),
            ("rt_sigprocmask", &[135]),
            ("rt_sigreturn", &[139]),
            ("set_tid_address", &[96]),
            ("set_robust_list", &[99]),
            ("mprotect", &[226]),
            ("madvise", &[233]),
            ("mremap", &[216]),
            ("writev", &[66]),
            ("pread64", &[67]),
            ("lseek", &[62]),
            ("fcntl", &[25]),
            ("fstat", &[80]),
            ("rt_sigsuspend", &[133]),
            ("restart_syscall", &[128]),
            ("ppoll", &[73]),
            ("socket", &[198]),
            ("sendmsg", &[211]),
            ("rseq", &[293]),
            ("sched_yield", &[124]),
        ];

        const ARM_REQ: &[(&str, &[u32])] = &[
            ("prctl", &[172]),
            ("getppid", &[64]),
            ("getpid", &[20]),
            ("gettid", &[224]),
            ("tgkill", &[268]),
            ("exit", &[1]),
            ("exit_group", &[248]),
            ("rt_sigaction", &[174]),
            ("rt_sigprocmask", &[175]),
            ("rt_sigreturn", &[173]),
            ("set_tid_address", &[256]),
            ("set_robust_list", &[338]),
            ("mprotect", &[125]),
            ("madvise", &[220]),
            ("mremap", &[163]),
            ("writev", &[146]),
            ("pread64", &[180]),
            // plain or lp32 variant: __NR_lseek (19) / __NR__llseek (140)
            ("lseek", &[19, 140]),
            // plain or lp32 variant: __NR_fcntl (55) / __NR_fcntl64 (221)
            ("fcntl", &[55, 221]),
            // plain or lp32 variant: __NR_fstat (108) / __NR_fstat64 (197)
            ("fstat", &[108, 197]),
            ("rt_sigsuspend", &[179]),
            ("restart_syscall", &[0]),
            ("ppoll", &[336]),
            ("socket", &[281]),
            ("sendmsg", &[296]),
            ("rseq", &[398]),
            ("sched_yield", &[158]),
        ];

        const X86_64_REQ: &[(&str, &[u32])] = &[
            ("prctl", &[157]),
            ("getppid", &[110]),
            ("getpid", &[39]),
            ("gettid", &[186]),
            ("tgkill", &[234]),
            ("exit", &[60]),
            ("exit_group", &[231]),
            ("rt_sigaction", &[13]),
            ("rt_sigprocmask", &[14]),
            ("rt_sigreturn", &[15]),
            ("set_tid_address", &[218]),
            ("set_robust_list", &[273]),
            ("mprotect", &[10]),
            ("madvise", &[28]),
            ("mremap", &[25]),
            ("writev", &[20]),
            ("pread64", &[17]),
            ("lseek", &[8]),
            ("fcntl", &[72]),
            ("fstat", &[5]),
            ("rt_sigsuspend", &[130]),
            ("restart_syscall", &[219]),
            ("arch_prctl", &[158]),
            ("ppoll", &[271]),
            ("socket", &[41]),
            ("sendmsg", &[46]),
            ("rseq", &[334]),
            ("sched_yield", &[24]),
        ];

        fn union(allow: &[u32], launcher: &[u32]) -> Vec<u32> {
            let mut v = allow.to_vec();
            v.extend_from_slice(launcher);
            v
        }

        fn assert_covers(arch: &str, union: &[u32], required: &[(&str, &[u32])]) {
            for (name, acceptable) in required {
                assert!(
                    acceptable.iter().any(|nr| union.contains(nr)),
                    "{arch}: ALLOW_FAST ∪ LAUNCHER_ALLOW is missing `{name}` \
                     (expected one of {acceptable:?})"
                );
            }
        }

        assert_covers(
            "aarch64",
            &union(arch_aarch64::ALLOW_FAST, arch_aarch64::LAUNCHER_ALLOW),
            AARCH64_REQ,
        );
        assert_covers(
            "arm",
            &union(arch_arm::ALLOW_FAST, arch_arm::LAUNCHER_ALLOW),
            ARM_REQ,
        );
        assert_covers(
            "x86_64",
            &union(arch_x86_64::ALLOW_FAST, arch_x86_64::LAUNCHER_ALLOW),
            X86_64_REQ,
        );
        // The generic fallback mirrors the x86_64 table by design.
        assert_covers(
            "generic",
            &union(arch_generic::ALLOW_FAST, arch_generic::LAUNCHER_ALLOW),
            X86_64_REQ,
        );

        // ARM-private kernel helpers bionic's TLS setup and runtime need.
        for nr in [0x000f_0005u32, 0x000f_0002u32] {
            assert!(
                arch_arm::LAUNCHER_ALLOW.contains(&nr),
                "arm: LAUNCHER_ALLOW is missing ARM-private helper {nr:#x}"
            );
        }
    }

    #[test]
    fn allow_and_trace_sets_are_disjoint() {
        for (label, allow_fast, launcher, trace) in [
            (
                "aarch64",
                arch_aarch64::ALLOW_FAST,
                arch_aarch64::LAUNCHER_ALLOW,
                arch_aarch64::TRACE_CORE,
            ),
            (
                "arm",
                arch_arm::ALLOW_FAST,
                arch_arm::LAUNCHER_ALLOW,
                arch_arm::TRACE_CORE,
            ),
            (
                "x86_64",
                arch_x86_64::ALLOW_FAST,
                arch_x86_64::LAUNCHER_ALLOW,
                arch_x86_64::TRACE_CORE,
            ),
        ] {
            for &nr in allow_fast.iter().chain(launcher.iter()) {
                assert!(
                    !trace.contains(&nr),
                    "{label}: syscall {nr} is both allowed and traced"
                );
            }
        }
    }

    /// Minimal interpreter for the opcodes `build_filter_tables` emits: load a
    /// 32-bit word from seccomp_data, compare A to an immediate, return an
    /// action. Panics on anything unexpected so the tests stay honest.
    fn eval(prog: &[libc::sock_filter], arch: u32, nr: u32) -> u32 {
        let mut a = 0u32;
        let mut pc = 0usize;
        for _ in 0..10_000 {
            let ins = prog.get(pc).expect("BPF pc out of bounds");
            match ins.code {
                code if code == BPF_LD | BPF_W | BPF_ABS => {
                    a = match ins.k {
                        0 => nr,
                        4 => arch,
                        other => panic!("unsupported BPF load offset {other}"),
                    };
                    pc += 1;
                }
                code if code == BPF_JMP | BPF_JEQ | BPF_K => {
                    let offset = if a == ins.k {
                        ins.jt as usize
                    } else {
                        ins.jf as usize
                    };
                    pc += 1 + offset;
                }
                code if code == BPF_RET | BPF_K => return ins.k,
                other => panic!("unsupported BPF opcode {other:#x} at pc {pc}"),
            }
        }
        panic!("BPF program exceeded 10000 steps");
    }

    fn assert_arch_actions(
        label: &str,
        audit_arch: u32,
        allow_fast: &[u32],
        launcher: &[u32],
        trace: &[u32],
    ) {
        let prog = build_filter_tables(audit_arch, allow_fast, launcher, trace);

        for &nr in allow_fast.iter().chain(launcher.iter()) {
            assert_eq!(
                eval(&prog, audit_arch, nr),
                SECCOMP_RET_ALLOW,
                "{label}: allowed syscall {nr} did not evaluate to ALLOW"
            );
        }
        for &nr in trace {
            assert_eq!(
                eval(&prog, audit_arch, nr),
                SECCOMP_RET_TRACE,
                "{label}: traced syscall {nr} did not evaluate to TRACE"
            );
        }
        assert_eq!(
            eval(&prog, audit_arch, 0xdead_beef),
            SECCOMP_RET_KILL_PROCESS,
            "{label}: unknown syscall did not evaluate to KILL_PROCESS"
        );
        // A foreign ABI must be killed even for an otherwise-allowed number.
        assert_eq!(
            eval(&prog, 0xdead_beef, allow_fast[0]),
            SECCOMP_RET_KILL_PROCESS,
            "{label}: foreign audit arch did not evaluate to KILL_PROCESS"
        );
    }

    #[test]
    fn bpf_allows_and_traces_every_listed_syscall() {
        assert_arch_actions(
            "aarch64",
            arch_aarch64::AUDIT_ARCH,
            arch_aarch64::ALLOW_FAST,
            arch_aarch64::LAUNCHER_ALLOW,
            arch_aarch64::TRACE_CORE,
        );
        assert_arch_actions(
            "arm",
            arch_arm::AUDIT_ARCH,
            arch_arm::ALLOW_FAST,
            arch_arm::LAUNCHER_ALLOW,
            arch_arm::TRACE_CORE,
        );
        assert_arch_actions(
            "x86_64",
            arch_x86_64::AUDIT_ARCH,
            arch_x86_64::ALLOW_FAST,
            arch_x86_64::LAUNCHER_ALLOW,
            arch_x86_64::TRACE_CORE,
        );
    }

    #[test]
    fn bpf_kills_denied_syscalls() {
        const AARCH64_DENIED: &[u32] =
            &[117, 40, 39, 41, 51, 104, 105, 106, 280, 241, 282, 277];
        const ARM_DENIED: &[u32] = &[26, 21, 52, 218, 61, 347, 128, 129, 386, 364, 388, 383];
        const X86_64_DENIED: &[u32] =
            &[101, 165, 166, 155, 161, 246, 175, 176, 321, 298, 323, 317];

        for (label, audit_arch, allow_fast, launcher, trace, denied) in [
            (
                "aarch64",
                arch_aarch64::AUDIT_ARCH,
                arch_aarch64::ALLOW_FAST,
                arch_aarch64::LAUNCHER_ALLOW,
                arch_aarch64::TRACE_CORE,
                AARCH64_DENIED,
            ),
            (
                "arm",
                arch_arm::AUDIT_ARCH,
                arch_arm::ALLOW_FAST,
                arch_arm::LAUNCHER_ALLOW,
                arch_arm::TRACE_CORE,
                ARM_DENIED,
            ),
            (
                "x86_64",
                arch_x86_64::AUDIT_ARCH,
                arch_x86_64::ALLOW_FAST,
                arch_x86_64::LAUNCHER_ALLOW,
                arch_x86_64::TRACE_CORE,
                X86_64_DENIED,
            ),
        ] {
            let prog = build_filter_tables(audit_arch, allow_fast, launcher, trace);
            for &nr in denied {
                assert_eq!(
                    eval(&prog, audit_arch, nr),
                    SECCOMP_RET_KILL_PROCESS,
                    "{label}: denied syscall {nr} did not evaluate to KILL_PROCESS"
                );
            }
        }
    }

    /// Live end-to-end check on the host (x86_64): an installed filter must
    /// ALLOW `getpid`, fail a traced `openat` with ENOSYS when no tracer is
    /// attached, and SIGSYS-kill a child that issues a denied syscall.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn installed_filter_allows_traps_and_kills() {
        use std::os::unix::process::ExitStatusExt;
        use std::process::ExitStatus;

        fn wait_status(pid: libc::pid_t) -> libc::c_int {
            let mut status: libc::c_int = 0;
            let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
            assert_eq!(rc, pid, "waitpid failed");
            status
        }

        // Child 1: allowed and traced syscalls. The filter is built before the
        // fork so the child only performs raw syscalls (no allocation).
        let mut filter = build_filter(1);
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            if install_prebuilt_seccomp(&mut filter).is_err() {
                unsafe { libc::_exit(10) };
            }
            if unsafe { libc::syscall(libc::SYS_getpid) } <= 0 {
                unsafe { libc::_exit(11) };
            }
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_openat,
                    -100i64,
                    c"/kestrel-nonexistent".as_ptr(),
                    0,
                    0,
                )
            };
            if fd != -1 {
                unsafe { libc::_exit(12) };
            }
            let errno = unsafe { *libc::__errno_location() };
            unsafe { libc::_exit(if errno == libc::ENOSYS { 0 } else { 13 }) };
        }
        let status = wait_status(child);
        let exit = ExitStatus::from_raw(status);
        assert_eq!(exit.code(), Some(0), "child 1 failed: {exit:?}");

        // Child 2: a denied syscall must kill the whole process with SIGSYS.
        let mut filter = build_filter(1);
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            if install_prebuilt_seccomp(&mut filter).is_err() {
                unsafe { libc::_exit(20) };
            }
            unsafe { libc::syscall(libc::SYS_ptrace, 0, 0, 0, 0) };
            // ptrace is denied; reaching here means the filter let it through.
            unsafe { libc::_exit(21) };
        }
        let status = wait_status(child);
        let exit = ExitStatus::from_raw(status);
        assert!(
            exit.signal().is_some(),
            "child 2 was not signalled: {exit:?}"
        );
        assert_eq!(
            exit.signal(),
            Some(libc::SIGSYS),
            "child 2 did not die with SIGSYS"
        );
    }
}
