//! Phase 2 slice S1 (gameplan §9.7): full 6-argument syscall register
//! read/write.
//!
//! `SyscallRegs` is the arch-neutral view of the general-purpose register
//! state visible at a ptrace stop; `decode_*`/`encode_*` convert it to/from
//! the raw per-arch `NT_PRSTATUS` regset buffers as **pure** functions, and
//! the `target_arch`-gated thin wrappers below do the actual
//! `PTRACE_GETREGSET`/`PTRACE_SETREGSET` I/O.
//!
//! The codecs are deliberately *not* `cfg`-gated: all three compile and
//! unit-test on the host (the ptrace wrappers keep the Phase-1
//! `#[cfg(target_arch = ...)]` + fallback shape, so no name collisions arise
//! — exactly the `seccomp.rs` "compile every arch for test" discipline).
//!
//! Slot indices were verified against the NDK r27 UAPI headers with clang
//! `static_assert`s on `offsetof`/`sizeof` (no guessed numbers):
//!   * aarch64 — `sysroot/.../aarch64-linux-android/asm/ptrace.h`:
//!     `struct user_pt_regs { __u64 regs[31]; __u64 sp; __u64 pc; __u64
//!     pstate; }` → 34 u64 slots; x0..x30 = slots 0..30, sp = 31, pc = 32,
//!     pstate = 33; the syscall number lives in x8 = `regs[8]`.
//!   * arm — `sysroot/.../arm-linux-androideabi/asm/ptrace.h`:
//!     `struct pt_regs { long uregs[18]; }` plus the textual macros
//!     `ARM_r0 uregs[0]`, `ARM_r7 uregs[7]`, `ARM_sp uregs[13]`,
//!     `ARM_pc uregs[15]`, `ARM_cpsr uregs[16]`, `ARM_ORIG_r0 uregs[17]`
//!     → 18 u32 slots.
//!   * x86_64 — `sysroot/.../sys/user.h` `struct user_regs_struct`
//!     (27 `long`s in declaration order) → r15 = 0 … rdi = 14,
//!     orig_rax = 15, rip = 16, eflags = 18, rsp = 19, rax = 10.

// Until slices S4/S5 wire the writers into the ptrace loop, non-test builds
// only consume the readers, and the pure cross-arch codecs are compiled
// unconditionally for host testing. This is the mirror image of the
// `#![cfg_attr(test, allow(dead_code))]` seccomp.rs uses for its own
// cross-arch tables: under `cfg(test)` every item here is exercised by the
// tests at the bottom of this file, so only non-test builds need the
// allowance.
#![cfg_attr(not(test), allow(dead_code))]

use nix::unistd::Pid;
use std::io;
use std::os::raw::c_void;

/// ELF note type of the general-purpose register regset. Kernel UAPI
/// `include/uapi/linux/elf.h` has `#define NT_PRSTATUS 1` (NDK r27 sysroot
/// `linux/elf.h:301`). libc 0.2.191 does not export it for Android targets,
/// so it is pinned here — byte-for-byte the value the pre-existing readers
/// passed as `1usize`.
const NT_PRSTATUS: usize = 1;

/// aarch64 syscall-number regset note type. Kernel UAPI
/// `include/uapi/linux/elf.h` has `#define NT_ARM_SYSTEM_CALL 0x404`
/// (NDK r27 sysroot `linux/elf.h:351`). Note `0x402` is
/// `NT_ARM_HW_BREAK` — **not** this regset. libc 0.2.191 does not export it.
const NT_ARM_SYSTEM_CALL: usize = 0x404;

/// Arch-neutral syscall register state for one ptrace stop.
///
/// # The `args[0]` / `ret` alias (aarch64 + arm only)
/// At a syscall **exit** stop the return value is delivered in the same
/// physical register as argument 0 (x0 on aarch64, r0 on arm). `decode_*`
/// therefore fills **both** `args[0]` and `ret` from that one slot, and
/// `encode_*` writes the shared slot from `ret` (the S1 spec's settled
/// choice), which makes `encode_*(decode_*(buf)) == buf` an identity for
/// any buffer. Consequences for callers:
///   * to spoof a return value, set `ret`;
///   * to rewrite argument 0 on aarch64/arm, set `args[0]` **and** `ret` to
///     the same value — they are one register, and only `ret` reaches the
///     buffer;
///   * x86_64 has **no** alias: arg0 is rdi (slot 14), the return value is
///     rax (slot 10) — both fields are written independently there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyscallRegs {
    /// Syscall number (x8 / r7 / orig_rax).
    pub nr: u64,
    /// Syscall arguments 0..5 (x0-x5 / r0-r5 / rdi,rsi,rdx,r10,r8,r9).
    pub args: [u64; 6],
    /// Stack pointer at the stop (sp / sp / rsp).
    pub sp: u64,
    /// Return value at an exit stop (x0 / r0 / rax).
    pub ret: u64,
}

// ─────────────────────────── pure per-arch codecs ───────────────────────────

// aarch64 slots — `user_pt_regs` (34 u64), verified with clang static_asserts.
const A64_NR_SLOT: usize = 8; // x8 carries the syscall number
const A64_ARG_SLOTS: [usize; 6] = [0, 1, 2, 3, 4, 5]; // x0..x5
const A64_SP_SLOT: usize = 31; // user_pt_regs.sp
const A64_RET_SLOT: usize = 0; // x0 — the same register as args[0]

pub fn decode_aarch64(regs: &[u64; 34]) -> SyscallRegs {
    SyscallRegs {
        nr: regs[A64_NR_SLOT],
        args: std::array::from_fn(|i| regs[A64_ARG_SLOTS[i]]),
        sp: regs[A64_SP_SLOT],
        ret: regs[A64_RET_SLOT],
    }
}

pub fn encode_aarch64(regs: SyscallRegs, buf: &mut [u64; 34]) {
    buf[A64_NR_SLOT] = regs.nr; // x8
    // x1..x5 — x0 (slot 0) is handled below via `ret`.
    for i in 1..A64_ARG_SLOTS.len() {
        buf[A64_ARG_SLOTS[i]] = regs.args[i];
    }
    buf[A64_SP_SLOT] = regs.sp; // sp
    // x0 is ONE physical register carrying both args[0] and the exit-stop
    // return value; per the S1 spec the write source is `ret`. Callers
    // rewriting argument 0 must set `ret` to the same value (see the
    // `SyscallRegs` doc). pc (slot 32), pstate (slot 33) and x6..x30 pass
    // through byte-identical.
    buf[A64_RET_SLOT] = regs.ret;
}

// arm slots — `pt_regs` (18 u32), verified against asm/ptrace.h macros.
const ARM_NR_SLOT: usize = 7; // r7 carries the syscall number
const ARM_ARG_SLOTS: [usize; 6] = [0, 1, 2, 3, 4, 5]; // r0..r5
const ARM_SP_SLOT: usize = 13; // ARM_sp
const ARM_RET_SLOT: usize = 0; // r0 — the same register as args[0]

pub fn decode_arm(regs: &[u32; 18]) -> SyscallRegs {
    SyscallRegs {
        nr: regs[ARM_NR_SLOT] as u64,
        args: std::array::from_fn(|i| regs[ARM_ARG_SLOTS[i]] as u64),
        sp: regs[ARM_SP_SLOT] as u64,
        ret: regs[ARM_RET_SLOT] as u64,
    }
}

pub fn encode_arm(regs: SyscallRegs, buf: &mut [u32; 18]) {
    // arm32 registers are 32-bit: decode zero-extends, encode truncates to
    // the register width (pointers and nrs are 32-bit on this arch).
    buf[ARM_NR_SLOT] = regs.nr as u32; // r7
    for i in 1..ARM_ARG_SLOTS.len() {
        buf[ARM_ARG_SLOTS[i]] = regs.args[i] as u32; // r1..r5
    }
    buf[ARM_SP_SLOT] = regs.sp as u32; // sp
    // r0 (slot 0) is shared between args[0] and the return value; `ret` is
    // the write source (see `SyscallRegs` doc). pc (15), cpsr (16) and
    // orig_r0 (17) pass through byte-identical.
    buf[ARM_RET_SLOT] = regs.ret as u32;
}

// x86_64 slots — `user_regs_struct` (27 u64), verified with clang
// static_asserts on offsetof.
const X64_NR_SLOT: usize = 15; // orig_rax
const X64_ARG_SLOTS: [usize; 6] = [14, 13, 12, 7, 9, 8]; // rdi, rsi, rdx, r10, r8, r9
const X64_SP_SLOT: usize = 19; // rsp
const X64_RET_SLOT: usize = 10; // rax — a DIFFERENT register from arg0 (rdi)

pub fn decode_x86_64(regs: &[u64; 27]) -> SyscallRegs {
    SyscallRegs {
        nr: regs[X64_NR_SLOT],
        args: std::array::from_fn(|i| regs[X64_ARG_SLOTS[i]]),
        sp: regs[X64_SP_SLOT],
        ret: regs[X64_RET_SLOT],
    }
}

pub fn encode_x86_64(regs: SyscallRegs, buf: &mut [u64; 27]) {
    buf[X64_NR_SLOT] = regs.nr; // orig_rax
    // rdi/rsi/rdx/r10/r8/r9 — no aliasing here: arg0 (rdi, slot 14) and the
    // return value (rax, slot 10) are independent registers, so `args[0]`
    // and `ret` are both written straight through.
    for (i, &slot) in X64_ARG_SLOTS.iter().enumerate() {
        buf[slot] = regs.args[i];
    }
    buf[X64_SP_SLOT] = regs.sp; // rsp
    buf[X64_RET_SLOT] = regs.ret; // rax
                                  // rip (16), cs (17), eflags (18) and everything else pass through.
}

// ────────────────────── ptrace I/O wrappers (gated) ──────────────────────

/// Reads the `NT_PRSTATUS` regset of `pid` into `buf`.
fn get_regset<T>(pid: Pid, note: usize, buf: &mut [T]) -> Result<(), io::Error> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut c_void,
        iov_len: std::mem::size_of_val(buf),
    };
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET,
            pid.as_raw(),
            note as *mut c_void,
            &mut iov as *mut libc::iovec as *mut c_void,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Writes `buf` back as the `note` regset of `pid`.
fn set_regset<T>(pid: Pid, note: usize, buf: &mut [T]) -> Result<(), io::Error> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut c_void,
        iov_len: std::mem::size_of_val(buf),
    };
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_SETREGSET,
            pid.as_raw(),
            note as *mut c_void,
            &mut iov as *mut libc::iovec as *mut c_void,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_arch = "aarch64")]
pub fn read_syscall_regs(pid: Pid) -> Option<SyscallRegs> {
    let mut regs = [0u64; 34]; // user_pt_regs on aarch64: x0..x30, sp, pc, pstate
    get_regset(pid, NT_PRSTATUS, &mut regs)
        .ok()
        .map(|()| decode_aarch64(&regs))
}

/// Writes back the syscall-visible register state of `pid`.
///
/// Read-modify-write: the current regset is fetched first, `encode_aarch64`
/// flips only the nr/args/sp/ret slots, and the whole buffer is written back
/// — pc, pstate and x6..x30 therefore pass through byte-identical.
#[cfg(target_arch = "aarch64")]
pub fn set_syscall_regs(pid: Pid, regs: &SyscallRegs) -> Result<(), io::Error> {
    let mut buf = [0u64; 34];
    get_regset(pid, NT_PRSTATUS, &mut buf)?;
    encode_aarch64(regs.clone(), &mut buf);
    set_regset(pid, NT_PRSTATUS, &mut buf)
}

/// aarch64-only: write the syscall number the kernel will actually execute.
///
/// **When this is required:** on aarch64 the kernel caches the syscall
/// number in `pt_regs.syscallno` when the ptrace/seccomp stop is taken —
/// the x8 copy in `user_pt_regs` is *not* re-read on syscall entry — so
/// altering `nr` through `NT_PRSTATUS` alone has no effect on the syscall
/// that runs, and cancelling one (writing `-1`, which must be visible to
/// `secure_computing()` before `syscall_trace_enter()` returns) is flatly
/// impossible that way. The kernel exposes the cached value through the
/// dedicated `NT_ARM_SYSTEM_CALL` regset (kernel
/// `arch/arm64/kernel/ptrace.c` `REGSET_SYSTEM_CALL`: `.n = 1`,
/// `.size = sizeof(int)`, so the payload is a single 32-bit `int`).
/// S4/S5 wire this in alongside `set_syscall_regs`; the ptrace loop does
/// not call it yet.
#[cfg(target_arch = "aarch64")]
pub fn set_aarch64_syscall_nr(pid: Pid, nr: i32) -> Result<(), io::Error> {
    let mut payload = [nr]; // one `int`, little-endian native
    set_regset(pid, NT_ARM_SYSTEM_CALL, &mut payload)
}

#[cfg(target_arch = "arm")]
pub fn read_syscall_regs(pid: Pid) -> Option<SyscallRegs> {
    let mut regs = [0u32; 18]; // pt_regs on arm
    get_regset(pid, NT_PRSTATUS, &mut regs)
        .ok()
        .map(|()| decode_arm(&regs))
}

/// See the aarch64 variant: read-modify-write keeps pc/cpsr byte-identical.
#[cfg(target_arch = "arm")]
pub fn set_syscall_regs(pid: Pid, regs: &SyscallRegs) -> Result<(), io::Error> {
    let mut buf = [0u32; 18];
    get_regset(pid, NT_PRSTATUS, &mut buf)?;
    encode_arm(regs.clone(), &mut buf);
    set_regset(pid, NT_PRSTATUS, &mut buf)
}

#[cfg(target_arch = "x86_64")]
pub fn read_syscall_regs(pid: Pid) -> Option<SyscallRegs> {
    let mut regs = [0u64; 27]; // user_regs_struct on x86_64
    get_regset(pid, NT_PRSTATUS, &mut regs)
        .ok()
        .map(|()| decode_x86_64(&regs))
}

/// See the aarch64 variant: read-modify-write keeps rip/cs/eflags identical.
#[cfg(target_arch = "x86_64")]
pub fn set_syscall_regs(pid: Pid, regs: &SyscallRegs) -> Result<(), io::Error> {
    let mut buf = [0u64; 27];
    get_regset(pid, NT_PRSTATUS, &mut buf)?;
    encode_x86_64(regs.clone(), &mut buf);
    set_regset(pid, NT_PRSTATUS, &mut buf)
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "x86_64")))]
pub fn read_syscall_regs(_pid: Pid) -> Option<SyscallRegs> {
    None
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "x86_64")))]
pub fn set_syscall_regs(_pid: Pid, _regs: &SyscallRegs) -> Result<(), io::Error> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "set_syscall_regs: unsupported target_arch",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Distinct, non-zero sentinel per slot so any index shift is visible.
    fn sentinel64(slot: usize) -> u64 {
        0x7700_0000_0000_0000 + slot as u64
    }
    fn sentinel32(slot: usize) -> u32 {
        0x7700_0000 + slot as u32
    }

    fn sentinel_buf64(len: usize) -> Vec<u64> {
        (0..len).map(sentinel64).collect()
    }

    /// Which slots are allowed to change for a given arch — the union of the
    /// nr, args and sp slots plus the ret slot (which on aarch64/arm equals
    /// the args[0] slot). Kept as literals on purpose: if a codec's index
    /// drifts, this set no longer matches what the codec actually wrote.
    fn expected_changed(arch: &str) -> Vec<usize> {
        match arch {
            "aarch64" => vec![0, 1, 2, 3, 4, 5, 8, 31],
            "arm" => vec![0, 1, 2, 3, 4, 5, 7, 13],
            "x86_64" => vec![7, 8, 9, 10, 12, 13, 14, 15, 19],
            _ => unreachable!(),
        }
    }

    fn assert_only_expected_changed(before: &[u64], after: &[u64], arch: &str) {
        let expected = expected_changed(arch);
        let changed: Vec<usize> = (0..before.len())
            .filter(|&i| before[i] != after[i])
            .collect();
        assert_eq!(changed, expected, "{arch}: exactly nr/args/sp/ret slots may change");
        // Untouched slots (pc/pstate/cpsr/rip/cs/eflags, x6..x30, orig_r0…)
        // must be byte-identical — implied by `changed`, asserted explicitly
        // for the ones the S1 spec calls out.
        for i in 0..before.len() {
            if !expected.contains(&i) {
                assert_eq!(after[i], before[i], "{arch}: slot {i} must pass through");
            }
        }
    }

    // ── round-trips (S1 gate) ────────────────────────────────────────────────

    #[test]
    fn aarch64_roundtrip_touches_only_nr_args_sp_ret() {
        let original: Vec<u64> = sentinel_buf64(34);
        let decoded = decode_aarch64(original.as_slice().try_into().unwrap());

        // Pinned against user_pt_regs: nr = x8, args = x0..x5, sp, ret = x0.
        assert_eq!(decoded.nr, sentinel64(8));
        assert_eq!(
            decoded.args,
            [
                sentinel64(0),
                sentinel64(1),
                sentinel64(2),
                sentinel64(3),
                sentinel64(4),
                sentinel64(5)
            ]
        );
        assert_eq!(decoded.sp, sentinel64(31));
        assert_eq!(decoded.ret, sentinel64(0)); // x0 aliases args[0]
        assert_eq!(decoded.args[0], decoded.ret);

        let mut mutated = decoded.clone();
        mutated.nr = 0xDEAD_0000_0000_0001;
        mutated.args = [
            0xB0B0_0000_0000_0010,
            0xB0B0_0000_0000_0011,
            0xB0B0_0000_0000_0012,
            0xB0B0_0000_0000_0013,
            0xB0B0_0000_0000_0014,
            0xB0B0_0000_0000_0015,
        ];
        mutated.sp = 0xF00D_0000_0000_0001;
        // aarch64: one physical register (x0) — keep args[0] == ret or the
        // re-decode below cannot match (encode writes the slot from `ret`).
        mutated.ret = mutated.args[0];

        let mut buf: [u64; 34] = original.clone().try_into().unwrap();
        encode_aarch64(mutated.clone(), &mut buf);

        assert_only_expected_changed(&original, &buf, "aarch64");
        assert_eq!(buf[8], mutated.nr); // x8
        assert_eq!(buf[0], mutated.ret); // x0 written from `ret`
        assert_eq!(buf[5], mutated.args[5]); // x5
        assert_eq!(buf[31], mutated.sp); // sp
        assert_eq!(decode_aarch64(&buf), mutated, "re-decode must match");
        // encode(decode(buf)) == buf for an untouched buffer.
        let mut again = buf;
        encode_aarch64(decode_aarch64(&buf), &mut again);
        assert_eq!(again, buf);
    }

    #[test]
    fn arm_roundtrip_touches_only_nr_args_sp_ret() {
        let original: Vec<u32> = (0..18).map(sentinel32).collect();
        let decoded = decode_arm(original.as_slice().try_into().unwrap());

        // Pinned against pt_regs/ARM_* macros: nr = r7, args = r0..r5,
        // sp, ret = r0.
        assert_eq!(decoded.nr, sentinel32(7) as u64);
        assert_eq!(
            decoded.args,
            [
                sentinel32(0) as u64,
                sentinel32(1) as u64,
                sentinel32(2) as u64,
                sentinel32(3) as u64,
                sentinel32(4) as u64,
                sentinel32(5) as u64
            ]
        );
        assert_eq!(decoded.sp, sentinel32(13) as u64);
        assert_eq!(decoded.ret, sentinel32(0) as u64); // r0 aliases args[0]

        let mut mutated = decoded.clone();
        mutated.nr = 0xDEAD_0001;
        mutated.args = [
            0xB0B0_0010,
            0xB0B0_0011,
            0xB0B0_0012,
            0xB0B0_0013,
            0xB0B0_0014,
            0xB0B0_0015,
        ];
        mutated.sp = 0xF00D_0001;
        mutated.ret = mutated.args[0]; // r0 is one register (see aarch64 note)

        let mut buf: [u32; 18] = original.clone().try_into().unwrap();
        encode_arm(mutated.clone(), &mut buf);

        let before64: Vec<u64> = original.iter().map(|&v| v as u64).collect();
        let after64: Vec<u64> = buf.iter().map(|&v| v as u64).collect();
        assert_only_expected_changed(&before64, &after64, "arm");
        assert_eq!(buf[7], mutated.nr as u32); // r7
        assert_eq!(buf[0], mutated.ret as u32); // r0 written from `ret`
        assert_eq!(buf[5], mutated.args[5] as u32); // r5
        assert_eq!(buf[13], mutated.sp as u32); // sp
        assert_eq!(decode_arm(&buf), mutated, "re-decode must match");
        let mut again = buf;
        encode_arm(decode_arm(&buf), &mut again);
        assert_eq!(again, buf);
    }

    #[test]
    fn x86_64_roundtrip_touches_only_nr_args_sp_ret() {
        let original: Vec<u64> = sentinel_buf64(27);
        let decoded = decode_x86_64(original.as_slice().try_into().unwrap());

        // Pinned against user_regs_struct: nr = orig_rax(15),
        // args = rdi(14), rsi(13), rdx(12), r10(7), r8(9), r9(8),
        // sp = rsp(19), ret = rax(10).
        assert_eq!(decoded.nr, sentinel64(15));
        assert_eq!(
            decoded.args,
            [
                sentinel64(14),
                sentinel64(13),
                sentinel64(12),
                sentinel64(7),
                sentinel64(9),
                sentinel64(8)
            ]
        );
        assert_eq!(decoded.sp, sentinel64(19));
        assert_eq!(decoded.ret, sentinel64(10));
        // No alias on x86_64: arg0 (rdi) and ret (rax) are distinct slots.
        assert_ne!(decoded.args[0], decoded.ret);

        let mut mutated = decoded.clone();
        mutated.nr = 0xDEAD_0000_0000_0002;
        mutated.args = [
            0xB0B0_0000_0000_0020,
            0xB0B0_0000_0000_0021,
            0xB0B0_0000_0000_0022,
            0xB0B0_0000_0000_0023,
            0xB0B0_0000_0000_0024,
            0xB0B0_0000_0000_0025,
        ];
        mutated.sp = 0xF00D_0000_0000_0002;
        mutated.ret = 0xC0DE_0000_0000_0002; // deliberately != args[0]

        let mut buf: [u64; 27] = original.clone().try_into().unwrap();
        encode_x86_64(mutated.clone(), &mut buf);

        assert_only_expected_changed(&original, &buf, "x86_64");
        assert_eq!(buf[15], mutated.nr); // orig_rax
        assert_eq!(buf[14], mutated.args[0]); // rdi written straight
        assert_eq!(buf[10], mutated.ret); // rax written straight
        assert_eq!(buf[7], mutated.args[3]); // r10 (syscall arg4)
        assert_eq!(buf[19], mutated.sp); // rsp
        assert_eq!(decode_x86_64(&buf), mutated, "re-decode must match");
        let mut again = buf;
        encode_x86_64(decode_x86_64(&buf), &mut again);
        assert_eq!(again, buf);
    }

    // ── slot pinning (S1 gate) ───────────────────────────────────────────────

    #[test]
    fn aarch64_slots_are_pinned_to_user_pt_regs_layout() {
        // Decode side: every field must come from its literal UAPI slot.
        let mut buf = [0u64; 34];
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = sentinel64(i);
        }
        let d = decode_aarch64(&buf);
        assert_eq!(d.nr, sentinel64(8), "nr must be x8 = regs[8]");
        assert_eq!(d.args[0], sentinel64(0), "arg0 must be x0");
        assert_eq!(d.args[5], sentinel64(5), "arg5 must be x5");
        assert_eq!(d.sp, sentinel64(31), "sp must be user_pt_regs.sp (slot 31)");
        assert_eq!(d.ret, sentinel64(0), "ret must be x0 (slot 0)");

        // Encode side: exactly the nr/args/sp/ret slots may become non-zero.
        let regs = SyscallRegs {
            nr: 1,
            args: [2, 3, 4, 5, 6, 7],
            sp: 8,
            ret: 2, // == args[0]: one physical register
        };
        let mut out = [0u64; 34];
        encode_aarch64(regs, &mut out);
        let nonzero: Vec<usize> = out
            .iter()
            .enumerate()
            .filter(|&(_, &v)| v != 0)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            nonzero,
            vec![0, 1, 2, 3, 4, 5, 8, 31],
            "x0..x5, x8, sp only — pc(32)/pstate(33)/x6..x30 stay zero"
        );
        assert_eq!(out[8], 1, "nr -> x8");
        assert_eq!(out[0], 2, "ret -> x0");
        assert_eq!(out[5], 7, "args[5] -> x5");
        assert_eq!(out[31], 8, "sp -> slot 31");
        assert_eq!(out[32], 0, "pc untouched");
        assert_eq!(out[33], 0, "pstate untouched");
    }

    #[test]
    fn arm_slots_are_pinned_to_pt_regs_layout() {
        let mut buf = [0u32; 18];
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = sentinel32(i);
        }
        let d = decode_arm(&buf);
        assert_eq!(d.nr, sentinel32(7) as u64, "nr must be r7 = uregs[7]");
        assert_eq!(d.args[0], sentinel32(0) as u64, "arg0 must be r0");
        assert_eq!(d.args[5], sentinel32(5) as u64, "arg5 must be r5");
        assert_eq!(d.sp, sentinel32(13) as u64, "sp must be uregs[13]");
        assert_eq!(d.ret, sentinel32(0) as u64, "ret must be r0 (slot 0)");

        let regs = SyscallRegs {
            nr: 1,
            args: [2, 3, 4, 5, 6, 7],
            sp: 8,
            ret: 2, // == args[0]: one physical register
        };
        let mut out = [0u32; 18];
        encode_arm(regs, &mut out);
        let nonzero: Vec<usize> = out
            .iter()
            .enumerate()
            .filter(|&(_, &v)| v != 0)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            nonzero,
            vec![0, 1, 2, 3, 4, 5, 7, 13],
            "r0..r5, r7, sp only — pc(15)/cpsr(16)/orig_r0(17) stay zero"
        );
        assert_eq!(out[7], 1, "nr -> r7");
        assert_eq!(out[0], 2, "ret -> r0");
        assert_eq!(out[13], 8, "sp -> slot 13");
        assert_eq!(out[15], 0, "pc untouched");
        assert_eq!(out[16], 0, "cpsr untouched");
        assert_eq!(out[17], 0, "orig_r0 untouched");
    }

    #[test]
    fn x86_64_slots_are_pinned_to_user_regs_struct_layout() {
        let mut buf = [0u64; 27];
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = sentinel64(i);
        }
        let d = decode_x86_64(&buf);
        assert_eq!(d.nr, sentinel64(15), "nr must be orig_rax");
        assert_eq!(d.args[0], sentinel64(14), "arg0 must be rdi");
        assert_eq!(d.args[1], sentinel64(13), "arg1 must be rsi");
        assert_eq!(d.args[2], sentinel64(12), "arg2 must be rdx");
        assert_eq!(d.args[3], sentinel64(7), "arg3 must be r10");
        assert_eq!(d.args[4], sentinel64(9), "arg4 must be r8");
        assert_eq!(d.args[5], sentinel64(8), "arg5 must be r9");
        assert_eq!(d.sp, sentinel64(19), "sp must be rsp");
        assert_eq!(d.ret, sentinel64(10), "ret must be rax");

        let regs = SyscallRegs {
            nr: 1,
            args: [2, 3, 4, 5, 6, 7],
            sp: 8,
            ret: 9, // deliberately != args[0]: rdi and rax are independent
        };
        let mut out = [0u64; 27];
        encode_x86_64(regs, &mut out);
        let nonzero: Vec<usize> = out
            .iter()
            .enumerate()
            .filter(|&(_, &v)| v != 0)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            nonzero,
            vec![7, 8, 9, 10, 12, 13, 14, 15, 19],
            "rdi/rsi/rdx/r10/r8/r9, orig_rax, rax, rsp only — rip(16)/cs(17)/eflags(18) stay zero"
        );
        assert_eq!(out[15], 1, "nr -> orig_rax");
        assert_eq!(out[14], 2, "args[0] -> rdi");
        assert_eq!(out[10], 9, "ret -> rax");
        assert_eq!(out[19], 8, "sp -> rsp");
        assert_eq!(out[16], 0, "rip untouched");
        assert_eq!(out[18], 0, "eflags untouched");
    }

    // ── alias semantics (documented behaviour, pinned) ──────────────────────

    #[test]
    fn shared_x0_r0_arg0_ret_slot_is_written_from_ret() {
        // aarch64: x0 is one physical register. The S1 spec settles encode
        // as "write the shared slot from `ret`": changing args[0] alone must
        // NOT move the buffer (callers must set `ret` too), changing `ret`
        // must.
        let mut buf = [0u64; 34];
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = sentinel64(i);
        }
        let mut regs = decode_aarch64(&buf);
        regs.args[0] = 0xAAAA_0000_0000_0001;
        encode_aarch64(regs.clone(), &mut buf);
        assert_eq!(buf[0], sentinel64(0), "args[0] alone must not move x0");
        regs.ret = regs.args[0];
        encode_aarch64(regs.clone(), &mut buf);
        assert_eq!(buf[0], 0xAAAA_0000_0000_0001, "ret moves x0");
        assert_eq!(decode_aarch64(&buf).args[0], buf[0], "re-decode agrees");

        // arm: same rule on r0.
        let mut buf = [0u32; 18];
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = sentinel32(i);
        }
        let mut regs = decode_arm(&buf);
        regs.args[0] = 0xAAAA_0001;
        encode_arm(regs.clone(), &mut buf);
        assert_eq!(buf[0], sentinel32(0), "args[0] alone must not move r0");
        regs.ret = regs.args[0];
        encode_arm(regs, &mut buf);
        assert_eq!(buf[0], 0xAAAA_0001, "ret moves r0");
    }

    #[test]
    fn x86_64_rdi_arg0_and_rax_ret_slots_are_independent() {
        // No alias on x86_64: arg0 = rdi (14), ret = rax (10).
        let mut buf = [0u64; 27];
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = sentinel64(i);
        }
        let mut regs = decode_x86_64(&buf);
        regs.args[0] = 0xAAAA_0000_0000_0002;
        encode_x86_64(regs.clone(), &mut buf);
        assert_eq!(buf[14], 0xAAAA_0000_0000_0002, "args[0] -> rdi");
        assert_eq!(buf[10], sentinel64(10), "rax untouched by args[0]");

        let mut regs = decode_x86_64(&buf);
        regs.ret = 0xBBBB_0000_0000_0002;
        encode_x86_64(regs, &mut buf);
        assert_eq!(buf[10], 0xBBBB_0000_0000_0002, "ret -> rax");
        assert_eq!(
            buf[14],
            0xAAAA_0000_0000_0002,
            "rdi untouched by ret (still the earlier arg0 write)"
        );
    }

    #[test]
    fn elf_note_types_match_kernel_uapi() {
        assert_eq!(NT_PRSTATUS, 1, "linux/elf.h: #define NT_PRSTATUS 1");
        assert_eq!(
            NT_ARM_SYSTEM_CALL, 0x404,
            "linux/elf.h: #define NT_ARM_SYSTEM_CALL 0x404 — 0x402 is NT_ARM_HW_BREAK"
        );
    }

    /// Real host ptrace smoke test (S1 stretch): fork a child that
    /// `PTRACE_TRACEME`s and stops, then GETREGSET → modify → SETREGSET →
    /// GETREGSET on the live x86_64 regset, asserting untouched slots stay
    /// byte-identical across the write.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn host_ptrace_get_set_regset_roundtrip() {
        use nix::sys::ptrace;
        use nix::sys::signal::Signal;
        use nix::sys::wait::{waitpid, WaitStatus};

        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            // Child: async-signal-safe calls only.
            unsafe {
                libc::ptrace(
                    libc::PTRACE_TRACEME,
                    0,
                    std::ptr::null_mut::<c_void>(),
                    std::ptr::null_mut::<c_void>(),
                );
                libc::raise(libc::SIGSTOP);
                libc::_exit(0);
            }
        }

        let pid = Pid::from_raw(child);
        let cleanup = |why: &str| {
            unsafe { libc::kill(child, libc::SIGKILL) };
            let _ = waitpid(pid, None);
            panic!("{why}");
        };
        match waitpid(pid, None) {
            Ok(WaitStatus::Stopped(_, Signal::SIGSTOP)) => {}
            other => cleanup(&format!("unexpected initial wait status: {other:?}")),
        }

        let mut before = [0u64; 27];
        get_regset(pid, NT_PRSTATUS, &mut before).expect("GETREGSET must work on host");
        let decoded = decode_x86_64(&before);
        assert_ne!(decoded.sp, 0, "child must have a live stack");

        // Modify nr/args/ret only — never sp (the child still needs its
        // stack to reach _exit). args[0] and ret are independent on x86_64.
        let orig_sp = decoded.sp;
        let mut mutated = decoded;
        mutated.nr = 0x1234;
        mutated.args = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        mutated.ret = 0x77;
        set_syscall_regs(pid, &mutated).expect("SETREGSET must work on host");

        let mut after = [0u64; 27];
        get_regset(pid, NT_PRSTATUS, &mut after).expect("second GETREGSET");
        let redone = decode_x86_64(&after);
        assert_eq!(redone.nr, 0x1234);
        assert_eq!(redone.args, mutated.args);
        assert_eq!(redone.ret, 0x77);
        assert_eq!(redone.sp, orig_sp, "sp must pass through unchanged");

        // Byte-identical pass-through for every slot outside nr/args/sp/ret.
        let touched = expected_changed("x86_64");
        for i in 0..27 {
            if !touched.contains(&i) {
                assert_eq!(after[i], before[i], "live kernel slot {i} must be untouched");
            }
        }

        let _ = ptrace::detach(pid, None);
        match waitpid(pid, None) {
            Ok(WaitStatus::Exited(_, 0)) => {}
            other => cleanup(&format!("unexpected final wait status: {other:?}")),
        }
    }
}
