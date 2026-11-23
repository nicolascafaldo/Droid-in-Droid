//! Phase 2 slice S2 (gameplan §9.7): guest memory read/write helpers.
//!
//! The ptrace loop (S4/S5) must inspect and rewrite guest memory — most
//! importantly NUL-terminated pathnames. This module provides that access:
//!
//!   * **primary** — `process_vm_readv` / `process_vm_writev` (bionic API 23+,
//!     minSdk 24), a single iovec each;
//!   * **fallback** — `PTRACE_PEEKDATA` / `PTRACE_POKEDATA`, used whenever the
//!     primary path errors, short-reads or short-writes. Writes are
//!     idempotent, so redoing the full range is safe.
//!
//! The PEEKDATA fallback is word-sized (`size_of::<libc::c_long>()`), handles
//! unaligned head/tail words with read-modify-write and word-aligns the
//! interior. `PTRACE_PEEKDATA` returns `-1` on *both* success and failure, so
//! errno is cleared before the call and only a `-1` with a non-zero errno is
//! treated as an error.
//!
//! **Contract:** the target must be ptrace-stopped by the caller for every
//! function here. PEEKDATA/POKEDATA (and, in practice, process_vm_* on a
//! running target) are only meaningful at a stop; the helpers do not stop or
//! resume anything themselves.
//!
//! `read_guest_cstring` reads in 256-byte chunks, stops at the first NUL and
//! caps at [`MAX_GUEST_STRING`] (4096 = `PATH_MAX`, including the NUL). The
//! result must be valid UTF-8 — no truncation, no lossy conversion.
//!
//! ## Scratch-page plan (`write_guest_scratch_cstring`)
//!
//! Rewriting a syscall pathname needs a NUL-terminated copy somewhere in guest
//! memory. Until S7's syscall-injection machinery exists, no dedicated scratch
//! page is mapped; instead the copy goes into a slot in the **stopped thread's
//! own stack VMA**, below its current `sp`:
//!
//!   1. try offsets `[4096, 512, 256]` below `sp`, each rounded down to a
//!      16-byte boundary: `(sp - off) & !0xF`;
//!   2. the first slot where `write_guest_memory` succeeds wins; if all fail,
//!      the last error is returned.
//!
//! Rationale: the stack grows down, so `sp - off` is mapped-but-unused stack
//! belonging to that *same* thread — never a blind below-`sp` write into
//! another thread's stack. `256` clears the 128-byte aarch64/arm red zone. The
//! kernel copies the pathname at syscall entry, before any user code resumes,
//! so the slot only has to survive until the syscall reads it. The `4096`
//! attempt also fits a maximum-length path entirely below `sp`. A dedicated
//! mapped scratch page requires S7's syscall-injection machinery and is
//! explicitly deferred.

// Until S4/S5 wire these helpers into the ptrace loop, non-test builds do not
// consume them. Under `cfg(test)` the tests below exercise the module, so only
// non-test builds need the allowance — exactly the `regs.rs`/`seccomp.rs`
// pattern, keeping `cargo build` at 0 warnings.
#![cfg_attr(not(test), allow(dead_code))]

use nix::errno::Errno;
use nix::unistd::Pid;
use std::fmt;
use std::io;
use std::os::raw::c_void;

/// `PATH_MAX`, including the terminating NUL.
pub const MAX_GUEST_STRING: usize = 4096;

/// Guest-memory access failure.
#[derive(Debug)]
pub enum MemError {
    /// A syscall failed; the OS errno is preserved.
    Io(io::Error),
    /// `EFAULT`/`EIO` on the target address range.
    Unmapped,
    /// No NUL within [`MAX_GUEST_STRING`] bytes.
    NotNulTerminated,
    /// The guest pathname is not valid UTF-8.
    InvalidUtf8,
    /// The scratch-string input contains an interior NUL.
    InteriorNul,
}

impl fmt::Display for MemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemError::Io(err) => write!(f, "guest memory I/O error: {err}"),
            MemError::Unmapped => write!(f, "guest address range is not mapped"),
            MemError::NotNulTerminated => {
                write!(f, "guest string has no NUL within {MAX_GUEST_STRING} bytes")
            }
            MemError::InvalidUtf8 => write!(f, "guest string is not valid UTF-8"),
            MemError::InteriorNul => write!(f, "scratch string contains an interior NUL"),
        }
    }
}

impl std::error::Error for MemError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            MemError::Io(err) => Some(err),
            _ => None,
        }
    }
}

/// Maps `EFAULT`/`EIO` to [`MemError::Unmapped`], everything else to
/// [`MemError::Io`] with errno preserved.
fn classify_io(err: io::Error) -> MemError {
    match err.raw_os_error() {
        Some(libc::EFAULT) | Some(libc::EIO) => MemError::Unmapped,
        _ => MemError::Io(err),
    }
}

// ─────────────────────── primary: process_vm_readv/writev ───────────────────────

fn read_guest_memory_vm(pid: Pid, addr: usize, buf: &mut [u8]) -> Result<usize, MemError> {
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut c_void,
        iov_len: buf.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut c_void,
        iov_len: buf.len(),
    };
    let rc = unsafe { libc::process_vm_readv(pid.as_raw(), &local, 1, &remote, 1, 0) };
    if rc < 0 {
        Err(classify_io(io::Error::last_os_error()))
    } else {
        Ok(rc as usize)
    }
}

fn write_guest_memory_vm(pid: Pid, addr: usize, data: &[u8]) -> Result<usize, MemError> {
    let local = libc::iovec {
        iov_base: data.as_ptr() as *mut c_void,
        iov_len: data.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut c_void,
        iov_len: data.len(),
    };
    let rc = unsafe { libc::process_vm_writev(pid.as_raw(), &local, 1, &remote, 1, 0) };
    if rc < 0 {
        Err(classify_io(io::Error::last_os_error()))
    } else {
        Ok(rc as usize)
    }
}

// ────────────────────────── fallback: PEEKDATA/POKEDATA ──────────────────────────

fn peek_word(pid: Pid, addr: usize) -> Result<libc::c_long, MemError> {
    // PEEKDATA returns -1 for a legitimate word value too, so clear errno
    // first and only trust it when the return is -1.
    Errno::clear();
    let word = unsafe {
        libc::ptrace(
            libc::PTRACE_PEEKDATA,
            pid.as_raw(),
            addr as *mut c_void,
            std::ptr::null_mut::<c_void>(),
        )
    };
    let errno = Errno::last();
    if word == -1 && errno != Errno::UnknownErrno {
        Err(classify_io(io::Error::from_raw_os_error(errno as i32)))
    } else {
        Ok(word)
    }
}

fn poke_word(pid: Pid, addr: usize, word: libc::c_long) -> Result<(), MemError> {
    Errno::clear();
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_POKEDATA,
            pid.as_raw(),
            addr as *mut c_void,
            word as *mut c_void,
        )
    };
    if rc == -1 {
        let errno = Errno::last();
        let raw = if errno == Errno::UnknownErrno {
            libc::EIO
        } else {
            errno as i32
        };
        Err(classify_io(io::Error::from_raw_os_error(raw)))
    } else {
        Ok(())
    }
}

/// Word-at-a-time `PTRACE_PEEKDATA` read of the full range. Unaligned head/tail
/// words are split out of the containing word; the interior is word-aligned.
pub(crate) fn read_guest_memory_peekdata(
    pid: Pid,
    addr: usize,
    buf: &mut [u8],
) -> Result<usize, MemError> {
    let word = std::mem::size_of::<libc::c_long>();
    let mut offset = 0;
    while offset < buf.len() {
        let cur = addr.checked_add(offset).ok_or(MemError::Unmapped)?;
        let word_addr = cur & !(word - 1);
        let word_off = cur - word_addr;
        let n = (word - word_off).min(buf.len() - offset);
        let raw = peek_word(pid, word_addr)?.to_ne_bytes();
        buf[offset..offset + n].copy_from_slice(&raw[word_off..word_off + n]);
        offset += n;
    }
    Ok(buf.len())
}

/// Word-at-a-time `PTRACE_POKEDATA` write of the full range. Full interior
/// words are poked directly; unaligned head/tail words are read-modify-written
/// so bytes outside `data` survive.
pub(crate) fn write_guest_memory_pokedata(
    pid: Pid,
    addr: usize,
    data: &[u8],
) -> Result<(), MemError> {
    let word = std::mem::size_of::<libc::c_long>();
    let mut offset = 0;
    while offset < data.len() {
        let cur = addr.checked_add(offset).ok_or(MemError::Unmapped)?;
        let word_addr = cur & !(word - 1);
        let word_off = cur - word_addr;
        let n = (word - word_off).min(data.len() - offset);
        let value = if word_off == 0 && n == word {
            let bytes: [u8; std::mem::size_of::<libc::c_long>()] =
                data[offset..offset + word].try_into().unwrap();
            libc::c_long::from_ne_bytes(bytes)
        } else {
            let mut bytes = peek_word(pid, word_addr)?.to_ne_bytes();
            bytes[word_off..word_off + n].copy_from_slice(&data[offset..offset + n]);
            libc::c_long::from_ne_bytes(bytes)
        };
        poke_word(pid, word_addr, value)?;
        offset += n;
    }
    Ok(())
}

// ─────────────────────────────── public API ───────────────────────────────

/// Reads up to `buf.len()` bytes of `pid`'s memory at `addr`.
///
/// Returns the number of bytes read. On a primary-path error or short read the
/// full range is retried through `PTRACE_PEEKDATA`, so success always reports
/// `buf.len()`.
pub fn read_guest_memory(pid: Pid, addr: usize, buf: &mut [u8]) -> Result<usize, MemError> {
    if buf.is_empty() {
        return Ok(0);
    }
    match read_guest_memory_vm(pid, addr, buf) {
        Ok(n) if n == buf.len() => Ok(n),
        _ => read_guest_memory_peekdata(pid, addr, buf),
    }
}

/// Reads a NUL-terminated UTF-8 string from `pid`'s memory at `addr`.
///
/// Reads 256-byte chunks and stops at the first NUL. Rejects strings with no
/// NUL within [`MAX_GUEST_STRING`] bytes and invalid UTF-8.
pub fn read_guest_cstring(pid: Pid, addr: usize) -> Result<String, MemError> {
    let mut bytes: Vec<u8> = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    loop {
        if bytes.len() >= MAX_GUEST_STRING {
            return Err(MemError::NotNulTerminated);
        }
        let cur = addr.checked_add(bytes.len()).ok_or(MemError::Unmapped)?;
        // Never let one read straddle a page boundary: a string ending near
        // the end of a mapped page would otherwise fail because the chunk
        // extends into the next (possibly unmapped) page. If the NUL is not in
        // this page, the loop advances to the next page and errors there only
        // if the string genuinely continues into unmapped memory.
        let want = page_clamped_len(cur, MAX_GUEST_STRING - bytes.len(), chunk.len());
        read_guest_memory(pid, cur, &mut chunk[..want])?;
        match find_nul(&chunk[..want]) {
            Some(nul) => {
                bytes.extend_from_slice(&chunk[..nul]);
                return String::from_utf8(bytes).map_err(|_| MemError::InvalidUtf8);
            }
            None => bytes.extend_from_slice(&chunk[..want]),
        }
    }
}

/// Writes `data` into `pid`'s memory at `addr`.
///
/// On a primary-path error or short write the full range is retried through
/// `PTRACE_POKEDATA` (idempotent).
pub fn write_guest_memory(pid: Pid, addr: usize, data: &[u8]) -> Result<(), MemError> {
    if data.is_empty() {
        return Ok(());
    }
    match write_guest_memory_vm(pid, addr, data) {
        Ok(n) if n == data.len() => Ok(()),
        _ => write_guest_memory_pokedata(pid, addr, data),
    }
}

/// Writes `path` plus a NUL into a scratch slot on the stopped thread's own
/// stack below `sp`, returning the slot address.
///
/// See the module header for the scratch-page plan and its rationale. Rejects
/// interior NULs with [`MemError::InteriorNul`] and strings that do not fit in
/// [`MAX_GUEST_STRING`] (including the NUL) with
/// `MemError::Io(ErrorKind::InvalidInput)` — the enum has no dedicated
/// too-long variant and a too-long write is an invalid input, not a syscall
/// failure.
pub fn write_guest_scratch_cstring(pid: Pid, sp: usize, path: &str) -> Result<usize, MemError> {
    if path.as_bytes().contains(&0) {
        return Err(MemError::InteriorNul);
    }
    if path.len() >= MAX_GUEST_STRING {
        return Err(MemError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "scratch pathname does not fit in MAX_GUEST_STRING bytes",
        )));
    }

    let mut payload = Vec::with_capacity(path.len() + 1);
    payload.extend_from_slice(path.as_bytes());
    payload.push(0);

    let mut last_err = MemError::Unmapped;
    for off in [4096usize, 512, 256] {
        let Some(base) = sp.checked_sub(off) else {
            continue;
        };
        let slot = base & !0xF;
        match write_guest_memory(pid, slot, &payload) {
            Ok(()) => return Ok(slot),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

/// Index of the first NUL byte, if any.
fn find_nul(buf: &[u8]) -> Option<usize> {
    buf.iter().position(|&b| b == 0)
}

/// Largest read that starts at `addr` without crossing a page boundary,
/// bounded by the remaining string budget and the caller's chunk buffer.
fn page_clamped_len(addr: usize, remaining: usize, cap: usize) -> usize {
    let page_remaining = 0x1000 - (addr & 0xFFF);
    remaining.min(cap).min(page_remaining)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── pure helpers ────────────────────────────────────────────────────────

    #[test]
    fn find_nul_cases() {
        assert_eq!(find_nul(b""), None, "empty input has no NUL");
        assert_eq!(find_nul(b"\0rest"), Some(0), "NUL first");
        assert_eq!(find_nul(b"abc\0def"), Some(3), "NUL later");
        assert_eq!(find_nul(b"abcdef"), None, "no NUL");
    }

    #[test]
    fn page_clamped_len_stops_at_page_end() {
        assert_eq!(page_clamped_len(0x1000, 4096, 256), 256, "page start: full chunk");
        assert_eq!(page_clamped_len(0x1F00, 4096, 256), 256, "room for full chunk");
        assert_eq!(page_clamped_len(0x1FF0, 4096, 256), 16, "16 bytes to page end");
        assert_eq!(page_clamped_len(0x1FFF, 4096, 256), 1, "last byte of page");
        assert_eq!(page_clamped_len(0x1000, 10, 256), 10, "budget wins");
    }

    #[test]
    fn mem_error_display_and_source() {
        for err in [
            MemError::Unmapped,
            MemError::NotNulTerminated,
            MemError::InvalidUtf8,
            MemError::InteriorNul,
        ] {
            assert!(!err.to_string().is_empty(), "Display must be non-empty");
            assert!(
                std::error::Error::source(&err).is_none(),
                "non-Io variants have no source"
            );
        }
        let io_err = MemError::Io(io::Error::from_raw_os_error(libc::EPERM));
        assert!(!io_err.to_string().is_empty());
        assert!(
            std::error::Error::source(&io_err).is_some(),
            "Io variant exposes its source"
        );
    }

    #[test]
    fn scratch_rejects_interior_nul() {
        let err = write_guest_scratch_cstring(Pid::from_raw(1), 0x1000, "/data/\0bad").unwrap_err();
        assert!(matches!(err, MemError::InteriorNul));
    }

    #[test]
    fn scratch_rejects_overlong_path() {
        let path = "a".repeat(MAX_GUEST_STRING);
        let err = write_guest_scratch_cstring(Pid::from_raw(1), 0x1000, &path).unwrap_err();
        assert!(matches!(err, MemError::Io(_)));
    }

    // ── live host ptrace integration (S2 gate) ──────────────────────────────

    /// Fork a child that `PTRACE_TRACEME`s and stops, then prove both memory
    /// paths against a buffer that exists in the child's address space at the
    /// same virtual address as the parent's local `buf`.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn host_ptrace_guest_memory_read_write_and_scratch() {
        use nix::sys::ptrace;
        use nix::sys::signal::Signal;
        use nix::sys::wait::{waitpid, WaitStatus};

        let mut buf = [0u8; 64];
        buf[..11].copy_from_slice(b"kestrel-s2\0");
        let addr = buf.as_ptr() as usize;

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

        // Primary + fallback read of the initial C string.
        assert_eq!(
            read_guest_cstring(pid, addr).expect("read_guest_cstring"),
            "kestrel-s2"
        );

        let mut raw = [0u8; 11];
        assert_eq!(
            read_guest_memory(pid, addr, &mut raw).expect("process_vm_readv read"),
            raw.len()
        );
        assert_eq!(&raw, b"kestrel-s2\0");

        let mut peeked = [0u8; 11];
        assert_eq!(
            read_guest_memory_peekdata(pid, addr, &mut peeked).expect("PEEKDATA read"),
            peeked.len()
        );
        assert_eq!(peeked, raw, "both read paths must return identical bytes");

        // Primary write, observed through the cstring reader.
        write_guest_memory(pid, addr, b"overwrite-1\0").expect("process_vm_writev write");
        assert_eq!(
            read_guest_cstring(pid, addr).expect("read after primary write"),
            "overwrite-1"
        );

        // Fallback write, observed through the cstring reader.
        write_guest_memory_pokedata(pid, addr, b"poked-2\0").expect("POKEDATA write");
        assert_eq!(
            read_guest_cstring(pid, addr).expect("read after fallback write"),
            "poked-2"
        );

        // Unaligned access at addr+1 must work on both paths.
        write_guest_memory(pid, addr + 1, b"unaligned\0").expect("unaligned write");
        assert_eq!(
            read_guest_cstring(pid, addr + 1).expect("unaligned cstring read"),
            "unaligned"
        );
        let mut unaligned = [0u8; 10];
        assert_eq!(
            read_guest_memory(pid, addr + 1, &mut unaligned).expect("unaligned read"),
            unaligned.len()
        );
        assert_eq!(&unaligned, b"unaligned\0");
        let mut unaligned_peeked = [0u8; 10];
        assert_eq!(
            read_guest_memory_peekdata(pid, addr + 1, &mut unaligned_peeked)
                .expect("unaligned PEEKDATA read"),
            unaligned_peeked.len()
        );
        assert_eq!(unaligned_peeked, unaligned);

        // Unmapped address: an error, never a panic or hang.
        let mut nowhere = [0u8; 8];
        let err = read_guest_memory(pid, 0x1, &mut nowhere).expect_err("0x1 is unmapped");
        assert!(
            matches!(err, MemError::Unmapped | MemError::Io(_)),
            "unexpected unmapped error: {err:?}"
        );
        assert!(read_guest_cstring(pid, 0x1).is_err());

        // Scratch slot: below sp, 16-byte aligned, and readable back.
        let regs = crate::regs::read_syscall_regs(pid).expect("read_syscall_regs");
        let sp = regs.sp as usize;
        let path = "/data/vm_sandboxes/vm1/system/build.prop";
        let slot = write_guest_scratch_cstring(pid, sp, path).expect("scratch write");
        assert!(slot < sp, "scratch slot must be below sp");
        assert_eq!(slot & 0xF, 0, "scratch slot must be 16-byte aligned");
        assert_eq!(
            read_guest_cstring(pid, slot).expect("scratch read"),
            path,
            "scratch slot must round-trip"
        );

        let _ = ptrace::detach(pid, None);
        match waitpid(pid, None) {
            Ok(WaitStatus::Exited(_, 0)) => {}
            other => cleanup(&format!("unexpected final wait status: {other:?}")),
        }
    }
}
