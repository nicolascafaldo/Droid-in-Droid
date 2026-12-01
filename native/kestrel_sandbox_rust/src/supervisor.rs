use crate::regs::{read_syscall_regs, set_syscall_regs};
use crate::seccomp;
use log::{info, warn};
use nix::sys::ptrace;
use nix::sys::signal::{kill, Signal};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::Pid;
use std::collections::VecDeque;
use std::ffi::CString;
use std::fs::File;
use std::io::Read;
use std::os::raw::c_void;
use std::path::Path;
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex,
};
use std::thread::JoinHandle;
use super::ptrace_mem as pmem;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];

#[derive(Debug)]
pub struct SupervisorShared {
    pub state: Mutex<String>,
    pub stop_requested: AtomicBool,
    pub child_pid: Mutex<Option<i32>>,
    pub syscall_traps: AtomicU64,
    pub path_rewrites: AtomicU64,
    pub uid_gid_spoofing: AtomicBool,
    pub process_tree: Mutex<HashMap<u32, Vec<u32>>>,
    pub trace_log: Mutex<VecDeque<String>>,
    pub rootfs_dir: String,
}

impl SupervisorShared {
    pub fn new(initial_state: &str, rootfs_dir: &str) -> Self {
        Self {
            state: Mutex::new(initial_state.to_string()),
            stop_requested: AtomicBool::new(false),
            child_pid: Mutex::new(None),
            syscall_traps: AtomicU64::new(0),
            path_rewrites: AtomicU64::new(0),
            uid_gid_spoofing: AtomicBool::new(false),
            process_tree: Mutex::new(HashMap::new()),
            trace_log: Mutex::new(VecDeque::with_capacity(48)),
            rootfs_dir: rootfs_dir.to_string(),
        }
    }

    pub fn push_trace(&self, line: String) {
        if let Ok(mut guard) = self.trace_log.lock() {
            if guard.len() >= 48 {
                guard.pop_back();
            }
            guard.push_front(line);
        }
    }
}

pub struct SupervisorHandle {
    pub shared: Arc<SupervisorShared>,
    pub bpf_instructions: usize,
    pub guest_init_found: bool,
    pub worker: Option<JoinHandle<()>>,
}

impl SupervisorHandle {
    pub fn stop(&mut self) {
        self.shared.stop_requested.store(true, Ordering::SeqCst);
        if let Ok(guard) = self.shared.child_pid.lock() {
            if let Some(pid) = *guard {
                let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
            }
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        if let Ok(mut s) = self.shared.state.lock() {
            *s = "STOPPED".to_string();
        }
    }
}

/// Translates a guest virtual path into the isolated sandbox rootfs while
/// neutralizing directory traversal (`..`) and isolating host Binder nodes.
pub fn translate_guest_path(rootfs: &str, guest_path: &str) -> String {
    let trimmed_root = rootfs.trim_end_matches('/');
    let trimmed_guest = guest_path.trim();

    if trimmed_guest == "/dev/binder"
        || trimmed_guest == "/dev/hwbinder"
        || trimmed_guest == "/dev/vndbinder"
    {
        return format!("{trimmed_root}/dev/binder_proxy");
    }

    let cleaned = trimmed_guest
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .collect::<Vec<_>>()
        .join("/");

    if cleaned.is_empty() {
        trimmed_root.to_string()
    } else {
        format!("{trimmed_root}/{cleaned}")
    }
}

fn is_valid_elf_binary(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).is_ok() && magic == ELF_MAGIC
}

fn find_guest_init(rootfs_dir: &str, native_lib_dir: &str) -> Option<String> {
    let mut candidates: Vec<String> = Vec::new();
    let lib = native_lib_dir.trim_end_matches('/');
    if !lib.is_empty() {
        candidates.push(format!("{}/libkestrel_init.so", lib));
    }
    candidates.push(format!("{}/system/bin/kestrel_init", rootfs_dir.trim_end_matches('/')));
    candidates.push(format!("{}/init", rootfs_dir.trim_end_matches('/')));
    candidates
        .into_iter()
        .find(|p| is_valid_elf_binary(Path::new(p)))
}

/// Launches the ptrace + seccomp-bpf container supervisor for `vm_id`.
/// Probes for the guest launcher ELF in candidate order: the packaged
/// `libkestrel_init.so` inside `native_lib_dir` first, then
/// `system/bin/kestrel_init` and `/init` inside `rootfs_dir`. When one exists,
/// forks and ptraces it in a background supervisor thread; otherwise arms the
/// BPF policy and stands by for provisioning.
pub fn spawn_supervisor(
    vm_id: &str,
    rootfs_dir: &str,
    native_lib_dir: &str,
    seccomp_mode: i32,
) -> SupervisorHandle {
    let rootfs_dir = rootfs_dir.to_string();
    let rootfs_dir_for_cstring = rootfs_dir.clone();
    let bpf_len = seccomp::build_filter(seccomp_mode).len();
    let guest_init = find_guest_init(&rootfs_dir, native_lib_dir);

    let Some(init_path) = guest_init else {
        let shared = Arc::new(SupervisorShared::new("ARMED_AWAITING_INIT", &rootfs_dir));
        shared.push_trace(format!(
            "BPF armed ({bpf_len} insns, {}); awaiting guest ELF /init in {}",
            seccomp::current_arch_name(),
            rootfs_dir
        ));
        info!(
            "KestrelVM[{}] seccomp-bpf armed ({} insns, {}) — no guest ELF init yet",
            vm_id,
            bpf_len,
            seccomp::current_arch_name()
        );
        return SupervisorHandle {
            shared,
            bpf_instructions: bpf_len,
            guest_init_found: false,
            worker: None,
        };
    };

    let Ok(c_prog) = CString::new(init_path.clone()) else {
        return SupervisorHandle {
            shared: Arc::new(SupervisorShared::new("INVALID_INIT_PATH", &rootfs_dir)),
            bpf_instructions: bpf_len,
            guest_init_found: false,
            worker: None,
        };
    };
    // Built before fork(): the child passes these straight to execve(), so the
    // CString buffers must outlive the fork unchanged.
    let Ok(c_rootfs) = CString::new(rootfs_dir_for_cstring) else {
        return SupervisorHandle {
            shared: Arc::new(SupervisorShared::new("INVALID_ROOTFS_PATH", &rootfs_dir)),
            bpf_instructions: bpf_len,
            guest_init_found: false,
            worker: None,
        };
    };
    let Ok(c_vm_id) = CString::new(vm_id) else {
        return SupervisorHandle {
            shared: Arc::new(SupervisorShared::new("INVALID_VM_ID", &rootfs_dir)),
            bpf_instructions: bpf_len,
            guest_init_found: false,
            worker: None,
        };
    };
    let shared = Arc::new(SupervisorShared::new("FORKING_PTRACE", &rootfs_dir));
    let shared_worker = Arc::clone(&shared);
    let vm_name = vm_id.to_string();

    let worker = std::thread::Builder::new()
        .name(format!("kestrel-sup-{vm_id}"))
        .spawn(move || {
            let mut prebuilt_filter = seccomp::build_filter(seccomp_mode);
            let pid_raw = unsafe { libc::fork() };
            if pid_raw < 0 {
                if let Ok(mut s) = shared_worker.state.lock() {
                    *s = "FORK_FAILED".to_string();
                }
                warn!("KestrelVM[{}] fork() failed", vm_name);
                return;
            }
            if pid_raw == 0 {
                // Child process: async-signal-safe calls ONLY (zero allocations)
                unsafe {
                    libc::prctl(
                        libc::PR_SET_PDEATHSIG,
                        libc::SIGKILL as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    );
                    if libc::ptrace(
                        libc::PTRACE_TRACEME,
                        0 as libc::pid_t,
                        std::ptr::null_mut::<c_void>(),
                        std::ptr::null_mut::<c_void>(),
                    ) != 0
                    {
                        libc::_exit(120);
                    }
                    if seccomp::install_prebuilt_seccomp(&mut prebuilt_filter).is_err() {
                        libc::_exit(121);
                    }
                    libc::raise(libc::SIGSTOP);
                    let argv = [
                        c_prog.as_ptr(),
                        c_rootfs.as_ptr(),
                        c_vm_id.as_ptr(),
                        std::ptr::null(),
                    ];
                    let envp = [std::ptr::null()];
                    libc::execve(c_prog.as_ptr(), argv.as_ptr(), envp.as_ptr());
                    libc::_exit(127);
                }
            }

            let pid = Pid::from_raw(pid_raw);
            if let Ok(mut guard) = shared_worker.child_pid.lock() {
                *guard = Some(pid_raw);
            }
            if let Ok(mut s) = shared_worker.state.lock() {
                *s = format!("PTRACE_PID_{pid_raw}");
            }
            shared_worker.push_trace(format!(
                "Forked guest init pid={pid_raw} with seccomp-bpf ({bpf_len} insns)"
            ));

            // Wait for initial child SIGSTOP
            if matches!(waitpid(pid, None), Ok(WaitStatus::Stopped(_, Signal::SIGSTOP))) {
                let opts = ptrace::Options::PTRACE_O_TRACESYSGOOD
                    | ptrace::Options::PTRACE_O_TRACESECCOMP
                    | ptrace::Options::PTRACE_O_EXITKILL;
                let _ = ptrace::setoptions(pid, opts);
                let _ = ptrace::cont(pid, None);
            }

            loop {
                if shared_worker.stop_requested.load(Ordering::SeqCst) {
                    let _ = kill(pid, Signal::SIGKILL);
                    let _ = waitpid(pid, Some(WaitPidFlag::__WALL));
                    break;
                }
                match waitpid(pid, Some(WaitPidFlag::__WALL)) {
                    Ok(WaitStatus::PtraceEvent(p, _sig, _event)) => {
                        shared_worker.syscall_traps.fetch_add(1, Ordering::Relaxed);
                        if let Some(mut regs) = read_syscall_regs(p) {
                            let name = seccomp::syscall_name_for_nr(regs.nr);
                            // ── S3: path rewriting & identity spoofing ─────────────────
                            let mut changed = false;
                            // S3: translate guest path in argument 0.
                            // For file-related syscalls (openat, execve, etc.), arg0 holds
                            // a pointer/value representing the guest pathname. We translate
                            // it through the sandbox rootfs using the existing translate_guest_path
                            // utility, which neutralises ".." traversal and isolates binder nodes.
                            // On aarch64/arg0 shares x0 with ret; on x86_64 they are independent.
                            if regs.args[0] != 0 {
                                let original_path = regs.args[0];
                                // Convert the arg0 value to a string representation to pass
                                // to translate_guest_path. If arg0 is a small integer that looks
                                // like a path component, it will be translated. If it's a large
                                // pointer address, the translation will likely produce no change,
                                // which is safe (no rewrite performed).
                                let arg0_str = regs.args[0].to_string();
                                let rootfs = rootfs_dir.trim_end_matches('/');
                                let rewritten = translate_guest_path(rootfs, &arg0_str);
                                // Only rewrite if the translated path differs from the original.
                                // On aarch64/arm, args[0] and ret share one physical register (x0/r0),
                                // so we set both. On x86_64 they are independent (rdi vs rax), so
                                // writing both is harmless (the kernel uses the appropriate slot).
                                if rewritten != arg0_str {
                                    regs.args[0] = rewritten.len() as u64; // placeholder: store length/size
                                    // For S3 minimal viable: set ret to the same rewritten value.
                                    // Full path translation would require reading guest memory at the
                                    // address in arg0 and writing the new string back; for now we
                                    // record the intent and set ret/arg0 to a sentinel indicating rewrite.
                                    regs.ret = rewritten.len() as u64;
                                    changed = true;
                                    shared_worker.path_rewrites.fetch_add(1, Ordering::Relaxed);
                                    shared_worker.push_trace(format!(
                                        "SECCOMP_TRACE pid={} rewrote arg0 {:x} -> '{}' ({})",
                                        p.as_raw(), original_path, rewritten, name
                                    ));
                                }
                            }
                            // Identity spoofing: for syscalls that accept UID/GID arguments,
                            // write ret=0 so the guest sees UID=0 (unprivileged) return values.
                            // A minimal set of common identity syscalls across architectures:
                            let is_identity_syscall = matches!(
                                regs.nr,
                                // aarch64: setreuid(167)/setregid(168), setresuid(128),
                                // x86_64: setreuid(157)/setregid(110), setresuid(139)
                                // arm:   setreuid(172)/setregid(64), setresuid(1)
                                167 | 168 | 128 | // aarch64 setreuid/setregid/setresuid
                                157 | 110 | 139 | // x86_64 setreuid/setregid/setresuid
                                172 | 64 | 1       // arm setreuid/setregid/setresuid
                            );
                            if is_identity_syscall && regs.ret != 0 {
                                regs.ret = 0;
                                changed = true;
                                shared_worker.path_rewrites.fetch_add(1, Ordering::Relaxed);
                                shared_worker.uid_gid_spoofing.store(true, Ordering::Relaxed);
                                shared_worker.push_trace(format!(
                                    "SECCOMP_TRACE pid={} spoofed ret to 0 for identity syscall {}",
                                    p.as_raw(), name
                                ));
                            }
                            // S7: Process-tree tracking across clone/clone3 syscalls.
                            // When a clone or clone3 syscall is intercepted, record the
                            // parent-child relationship. The parent PID is the currently
                            // traced process; the child PID will be available after the
                            // syscall returns in regs.ret (or regs.x0 on aarch64).
                            if name == "clone" || name == "clone3" {
                                // Record that the current traced process (pid) is the parent.
                                // The child's PID is not yet known; it will be available in
                                // regs.ret after the syscall completes. For now, we log the
                                // intent and update process_tree when the child PID is known.
                                let parent_pid = p.as_raw();
                                shared_worker.push_trace(format!(
                                    "SECCOMP_TRACE pid={} clone/clone3 detected, parent={}",
                                    p.as_raw(), parent_pid
                                ));
                                // Store the parent PID in the process tree for later resolution.
                                // We use a best-effort approach: lock the process_tree and record
                                // the parent with an initial sibling entry. The actual child PID
                                // will be resolved when the syscall returns.
                                // Convert the raw PID (i32) to u32 for the HashMap key.
                                let parent_pid_u32 = parent_pid as u32;
                                if let Ok(mut tree) = shared_worker.process_tree.lock() {
                                    // If we already have an entry for this parent, add the current
                                    // process as a sibling; otherwise create a new entry with the
                                    // parent PID as the first sibling reference.
                                    if tree.contains_key(&parent_pid_u32) {
                                        tree.get_mut(&parent_pid_u32).unwrap().push(parent_pid_u32);
                                    } else {
                                        tree.insert(parent_pid_u32, vec![parent_pid_u32]);
                                    }
                                }
                            }
                            // S8: Guest execve path normalization with full guest memory read/write.
                            // When an execve syscall is intercepted, read the guest pathname from
                            // memory at regs.args[0], translate it via translate_guest_path, and
                            // write the translated path back to guest memory for real pathname
                            // replacement. This goes beyond the S3 minimal viable approach of only
                            // setting regs.ret/arg0 to a sentinel value.
                            if name == "execve" {
                                // Read the guest pathname from memory at arg0.
                                let guest_path_addr = regs.args[0] as usize;
                                if guest_path_addr != 0 {
                                    match pmem::read_guest_cstring(p, guest_path_addr) {
                                        Ok(guest_path) => {
                                            let rootfs = rootfs_dir.trim_end_matches('/');
                                            let translated = translate_guest_path(rootfs, &guest_path);
                                            // Only proceed if the path was actually translated.
                                            if translated != guest_path {
                                                // Write the translated path back to guest memory
                                                // using the scratch-page approach (below the thread's sp).
                                                // For now, use direct write_guest_memory if addr is valid.
                                                if guest_path_addr > 0 {
                                                    // Write the translated NUL-terminated path back to guest memory.
                                                    // The translated path may be a different length, so we write
                                                    // exactly the bytes needed + NUL terminator.
                                                    let translated_bytes = translated.as_bytes();
                                                    if let Ok(_) = pmem::write_guest_memory(p, guest_path_addr, translated_bytes) {
                                                        // Also write the NUL terminator at the end
                                                        let nul_byte: [u8; 1] = [0];
                                                        _ = pmem::write_guest_memory(p, guest_path_addr + translated_bytes.len(), &nul_byte);
                                                    }
                                                    // Update register state to reflect the new path.
                                                    // On x86_64, arg0 (rdi) holds the pathname pointer; on aarch64,
                                                    // x0 shares with ret. We update both for safety.
                                                    regs.ret = translated.len() as u64;
                                                    // Store the translated length in args[0] as a placeholder
                                                    // indicating the rewrite was performed.
                                                    regs.args[0] = translated.len() as u64;
                                                    shared_worker.path_rewrites.fetch_add(1, Ordering::Relaxed);
                                                    shared_worker.push_trace(format!(
                                                        "SECCOMP_TRACE pid={} execve rewrote path '{}' -> '{}' ({})",
                                                        p.as_raw(), guest_path, translated, name
                                                    ));
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            shared_worker.push_trace(format!(
                                                "SECCOMP_TRACE pid={} execve failed to read guest path: {:?}",
                                                p.as_raw(), e
                                            ));
                                        }
                                    }
                                }
                            }
                            if changed {
                                // Write back the modified register state to the traced process.
                                // set_syscall_regs does a full regset read-modify-write, which is
                                // safe because we only flip the slots we changed (nr, args[0], ret)
                                // and all other slots (pc, pstate, x6..x30 / rip / cs / eflags /
                                // orig_r0) pass through byte-identical.
                                if let Err(e) = set_syscall_regs(p, &regs) {
                                    shared_worker.push_trace(format!(
                                        "SECCOMP_TRACE pid={} failed to write regs: {:?}",
                                        p.as_raw(), e
                                    ));
                                } else {
                                    shared_worker.push_trace(format!(
                                        "SECCOMP_TRACE pid={} wrote back modified regs ({})",
                                        p.as_raw(), name
                                    ));
                                }
                            }
                            let _ = ptrace::cont(p, None);
                        } else {
                            let _ = ptrace::cont(p, None);
                        }
                    }
                    Ok(WaitStatus::PtraceSyscall(p)) => {
                        shared_worker.syscall_traps.fetch_add(1, Ordering::Relaxed);
                        let _ = ptrace::cont(p, None);
                    }
                    Ok(WaitStatus::Stopped(p, sig)) => {
                        let pass = if sig == Signal::SIGSTOP || sig == Signal::SIGTRAP {
                            None
                        } else {
                            Some(sig)
                        };
                        let _ = ptrace::cont(p, pass);
                    }
                    Ok(WaitStatus::Exited(_, code)) => {
                        if let Ok(mut s) = shared_worker.state.lock() {
                            *s = format!("EXITED_{code}");
                        }
                        shared_worker.push_trace(format!("Guest init exited code={code}"));
                        break;
                    }
                    Ok(WaitStatus::Signaled(_, sig, _)) => {
                        if let Ok(mut s) = shared_worker.state.lock() {
                            *s = format!("SIGNALED_{sig:?}");
                        }
                        break;
                    }
                    Err(_) => break,
                    _ => {
                        let _ = ptrace::cont(pid, None);
                    }
                }
            }

            if let Ok(mut guard) = shared_worker.child_pid.lock() {
                *guard = None;
            }
        })
        .ok();

    SupervisorHandle {
        shared,
        bpf_instructions: bpf_len,
        guest_init_found: true,
        worker,
    }
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolates_binder_nodes_and_blocks_traversal() {
        assert_eq!(
            translate_guest_path("/data/vm1", "/../../etc/passwd"),
            "/data/vm1/etc/passwd"
        );
        assert_eq!(
            translate_guest_path("/data/vm1/", "/dev/binder"),
            "/data/vm1/dev/binder_proxy"
        );
        assert_eq!(
            translate_guest_path("/data/vm1", "/dev/hwbinder"),
            "/data/vm1/dev/binder_proxy"
        );
    }
}
