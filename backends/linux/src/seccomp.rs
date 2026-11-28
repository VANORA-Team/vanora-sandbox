//! A seccomp filter for the sandboxed command.
//!
//! Offline and proxy-only workloads require a private network namespace.
//! Offline also denies network syscalls. Proxy-only needs TCP to its private
//! loopback listener, but must not open other socket families or reach host
//! services via pathname Unix sockets. All modes close alternate interfaces
//! that bypass ordinary syscall checks.
//!
//! The filter is installed in the forked child after `PR_SET_NO_NEW_PRIVS`
//! and before `exec`, so it only ever governs the command.

// The seccomp constants come from the kernel ABI (`linux/seccomp.h`,
// `linux/filter.h`). The `libc` crate exposes neither the instruction
// encoding nor `sock_filter`, and the encoding is stable, so they are spelled
// out here rather than pulling in a filter-building crate.

const BPF_LD: u16 = 0x00;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JEQ: u16 = 0x10;
#[cfg(target_arch = "x86_64")]
const BPF_JSET: u16 = 0x40;
const BPF_AND: u16 = 0x50;
const BPF_K: u16 = 0x00;

// x32 shares the x86-64 audit arch but is tagged in seccomp_data.nr.
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

const PR_SET_SECCOMP: libc::c_int = 22;
const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

/// The `sock_filter` layout from `linux/filter.h`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: libc::c_ushort,
    filter: *const SockFilter,
}

/// Which network a command may reach, as the syscall filter enforces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FilterMode {
    /// No network at all: internet sockets cannot even be created.
    Offline,
    /// Internet sockets confined to the private network namespace.
    ProxyRouted,
    /// The host network belongs to the command.
    Unrestricted,
}

const fn ret(k: u32) -> SockFilter {
    SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn load(field: u32) -> SockFilter {
    SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: field,
    }
}

const fn accept() -> SockFilter {
    ret(SECCOMP_RET_ALLOW)
}

const fn refuse() -> SockFilter {
    ret(SECCOMP_RET_ERRNO | libc::EPERM as u32)
}

fn arch_offset() -> u32 {
    std::mem::offset_of!(libc::seccomp_data, arch) as u32
}

fn syscall_offset() -> u32 {
    std::mem::offset_of!(libc::seccomp_data, nr) as u32
}

fn arg_offset(index: usize) -> u32 {
    let low_word = if cfg!(target_endian = "big") { 4 } else { 0 };
    (std::mem::offset_of!(libc::seccomp_data, args) + index * 8 + low_word) as u32
}

/// Syscalls every command is denied, whatever its network mode.
///
/// `io_uring` can open a socket from a ring without ever calling `socket`, and
/// `request_key` asks a host helper to act on the command's behalf, outside
/// both the namespace and this filter. The ptrace and pidfd accessors could
/// expose another process's state, including the runner's descriptors. Mount,
/// chroot, and namespace syscalls are blocked as defense in depth so a command
/// (including one mapped as container uid 0) cannot unmount, remount, or
/// rearrange read-only binds or create new namespaces.
const UNCONDITIONAL_DENIALS: &[libc::c_long] = &[
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_request_key,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_pidfd_getfd,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_mount_setattr,
];

/// Syscalls denied when the sandbox runs offline.
///
/// `recvfrom` and `recvmsg` are left out on purpose: reading cannot leave the
/// sandbox, and some tools (`cargo clippy` among them) manage children over a
/// socketpair.
const OFFLINE_DENIALS: &[libc::c_long] = &[
    libc::SYS_connect,
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_getpeername,
    libc::SYS_getsockname,
    libc::SYS_shutdown,
    libc::SYS_sendto,
    libc::SYS_sendmsg,
    libc::SYS_sendmmsg,
    libc::SYS_recvmmsg,
    libc::SYS_getsockopt,
    libc::SYS_setsockopt,
];

/// The architecture this filter understands, from `linux/audit.h`.
///
/// Check this first so syscall numbers are interpreted using the native ABI.
/// The x32 selector also needs its own check after loading the syscall number.
const fn audit_arch() -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        0xc000_003e
    }
    #[cfg(target_arch = "aarch64")]
    {
        0xc000_00b7
    }
    #[cfg(all(
        target_arch = "loongarch64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    {
        0xc000_0102 // AUDIT_ARCH_LOONGARCH64: EM_LOONGARCH (258) | 64BIT | LE
    }
    #[cfg(all(
        target_arch = "riscv64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    {
        0xc000_00f3 // AUDIT_ARCH_RISCV64: EM_RISCV (243) | 64BIT | LE
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        all(
            target_arch = "loongarch64",
            target_endian = "little",
            target_pointer_width = "64"
        ),
        all(
            target_arch = "riscv64",
            target_endian = "little",
            target_pointer_width = "64"
        ),
    )))]
    {
        compile_error!("the seccomp filter supports x86-64, aarch64, loongarch64 and riscv64 only")
    }
}

/// Emits `if (A == k) fall through to the refusal; else skip it`.
///
/// A match executes the next instruction; a miss skips the next instruction.
const fn skip_next_if_not_equal(k: u32) -> SockFilter {
    SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 0,
        jf: 1,
        k,
    }
}

/// Emits `if (A == k) skip the next instruction`, for allowing a match.
const fn skip_next_if_equal(k: u32) -> SockFilter {
    SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k,
    }
}

/// Builds the program. Separate from [`install`] so the encoding can be tested
/// where seccomp itself is unavailable.
///
/// The architecture check leaves `arch` in the accumulator; the syscall
/// chain reloads `nr`. Matching socket blocks then load their arguments.
fn program(mode: FilterMode) -> Vec<SockFilter> {
    // 1. Refuse every ABI but the one this program was built for.
    //
    //    `ld arch` leaves `arch` in A, so the comparison reads that. A match
    //    steps over the refusal and continues with the syscall load; a
    //    mismatch falls into the refusal.
    let mut program = vec![
        load(arch_offset()),
        skip_next_if_equal(audit_arch()),
        refuse(),
    ];

    // 2. Load the syscall number, which every comparison below reads. A fresh
    //    load is required: A still holds `arch` from step 1.
    program.push(load(syscall_offset()));
    #[cfg(target_arch = "x86_64")]
    {
        program.push(SockFilter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        });
        program.push(refuse());
    }

    // 3. Refuse the escape hatches every mode closes, and the network calls an
    //    offline command may not make.
    //
    //    Each entry is a single `if (A == syscall) refuse`: a match falls into
    //    the refusal, a miss skips it and reads the next comparison. `A` still
    //    holds the syscall number throughout, because nothing below reloads
    //    it until the socket blocks.
    let mut denied = UNCONDITIONAL_DENIALS.to_vec();
    if mode == FilterMode::Offline {
        denied.extend_from_slice(OFFLINE_DENIALS);
    }
    for syscall in &denied {
        program.push(skip_next_if_not_equal(*syscall as u32));
        program.push(refuse());
    }

    // 4. Both socket syscalls take the address family in argument zero.
    if mode != FilterMode::Unrestricted {
        let families: &[libc::c_int] = match mode {
            FilterMode::Offline => &[libc::AF_UNIX],
            FilterMode::ProxyRouted => &[libc::AF_INET, libc::AF_INET6],
            FilterMode::Unrestricted => unreachable!(),
        };
        socket_block(&mut program, libc::SYS_socket, |body| {
            body.push(load(arg_offset(0)));
            for &family in families {
                body.push(skip_next_if_not_equal(family as u32));
                body.push(accept());
            }
        });
        socket_block(&mut program, libc::SYS_socketpair, |body| {
            body.push(load(arg_offset(0)));
            if mode == FilterMode::Offline {
                body.push(skip_next_if_not_equal(libc::AF_UNIX as u32));
                body.push(accept());
            } else {
                body.push(skip_next_if_equal(libc::AF_UNIX as u32));
                body.push(refuse());
                // Keep connected stream IPC. Datagram Unix sockets can
                // address pathname endpoints even if created in a socketpair.
                body.push(load(arg_offset(1)));
                body.push(SockFilter {
                    code: BPF_ALU | BPF_AND | BPF_K,
                    jt: 0,
                    jf: 0,
                    k: !(libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u32,
                });
                for kind in [libc::SOCK_STREAM, libc::SOCK_SEQPACKET] {
                    body.push(skip_next_if_not_equal(kind as u32));
                    body.push(accept());
                }
            }
        });
    }
    program.push(accept());
    program
}

fn socket_block(
    program: &mut Vec<SockFilter>,
    syscall: libc::c_long,
    emit: impl FnOnce(&mut Vec<SockFilter>),
) {
    // Every preceding block either returned or skipped its loads entirely;
    // A still contains the syscall number when this comparison is reached.
    let index = program.len();
    program.push(skip_next_if_not_equal(syscall as u32));
    emit(program);
    program.push(refuse());
    program[index].jf = (program.len() - index - 1)
        .try_into()
        .expect("a socket block fits in a jump offset");
}

/// Installs the program on the calling thread, returning the kernel errno on failure.
pub(super) fn install(mode: FilterMode) -> Result<(), libc::c_int> {
    install_program(&program(mode))
}

fn install_program(instructions: &[SockFilter]) -> Result<(), libc::c_int> {
    let table = SockFprog {
        len: instructions.len() as libc::c_ushort,
        filter: instructions.as_ptr(),
    };
    let installed = unsafe {
        libc::prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &table as *const SockFprog as libc::c_ulong,
            0,
            0,
        )
    };
    if installed != 0 {
        return Err(unsafe { *libc::__errno_location() });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal interpreter: enough of the BPF machine to execute what
    /// [`program`] emits, so a test states the verdict a real syscall gets
    /// instead of restating the encoding.
    #[derive(Debug, PartialEq, Eq)]
    enum Verdict {
        Allow,
        Refuse,
    }

    struct Machine {
        accumulator: u32,
        syscall: u32,
        args: [u64; 6],
        arch: u32,
        arch_override: Option<u32>,
    }

    impl Machine {
        fn new(syscall: libc::c_long, arg0: u64, arg1: u64) -> Self {
            Self {
                accumulator: 0,
                syscall: syscall as u32,
                args: [arg0, arg1, 0, 0, 0, 0],
                arch: audit_arch(),
                arch_override: None,
            }
        }

        fn with_arch(mut self, arch: u32) -> Self {
            self.arch_override = Some(arch);
            self
        }

        /// Runs the program and reports the verdict, plus the index of the
        /// instruction that produced it, so a test can tell "allowed by the
        /// final return" from "allowed by a socket block".
        fn run(&mut self, program: &[SockFilter]) -> (Verdict, usize) {
            let mut pc = 0usize;
            while pc < program.len() {
                let instruction = program[pc];
                match instruction.code {
                    code if code == BPF_LD | BPF_W | BPF_ABS => {
                        self.accumulator = self.read(instruction.k);
                        pc += 1;
                    }
                    code if code == BPF_ALU | BPF_AND | BPF_K => {
                        self.accumulator &= instruction.k;
                        pc += 1;
                    }
                    #[cfg(target_arch = "x86_64")]
                    code if code == BPF_JMP | BPF_JSET | BPF_K => {
                        let taken = self.accumulator & instruction.k != 0;
                        pc += 1 + usize::from(if taken {
                            instruction.jt
                        } else {
                            instruction.jf
                        });
                    }
                    code if code == BPF_JMP | BPF_JEQ | BPF_K => {
                        let taken = self.accumulator == instruction.k;
                        pc += 1 + usize::from(if taken {
                            instruction.jt
                        } else {
                            instruction.jf
                        });
                    }
                    code if code == BPF_RET | BPF_K => {
                        let verdict = if instruction.k == SECCOMP_RET_ALLOW {
                            Verdict::Allow
                        } else {
                            Verdict::Refuse
                        };
                        return (verdict, pc);
                    }
                    other => panic!("unknown instruction code {other:#x} at {pc}"),
                }
            }
            panic!("the program ran off its end without a return");
        }

        fn read(&self, field: u32) -> u32 {
            let nr = syscall_offset();
            let arch = arch_offset();
            let args = arg_offset(0);
            let arch_value = self.arch_override.unwrap_or(self.arch);
            if field == arch {
                arch_value
            } else if field == nr {
                self.syscall
            } else if field >= args {
                let index = ((field - args) / 8) as usize;
                // The kernel compares the low half of a 64-bit argument, which
                // is where an `int` address family lives.
                self.args[index] as u32
            } else {
                panic!("unexpected field offset {field}");
            }
        }
    }

    fn verdict(mode: FilterMode, syscall: libc::c_long, arg0: u64, arg1: u64) -> Verdict {
        let program = program(mode);
        Machine::new(syscall, arg0, arg1).run(&program).0
    }

    const MODES: [FilterMode; 3] = [
        FilterMode::Offline,
        FilterMode::ProxyRouted,
        FilterMode::Unrestricted,
    ];

    /// The failure this whole module was rewritten for: a chain that never
    /// reloads the syscall number compares `arch` against a syscall and never
    /// matches, so every denial silently does nothing.
    #[test]
    fn every_denial_actually_matches_its_syscall() {
        for syscall in UNCONDITIONAL_DENIALS {
            for mode in MODES {
                assert_eq!(
                    verdict(mode, *syscall, 0, 0),
                    Verdict::Refuse,
                    "syscall {syscall} must be refused in {mode:?}"
                );
            }
        }
        for syscall in OFFLINE_DENIALS {
            assert_eq!(
                verdict(FilterMode::Offline, *syscall, 0, 0),
                Verdict::Refuse,
                "syscall {syscall} must be refused offline"
            );
        }
    }

    /// `SYS_read` is 0 on x86-64, so any comparison whose constant is 0 would
    /// match it by accident. It stands in for "an ordinary call".
    #[test]
    fn an_ordinary_syscall_reaches_the_allow() {
        assert_eq!(
            verdict(FilterMode::Offline, libc::SYS_read, 0, 0),
            Verdict::Allow
        );
        assert_eq!(
            verdict(FilterMode::Unrestricted, libc::SYS_read, 0, 0),
            Verdict::Allow
        );
    }

    #[test]
    fn an_unrestricted_command_keeps_its_sockets() {
        assert_eq!(
            verdict(FilterMode::Unrestricted, libc::SYS_connect, 0, 0),
            Verdict::Allow
        );
        assert_eq!(
            verdict(
                FilterMode::Unrestricted,
                libc::SYS_socket,
                libc::AF_INET as u64,
                0
            ),
            Verdict::Allow
        );
    }

    #[test]
    fn an_offline_command_keeps_only_unix_sockets() {
        assert_eq!(
            verdict(
                FilterMode::Offline,
                libc::SYS_socket,
                libc::AF_UNIX as u64,
                0
            ),
            Verdict::Allow
        );
        assert_eq!(
            verdict(
                FilterMode::Offline,
                libc::SYS_socket,
                libc::AF_INET as u64,
                0
            ),
            Verdict::Refuse
        );
        assert_eq!(
            verdict(
                FilterMode::Offline,
                libc::SYS_socket,
                libc::AF_INET6 as u64,
                0
            ),
            Verdict::Refuse
        );
        assert_eq!(
            verdict(
                FilterMode::Offline,
                libc::SYS_socketpair,
                libc::AF_UNIX as u64,
                libc::SOCK_DGRAM as u64,
            ),
            Verdict::Allow
        );
        assert_eq!(
            verdict(
                FilterMode::Offline,
                libc::SYS_socketpair,
                libc::AF_INET as u64,
                libc::SOCK_STREAM as u64
            ),
            Verdict::Refuse
        );
    }

    #[test]
    fn proxy_only_allows_ip_sockets_and_connected_unix_ipc() {
        let mode = FilterMode::ProxyRouted;
        for family in [libc::AF_INET, libc::AF_INET6] {
            assert_eq!(
                verdict(mode, libc::SYS_socket, family as u64, 0),
                Verdict::Allow
            );
        }
        for family in [libc::AF_UNIX, libc::AF_PACKET, libc::AF_VSOCK] {
            assert_eq!(
                verdict(mode, libc::SYS_socket, family as u64, 0),
                Verdict::Refuse
            );
        }
        for kind in [libc::SOCK_STREAM | libc::SOCK_CLOEXEC, libc::SOCK_SEQPACKET] {
            assert_eq!(
                verdict(
                    mode,
                    libc::SYS_socketpair,
                    libc::AF_UNIX as u64,
                    kind as u64
                ),
                Verdict::Allow
            );
        }
        assert_eq!(
            verdict(
                mode,
                libc::SYS_socketpair,
                libc::AF_UNIX as u64,
                libc::SOCK_DGRAM as u64
            ),
            Verdict::Refuse
        );
        assert_eq!(verdict(mode, libc::SYS_connect, 0, 0), Verdict::Allow);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn x32_tag_in_syscall_number_is_refused_for_the_native_audit_arch() {
        for mode in MODES {
            let x32_read = libc::SYS_read | X32_SYSCALL_BIT as libc::c_long;
            assert_eq!(verdict(mode, x32_read, 0, 0), Verdict::Refuse);
            assert_eq!(
                verdict(mode, libc::SYS_read, X32_SYSCALL_BIT as u64, 0),
                Verdict::Allow
            );
        }
    }

    #[test]
    fn a_foreign_abi_is_refused_before_anything_else() {
        let program = program(FilterMode::Unrestricted);
        // Pick a different machine's audit arch, unlike x32, which shares
        // the x86-64 audit arch and is checked in the syscall number.
        let foreign = if audit_arch() == 0xc000_003e {
            0xc000_00b7
        } else {
            0xc000_003e
        };
        let (verdict, _) = Machine::new(libc::SYS_read, 0, 0)
            .with_arch(foreign)
            .run(&program);
        assert_eq!(verdict, Verdict::Refuse);
    }

    #[test]
    fn a_matching_abi_proceeds_to_the_syscall_chain() {
        let program = program(FilterMode::Offline);
        let (verdict, index) = Machine::new(libc::SYS_read, 0, 0).run(&program);
        assert_eq!(verdict, Verdict::Allow);
        // The final return, not an early refusal.
        assert_eq!(index, program.len() - 1);
    }

    /// Every jump must land on an instruction. A single mis-encoded offset
    /// makes the kernel reject the whole filter and the command never starts.
    #[test]
    fn every_jump_lands_inside_the_program() {
        for mode in MODES {
            let program = program(mode);
            for (index, instruction) in program.iter().enumerate() {
                if instruction.code & 0x07 != BPF_JMP {
                    continue;
                }
                for offset in [instruction.jt, instruction.jf] {
                    let target = index + 1 + usize::from(offset);
                    assert!(
                        target < program.len(),
                        "{mode:?}: instruction {index} jumps to {target} past the end"
                    );
                }
            }
            assert_eq!(program.last(), Some(&accept()));
        }
    }

    /// Exercise the real kernel ABI independently of the user namespace probe.
    #[test]
    fn kernel_preserves_unix_socketpair_and_filters_ip_sockets_by_mode() {
        for mode in MODES {
            let instructions = program(mode);
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
            if pid == 0 {
                // No allocation or shared locks in this fork child.
                unsafe {
                    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                        || install_program(&instructions).is_err()
                    {
                        libc::_exit(1);
                    }
                    let mut pair = [0; 2];
                    if libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) != 0
                    {
                        libc::_exit(2);
                    }
                    let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
                    if mode == FilterMode::Offline {
                        if fd >= 0 || *libc::__errno_location() != libc::EPERM {
                            libc::_exit(3);
                        }
                    } else if fd < 0 {
                        libc::_exit(4);
                    }
                    // Mount and namespace syscalls are refused with EPERM in all modes.
                    if libc::unshare(libc::CLONE_NEWUSER) == 0
                        || *libc::__errno_location() != libc::EPERM
                    {
                        libc::_exit(5);
                    }
                    if libc::mount(
                        std::ptr::null(),
                        c"/".as_ptr(),
                        std::ptr::null(),
                        0,
                        std::ptr::null(),
                    ) == 0
                        || *libc::__errno_location() != libc::EPERM
                    {
                        libc::_exit(6);
                    }
                    libc::_exit(0);
                }
            }
            let mut status = 0;
            loop {
                if unsafe { libc::waitpid(pid, &mut status, 0) } == pid {
                    break;
                }
                let error = std::io::Error::last_os_error();
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::Interrupted,
                    "waitpid: {error}"
                );
            }
            assert!(libc::WIFEXITED(status), "{mode:?}: status {status}");
            assert_eq!(libc::WEXITSTATUS(status), 0, "{mode:?}");
        }
    }
}
