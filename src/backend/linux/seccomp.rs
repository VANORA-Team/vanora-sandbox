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
/// rearrange read-only binds or create new namespaces. [`NAMESPACE_FLAGS`]
/// covers `clone`, which ordinary commands need for processes and threads.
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
    // PowerPC64 keeps the single-argument `umount` entry point alongside `umount2`.
    #[cfg(target_arch = "powerpc64")]
    libc::SYS_umount,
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

/// The flags that make `clone` create a namespace. `CLONE_NEWTIME` is not
/// among them: `clone` reads that bit as part of the exit signal.
const NAMESPACE_FLAGS: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET) as u32;

/// Syscalls denied when the sandbox runs offline.
///
/// `recvfrom` and `recvmsg` are left out on purpose: reading cannot leave the
/// sandbox, and some tools (`cargo clippy` among them) manage children over a
/// socketpair. `shutdown` only closes such a pair, and `sendto` depends on its
/// address argument (see [`program`]).
const OFFLINE_DENIALS: &[libc::c_long] = &[
    libc::SYS_connect,
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_getpeername,
    libc::SYS_getsockname,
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
        target_arch = "powerpc64",
        target_endian = "little",
        target_pointer_width = "64"
    ))]
    {
        0xc000_0015 // AUDIT_ARCH_PPC64LE: EM_PPC64 (21) | 64BIT | LE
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
            target_arch = "powerpc64",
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
        compile_error!(
            "the seccomp filter supports x86-64, aarch64, loongarch64, powerpc64le and riscv64 only"
        )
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
/// chain reloads `nr`. Matching argument blocks then load their arguments.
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
    //    it until the argument blocks.
    let mut denied = UNCONDITIONAL_DENIALS.to_vec();
    if mode == FilterMode::Offline {
        denied.extend_from_slice(OFFLINE_DENIALS);
    }
    for syscall in &denied {
        program.push(skip_next_if_not_equal(*syscall as u32));
        program.push(refuse());
    }

    // 4. Refuse new namespaces but keep processes and threads. `clone3` passes
    //    its flags in memory, which a filter cannot read. An answer of ENOSYS
    //    makes libc use `clone` instead, whose flags are argument zero on
    //    every architecture supported here.
    program.push(skip_next_if_not_equal(libc::SYS_clone3 as u32));
    program.push(ret(SECCOMP_RET_ERRNO | libc::ENOSYS as u32));
    // PowerPC64 retains the multiplexed `socketcall` entry point, whose
    // arguments live in user memory where BPF cannot inspect the socket
    // family or destination address. Returning ENOSYS forces any caller onto
    // the direct socket syscalls filtered below.
    #[cfg(target_arch = "powerpc64")]
    {
        program.push(skip_next_if_not_equal(libc::SYS_socketcall as u32));
        program.push(ret(SECCOMP_RET_ERRNO | libc::ENOSYS as u32));
    }
    argument_block(&mut program, libc::SYS_clone, |body| {
        body.push(load(arg_offset(0)));
        body.push(SockFilter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 1,
            jf: 0,
            k: NAMESPACE_FLAGS,
        });
        body.push(accept());
    });

    // 5. `send` is `sendto` without an address. Offline it reaches only the
    //    other end of a socketpair, which event loops such as Python's
    //    asyncio write to in order to wake up. With an address, a datagram
    //    socket could reach a host service, so both words must be zero.
    if mode == FilterMode::Offline {
        argument_block(&mut program, libc::SYS_sendto, |body| {
            let address = (std::mem::offset_of!(libc::seccomp_data, args) + 4 * 8) as u32;
            body.push(load(address));
            body.push(skip_next_if_equal(0));
            body.push(refuse());
            body.push(load(address + 4));
            body.push(skip_next_if_not_equal(0));
            body.push(accept());
        });
    }

    // 6. Both socket syscalls take the address family in argument zero.
    if mode != FilterMode::Unrestricted {
        let families: &[libc::c_int] = match mode {
            FilterMode::Offline => &[libc::AF_UNIX],
            FilterMode::ProxyRouted => &[libc::AF_INET, libc::AF_INET6],
            FilterMode::Unrestricted => unreachable!(),
        };
        argument_block(&mut program, libc::SYS_socket, |body| {
            body.push(load(arg_offset(0)));
            for &family in families {
                body.push(skip_next_if_not_equal(family as u32));
                body.push(accept());
            }
        });
        argument_block(&mut program, libc::SYS_socketpair, |body| {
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

fn argument_block(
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
        .expect("an argument block fits in a jump offset");
}

/// Bubblewrap expects a native array of sock_filter instructions, without
/// the process-local pointer in sock_fprog.
pub(super) fn probe_filter(mode: FilterMode) -> Vec<u8> {
    let mut bytes = Vec::new();
    for op in program(mode) {
        bytes.extend(op.code.to_ne_bytes());
        bytes.extend([op.jt, op.jf]);
        bytes.extend(op.k.to_ne_bytes());
    }
    bytes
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

    const MODES: [FilterMode; 3] = [
        FilterMode::Offline,
        FilterMode::ProxyRouted,
        FilterMode::Unrestricted,
    ];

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
                    #[cfg(target_arch = "powerpc64")]
                    if libc::syscall(libc::SYS_umount, c"/".as_ptr()) != -1
                        || *libc::__errno_location() != libc::EPERM
                    {
                        libc::_exit(13);
                    }
                    // Were this `clone` allowed, the process it creates would
                    // continue here as well and take the same exit.
                    let flags = (libc::CLONE_NEWUSER | libc::SIGCHLD) as libc::c_long;
                    let none = 0 as libc::c_long;
                    let child = libc::syscall(libc::SYS_clone, flags, none, none, none, none);
                    if child != -1 || *libc::__errno_location() != libc::EPERM {
                        libc::_exit(7);
                    }
                    if libc::syscall(libc::SYS_clone3, none, none) != -1
                        || *libc::__errno_location() != libc::ENOSYS
                    {
                        libc::_exit(8);
                    }
                    #[cfg(target_arch = "powerpc64")]
                    if libc::syscall(libc::SYS_socketcall, 1i32, none) != -1
                        || *libc::__errno_location() != libc::ENOSYS
                    {
                        libc::_exit(14);
                    }
                    let child = libc::fork();
                    if child == 0 {
                        libc::_exit(0);
                    }
                    let mut status = 1;
                    if child < 0 || libc::waitpid(child, &mut status, 0) != child || status != 0 {
                        libc::_exit(9);
                    }
                    let mut byte = 0u8;
                    if libc::send(pair[0], c"x".as_ptr().cast(), 1, 0) != 1
                        || libc::read(pair[1], (&raw mut byte).cast(), 1) != 1
                    {
                        libc::_exit(10);
                    }
                    if mode == FilterMode::Offline {
                        // Either half of the address is enough to refuse it.
                        for address in [1u64, 1 << 32] {
                            let sent = libc::syscall(
                                libc::SYS_sendto,
                                pair[0],
                                c"x".as_ptr(),
                                1usize,
                                0,
                                address,
                                16,
                            );
                            if sent != -1 || *libc::__errno_location() != libc::EPERM {
                                libc::_exit(11);
                            }
                        }
                    }
                    if libc::shutdown(pair[0], libc::SHUT_WR) != 0
                        || libc::read(pair[1], (&raw mut byte).cast(), 1) != 0
                    {
                        libc::_exit(12);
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
