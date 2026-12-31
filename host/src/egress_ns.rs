//! Kernel half of the enforced egress allowlist (`docs/EGRESS.md`).
//!
//! The sandboxed program lives in a network namespace that holds nothing
//! but its own loopback, so it has no route anywhere. One thing is added:
//! a TCP listener on `127.0.0.1:3128` *inside* that namespace, whose
//! descriptor is handed back to bhote *outside* it. A socket keeps the
//! namespace it was created in, so bhote accepts the program's
//! connections on that descriptor and dials out from the host side. The
//! program never holds a socket that can leave the machine.
//!
//! That needs no root, no veth pair, no firewall rules and no helper
//! process. There is nothing to clean up either: the namespace goes away
//! with its last process, and if bhote dies the listener dies with it, so
//! the program is left with no network instead of an open one.
//!
//! A network namespace does not cover Unix sockets that live on disk: a
//! program could still ask a host service (a desktop bus, a container
//! daemon) to send something for it. [`family_filter`] closes that.

use anyhow::{Context, Result, bail};
use std::io;
use std::net::TcpListener;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// Where the program finds the proxy. The namespace is new, so the port
/// is always free.
pub const PROXY_PORT: u16 = 3128;

/// What the child was doing when it failed, sent back as one byte.
const STEPS: &[&str] = &[
    "create a user and network namespace",
    "write /proc/self/setgroups",
    "write /proc/self/uid_map",
    "write /proc/self/gid_map",
    "bring up loopback in the new network namespace",
    "listen on 127.0.0.1:3128 in the new network namespace",
    "hand the listener to bhote",
    "restrict socket families",
];

/// Everything the child needs, allocated before fork.
pub struct NetnsPlan {
    uid_map: Vec<u8>,
    gid_map: Vec<u8>,
    filter: Vec<libc::sock_filter>,
    parent_end: OwnedFd,
    child_end: OwnedFd,
}

impl NetnsPlan {
    pub fn new(allow_unix_sockets: bool) -> Result<Self> {
        let mut pair = [-1 as libc::c_int; 2];
        // SAFETY: socketpair writes two descriptors.
        let r = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                pair.as_mut_ptr(),
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error()).context("socketpair for the egress listener");
        }
        // SAFETY: both are fresh descriptors we own.
        let (parent_end, child_end) =
            unsafe { (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])) };
        // SAFETY: trivial getters. Effective IDs, because those are what
        // the kernel lets an unprivileged process map.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        Ok(Self {
            uid_map: format!("{uid} {uid} 1\n").into_bytes(),
            gid_map: format!("{gid} {gid} 1\n").into_bytes(),
            filter: family_filter(allow_unix_sockets)?,
            parent_end,
            child_end,
        })
    }

    /// The hook to run in the forked child, *before* zandbox applies the
    /// rest of the sandbox (it needs the new user namespace's
    /// capabilities, which zandbox then drops).
    ///
    /// Async-signal-safe: syscalls on data prepared here, no allocation.
    pub fn child_hook(&self) -> Result<impl FnMut() -> io::Result<()> + Send + Sync + 'static> {
        let sock = self.child_end.try_clone().context("dup egress socket")?;
        let uid_map = self.uid_map.clone();
        let gid_map = self.gid_map.clone();
        let filter = self.filter.clone();
        Ok(move || {
            let fd = sock.as_raw_fd();
            // SAFETY: runs in the freshly forked, single-threaded child.
            match unsafe { enter(fd, &uid_map, &gid_map, &filter) } {
                Ok(()) => Ok(()),
                Err(step) => {
                    let err = io::Error::last_os_error();
                    // SAFETY: one byte from a live buffer.
                    unsafe { libc::send(fd, [step].as_ptr().cast(), 1, libc::MSG_NOSIGNAL) };
                    Err(err)
                }
            }
        })
    }

    /// After a successful spawn: the listener inside the child's namespace.
    pub fn receive_listener(&self) -> Result<TcpListener> {
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut control = Control([0; 64]);
        // SAFETY: an all-zero msghdr is valid; the pointers below outlive
        // the call.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = control.0.len() as _;
        // SAFETY: msg describes live buffers. DONTWAIT: spawn returns only
        // after exec, so the message is already queued or never will be.
        let n = unsafe {
            libc::recvmsg(
                self.parent_end.as_raw_fd(),
                &mut msg,
                libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error()).context("receive the egress listener");
        }
        // SAFETY: the kernel filled msg; the header is checked before use.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null()
                || (*cmsg).cmsg_level != libc::SOL_SOCKET
                || (*cmsg).cmsg_type != libc::SCM_RIGHTS
            {
                bail!("the sandboxed child did not hand over its egress listener");
            }
            let fd = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>());
            Ok(TcpListener::from_raw_fd(fd))
        }
    }

    /// After a failed spawn: which step of this hook failed, if it was one
    /// of ours (`None` means a later step, in zandbox or `execve`).
    pub fn failed_step(&self) -> Option<&'static str> {
        let mut byte = [0u8; 1];
        // SAFETY: one byte into a live buffer. A listener message (hook
        // succeeded, later step failed) reads as a value past the table.
        let n = unsafe {
            libc::recv(
                self.parent_end.as_raw_fd(),
                byte.as_mut_ptr().cast(),
                1,
                libc::MSG_DONTWAIT,
            )
        };
        if n == 1 {
            STEPS.get(byte[0] as usize).copied()
        } else {
            None
        }
    }
}

/// Room for one descriptor, aligned for `cmsghdr`.
#[repr(C, align(8))]
struct Control([u8; 64]);

const LISTENER_READY: u8 = 0xff;

/// The child side. `Err(n)` is an index into [`STEPS`]; `errno` is set.
unsafe fn enter(
    sock: RawFd,
    uid_map: &[u8],
    gid_map: &[u8],
    filter: &[libc::sock_filter],
) -> Result<(), u8> {
    unsafe {
        if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) != 0 {
            return Err(0);
        }
        // Same single-ID mapping zandbox writes for its own namespace,
        // which will be nested in this one.
        if !write_all(c"/proc/self/setgroups", b"deny") {
            return Err(1);
        }
        if !write_all(c"/proc/self/uid_map", uid_map) {
            return Err(2);
        }
        if !write_all(c"/proc/self/gid_map", gid_map) {
            return Err(3);
        }
        if !loopback_up() {
            return Err(4);
        }
        let listener = listen_inside();
        if listener < 0 {
            return Err(5);
        }
        if !send_fd(sock, listener) {
            return Err(6);
        }
        libc::close(listener);
        if !install_filter(filter) {
            return Err(7);
        }
    }
    Ok(())
}

unsafe fn write_all(path: &std::ffi::CStr, data: &[u8]) -> bool {
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return false;
        }
        let n = libc::write(fd, data.as_ptr().cast(), data.len());
        let errno = *libc::__errno_location();
        libc::close(fd);
        *libc::__errno_location() = errno;
        n == data.len() as isize
    }
}

unsafe fn loopback_up() -> bool {
    unsafe {
        let s = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if s < 0 {
            return false;
        }
        let mut req: libc::ifreq = std::mem::zeroed();
        req.ifr_name[0] = b'l' as libc::c_char;
        req.ifr_name[1] = b'o' as libc::c_char;
        let mut ok = libc::ioctl(s, libc::SIOCGIFFLAGS as _, &mut req) == 0;
        if ok {
            req.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
            ok = libc::ioctl(s, libc::SIOCSIFFLAGS as _, &req) == 0;
        }
        let errno = *libc::__errno_location();
        libc::close(s);
        *libc::__errno_location() = errno;
        ok
    }
}

unsafe fn listen_inside() -> RawFd {
    unsafe {
        let s = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if s < 0 {
            return -1;
        }
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = PROXY_PORT.to_be();
        addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        if libc::bind(s, (&raw const addr).cast(), len) != 0 || libc::listen(s, 128) != 0 {
            return -1;
        }
        s
    }
}

unsafe fn send_fd(sock: RawFd, fd: RawFd) -> bool {
    unsafe {
        let byte = [LISTENER_READY];
        let mut iov = libc::iovec {
            iov_base: byte.as_ptr().cast_mut().cast(),
            iov_len: 1,
        };
        let mut control = Control([0; 64]);
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        let fd_len = std::mem::size_of::<RawFd>() as libc::c_uint;
        msg.msg_controllen = libc::CMSG_SPACE(fd_len) as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(fd_len) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd);
        libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) == 1
    }
}

unsafe fn install_filter(filter: &[libc::sock_filter]) -> bool {
    unsafe {
        let prog = libc::sock_fprog {
            len: filter.len() as libc::c_ushort,
            filter: filter.as_ptr().cast_mut(),
        };
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
            && libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &raw const prog,
            ) == 0
    }
}

/// `AUDIT_ARCH_*` of the machines this filter is written for.
const fn audit_arch() -> Option<u32> {
    if cfg!(target_arch = "x86_64") {
        Some(0xc000_003e)
    } else if cfg!(target_arch = "aarch64") {
        Some(0xc000_00b7)
    } else {
        None
    }
}

/// A seccomp filter that leaves only the socket families a network
/// namespace really contains: IPv4, IPv6 and netlink (name lookups and
/// interface listings use it). Everything else is refused as "family not
/// supported", which programs already handle.
///
/// The one that matters is `AF_UNIX`. A Unix socket on disk ignores
/// network namespaces, so a program with no route out could still hand
/// data to a host service that has one. `socketpair` stays, because
/// runtimes use it to talk to their own children; only the datagram form
/// is refused, since one of those can be re-pointed at a host socket.
/// `io_uring` is refused too: it opens and connects sockets without
/// making the system calls a filter sees.
fn family_filter(allow_unix_sockets: bool) -> Result<Vec<libc::sock_filter>> {
    let Some(arch) = audit_arch() else {
        bail!(
            "egress_mode=proxy_allowlist is supported on x86_64 and aarch64 only: \
             bhote has no socket filter for this machine"
        );
    };
    const LD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
    const JEQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
    const JGE: u16 = (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16;
    const AND: u16 = (libc::BPF_ALU | libc::BPF_AND | libc::BPF_K) as u16;
    const RET: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
    // Offsets in seccomp_data; the low half of a little-endian argument.
    const NR: u32 = 0;
    const ARCH: u32 = 4;
    const ARG0: u32 = 16;
    const ARG1: u32 = 24;
    let op = |code: u16, k: u32| libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |code: u16, k: u32, jt: u8, jf: u8| libc::sock_filter { code, jt, jf, k };
    let errno = |e: i32| op(RET, libc::SECCOMP_RET_ERRNO | e as u32);
    let allow = op(RET, libc::SECCOMP_RET_ALLOW);

    let mut p = vec![
        op(LD, ARCH),
        jump(JEQ, arch, 1, 0),
        op(RET, libc::SECCOMP_RET_KILL_PROCESS),
        op(LD, NR),
    ];
    if cfg!(target_arch = "x86_64") {
        // x32 calls carry this bit and would miss every number below.
        p.push(jump(JGE, 0x4000_0000, 0, 1));
        p.push(errno(libc::ENOSYS));
    }
    p.push(jump(JEQ, libc::SYS_io_uring_setup as u32, 0, 1));
    p.push(errno(libc::ENOSYS));

    let mut families = vec![libc::AF_INET, libc::AF_INET6, libc::AF_NETLINK];
    if allow_unix_sockets {
        families.push(libc::AF_UNIX);
    }
    // socket(family, ..): skip the block when it is another call.
    let block = 1 + 2 * families.len() + 1;
    p.push(jump(JEQ, libc::SYS_socket as u32, 0, block as u8));
    p.push(op(LD, ARG0));
    for family in families {
        p.push(jump(JEQ, family as u32, 0, 1));
        p.push(allow);
    }
    p.push(errno(libc::EAFNOSUPPORT));

    if !allow_unix_sockets {
        // socketpair(_, type, ..): the flag bits sit above the low nibble.
        p.push(jump(JEQ, libc::SYS_socketpair as u32, 0, 4));
        p.push(op(LD, ARG1));
        p.push(op(AND, 0xf));
        p.push(jump(JEQ, libc::SOCK_DGRAM as u32, 0, 1));
        p.push(errno(libc::EAFNOSUPPORT));
    }
    p.push(allow);
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run the filter on one syscall the way the kernel would.
    fn verdict(filter: &[libc::sock_filter], nr: i64, args: [u64; 2]) -> u32 {
        let mut data = [0u8; 32];
        data[0..4].copy_from_slice(&(nr as u32).to_le_bytes());
        data[4..8].copy_from_slice(&audit_arch().unwrap().to_le_bytes());
        data[16..24].copy_from_slice(&args[0].to_le_bytes());
        data[24..32].copy_from_slice(&args[1].to_le_bytes());
        let (mut pc, mut acc) = (0usize, 0u32);
        loop {
            let i = &filter[pc];
            pc += 1;
            match i.code {
                0x20 => {
                    let at = i.k as usize;
                    acc = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
                }
                0x15 => pc += usize::from(if acc == i.k { i.jt } else { i.jf }),
                0x35 => pc += usize::from(if acc >= i.k { i.jt } else { i.jf }),
                0x54 => acc &= i.k,
                0x06 => return i.k,
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
    }

    const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;

    fn refused(e: i32) -> u32 {
        libc::SECCOMP_RET_ERRNO | e as u32
    }

    #[test]
    fn filter_leaves_only_namespaced_families() {
        let f = family_filter(false).unwrap();
        for family in [libc::AF_INET, libc::AF_INET6, libc::AF_NETLINK] {
            assert_eq!(verdict(&f, libc::SYS_socket, [family as u64, 1]), ALLOW);
        }
        for family in [
            libc::AF_UNIX,
            libc::AF_VSOCK,
            libc::AF_PACKET,
            libc::AF_BLUETOOTH,
        ] {
            assert_eq!(
                verdict(&f, libc::SYS_socket, [family as u64, 1]),
                refused(libc::EAFNOSUPPORT),
                "family {family}"
            );
        }
        // The kernel reads the family as an int: high bits must not hide it.
        assert_eq!(
            verdict(&f, libc::SYS_socket, [(7 << 32) | libc::AF_UNIX as u64, 1]),
            refused(libc::EAFNOSUPPORT)
        );
    }

    #[test]
    fn filter_refuses_side_doors_and_leaves_the_rest() {
        let f = family_filter(false).unwrap();
        let unix = libc::AF_UNIX as u64;
        let pair = |t: i32| verdict(&f, libc::SYS_socketpair, [unix, t as u64]);
        assert_eq!(pair(libc::SOCK_STREAM | libc::SOCK_CLOEXEC), ALLOW);
        assert_eq!(pair(libc::SOCK_SEQPACKET), ALLOW);
        assert_eq!(pair(libc::SOCK_DGRAM), refused(libc::EAFNOSUPPORT));
        assert_eq!(
            pair(libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK),
            refused(libc::EAFNOSUPPORT)
        );
        assert_eq!(
            verdict(&f, libc::SYS_io_uring_setup, [1, 0]),
            refused(libc::ENOSYS)
        );
        assert_eq!(verdict(&f, libc::SYS_read, [1, 0]), ALLOW);
        assert_eq!(verdict(&f, libc::SYS_connect, [3, 0]), ALLOW);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            verdict(&f, 0x4000_0000 + libc::SYS_socket, [unix, 1]),
            refused(libc::ENOSYS)
        );
    }

    #[test]
    fn unix_sockets_can_be_opted_back_in() {
        let f = family_filter(true).unwrap();
        let unix = libc::AF_UNIX as u64;
        assert_eq!(verdict(&f, libc::SYS_socket, [unix, 1]), ALLOW);
        assert_eq!(
            verdict(&f, libc::SYS_socketpair, [unix, libc::SOCK_DGRAM as u64]),
            ALLOW
        );
        assert_eq!(
            verdict(&f, libc::SYS_socket, [libc::AF_VSOCK as u64, 1]),
            refused(libc::EAFNOSUPPORT)
        );
    }
}
