//! File descriptor handoff over the private runner control socket.
//!
//! The listener retains its sandbox network namespace across SCM_RIGHTS. The
//! host accepts on it without joining that namespace; outbound sockets it
//! creates still belong to the host network namespace.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub(super) fn send_packet(
    socket: &OwnedFd,
    bytes: &[u8],
    listener: Option<&TcpListener>,
) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    // A word array aligns the ancillary buffer for cmsghdr on Linux.
    let mut ancillary = [0usize; 8];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if let Some(listener) = listener {
        let fd_size = std::mem::size_of::<RawFd>() as libc::c_uint;
        msg.msg_control = ancillary.as_mut_ptr().cast();
        unsafe {
            msg.msg_controllen = libc::CMSG_SPACE(fd_size) as _;
            let header = libc::CMSG_FIRSTHDR(&msg);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(fd_size) as _;
            libc::CMSG_DATA(header)
                .cast::<RawFd>()
                .write_unaligned(listener.as_raw_fd());
        }
    }
    loop {
        let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
        if sent == bytes.len() as isize {
            return Ok(());
        }
        if sent >= 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short control packet",
            ));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Reads one whole packet and takes ownership of any descriptors installed by
/// the kernel, including on protocol errors. Linux closes descriptors that
/// did not fit in the ancillary buffer on truncation.
pub(super) fn receive_packet(
    socket: &OwnedFd,
    limit: usize,
) -> io::Result<Option<(Vec<u8>, Option<OwnedFd>)>> {
    let mut bytes = vec![0u8; limit];
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let mut ancillary = [0usize; 8];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ancillary.as_mut_ptr().cast();
    let len = loop {
        msg.msg_controllen = std::mem::size_of_val(&ancillary) as _;
        let len = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if len >= 0 {
            break len as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    let mut fd = None;
    let mut invalid = msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0;
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&msg);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                let size = (*header).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let count = size / std::mem::size_of::<RawFd>();
                invalid |= count != 1;
                let data = libc::CMSG_DATA(header).cast::<RawFd>();
                for index in 0..count {
                    let received = OwnedFd::from_raw_fd(data.add(index).read_unaligned());
                    invalid |= fd.replace(received).is_some();
                }
            } else {
                invalid = true;
            }
            header = libc::CMSG_NXTHDR(&msg, header);
        }
    }
    if invalid || (len == 0 && fd.is_some()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid control packet",
        ));
    }
    if len == 0 {
        return Ok(None);
    }
    bytes.truncate(len);
    Ok(Some((bytes, fd)))
}

pub(super) fn take_listener(fd: OwnedFd) -> io::Result<TcpListener> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a TCP loopback listener",
        )
    };
    for (option, expected) in [
        (libc::SO_DOMAIN, libc::AF_INET),
        (libc::SO_TYPE, libc::SOCK_STREAM),
        (libc::SO_PROTOCOL, libc::IPPROTO_TCP),
        (libc::SO_ACCEPTCONN, 1),
    ] {
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&mut value as *mut libc::c_int).cast(),
                &mut len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if len as usize != std::mem::size_of_val(&value) || value != expected {
            return Err(invalid());
        }
    }
    let listener = TcpListener::from(fd);
    if !matches!(listener.local_addr()?, SocketAddr::V4(addr)
        if *addr.ip() == Ipv4Addr::LOCALHOST && addr.port() != 0)
    {
        return Err(invalid());
    }
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    fn pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [0; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    #[test]
    fn transferred_listener_is_cloexec_and_remains_owned_by_receiver() {
        let (a, b) = pair();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        send_packet(&a, b"listener", Some(&listener)).unwrap();
        drop(listener);
        let (bytes, fd) = receive_packet(&b, 16).unwrap().unwrap();
        assert_eq!(bytes, b"listener");
        let fd = fd.unwrap();
        assert_eq!(
            unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) },
            libc::FD_CLOEXEC
        );
        let listener = take_listener(fd).unwrap();
        assert_eq!(listener.local_addr().unwrap(), addr);
        let _client = std::net::TcpStream::connect(addr).unwrap();
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_ok());
    }

    #[test]
    fn an_ipv4_stream_listener_with_another_protocol_is_refused() {
        let fd = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                libc::IPPROTO_SCTP,
            )
        };
        if fd < 0 {
            let error = io::Error::last_os_error();
            if matches!(
                error.raw_os_error(),
                Some(libc::EPROTONOSUPPORT | libc::ESOCKTNOSUPPORT | libc::EACCES | libc::EPERM)
            ) {
                eprintln!("skipping: SCTP is unavailable: {error}");
                return;
            }
            panic!("cannot create SCTP stream socket: {error}");
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets()),
            },
            sin_zero: [0; 8],
        };
        let bound = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_in).cast(),
                std::mem::size_of_val(&addr) as _,
            )
        };
        assert_eq!(bound, 0, "bind: {}", io::Error::last_os_error());
        let listening = unsafe { libc::listen(fd.as_raw_fd(), 1) };
        assert_eq!(listening, 0, "listen: {}", io::Error::last_os_error());
        assert_eq!(
            take_listener(fd).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn invalid_listener_or_truncated_packet_is_refused() {
        let bound = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert_eq!(
            take_listener(bound.into()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        assert_eq!(
            take_listener(client.into()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let public = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        assert!(take_listener(public.into()).is_err());
        let (a, b) = pair();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        send_packet(&a, b"too long", Some(&listener)).unwrap();
        assert_eq!(
            receive_packet(&b, 1).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
