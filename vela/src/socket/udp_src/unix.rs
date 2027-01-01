use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
};

use bytes::BytesMut;
use tokio::net::UdpSocket;

pub(crate) fn enable_recv_pktinfo(socket: &UdpSocket) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    use nix::libc;

    let fd = socket.as_raw_fd();
    let enabled: libc::c_int = 1;
    unsafe {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_PKTINFO,
            &enabled as *const _ as *const libc::c_void,
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        );
        #[cfg(any(
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "macos",
            target_os = "ios"
        ))]
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_RECVDSTADDR,
            &enabled as *const _ as *const libc::c_void,
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVPKTINFO,
            &enabled as *const _ as *const libc::c_void,
            std::mem::size_of_val(&enabled) as libc::socklen_t,
        );
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn enable_recv_pktinfo(_socket: &UdpSocket) -> io::Result<()> {
    Ok(())
}

pub(crate) async fn recv_from_with_dst_ip(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    socket
        .async_io(tokio::io::Interest::READABLE, || {
            loop {
                match recv_from_with_dst_ip_once(socket, buf) {
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    ret => break ret,
                }
            }
        })
        .await
}

pub(crate) async fn recv_datagram_with_dst_ip(
    socket: &UdpSocket,
    capacity: usize,
) -> io::Result<(BytesMut, SocketAddr, Option<IpAddr>)> {
    let mut payload = BytesMut::with_capacity(capacity);
    let (remote_addr, dst_ip) = recv_datagram_into_with_dst_ip(socket, &mut payload).await?;
    Ok((payload, remote_addr, dst_ip))
}

pub(crate) async fn recv_datagram_into_with_dst_ip(
    socket: &UdpSocket,
    payload: &mut BytesMut,
) -> io::Result<(SocketAddr, Option<IpAddr>)> {
    let capacity = payload.capacity();
    let (len, remote_addr, dst_ip) = socket
        .async_io(tokio::io::Interest::READABLE, || {
            loop {
                let ret = unsafe {
                    recv_from_with_dst_ip_raw(socket, payload.as_mut_ptr(), payload.capacity())
                };
                match ret {
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Ok((_len, _remote_addr, _dst_ip, true)) => {
                        tracing::debug!(capacity, "dropping oversized udp session datagram");
                    }
                    Ok((len, remote_addr, dst_ip, false)) => {
                        break Ok((len, remote_addr, dst_ip));
                    }
                    Err(err) => break Err(err),
                }
            }
        })
        .await?;
    unsafe {
        payload.set_len(len);
    }
    Ok((remote_addr, dst_ip))
}

#[cfg(not(any(unix, windows)))]
pub(crate) async fn recv_from_with_dst_ip(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    let (len, addr) = socket.recv_from(buf).await?;
    Ok((len, addr, None))
}

fn recv_from_with_dst_ip_once(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<IpAddr>)> {
    unsafe { recv_from_with_dst_ip_raw(socket, buf.as_mut_ptr(), buf.len()) }
        .map(|(len, remote_addr, dst_ip, _truncated)| (len, remote_addr, dst_ip))
}

unsafe fn recv_from_with_dst_ip_raw(
    socket: &UdpSocket,
    buf_ptr: *mut u8,
    buf_len: usize,
) -> io::Result<(usize, SocketAddr, Option<IpAddr>, bool)> {
    use std::{mem, os::fd::AsRawFd};

    use nix::libc;

    #[repr(align(8))]
    struct ControlBuffer([u8; 256]);

    fn sockaddr_to_socket_addr(
        storage: &libc::sockaddr_storage,
        len: libc::socklen_t,
    ) -> io::Result<SocketAddr> {
        match storage.ss_family as libc::c_int {
            libc::AF_INET => {
                if (len as usize) < mem::size_of::<libc::sockaddr_in>() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "short IPv4 sockaddr",
                    ));
                }
                let addr = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
                let port = u16::from_be(addr.sin_port);
                Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            libc::AF_INET6 => {
                if (len as usize) < mem::size_of::<libc::sockaddr_in6>() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "short IPv6 sockaddr",
                    ));
                }
                let addr = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
                let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
                let port = u16::from_be(addr.sin6_port);
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    addr.sin6_flowinfo,
                    addr.sin6_scope_id,
                )))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported UDP sockaddr family",
            )),
        }
    }

    let mut iov = libc::iovec {
        iov_base: buf_ptr as *mut libc::c_void,
        iov_len: buf_len,
    };
    let mut name = unsafe { mem::zeroed::<libc::sockaddr_storage>() };
    let mut control = ControlBuffer([0u8; 256]);
    let mut msg = unsafe { mem::zeroed::<libc::msghdr>() };
    msg.msg_name = &mut name as *mut _ as *mut libc::c_void;
    msg.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control.0.len() as _;

    let len = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, 0) };
    if len < 0 {
        return Err(io::Error::last_os_error());
    }

    let remote_addr = sockaddr_to_socket_addr(&name, msg.msg_namelen)?;
    let mut dst_ip = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                if (*cmsg).cmsg_level == libc::IPPROTO_IP && (*cmsg).cmsg_type == libc::IP_PKTINFO {
                    let pktinfo = &*(libc::CMSG_DATA(cmsg) as *const libc::in_pktinfo);
                    dst_ip = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                        pktinfo.ipi_addr.s_addr,
                    ))));
                }
            }
            #[cfg(any(
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "macos",
                target_os = "ios"
            ))]
            {
                if (*cmsg).cmsg_level == libc::IPPROTO_IP
                    && (*cmsg).cmsg_type == libc::IP_RECVDSTADDR
                {
                    let addr = &*(libc::CMSG_DATA(cmsg) as *const libc::in_addr);
                    dst_ip = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(addr.s_addr))));
                }
            }
            if (*cmsg).cmsg_level == libc::IPPROTO_IPV6 && (*cmsg).cmsg_type == libc::IPV6_PKTINFO {
                let pktinfo = &*(libc::CMSG_DATA(cmsg) as *const libc::in6_pktinfo);
                dst_ip = Some(IpAddr::V6(Ipv6Addr::from(pktinfo.ipi6_addr.s6_addr)));
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    let truncated = msg.msg_flags & libc::MSG_TRUNC != 0;
    Ok((len as usize, remote_addr, dst_ip, truncated))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) async fn send_to_with_src_ip(
    socket: &UdpSocket,
    src_ip: IpAddr,
    dst_addr: SocketAddr,
    buf: &[u8],
) -> io::Result<usize> {
    socket
        .async_io(tokio::io::Interest::WRITABLE, || {
            send_to_with_src_ip_raw(socket, src_ip, dst_addr, buf)
        })
        .await
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) async fn send_to_with_src_ip(
    socket: &UdpSocket,
    src_ip: IpAddr,
    dst_addr: SocketAddr,
    buf: &[u8],
) -> io::Result<usize> {
    match (src_ip, dst_addr) {
        (IpAddr::V4(src), SocketAddr::V4(dst)) => {
            socket
                .async_io(tokio::io::Interest::WRITABLE, || {
                    send_to_with_src_ipv4_to_addr(socket, src, SocketAddr::V4(dst), buf)
                })
                .await
        }
        (IpAddr::V4(src), SocketAddr::V6(dst)) => {
            if dst.ip().to_ipv4_mapped().is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("source address {src} does not match destination {dst} family"),
                ));
            }
            socket
                .async_io(tokio::io::Interest::WRITABLE, || {
                    send_to_with_src_ipv4_to_addr(socket, src, SocketAddr::V6(dst), buf)
                })
                .await
        }
        (IpAddr::V6(src), SocketAddr::V6(dst)) => {
            socket
                .async_io(tokio::io::Interest::WRITABLE, || {
                    send_to_with_src_ipv6(socket, src, 0, dst, buf)
                })
                .await
        }
        (src, dst) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("source address {src} does not match destination {dst} family"),
        )),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn send_to_with_src_ipv4_to_addr(
    socket: &UdpSocket,
    src_ip: Ipv4Addr,
    dst_addr: SocketAddr,
    buf: &[u8],
) -> io::Result<usize> {
    match dst_addr {
        SocketAddr::V4(dst) => send_to_with_src_ipv4(socket, src_ip, dst, buf),
        SocketAddr::V6(dst) => {
            let Some(mapped_dst) = dst.ip().to_ipv4_mapped() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("source address {src_ip} does not match destination {dst} family"),
                ));
            };
            send_to_with_src_ipv4_mapped_v6(socket, src_ip, dst, mapped_dst, buf)
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
fn send_to_with_src_ipv4_mapped_v6(
    socket: &UdpSocket,
    src_ip: Ipv4Addr,
    dst_addr: SocketAddrV6,
    mapped_dst: Ipv4Addr,
    buf: &[u8],
) -> io::Result<usize> {
    send_to_with_src_ipv4(
        socket,
        src_ip,
        SocketAddrV4::new(mapped_dst, dst_addr.port()),
        buf,
    )
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_to_with_src_ip_raw(
    socket: &UdpSocket,
    src_ip: IpAddr,
    dst_addr: SocketAddr,
    buf: &[u8],
) -> io::Result<usize> {
    match (src_ip, dst_addr) {
        (IpAddr::V4(src), SocketAddr::V4(dst)) => send_to_with_src_ipv4(socket, src, dst, buf),
        (IpAddr::V4(src), SocketAddr::V6(dst)) => {
            let Some(mapped_dst) = dst.ip().to_ipv4_mapped() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("source address {src} does not match destination {dst} family"),
                ));
            };
            send_to_with_src_ipv4(socket, src, SocketAddrV4::new(mapped_dst, dst.port()), buf)
        }
        (IpAddr::V6(src), SocketAddr::V6(dst)) => send_to_with_src_ipv6(socket, src, 0, dst, buf),
        (src, dst) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("source address {src} does not match destination {dst} family"),
        )),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_to_with_src_ipv4(
    socket: &UdpSocket,
    src_ip: Ipv4Addr,
    dst_addr: SocketAddrV4,
    buf: &[u8],
) -> io::Result<usize> {
    send_to_with_src_ipv4_on_interface(socket, src_ip, 0, dst_addr.into(), buf)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn send_to_with_src_ipv4_on_interface(
    socket: &UdpSocket,
    src_ip: Ipv4Addr,
    src_ifindex: u32,
    dst_addr: SocketAddr,
    buf: &[u8],
) -> io::Result<usize> {
    use std::{mem, os::fd::AsRawFd, ptr};

    use nix::libc;

    #[repr(align(8))]
    struct ControlBuffer([u8; 128]);

    let pktinfo = libc::in_pktinfo {
        ipi_ifindex: i32::try_from(src_ifindex).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv4 interface index out of range",
            )
        })?,
        ipi_spec_dst: libc::in_addr {
            s_addr: u32::from(src_ip).to_be(),
        },
        ipi_addr: libc::in_addr { s_addr: 0 },
    };
    let mut iov = libc::iovec {
        iov_base: buf.as_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let dst_addr = socket2::SockAddr::from(dst_addr);
    let control_len =
        unsafe { libc::CMSG_SPACE(mem::size_of::<libc::in_pktinfo>() as libc::c_uint) as usize };
    let mut control = ControlBuffer([0u8; 128]);
    if control_len > control.0.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPv4 packet info control buffer is too small",
        ));
    }

    let mut msg = unsafe { mem::zeroed::<libc::msghdr>() };
    msg.msg_name = dst_addr.as_ptr() as *mut libc::c_void;
    msg.msg_namelen = dst_addr.len() as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control_len as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv4 packet info control buffer is invalid",
            ));
        }
        (*cmsg).cmsg_level = libc::IPPROTO_IP;
        (*cmsg).cmsg_type = libc::IP_PKTINFO;
        (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<libc::in_pktinfo>() as libc::c_uint) as _;
        ptr::write(libc::CMSG_DATA(cmsg) as *mut libc::in_pktinfo, pktinfo);

        let ret = libc::sendmsg(socket.as_raw_fd(), &msg, 0);
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret as usize)
        }
    }
}

#[cfg(any(
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "macos",
    target_os = "ios"
))]
fn send_to_with_src_ipv4(
    socket: &UdpSocket,
    src_ip: Ipv4Addr,
    dst_addr: SocketAddrV4,
    buf: &[u8],
) -> io::Result<usize> {
    use std::{mem, os::fd::AsRawFd, ptr};

    use nix::libc;

    #[repr(align(8))]
    struct ControlBuffer([u8; 128]);

    if let Ok(SocketAddr::V4(local_addr)) = socket.local_addr() {
        if !local_addr.ip().is_unspecified() {
            return socket.try_send_to(buf, SocketAddr::V4(dst_addr));
        }
    }

    let src_addr = libc::in_addr {
        s_addr: u32::from(src_ip).to_be(),
    };
    let mut iov = libc::iovec {
        iov_base: buf.as_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let dst_addr = socket2::SockAddr::from(std::net::SocketAddr::V4(dst_addr));
    let control_len =
        unsafe { libc::CMSG_SPACE(mem::size_of::<libc::in_addr>() as libc::c_uint) as usize };
    let mut control = ControlBuffer([0u8; 128]);
    if control_len > control.0.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPv4 source address control buffer is too small",
        ));
    }

    let mut msg = unsafe { mem::zeroed::<libc::msghdr>() };
    msg.msg_name = dst_addr.as_ptr() as *mut libc::c_void;
    msg.msg_namelen = dst_addr.len() as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control_len as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv4 source address control buffer is invalid",
            ));
        }
        (*cmsg).cmsg_level = libc::IPPROTO_IP;
        (*cmsg).cmsg_type = libc::IP_RECVDSTADDR;
        (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<libc::in_addr>() as libc::c_uint) as _;
        ptr::write(libc::CMSG_DATA(cmsg) as *mut libc::in_addr, src_addr);

        let ret = libc::sendmsg(socket.as_raw_fd(), &msg, 0);
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret as usize)
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) fn send_to_with_src_ipv4_on_interface(
    socket: &UdpSocket,
    src_ip: Ipv4Addr,
    src_ifindex: u32,
    dst_addr: SocketAddr,
    buf: &[u8],
) -> io::Result<usize> {
    std::num::NonZeroU32::new(src_ifindex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing UDP uplink interface index",
        )
    })?;
    // Strict policy passes a permanently IP_BOUND_IF-bound backing socket.
    // Per-send mutation would clear that binding and race other interfaces.
    send_to_with_src_ipv4_to_addr(socket, src_ip, dst_addr, buf)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
pub(crate) fn send_to_with_src_ipv4_on_interface(
    _socket: &UdpSocket,
    _src_ip: Ipv4Addr,
    _src_ifindex: u32,
    _dst_addr: SocketAddr,
    _buf: &[u8],
) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "UDP output-interface selection is not supported on this platform",
    ))
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "macos",
    target_os = "ios",
    windows
)))]
fn send_to_with_src_ipv4(
    socket: &UdpSocket,
    _src_ip: Ipv4Addr,
    dst_addr: SocketAddrV4,
    buf: &[u8],
) -> io::Result<usize> {
    socket.try_send_to(buf, SocketAddr::V4(dst_addr))
}

pub(crate) fn send_to_with_src_ipv6(
    socket: &UdpSocket,
    src_ip: Ipv6Addr,
    src_ifindex: u32,
    dst_addr: SocketAddrV6,
    buf: &[u8],
) -> io::Result<usize> {
    #[cfg(target_env = "ohos")]
    {
        let _ = (socket, src_ip, src_ifindex, dst_addr, buf);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "sending UDP with a selected IPv6 source is not supported on OHOS",
        ));
    }

    #[cfg(not(target_env = "ohos"))]
    {
        use std::{mem, os::fd::AsRawFd, ptr};

        use nix::libc;

        #[repr(align(8))]
        struct ControlBuffer([u8; 128]);

        #[cfg(target_os = "android")]
        let ipi6_ifindex: libc::c_int = i32::try_from(src_ifindex).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv6 source interface index is out of range",
            )
        })?;
        #[cfg(not(target_os = "android"))]
        let ipi6_ifindex: libc::c_uint = src_ifindex;

        let pktinfo = libc::in6_pktinfo {
            ipi6_addr: libc::in6_addr {
                s6_addr: src_ip.octets(),
            },
            ipi6_ifindex,
        };
        let mut iov = libc::iovec {
            iov_base: buf.as_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let dst_addr = socket2::SockAddr::from(std::net::SocketAddr::V6(dst_addr));
        let control_len = unsafe {
            libc::CMSG_SPACE(mem::size_of::<libc::in6_pktinfo>() as libc::c_uint) as usize
        };
        let mut control = ControlBuffer([0u8; 128]);
        if control_len > control.0.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv6 packet info control buffer is too small",
            ));
        }

        let mut msg = unsafe { mem::zeroed::<libc::msghdr>() };
        msg.msg_name = dst_addr.as_ptr() as *mut libc::c_void;
        msg.msg_namelen = dst_addr.len() as _;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = control_len as _;
        msg.msg_flags = 0;

        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "IPv6 packet info control buffer is invalid",
                ));
            }
            (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
            (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
            (*cmsg).cmsg_len =
                libc::CMSG_LEN(mem::size_of::<libc::in6_pktinfo>() as libc::c_uint) as _;
            ptr::write(libc::CMSG_DATA(cmsg) as *mut libc::in6_pktinfo, pktinfo);

            let ret = libc::sendmsg(socket.as_raw_fd(), &msg, 0);
            if ret < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(ret as usize)
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn send_to_with_src_ipv6(
    _socket: &UdpSocket,
    _src_ip: Ipv6Addr,
    _src_ifindex: u32,
    _dst_addr: SocketAddrV6,
    _buf: &[u8],
) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "sending UDP with a selected IPv6 source is not supported on this platform",
    ))
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_env = "ohos")
))]
pub(crate) mod linux_batch {
    use std::{
        io, mem,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
        os::fd::AsRawFd,
        ptr,
        sync::atomic::{AtomicBool, Ordering},
    };

    use bytes::{Bytes, BytesMut};
    use nix::libc;
    use tokio::net::UdpSocket;

    const SOL_UDP: libc::c_int = 17;
    const UDP_SEGMENT: libc::c_int = 103;
    const UDP_GRO: libc::c_int = 104;
    const MAX_GSO_TOTAL_BYTES: usize = 64 * 1024;
    const MAX_GSO_SEGMENTS: usize = 64;

    /// Runtime probe flag: automatically drops to `false` if the kernel rejects `UDP_SEGMENT`.
    static UDP_GSO_SUPPORTED: AtomicBool = AtomicBool::new(true);

    /// Probe and enable `UDP_GRO` on a Linux/Android UDP socket. Returns `true` if supported.
    pub(crate) fn try_enable_udp_gro(socket: &UdpSocket) -> bool {
        let enabled: libc::c_int = 1;
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                SOL_UDP,
                UDP_GRO,
                &enabled as *const _ as *const libc::c_void,
                mem::size_of_val(&enabled) as libc::socklen_t,
            )
        };
        rc == 0
    }

    fn parse_sockaddr(
        storage: &libc::sockaddr_storage,
        len: libc::socklen_t,
    ) -> io::Result<SocketAddr> {
        match storage.ss_family as libc::c_int {
            libc::AF_INET => {
                if (len as usize) < mem::size_of::<libc::sockaddr_in>() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "short IPv4 sockaddr",
                    ));
                }
                let addr = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
                Ok(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr)),
                    u16::from_be(addr.sin_port),
                )))
            }
            libc::AF_INET6 => {
                if (len as usize) < mem::size_of::<libc::sockaddr_in6>() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "short IPv6 sockaddr",
                    ));
                }
                let addr = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(addr.sin6_addr.s6_addr),
                    u16::from_be(addr.sin6_port),
                    addr.sin6_flowinfo,
                    addr.sin6_scope_id,
                )))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported UDP sockaddr family",
            )),
        }
    }

    /// Receive a batch of datagrams via `recvmmsg`, preserving `dst_ip` (`IP_PKTINFO` /
    /// `IPV6_PKTINFO`) and splitting any `UDP_GRO` coalesced super-datagrams transparently.
    pub(crate) async fn recv_datagrams_batch(
        socket: &UdpSocket,
        slot_capacity: usize,
        gro_enabled: bool,
        max_batch: usize,
        out: &mut Vec<(BytesMut, SocketAddr, Option<IpAddr>)>,
    ) -> io::Result<usize> {
        const MAX_SLOTS: usize = 16;
        let slots = if gro_enabled {
            max_batch.clamp(1, 8)
        } else {
            max_batch.clamp(1, MAX_SLOTS)
        };
        let per_slot_cap = if gro_enabled {
            MAX_GSO_TOTAL_BYTES
        } else {
            slot_capacity
        };

        #[repr(align(8))]
        #[derive(Clone, Copy)]
        struct ControlBuf([u8; 256]);

        let mut bufs: Vec<BytesMut> = (0..slots)
            .map(|_| BytesMut::with_capacity(per_slot_cap))
            .collect();

        let start_len = out.len();
        socket
            .async_io(tokio::io::Interest::READABLE, || {
                let mut names: [libc::sockaddr_storage; MAX_SLOTS] = unsafe { mem::zeroed() };
                let mut controls = [ControlBuf([0u8; 256]); MAX_SLOTS];
                let mut iovs: [libc::iovec; MAX_SLOTS] = unsafe { mem::zeroed() };
                let mut msgs: [libc::mmsghdr; MAX_SLOTS] = unsafe { mem::zeroed() };

                for i in 0..slots {
                    iovs[i] = libc::iovec {
                        iov_base: bufs[i].as_mut_ptr() as *mut libc::c_void,
                        iov_len: per_slot_cap,
                    };
                    msgs[i].msg_hdr.msg_name = &mut names[i] as *mut _ as *mut libc::c_void;
                    msgs[i].msg_hdr.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as _;
                    msgs[i].msg_hdr.msg_iov = &mut iovs[i] as *mut libc::iovec;
                    msgs[i].msg_hdr.msg_iovlen = 1;
                    msgs[i].msg_hdr.msg_control = controls[i].0.as_mut_ptr() as *mut libc::c_void;
                    msgs[i].msg_hdr.msg_controllen = controls[i].0.len() as _;
                }

                let count = loop {
                    let rc = unsafe {
                        libc::recvmmsg(
                            socket.as_raw_fd(),
                            msgs.as_mut_ptr(),
                            slots as libc::c_uint,
                            libc::MSG_DONTWAIT as _,
                            ptr::null_mut(),
                        )
                    };
                    if rc < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(err);
                    }
                    break rc as usize;
                };

                for i in 0..count {
                    let hdr = &msgs[i].msg_hdr;
                    if (hdr.msg_flags & libc::MSG_TRUNC) != 0 {
                        continue;
                    }
                    let total_len = (msgs[i].msg_len as usize).min(per_slot_cap);
                    let Ok(remote_addr) = parse_sockaddr(&names[i], hdr.msg_namelen) else {
                        continue;
                    };
                    let mut dst_ip = None;
                    let mut gro_seg_size: usize = 0;
                    unsafe {
                        let mut cmsg = libc::CMSG_FIRSTHDR(hdr);
                        while !cmsg.is_null() {
                            if (*cmsg).cmsg_level == libc::IPPROTO_IP
                                && (*cmsg).cmsg_type == libc::IP_PKTINFO
                            {
                                let pktinfo = &*(libc::CMSG_DATA(cmsg) as *const libc::in_pktinfo);
                                dst_ip = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                                    pktinfo.ipi_addr.s_addr,
                                ))));
                            } else if (*cmsg).cmsg_level == libc::IPPROTO_IPV6
                                && (*cmsg).cmsg_type == libc::IPV6_PKTINFO
                            {
                                let pktinfo = &*(libc::CMSG_DATA(cmsg) as *const libc::in6_pktinfo);
                                dst_ip =
                                    Some(IpAddr::V6(Ipv6Addr::from(pktinfo.ipi6_addr.s6_addr)));
                            } else if (*cmsg).cmsg_level == SOL_UDP && (*cmsg).cmsg_type == UDP_GRO
                            {
                                let cmsg_len = (*cmsg).cmsg_len as usize;
                                if cmsg_len
                                    >= libc::CMSG_LEN(mem::size_of::<libc::c_int>() as _) as usize
                                {
                                    let seg = ptr::read_unaligned(
                                        libc::CMSG_DATA(cmsg) as *const libc::c_int
                                    );
                                    if seg > 0 {
                                        gro_seg_size = seg as usize;
                                    }
                                } else if cmsg_len
                                    >= libc::CMSG_LEN(mem::size_of::<u16>() as _) as usize
                                {
                                    let seg =
                                        ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const u16);
                                    gro_seg_size = usize::from(seg);
                                }
                            }
                            cmsg = libc::CMSG_NXTHDR(hdr, cmsg);
                        }
                    }
                    let mut buf = mem::replace(&mut bufs[i], BytesMut::new());
                    unsafe {
                        buf.set_len(total_len);
                    }
                    if gro_seg_size > 0 && total_len > gro_seg_size {
                        while !buf.is_empty() {
                            let take = buf.len().min(gro_seg_size);
                            let chunk = buf.split_to(take);
                            out.push((chunk, remote_addr, dst_ip));
                        }
                    } else {
                        out.push((buf, remote_addr, dst_ip));
                    }
                }
                Ok(())
            })
            .await?;

        Ok(out.len() - start_len)
    }

    fn is_gso_unsupported_err(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(libc::EINVAL) | Some(libc::EIO) | Some(libc::ENOPROTOOPT) | Some(libc::EOPNOTSUPP)
        )
    }

    /// Try sending a contiguous run of equal-sized datagrams (last may be shorter) in a single
    /// `UDP_SEGMENT` (GSO) `sendmsg`.
    fn try_send_gso_run(
        fd: libc::c_int,
        sock_addr: &socket2::SockAddr,
        datagrams: &[Bytes],
        seg_size: u16,
    ) -> io::Result<()> {
        let mut coalesced = Vec::with_capacity(
            datagrams
                .iter()
                .map(Bytes::len)
                .sum::<usize>()
                .min(MAX_GSO_TOTAL_BYTES),
        );
        for d in datagrams {
            coalesced.extend_from_slice(d);
        }
        let mut iov = libc::iovec {
            iov_base: coalesced.as_ptr() as *mut libc::c_void,
            iov_len: coalesced.len(),
        };
        #[repr(align(8))]
        struct ControlBuf([u8; 64]);
        let mut control = ControlBuf([0u8; 64]);
        let control_len =
            unsafe { libc::CMSG_SPACE(mem::size_of::<u16>() as libc::c_uint) as usize };

        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = sock_addr.as_ptr() as *mut libc::c_void;
        msg.msg_namelen = sock_addr.len() as _;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = control_len as _;

        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = SOL_UDP;
            (*cmsg).cmsg_type = UDP_SEGMENT;
            (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<u16>() as libc::c_uint) as _;
            ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut u16, seg_size);

            loop {
                let rc = libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT);
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(());
            }
        }
    }

    /// Send a batch of datagrams to the same destination using `UDP_SEGMENT` (GSO) when
    /// applicable, falling back automatically to `sendmmsg`.
    pub(crate) async fn send_datagrams_batch(
        socket: &UdpSocket,
        datagrams: &[Bytes],
        addr: SocketAddr,
    ) -> io::Result<usize> {
        if datagrams.is_empty() {
            return Ok(0);
        }
        if datagrams.len() == 1 {
            socket.send_to(&datagrams[0], addr).await?;
            return Ok(1);
        }

        let sock_addr = socket2::SockAddr::from(addr);

        // Fast path: check if the entire batch forms a valid `UDP_SEGMENT` run (all leading
        // segments identical size, final segment `<= seg_size`, total <= 64 KiB).
        if UDP_GSO_SUPPORTED.load(Ordering::Relaxed) && datagrams.len() <= MAX_GSO_SEGMENTS {
            let seg_len = datagrams[0].len();
            let total_bytes: usize = datagrams.iter().map(Bytes::len).sum();
            let valid_gso_run = seg_len > 0
                && seg_len <= u16::MAX as usize
                && total_bytes <= MAX_GSO_TOTAL_BYTES
                && datagrams[..datagrams.len() - 1]
                    .iter()
                    .all(|d| d.len() == seg_len)
                && datagrams
                    .last()
                    .is_some_and(|d| !d.is_empty() && d.len() <= seg_len);
            if valid_gso_run {
                let gso_res = socket
                    .async_io(tokio::io::Interest::WRITABLE, || {
                        try_send_gso_run(socket.as_raw_fd(), &sock_addr, datagrams, seg_len as u16)
                    })
                    .await;
                match gso_res {
                    Ok(()) => return Ok(datagrams.len()),
                    Err(err) if is_gso_unsupported_err(&err) => {
                        UDP_GSO_SUPPORTED.store(false, Ordering::Relaxed);
                        tracing::debug!(
                            ?err,
                            "UDP_SEGMENT GSO unsupported; falling back to sendmmsg"
                        );
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        // General batch path: single `sendmmsg` syscall for heterogeneous datagram sizes.
        const MAX_SEND_CHUNK: usize = 32;
        let mut offset = 0usize;
        while offset < datagrams.len() {
            let chunk = &datagrams[offset..(offset + MAX_SEND_CHUNK).min(datagrams.len())];
            let sent = socket
                .async_io(tokio::io::Interest::WRITABLE, || {
                    let mut iovs: [libc::iovec; MAX_SEND_CHUNK] = unsafe { mem::zeroed() };
                    let mut msgs: [libc::mmsghdr; MAX_SEND_CHUNK] = unsafe { mem::zeroed() };
                    for (i, d) in chunk.iter().enumerate() {
                        iovs[i] = libc::iovec {
                            iov_base: d.as_ptr() as *mut libc::c_void,
                            iov_len: d.len(),
                        };
                        msgs[i].msg_hdr.msg_name = sock_addr.as_ptr() as *mut libc::c_void;
                        msgs[i].msg_hdr.msg_namelen = sock_addr.len() as _;
                        msgs[i].msg_hdr.msg_iov = &mut iovs[i] as *mut libc::iovec;
                        msgs[i].msg_hdr.msg_iovlen = 1;
                    }
                    loop {
                        let rc = unsafe {
                            libc::sendmmsg(
                                socket.as_raw_fd(),
                                msgs.as_mut_ptr(),
                                chunk.len() as libc::c_uint,
                                libc::MSG_DONTWAIT as _,
                            )
                        };
                        if rc < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            return Err(err);
                        }
                        return Ok(rc as usize);
                    }
                })
                .await?;
            if sent == 0 {
                break;
            }
            offset += sent;
        }
        Ok(offset)
    }

    #[cfg(test)]
    mod netem_tests {
        use super::*;
        use std::time::{Duration, Instant};

        #[tokio::test]
        async fn netem_dual_stack_udp_gso_gro_batch_lab() {
            if std::env::var("VELA_NETEM_UDP_LAB").as_deref() != Ok("1") {
                return;
            }
            let role = std::env::var("VELA_NETEM_ROLE").unwrap_or_else(|_| "sender".into());
            let mode = std::env::var("VELA_NETEM_MODE").unwrap_or_else(|_| "batch".into());
            let label = std::env::var("VELA_NETEM_LABEL").unwrap_or_else(|_| "udp".into());
            let local: SocketAddr = std::env::var("VELA_NETEM_LOCAL").unwrap().parse().unwrap();
            let peer: SocketAddr = std::env::var("VELA_NETEM_PEER").unwrap().parse().unwrap();
            let total_pkts: usize = std::env::var("VELA_NETEM_COUNT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(10_000);
            let pkt_size: usize = 1200;

            let sock = UdpSocket::bind(local).await.expect("bind udp bench sock");
            let gro_ok = if mode == "batch" {
                try_enable_udp_gro(&sock)
            } else {
                false
            };

            if role == "receiver" {
                let mut rx_pkts = 0usize;
                let mut rx_bytes = 0usize;
                let mut started: Option<Instant> = None;
                let mut last_rx = Instant::now();
                if mode == "batch" {
                    let mut out = Vec::with_capacity(64);
                    loop {
                        let wait = if started.is_some() {
                            Duration::from_millis(180)
                        } else {
                            Duration::from_secs(5)
                        };
                        out.clear();
                        match tokio::time::timeout(
                            wait,
                            recv_datagrams_batch(&sock, 2048, gro_ok, 16, &mut out),
                        )
                        .await
                        {
                            Ok(Ok(n)) if n > 0 => {
                                started.get_or_insert_with(Instant::now);
                                last_rx = Instant::now();
                                for (buf, _, _) in &out {
                                    if buf.len() == 4 && &buf[..] == b"DONE" {
                                        continue;
                                    }
                                    rx_pkts += 1;
                                    rx_bytes += buf.len();
                                }
                            }
                            _ => {
                                if started.is_some()
                                    && last_rx.elapsed() >= Duration::from_millis(150)
                                {
                                    break;
                                }
                                if started.is_none() {
                                    break;
                                }
                            }
                        }
                    }
                } else {
                    let mut buf = [0u8; 2048];
                    loop {
                        let wait = if started.is_some() {
                            Duration::from_millis(180)
                        } else {
                            Duration::from_secs(5)
                        };
                        match tokio::time::timeout(wait, sock.recv_from(&mut buf)).await {
                            Ok(Ok((n, _))) => {
                                started.get_or_insert_with(Instant::now);
                                last_rx = Instant::now();
                                if n == 4 && &buf[..4] == b"DONE" {
                                    continue;
                                }
                                rx_pkts += 1;
                                rx_bytes += n;
                            }
                            _ => {
                                if started.is_some()
                                    && last_rx.elapsed() >= Duration::from_millis(150)
                                {
                                    break;
                                }
                                if started.is_none() {
                                    break;
                                }
                            }
                        }
                    }
                }
                let secs = started
                    .map(|s| last_rx.saturating_duration_since(s).as_secs_f64())
                    .unwrap_or(0.001)
                    .max(0.0001);
                let mbps = (rx_bytes as f64 * 8.0) / (secs * 1e6);
                let kpps = (rx_pkts as f64) / (secs * 1e3);
                println!(
                    "NETEM_UDP_RX label={label} mode={mode} gro={gro_ok} rx_pkts={rx_pkts}/{total_pkts} mbps={mbps:.1} kpps={kpps:.1} secs={secs:.4}"
                );
            } else {
                let payload = Bytes::from(vec![0x55u8; pkt_size]);
                let batch_sz = 32usize;
                let batch: Vec<Bytes> = (0..batch_sz).map(|_| payload.clone()).collect();
                let t0 = Instant::now();
                if mode == "batch" {
                    let mut sent = 0usize;
                    while sent < total_pkts {
                        let take = (total_pkts - sent).min(batch_sz);
                        let n = send_datagrams_batch(&sock, &batch[..take], peer)
                            .await
                            .expect("send_datagrams_batch");
                        sent += n.max(1);
                    }
                } else {
                    for _ in 0..total_pkts {
                        let _ = sock.send_to(&payload, peer).await;
                    }
                }
                let secs = t0.elapsed().as_secs_f64().max(0.0001);
                let gso_active = UDP_GSO_SUPPORTED.load(Ordering::Relaxed);
                let _ = sock.send_to(b"DONE", peer).await;
                let mbps = ((total_pkts * pkt_size) as f64 * 8.0) / (secs * 1e6);
                println!(
                    "NETEM_UDP_TX label={label} mode={mode} gso={gso_active} tx_pkts={total_pkts} mbps={mbps:.1} secs={secs:.4}"
                );
            }
        }

        #[tokio::test]
        async fn gso_gro_batch_preserves_unequal_trailing_segment_and_pktinfo() {
            let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let _ = super::super::enable_recv_pktinfo(&rx);
            let gro_ok = try_enable_udp_gro(&rx);
            let dst = rx.local_addr().unwrap();
            let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let p0 = Bytes::from(vec![0xAAu8; 151]);
            let p1 = Bytes::from(vec![0xBBu8; 145]);
            let sent = send_datagrams_batch(&tx, &[p0.clone(), p1.clone()], dst)
                .await
                .unwrap();
            assert_eq!(sent, 2);
            let mut out = Vec::new();
            let mut got = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(2);
            while got.len() < 2 && Instant::now() < deadline {
                out.clear();
                let n = tokio::time::timeout(
                    Duration::from_millis(500),
                    recv_datagrams_batch(&rx, 2048, gro_ok, 16, &mut out),
                )
                .await
                .unwrap()
                .unwrap();
                assert!(n > 0);
                for (b, _addr, _dst_ip) in out.drain(..) {
                    got.push(b);
                }
            }
            assert_eq!(
                got.len(),
                2,
                "expected 2 datagrams, got {:?}",
                got.iter().map(|b| b.len()).collect::<Vec<_>>()
            );
            assert_eq!(&got[0][..], &p0[..]);
            assert_eq!(&got[1][..], &p1[..]);
        }
    }
}
