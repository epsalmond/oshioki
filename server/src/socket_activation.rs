//! Optional systemd (Linux) and launchd (macOS) socket activation for
//! `oshioki-server`.
//!
//! This module is the sole place in `oshioki-server` that uses `unsafe` code:
//! adopting a pre-bound listening file descriptor from PID 1 requires POSIX
//! socket inspection (`getsockopt`, `getsockname`, `getpeername`, `fcntl`),
//! `FromRawFd`, and on macOS `launch_activate_socket` + `libc::free`.
//!
//! Every adopted descriptor is validated before use:
//! - `SO_TYPE == SOCK_STREAM`
//! - `SO_ACCEPTCONN != 0` on Linux (already listening), or `getpeername`
//!   failing with `ENOTCONN` plus a non-zero configured/bound port on macOS
//!   (XNU does not support `SO_ACCEPTCONN`)
//! - `getsockname` IP and port match the configured `OSHIOKI_LISTEN` address
//! - `FD_CLOEXEC` and `O_NONBLOCK` are enabled before wrapping in Tokio.
//!
//! When neither systemd `LISTEN_FDS` nor `--launchd-socket` /
//! `OSHIOKI_LAUNCHD_SOCKET` is active, this module falls back to a normal
//! `tokio::net::TcpListener::bind`.

#![allow(unsafe_code)]

use anyhow::{Context as _, Result, bail};
use tokio::net::TcpListener;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::fd::{FromRawFd as _, RawFd},
};

#[cfg(target_os = "linux")]
const SD_LISTEN_FDS_START: RawFd = 3;

/// Bind `listen` directly or adopt a validated pre-bound listening socket from
/// systemd (Linux) or launchd (macOS).
pub(crate) async fn bind_or_activate(
    listen: &str,
    launchd_socket: Option<&str>,
) -> Result<TcpListener> {
    #[cfg(target_os = "linux")]
    {
        if launchd_socket.is_some() {
            bail!("--launchd-socket / OSHIOKI_LAUNCHD_SOCKET is only supported on macOS");
        }
        let listen_pid = std::env::var("LISTEN_PID").ok();
        let listen_fds = std::env::var("LISTEN_FDS").ok();
        if let Some(fd) = resolve_systemd_fd(
            listen_pid.as_deref(),
            listen_fds.as_deref(),
            std::process::id(),
        )? {
            let expected: SocketAddr = listen
                .parse()
                .with_context(|| format!("parse OSHIOKI_LISTEN address '{listen}'"))?;
            return validate_and_adopt_listener(fd, expected)
                .with_context(|| format!("adopt systemd socket fd {fd} for {expected}"));
        }
        TcpListener::bind(listen)
            .await
            .with_context(|| format!("bind {listen}"))
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(socket_name) = launchd_socket {
            let expected: SocketAddr = listen
                .parse()
                .with_context(|| format!("parse OSHIOKI_LISTEN address '{listen}'"))?;
            let fd = activate_launchd_socket(socket_name)?;
            return validate_and_adopt_listener(fd, expected).with_context(|| {
                format!("adopt launchd socket '{socket_name}' (fd {fd}) for {expected}")
            });
        }
        TcpListener::bind(listen)
            .await
            .with_context(|| format!("bind {listen}"))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        if launchd_socket.is_some() {
            bail!("--launchd-socket / OSHIOKI_LAUNCHD_SOCKET is only supported on macOS");
        }
        TcpListener::bind(listen)
            .await
            .with_context(|| format!("bind {listen}"))
    }
}

#[cfg(target_os = "linux")]
fn resolve_systemd_fd(
    listen_pid: Option<&str>,
    listen_fds: Option<&str>,
    current_pid: u32,
) -> Result<Option<RawFd>> {
    let Some(raw_pid) = listen_pid else {
        return Ok(None);
    };
    let Ok(parsed_pid) = raw_pid.parse::<u32>() else {
        return Ok(None);
    };
    if parsed_pid != current_pid {
        return Ok(None);
    }
    let Some(raw_fds) = listen_fds else {
        return Ok(None);
    };
    if raw_fds != "1" {
        bail!("systemd socket activation requires LISTEN_FDS=1, got '{raw_fds}'");
    }
    Ok(Some(SD_LISTEN_FDS_START))
}

#[cfg(target_os = "macos")]
struct MallocGuard(*mut libc::c_int);

#[cfg(target_os = "macos")]
impl Drop for MallocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `launch_activate_socket` via
            // the system allocator and has not yet been freed.
            unsafe {
                libc::free(self.0.cast::<libc::c_void>());
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn activate_launchd_socket(name: &str) -> Result<RawFd> {
    use std::ffi::CString;

    unsafe extern "C" {
        fn launch_activate_socket(
            name: *const libc::c_char,
            fds: *mut *mut libc::c_int,
            cnt: *mut usize,
        ) -> libc::c_int;
    }

    if name.is_empty() {
        bail!("launchd socket name must not be empty");
    }
    let c_name = CString::new(name).context("launchd socket name must not contain NUL bytes")?;
    let mut fds_ptr: *mut libc::c_int = std::ptr::null_mut();
    let mut cnt: usize = 0;

    // SAFETY: `c_name` is a valid NUL-terminated string, and `fds_ptr`/`cnt`
    // are valid out-pointers for `launch_activate_socket` in macOS libSystem.
    let rc = unsafe { launch_activate_socket(c_name.as_ptr(), &raw mut fds_ptr, &raw mut cnt) };
    let _guard = MallocGuard(fds_ptr);
    if rc != 0 {
        let err = io::Error::from_raw_os_error(rc);
        bail!("launch_activate_socket('{name}') failed: {err} (errno {rc})");
    }
    if cnt != 1 || fds_ptr.is_null() {
        if !fds_ptr.is_null() {
            // SAFETY: `launch_activate_socket` returned `cnt` valid descriptors
            // in `fds_ptr`. Close them before failing closed.
            let slice = unsafe { std::slice::from_raw_parts(fds_ptr, cnt) };
            for &extra_fd in slice {
                if extra_fd >= 0 {
                    // SAFETY: Closing descriptors handed over by launchd.
                    unsafe {
                        libc::close(extra_fd);
                    }
                }
            }
        }
        bail!("launchd socket '{name}' expected exactly 1 file descriptor, got {cnt}");
    }
    // SAFETY: `cnt == 1` and `fds_ptr` is non-null.
    let fd = unsafe { *fds_ptr };
    if fd < 0 {
        bail!("launchd socket '{name}' returned invalid file descriptor {fd}");
    }
    Ok(fd)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn validate_and_adopt_listener(fd: RawFd, expected_addr: SocketAddr) -> Result<TcpListener> {
    if fd < 0 {
        bail!("invalid socket file descriptor {fd}");
    }

    let sock_type = getsockopt_int(fd, libc::SO_TYPE).context("inspect socket type (SO_TYPE)")?;
    if sock_type != libc::SOCK_STREAM {
        bail!(
            "expected SOCK_STREAM socket (type {}), got {sock_type}",
            libc::SOCK_STREAM
        );
    }

    #[cfg(target_os = "linux")]
    {
        let accept_conn = getsockopt_int(fd, libc::SO_ACCEPTCONN)
            .context("inspect listening state (SO_ACCEPTCONN)")?;
        if accept_conn == 0 {
            bail!("file descriptor {fd} is not a listening socket");
        }
    }

    #[cfg(target_os = "macos")]
    {
        if expected_addr.port() == 0 {
            bail!("activated socket requires a non-zero configured port");
        }
        // XNU does not support `SO_ACCEPTCONN` (returns `ENOPROTOOPT`).
        // Verify the TCP socket is not connected (`getpeername` must fail with
        // `ENOTCONN`) and that `getsockname` matches the configured port below.
        ensure_not_connected_peer(fd)?;
    }

    let actual_addr = getsockname_addr(fd).context("inspect bound address (getsockname)")?;
    if actual_addr.port() == 0
        || actual_addr.ip() != expected_addr.ip()
        || actual_addr.port() != expected_addr.port()
    {
        bail!(
            "activated socket bound to {actual_addr} does not match configured OSHIOKI_LISTEN {expected_addr}"
        );
    }

    set_cloexec_and_nonblock(fd)?;

    // SAFETY: `fd` has been verified as an open, listening `SOCK_STREAM`
    // IPv4/IPv6 socket bound to `expected_addr`, with `FD_CLOEXEC` and
    // `O_NONBLOCK` set, and is handed to `TcpListener` exclusively here.
    let std_listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
    TcpListener::from_std(std_listener).context("wrap activated TcpListener for Tokio")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn getsockopt_int(fd: RawFd, optname: libc::c_int) -> Result<libc::c_int> {
    let mut val: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
        .expect("c_int size fits in socklen_t");
    // SAFETY: `val` and `len` are valid initialized out-buffers for `getsockopt`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            optname,
            (&raw mut val).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(val)
}

#[cfg(target_os = "macos")]
fn ensure_not_connected_peer(fd: RawFd) -> Result<()> {
    // SAFETY: `sockaddr_storage` is a plain C POD struct; all-zero is valid.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_storage>())
        .expect("sockaddr_storage size fits in socklen_t");
    // SAFETY: `storage` and `len` are valid writable buffers for `getpeername`.
    let rc = unsafe {
        libc::getpeername(
            fd,
            (&raw mut storage).cast::<libc::sockaddr>(),
            &raw mut len,
        )
    };
    if rc == 0 {
        bail!("file descriptor {fd} is a connected socket, not a listening socket");
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::ENOTCONN) {
        return Err(err).context("inspect peer state (getpeername)");
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn getsockname_addr(fd: RawFd) -> Result<SocketAddr> {
    // SAFETY: `sockaddr_storage` is a plain C POD struct; all-zero is valid.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_storage>())
        .expect("sockaddr_storage size fits in socklen_t");
    // SAFETY: `storage` and `len` are valid writable buffers for `getsockname`.
    let rc = unsafe {
        libc::getsockname(
            fd,
            (&raw mut storage).cast::<libc::sockaddr>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }

    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            if usize::try_from(len).unwrap_or(0) < std::mem::size_of::<libc::sockaddr_in>() {
                bail!("truncated IPv4 sockaddr from getsockname");
            }
            // SAFETY: `ss_family == AF_INET` and `len` covers `sockaddr_in`.
            let sin: libc::sockaddr_in = unsafe {
                std::ptr::read_unaligned((&raw const storage).cast::<libc::sockaddr_in>())
            };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 => {
            if usize::try_from(len).unwrap_or(0) < std::mem::size_of::<libc::sockaddr_in6>() {
                bail!("truncated IPv6 sockaddr from getsockname");
            }
            // SAFETY: `ss_family == AF_INET6` and `len` covers `sockaddr_in6`.
            let sin6: libc::sockaddr_in6 = unsafe {
                std::ptr::read_unaligned((&raw const storage).cast::<libc::sockaddr_in6>())
            };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Ok(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        other => bail!("unsupported socket address family {other} (expected AF_INET or AF_INET6)"),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn set_cloexec_and_nonblock(fd: RawFd) -> Result<()> {
    // SAFETY: `fcntl(F_GETFD)` / `fcntl(F_SETFD)` on an already-validated fd.
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(io::Error::last_os_error()).context("fcntl(F_GETFD)");
    }
    // SAFETY: Setting `FD_CLOEXEC` preserves existing descriptor flags.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error()).context("fcntl(F_SETFD, FD_CLOEXEC)");
    }

    // SAFETY: `fcntl(F_GETFL)` / `fcntl(F_SETFL)` on an already-validated fd.
    let status_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if status_flags < 0 {
        return Err(io::Error::last_os_error()).context("fcntl(F_GETFL)");
    }
    // SAFETY: Setting `O_NONBLOCK` preserves existing status flags.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, status_flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error()).context("fcntl(F_SETFL, O_NONBLOCK)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn resolve_systemd_fd_validates_pid_and_count() {
        assert_eq!(resolve_systemd_fd(None, Some("1"), 42).unwrap(), None);
        assert_eq!(resolve_systemd_fd(Some("42"), None, 42).unwrap(), None);
        assert_eq!(resolve_systemd_fd(Some("99"), Some("1"), 42).unwrap(), None);
        assert_eq!(resolve_systemd_fd(Some("99"), Some("2"), 42).unwrap(), None);
        assert_eq!(
            resolve_systemd_fd(Some("not-a-pid"), Some("1"), 42).unwrap(),
            None
        );
        assert_eq!(
            resolve_systemd_fd(Some("42"), Some("1"), 42).unwrap(),
            Some(SD_LISTEN_FDS_START)
        );
        for bad in ["0", "2", "10", "-1", "", "one"] {
            let err = resolve_systemd_fd(Some("42"), Some(bad), 42)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("LISTEN_FDS=1"),
                "LISTEN_FDS={bad:?} gave unexpected error: {err}"
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn adopts_valid_inherited_listening_tcp_socket_and_sets_flags() {
        use std::os::fd::{AsRawFd as _, IntoRawFd as _};

        let raw_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = raw_listener.local_addr().unwrap();
        let raw_fd = raw_listener.into_raw_fd();

        // Clear FD_CLOEXEC and O_NONBLOCK first to prove adoption sets both.
        unsafe {
            let descriptor_flags = libc::fcntl(raw_fd, libc::F_GETFD);
            libc::fcntl(raw_fd, libc::F_SETFD, descriptor_flags & !libc::FD_CLOEXEC);
            let status_flags = libc::fcntl(raw_fd, libc::F_GETFL);
            libc::fcntl(raw_fd, libc::F_SETFL, status_flags & !libc::O_NONBLOCK);
        }

        let adopted = validate_and_adopt_listener(raw_fd, addr).unwrap();
        assert_eq!(adopted.local_addr().unwrap(), addr);

        let adopted_fd = adopted.as_raw_fd();
        let (descriptor_flags, status_flags) = unsafe {
            (
                libc::fcntl(adopted_fd, libc::F_GETFD),
                libc::fcntl(adopted_fd, libc::F_GETFL),
            )
        };
        assert_ne!(
            descriptor_flags & libc::FD_CLOEXEC,
            0,
            "FD_CLOEXEC must be set"
        );
        assert_ne!(status_flags & libc::O_NONBLOCK, 0, "O_NONBLOCK must be set");

        // Verify the adopted listener actually accepts TCP connections.
        let connect_task = tokio::net::TcpStream::connect(addr);
        let (accept_res, connect_res) = tokio::join!(adopted.accept(), connect_task);
        accept_res.unwrap();
        connect_res.unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn rejects_wrong_bound_address() {
        use std::os::fd::AsRawFd as _;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let wrong_port = if addr.port() == u16::MAX {
            addr.port() - 1
        } else {
            addr.port() + 1
        };
        let wrong_addr = SocketAddr::new(addr.ip(), wrong_port);

        let err = validate_and_adopt_listener(listener.as_raw_fd(), wrong_addr)
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not match"), "unexpected error: {err}");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn rejects_non_listening_and_non_stream_sockets() {
        use std::os::fd::AsRawFd as _;

        // UDP socket: wrong SO_TYPE.
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let err = validate_and_adopt_listener(udp.as_raw_fd(), udp_addr)
            .unwrap_err()
            .to_string();
        assert!(err.contains("SOCK_STREAM"), "unexpected error: {err}");

        // Connected (non-listening) TCP socket: rejected by SO_ACCEPTCONN == 0
        // on Linux and by getpeername() == 0 on macOS.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let client_addr = client.local_addr().unwrap();
        let err = validate_and_adopt_listener(client.as_raw_fd(), client_addr)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("not a listening socket"),
            "unexpected error: {err}"
        );

        #[cfg(target_os = "linux")]
        {
            use std::os::fd::OwnedFd;

            // Unbound non-listening TCP socket: SO_ACCEPTCONN == 0.
            let raw_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            assert!(raw_fd >= 0, "socket() failed");
            let unbound = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let err = validate_and_adopt_listener(unbound.as_raw_fd(), addr)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("not a listening socket"),
                "unexpected error for unbound TCP socket: {err}"
            );

            // Bound (but never listen()ed) TCP socket: SO_ACCEPTCONN == 0.
            let raw_bound_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            assert!(raw_bound_fd >= 0, "socket() failed");
            let bound = unsafe { OwnedFd::from_raw_fd(raw_bound_fd) };
            let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sin.sin_family = libc::sa_family_t::try_from(libc::AF_INET).unwrap();
            sin.sin_addr.s_addr = u32::from(Ipv4Addr::LOCALHOST).to_be();
            sin.sin_port = 0;
            let bind_rc = unsafe {
                libc::bind(
                    bound.as_raw_fd(),
                    (&raw const sin).cast::<libc::sockaddr>(),
                    libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_in>()).unwrap(),
                )
            };
            assert_eq!(bind_rc, 0, "bind() failed: {}", io::Error::last_os_error());
            let bound_addr = getsockname_addr(bound.as_raw_fd()).unwrap();
            let err = validate_and_adopt_listener(bound.as_raw_fd(), bound_addr)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("not a listening socket"),
                "unexpected error for bound non-listening TCP socket: {err}"
            );
        }

        #[cfg(target_os = "macos")]
        {
            let zero_port = SocketAddr::new(addr.ip(), 0);
            let err = validate_and_adopt_listener(listener.as_raw_fd(), zero_port)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("non-zero"),
                "unexpected error for zero port: {err}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn rejects_launchd_socket_flag_on_linux() {
        let err = bind_or_activate("127.0.0.1:0", Some("Listeners"))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("macOS"), "unexpected error: {err}");
    }
}
