use crate::control::AuthorizationGate;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, RustlsConnector,
    ShutdownHandle, Transport,
};

const POLL_INTERVAL: Duration = Duration::from_millis(20);

#[derive(Debug, Default)]
pub(super) struct Cancellation {
    stopped: AtomicBool,
    resolver: Mutex<Option<Child>>,
}

impl Cancellation {
    pub(super) fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.kill_resolver();
    }

    fn kill_resolver(&self) {
        if let Some(mut child) = self
            .resolver
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct BodyDeadline(Mutex<Option<(Instant, Duration)>>);

impl BodyDeadline {
    pub(super) fn start(&self, timeout: Duration) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), timeout));
    }

    fn limit(&self, mut timeout: NextTimeout) -> NextTimeout {
        if let Some((start, budget)) = *self.0.lock().unwrap_or_else(|e| e.into_inner()) {
            let remaining = budget.saturating_sub(start.elapsed());
            if remaining < *timeout.after {
                timeout.after = remaining.into();
                timeout.reason = ureq::Timeout::RecvBody;
            }
        }
        timeout
    }
}

struct CancellableResolver {
    executable: PathBuf,
    cancelled: Arc<Cancellation>,
    gate: AuthorizationGate,
}

impl std::fmt::Debug for CancellableResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CancellableResolver")
            .finish_non_exhaustive()
    }
}

fn cancelled() -> ureq::Error {
    io::Error::new(io::ErrorKind::Interrupted, "upstream cancelled").into()
}

impl Resolver for CancellableResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri.host().ok_or(ureq::Error::HostNotFound)?;
        let port = uri
            .port_u16()
            .unwrap_or(if uri.scheme_str() == Some("https") {
                443
            } else {
                80
            });
        let mut addresses = self.empty();
        if self.cancelled.stopped.load(Ordering::Acquire) {
            return Err(cancelled());
        }
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            addresses.push(SocketAddr::new(ip, port));
            return Ok(addresses);
        }
        if self.executable.as_os_str().is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        let started = Instant::now();
        let gate = self.gate.lock();
        if !gate.active || self.cancelled.stopped.load(Ordering::Acquire) {
            return Err(cancelled());
        }
        let child = Command::new(&self.executable)
            .arg("--legiron-internal-resolve")
            .arg(host)
            .arg(port.to_string())
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        *self
            .cancelled
            .resolver
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(child);
        drop(gate);
        let (status, mut child) = loop {
            if self.cancelled.stopped.load(Ordering::Acquire) || started.elapsed() >= *timeout.after
            {
                self.cancelled.kill_resolver();
                return if self.cancelled.stopped.load(Ordering::Acquire) {
                    Err(cancelled())
                } else {
                    Err(ureq::Error::Timeout(timeout.reason))
                };
            }
            let outcome = {
                let mut resolver = self
                    .cancelled
                    .resolver
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                match resolver.as_mut() {
                    Some(child) => match child.try_wait() {
                        Ok(Some(status)) => Ok(Some((status, resolver.take().unwrap()))),
                        Ok(None) => Ok(None),
                        Err(error) => Err(error),
                    },
                    None => return Err(cancelled()),
                }
            };
            match outcome {
                Ok(Some(done)) => break done,
                Ok(None) => thread::sleep(
                    POLL_INTERVAL.min((*timeout.after).saturating_sub(started.elapsed())),
                ),
                Err(error) => {
                    self.cancelled.kill_resolver();
                    return Err(error.into());
                }
            }
        };
        if !status.success() || self.cancelled.stopped.load(Ordering::Acquire) {
            return Err(ureq::Error::HostNotFound);
        }
        let mut output = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .take(4097)
            .read_to_string(&mut output)?;
        if output.len() > 4096 {
            return Err(ureq::Error::HostNotFound);
        }
        for line in output.lines().take(16) {
            let addr: SocketAddr = line.parse().map_err(|_| ureq::Error::HostNotFound)?;
            if addr.port() != port {
                return Err(ureq::Error::HostNotFound);
            }
            addresses.push(addr);
        }
        if addresses.is_empty() {
            Err(ureq::Error::HostNotFound)
        } else {
            Ok(addresses)
        }
    }
}

struct CancellableConnector {
    cancelled: Arc<Cancellation>,
    gate: AuthorizationGate,
    body_deadline: Arc<BodyDeadline>,
}

impl std::fmt::Debug for CancellableConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CancellableConnector")
            .finish_non_exhaustive()
    }
}

impl Connector for CancellableConnector {
    type Out = CancellableTransport;

    fn connect(
        &self,
        details: &ConnectionDetails,
        _: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let started = Instant::now();
        let mut last_error = None;
        let count = details.addrs.len();
        for (index, address) in details.addrs.iter().enumerate() {
            let left = (*details.timeout.after).saturating_sub(started.elapsed());
            if left.is_zero() {
                return Err(ureq::Error::Timeout(details.timeout.reason));
            }
            let remaining_count = count - index;
            let denominator = (1_u32 << remaining_count) - 1;
            let weight = 1_u32 << (remaining_count - 1);
            let budget = (left / denominator)
                .saturating_mul(weight)
                .max(Duration::from_millis(10))
                .min(left);
            match connect(*address, budget, &self.cancelled.stopped, &self.gate) {
                Ok(stream) => {
                    let stream = Arc::new(stream);
                    let handle: Arc<dyn ShutdownHandle> = stream.clone();
                    (details.register_shutdown)(Arc::downgrade(&handle))?;
                    return Ok(Some(CancellableTransport {
                        stream,
                        body_deadline: Arc::clone(&self.body_deadline),
                        cancelled: Arc::clone(&self.cancelled),
                        gate: self.gate.clone(),
                        buffers: LazyBuffers::new(
                            details.config.input_buffer_size(),
                            details.config.output_buffer_size(),
                        ),
                    }));
                }
                Err(_) if self.cancelled.stopped.load(Ordering::Acquire) => return Err(cancelled()),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error
            .unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::ConnectionRefused, "no upstream addresses")
            })
            .into())
    }
}

fn connect(
    address: SocketAddr,
    timeout: Duration,
    cancelled_flag: &AtomicBool,
    gate: &AuthorizationGate,
) -> io::Result<TcpStream> {
    if cancelled_flag.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "upstream cancelled",
        ));
    }
    let domain = if address.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    let socket_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    let socket_type = libc::SOCK_STREAM;
    let fd = unsafe { libc::socket(domain, socket_type, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match address {
        SocketAddr::V4(addr) => {
            let raw = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
            raw.sin_family = libc::AF_INET as _;
            raw.sin_port = addr.port().to_be();
            raw.sin_addr.s_addr = u32::from_ne_bytes(addr.ip().octets());
            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly"
            ))]
            {
                raw.sin_len = std::mem::size_of::<libc::sockaddr_in>() as _;
            }
            std::mem::size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(addr) => {
            let raw = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
            raw.sin6_family = libc::AF_INET6 as _;
            raw.sin6_port = addr.port().to_be();
            raw.sin6_flowinfo = addr.flowinfo();
            raw.sin6_scope_id = addr.scope_id();
            raw.sin6_addr.s6_addr = addr.ip().octets();
            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly"
            ))]
            {
                raw.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as _;
            }
            std::mem::size_of::<libc::sockaddr_in6>()
        }
    };
    let started = Instant::now();
    let guard = gate.lock();
    if !guard.active || cancelled_flag.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "upstream cancelled",
        ));
    }
    let result = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            &storage as *const _ as *const libc::sockaddr,
            len as _,
        )
    };
    let connect_error = (result < 0).then(io::Error::last_os_error);
    drop(guard);
    if result < 0 {
        let error = connect_error.unwrap();
        if error.raw_os_error() != Some(libc::EINPROGRESS)
            && error.kind() != io::ErrorKind::WouldBlock
        {
            return Err(error);
        }
        loop {
            if cancelled_flag.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "upstream cancelled",
                ));
            }
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out"));
            }
            let mut descriptor = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            let result = unsafe {
                libc::poll(
                    &mut descriptor,
                    1,
                    remaining.min(POLL_INTERVAL).as_millis().max(1) as i32,
                )
            };
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if result > 0 {
                break;
            }
        }
    }
    let stream = TcpStream::from(fd);
    if let Some(error) = stream.take_error()? {
        return Err(error);
    }
    if cancelled_flag.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "upstream cancelled",
        ));
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

struct CancellableTransport {
    stream: Arc<TcpStream>,
    buffers: LazyBuffers,
    body_deadline: Arc<BodyDeadline>,
    cancelled: Arc<Cancellation>,
    gate: AuthorizationGate,
}

impl std::fmt::Debug for CancellableTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CancellableTransport")
            .finish_non_exhaustive()
    }
}

impl Transport for CancellableTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }
    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        let initial = timeout.for_write();
        let started = Instant::now();
        let mut sent = 0;
        while sent < amount {
            let mut timeout = initial;
            timeout.after = (*initial.after).saturating_sub(started.elapsed()).into();
            let timeout = self.body_deadline.limit(timeout);
            if timeout.after.is_zero() {
                return Err(ureq::Error::Timeout(timeout.reason));
            }
            let guard = self.gate.lock();
            if !guard.active || self.cancelled.stopped.load(Ordering::Acquire) {
                return Err(cancelled());
            }
            let output = &self.buffers.output()[sent..amount];
            let count = unsafe {
                libc::send(
                    self.stream.as_raw_fd(),
                    output.as_ptr().cast(),
                    output.len(),
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            let error = (count < 0).then(io::Error::last_os_error);
            drop(guard);
            if count > 0 {
                sent += count as usize;
                continue;
            }
            if count == 0 {
                return Err(
                    io::Error::new(io::ErrorKind::WriteZero, "upstream socket closed").into(),
                );
            }
            let error = error.unwrap();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.kind() != io::ErrorKind::WouldBlock {
                return Err(io_error(error, timeout));
            }
            let mut descriptor = libc::pollfd {
                fd: self.stream.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            let wait = (*timeout.after).min(POLL_INTERVAL).as_millis().max(1) as i32;
            if unsafe { libc::poll(&mut descriptor, 1, wait) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error.into());
                }
            }
        }
        Ok(())
    }
    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        let timeout = self.body_deadline.limit(timeout.for_read());
        if timeout.after.is_zero() {
            return Err(ureq::Error::Timeout(timeout.reason));
        }
        self.stream
            .set_read_timeout(timeout.not_zero().map(|value| *value))?;
        let count = (&*self.stream)
            .read(self.buffers.input_append_buf())
            .map_err(|error| io_error(error, timeout))?;
        self.buffers.input_appended(count);
        Ok(count > 0)
    }
    fn is_open(&mut self) -> bool {
        false
    }
}

fn io_error(error: io::Error, timeout: NextTimeout) -> ureq::Error {
    if matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        ureq::Error::Timeout(timeout.reason)
    } else {
        error.into()
    }
}

pub(super) fn agent(
    executable: PathBuf,
    cancelled: Arc<Cancellation>,
    timeout: Duration,
    gate: AuthorizationGate,
    body_deadline: Arc<BodyDeadline>,
) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_resolve(Some(timeout))
        .timeout_connect(Some(timeout))
        .timeout_send_request(Some(timeout))
        .timeout_send_body(Some(timeout))
        .timeout_recv_response(Some(timeout))
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .build();
    let connector = CancellableConnector {
        cancelled: cancelled.clone(),
        gate: gate.clone(),
        body_deadline,
    }
    .chain(RustlsConnector::default());
    ureq::Agent::with_parts(
        config,
        connector,
        CancellableResolver {
            executable,
            cancelled,
            gate,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::mpsc;

    #[test]
    fn gate_close_prevents_request_bytes_after_connect() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_nonblocking(true).unwrap();
        let gate = AuthorizationGate::new("test".into());
        let mut guard = gate.lock();
        let mut transport = CancellableTransport {
            stream: Arc::new(stream),
            buffers: LazyBuffers::new(1024, 1024),
            body_deadline: Arc::new(BodyDeadline::default()),
            cancelled: Arc::new(Cancellation::default()),
            gate: gate.clone(),
        };
        transport.buffers().output()[..3].copy_from_slice(b"GET");
        let (started, ready) = mpsc::channel();
        let worker = thread::spawn(move || {
            started.send(()).unwrap();
            transport
                .transmit_output(3, NextTimeout::default())
                .is_err()
        });
        ready.recv().unwrap();
        thread::sleep(Duration::from_millis(100));
        let mut bytes = [0; 3];
        let sent_before_close = peer.read(&mut bytes).is_ok();
        guard.active = false;
        drop(guard);
        let result = worker.join().unwrap();
        assert!(
            !sent_before_close,
            "request bytes escaped before gate closure"
        );
        assert!(result, "closed gate did not reject the write");
        assert!(peer.read(&mut bytes).unwrap_or(0) == 0);
    }

    #[test]
    fn gate_close_interrupts_backpressured_request_write() {
        use std::io::Write;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        // Disable TCP send/receive buffer auto-tuning so filling the loopback
        // buffers stays deterministically saturated until the peer reads.
        let buf_size: libc::c_int = 4096;
        for (fd, opt) in [
            (stream.as_raw_fd(), libc::SO_SNDBUF),
            (peer.as_raw_fd(), libc::SO_RCVBUF),
        ] {
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    opt,
                    (&buf_size as *const libc::c_int).cast(),
                    std::mem::size_of_val(&buf_size) as libc::socklen_t,
                )
            };
            assert_eq!(rc, 0, "setsockopt failed: {}", io::Error::last_os_error());
        }
        stream.set_nonblocking(true).unwrap();
        let filler = [b'x'; 4096];
        let mut settled = 0;
        loop {
            let mut wrote_any = false;
            for chunk in [filler.as_slice(), &filler[..256], &filler[..1]] {
                loop {
                    match stream.write(chunk) {
                        Ok(0) => break,
                        Ok(_) => wrote_any = true,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                        Err(error) => panic!("could not fill socket send buffer: {error}"),
                    }
                }
            }
            if wrote_any {
                settled = 0;
            } else {
                settled += 1;
                if settled >= 3 {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
        stream.set_nonblocking(false).unwrap();
        let gate = AuthorizationGate::new("test".into());
        let mut transport = CancellableTransport {
            stream: Arc::new(stream),
            buffers: LazyBuffers::new(1024, 1024),
            body_deadline: Arc::new(BodyDeadline::default()),
            cancelled: Arc::new(Cancellation::default()),
            gate: gate.clone(),
        };
        let payload = [b'G'; 1024];
        transport.buffers().output()[..payload.len()].copy_from_slice(&payload);
        let (done, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            let _ = done.send(transport.transmit_output(payload.len(), NextTimeout::default()));
        });
        thread::sleep(Duration::from_millis(50));
        if let Ok(early) = result.try_recv() {
            panic!("transmit_output returned before gate.close(): {early:?}");
        }
        gate.close();
        assert!(matches!(
            result.recv_timeout(Duration::from_millis(500)),
            Ok(Err(_))
        ));
        worker.join().unwrap();
        drop(peer);
    }
}
