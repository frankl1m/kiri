//! Opens TCP connections to registries the way browsers and curl do, Happy
//! Eyeballs (RFC 8305): the resolved addresses are tried with the families
//! taking turns, a new attempt starts every 250 ms or as soon as one fails,
//! and the first to connect wins.
//!
//! ureq on its own tries the addresses one after another and splits the
//! connect timeout between them, half to the first. A host or VM with an
//! IPv6 address but no working IPv6 route (WSL2 and many home networks)
//! then spends most of the 15 s on `registry-1.docker.io`'s AAAA records,
//! which drop the SYN, before an A record gets the little time left, and
//! a pull stalls or fails although IPv4 works.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Weak, mpsc};
use std::time::{Duration, Instant};
use std::{fmt, thread};

use ureq::unversioned::resolver::ResolvedSocketAddrs;
use ureq::unversioned::transport::{
    Buffers, ConnectProxyConnector, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, RustlsConnector, ShutdownHandle,
    Transport, TransportAdapter,
};
use ureq::{Error, ProxyProtocol, Timeout};

/// How long to wait for an attempt before starting the next, RFC 8305's
/// recommended Connection Attempt Delay.
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// How long one address gets to answer. Attempts overlap, so this caps a
/// single silent address, not the whole connect.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);

/// The longest one read or write may wait with nothing moving, whatever
/// ureq allows for the call as a whole (by default no limit at all). A
/// connection that goes silent mid-body (a stalled CDN, a NAT that dropped
/// it) then fails, and the pull resumes the blob on a new one, rather than
/// waiting forever with the builder's lock held.
pub(crate) const STALL: Duration = Duration::from_secs(60);

/// ureq's default chain with the TCP step swapped for Happy Eyeballs and pure
/// safe-Rust SOCKS5 (`socks5://` and `socks5h://`): an HTTP CONNECT proxy or
/// SOCKS5 proxy if one is set, then TCP, then TLS for https.
pub fn connector() -> impl Connector<(), Out = impl Transport> {
    connector_with(STALL)
}

/// Builds a [`ureq::Agent`] from `config` using [`connector`] (HTTP CONNECT,
/// SOCKS5/SOCKS5h, Happy Eyeballs TCP, and Rustls).
pub fn agent_from_config(config: ureq::config::Config) -> ureq::Agent {
    ureq::Agent::with_parts(config, connector(), ureq::unversioned::resolver::DefaultResolver::default())
}

/// [`connector`], with reads and writes giving up after `stall` of silence.
pub(crate) fn connector_with(stall: Duration) -> impl Connector<(), Out = impl Transport> {
    ().chain(ConnectProxyConnector::default())
        .chain(Socks5Connector { stall })
        .chain(HappyConnector { stall })
        .chain(RustlsConnector::default())
}

/// The TLS settings every verified ureq agent is built on: the merged roots
/// (`trusted`, the system's store and the bundled set) and ring. ureq is
/// built without its bundled roots or a default provider, so an agent
/// without these fails its first https call.
pub fn tls_config(roots: &[rustls_pki_types::CertificateDer<'static>]) -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::Specific(Arc::new(
            roots
                .iter()
                .map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned())
                .collect::<Vec<_>>(),
        )))
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build()
}

/// TLS without checking the server's certificate: only for the hosts
/// daemon.json lists in `insecure-registries` (a self-signed registry), as
/// Docker reaches them. Nothing else is built on it.
pub(crate) fn unverified_tls_config() -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .disable_verification(true)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build()
}

/// The addresses in the order to try them: the family the resolver put
/// first leads (it sorts by RFC 6724, so that is IPv6 where IPv6 looks
/// usable), then the families take turns, each keeping its own order.
pub(crate) fn interleave(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let Some(first) = addrs.first() else {
        return Vec::new();
    };
    let (mut lead, mut other): (Vec<SocketAddr>, Vec<SocketAddr>) = addrs.iter().partition(|a| a.is_ipv6() == first.is_ipv6());
    lead.reverse();
    other.reverse();
    let mut out = Vec::with_capacity(addrs.len());
    while !lead.is_empty() || !other.is_empty() {
        out.extend(lead.pop());
        out.extend(other.pop());
    }
    out
}

/// One connect attempt: the address, and how long it may take.
type Attempt<T> = dyn Fn(SocketAddr, Duration) -> io::Result<T> + Send + Sync;

/// Races `attempt` over `addrs` in [`interleave`] order: a new attempt
/// starts `delay` after the last one started, or straight away when one
/// fails, and the first to succeed is returned. Attempts still running
/// carry on in their threads and close what they open; each is bounded by
/// its own timeout. `budget` bounds the whole race, if there is one.
pub(crate) fn race<T: Send + 'static>(addrs: &[SocketAddr], delay: Duration, budget: Option<Duration>, attempt: Arc<Attempt<T>>) -> io::Result<T> {
    let order = interleave(addrs);
    if order.is_empty() {
        return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses to connect to"));
    }
    let start = Instant::now();
    let end = budget.map(|b| start + b);
    let (tx, rx) = mpsc::channel::<io::Result<T>>();
    let mut next = 0;
    let mut running = 0;
    let mut next_start = start;
    let mut last_err = None;
    loop {
        let now = Instant::now();
        if end.is_some_and(|e| now >= e) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out"));
        }
        if next < order.len() && (running == 0 || now >= next_start) {
            let addr = order[next];
            let limit = end.map_or(ATTEMPT_TIMEOUT, |e| (e - now).min(ATTEMPT_TIMEOUT));
            let (tx, attempt) = (tx.clone(), attempt.clone());
            let spawned = thread::Builder::new().name("kiri-connect".into()).spawn(move || {
                // Nobody listens once another attempt has won; what this
                // one opened is then dropped, and so closed.
                let _ = tx.send(attempt(addr, limit));
            });
            next += 1;
            next_start = now + delay;
            match spawned {
                Ok(_) => running += 1,
                Err(e) => last_err = Some(e),
            }
            continue;
        }
        if running == 0 {
            return Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused")));
        }
        // Wake for the next attempt's turn, or the end of the budget.
        let wake = if next < order.len() { Some(next_start) } else { end };
        let got = match wake {
            Some(w) => rx.recv_timeout(w.saturating_duration_since(now)),
            None => rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected),
        };
        match got {
            Ok(Ok(won)) => return Ok(won),
            Ok(Err(e)) => {
                running -= 1;
                last_err = Some(e);
                // A failure hands its turn to the next address now.
                next_start = Instant::now();
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            // We hold a sender, so the channel cannot close.
            Err(mpsc::RecvTimeoutError::Disconnected) => unreachable!(),
        }
    }
}

fn connect_one(addr: SocketAddr, limit: Duration, no_delay: bool) -> io::Result<TcpStream> {
    let stream = kiri_common::dial::connect_timeout(&addr, limit)?;
    if no_delay {
        stream.set_nodelay(true)?;
    }
    Ok(stream)
}

fn dial_happy(details: &ConnectionDetails, addrs: &[SocketAddr], timeout: NextTimeout, stall: Duration) -> Result<TcpTransport, Error> {
    let config = details.config;
    let no_delay = config.no_delay();
    let budget = remaining(timeout)?;
    let stream = race(addrs, ATTEMPT_DELAY, budget, Arc::new(move |addr, limit| connect_one(addr, limit, no_delay)))
        .map_err(|e| if e.kind() == io::ErrorKind::TimedOut { Error::Timeout(timeout.reason) } else { Error::Io(e) })?;
    let transport = TcpTransport {
        stream: Arc::new(stream),
        buffers: LazyBuffers::new(config.input_buffer_size(), config.output_buffer_size()),
        timeout_read: None,
        timeout_write: None,
        stall,
    };
    (details.register_shutdown)(Arc::downgrade(&transport.stream) as Weak<dyn ShutdownHandle>)?;
    Ok(transport)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SocksTarget<'a> {
    V4(std::net::Ipv4Addr, u16),
    V6(std::net::Ipv6Addr, u16),
    Domain(&'a str, u16),
}

fn socks_target<'a>(uri: &'a ureq::http::Uri) -> Result<SocksTarget<'a>, Error> {
    let authority = uri
        .authority()
        .ok_or_else(|| Error::Io(io::Error::new(io::ErrorKind::InvalidInput, "missing target authority")))?;
    let default_port = match uri.scheme_str().map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("https") => 443,
        Some("http") => 80,
        _ => return Err(Error::Io(io::Error::new(io::ErrorKind::InvalidInput, "unsupported target scheme"))),
    };
    let port = uri.port_u16().unwrap_or(default_port);
    let host = authority.host().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err(Error::Io(io::Error::new(io::ErrorKind::InvalidInput, "empty target host")));
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => Ok(SocksTarget::V4(v4, port)),
        Ok(std::net::IpAddr::V6(v6)) => Ok(SocksTarget::V6(v6, port)),
        Err(_) => {
            if host.len() > u8::MAX as usize {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 domain name exceeds 255 bytes",
                )));
            }
            Ok(SocksTarget::Domain(host, port))
        }
    }
}

fn remaining_timeout(details: &ConnectionDetails) -> Result<NextTimeout, Error> {
    use ureq::unversioned::transport::time;
    let mut t = details.timeout;
    if !t.after.is_not_happening() {
        if let (time::Instant::Exact(start), time::Instant::Exact(now)) = (details.now, (details.current_time)()) {
            let elapsed = now.saturating_duration_since(start);
            t.after = (*t.after).saturating_sub(elapsed).into();
        }
        if t.after.is_zero() {
            return Err(Error::Timeout(t.reason));
        }
    }
    Ok(t)
}

/// Pure safe-Rust RFC 1928 SOCKS5 `CONNECT` handshake with optional RFC 1929
/// username/password authentication. Hostnames use `ATYP = 0x03` so DNS
/// resolution happens on the proxy side rather than locally.
fn socks5_handshake<S: Read + Write>(
    io: &mut S,
    username: Option<&str>,
    password: Option<&str>,
    target: SocksTarget<'_>,
) -> io::Result<()> {
    let has_creds = username.is_some() || password.is_some();
    if has_creds {
        let u = username.unwrap_or("");
        let p = password.unwrap_or("");
        if u.len() > u8::MAX as usize || p.len() > u8::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS5 username or password exceeds 255 bytes",
            ));
        }
        io.write_all(&[0x05, 0x02, 0x00, 0x02])?;
    } else {
        io.write_all(&[0x05, 0x01, 0x00])?;
    }
    io.flush()?;

    let mut method_reply = [0u8; 2];
    io.read_exact(&mut method_reply)?;
    if method_reply[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 greeting version"));
    }
    match (method_reply[1], has_creds) {
        (0x00, _) => {}
        (0x02, true) => {
            let u = username.unwrap_or("").as_bytes();
            let p = password.unwrap_or("").as_bytes();
            let mut auth = Vec::with_capacity(3 + u.len() + p.len());
            auth.push(0x01);
            auth.push(u.len() as u8);
            auth.extend_from_slice(u);
            auth.push(p.len() as u8);
            auth.extend_from_slice(p);
            io.write_all(&auth)?;
            io.flush()?;

            let mut auth_reply = [0u8; 2];
            io.read_exact(&mut auth_reply)?;
            if auth_reply[0] != 0x01 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 auth version"));
            }
            if auth_reply[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 proxy authentication failed",
                ));
            }
        }
        (0x02, false) | (0xff, false) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 proxy authentication required",
            ));
        }
        (0xff, true) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 proxy rejected offered authentication methods",
            ));
        }
        (m, _) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SOCKS5 proxy selected unsupported auth method 0x{m:02x}"),
            ));
        }
    }

    let mut req = Vec::with_capacity(64);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    let port = match target {
        SocksTarget::V4(v4, port) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
            port
        }
        SocksTarget::Domain(host, port) => {
            req.push(0x03);
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
            port
        }
        SocksTarget::V6(v6, port) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
            port
        }
    };
    req.extend_from_slice(&port.to_be_bytes());
    io.write_all(&req)?;
    io.flush()?;

    let mut head = [0u8; 4];
    io.read_exact(&mut head)?;
    if head[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 reply version"));
    }
    if head[1] != 0x00 {
        let reason = match head[1] {
            0x01 => "general SOCKS server failure",
            0x02 => "connection not allowed by ruleset",
            0x03 => "network unreachable",
            0x04 => "host unreachable",
            0x05 => "target host rejected connection",
            0x06 => "TTL expired",
            0x07 => "command not supported",
            0x08 => "address type not supported",
            code => return Err(io::Error::other(format!("SOCKS5 connect failed (code 0x{code:02x})"))),
        };
        return Err(io::Error::other(format!("SOCKS5 connect failed: {reason}")));
    }
    let addr_len = match head[3] {
        0x01 => 4usize,
        0x04 => 16usize,
        0x03 => {
            let mut len = [0u8; 1];
            io.read_exact(&mut len)?;
            len[0] as usize
        }
        atyp => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SOCKS5 bound address type 0x{atyp:02x}"),
            ));
        }
    };
    let mut discard = [0u8; u8::MAX as usize + 2];
    io.read_exact(&mut discard[..addr_len + 2])?;
    Ok(())
}

/// Connects through a configured `socks5://` or `socks5h://` proxy using
/// `dial` to establish the underlying TCP transport to the SOCKS5 server.
/// Honours `NO_PROXY` (`proxy.is_no_proxy(details.uri)`), returning `Ok(None)`
/// so the next TCP connector in the chain dials the target directly.
pub fn socks5_connect_with<In: Transport, Out: Transport>(
    details: &ConnectionDetails,
    chained: Option<In>,
    dial: impl FnOnce(&ResolvedSocketAddrs, NextTimeout) -> Result<Out, Error>,
) -> Result<Option<Either<In, Out>>, Error> {
    if chained.is_some() {
        return Ok(chained.map(Either::A));
    }
    let Some(proxy) = details.config.proxy() else {
        return Ok(None);
    };
    match proxy.protocol() {
        ProxyProtocol::Socks5 | ProxyProtocol::Socks5h => {}
        ProxyProtocol::Socks4 | ProxyProtocol::Socks4A => {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS4 proxies are not supported; use socks5:// or socks5h://",
            )));
        }
        _ => return Ok(None),
    }
    if proxy.is_no_proxy(details.uri) {
        return Ok(None);
    }
    let target = socks_target(details.uri)?;
    let proxy_addrs = details.resolver.resolve(proxy.uri(), details.config, remaining_timeout(details)?)?;
    let transport = dial(&proxy_addrs, remaining_timeout(details)?)?;
    let mut adapter = TransportAdapter::new(transport, details.current_time.clone());
    adapter.set_timeout(remaining_timeout(details)?);
    socks5_handshake(&mut adapter, proxy.username(), proxy.password(), target)?;
    Ok(Some(Either::B(adapter.into_inner())))
}

/// The SOCKS5 step of [`connector`].
#[derive(Debug)]
struct Socks5Connector {
    stall: Duration,
}

impl<In: Transport> Connector<In> for Socks5Connector {
    type Out = Either<In, TcpTransport>;

    fn connect(&self, details: &ConnectionDetails, chained: Option<In>) -> Result<Option<Self::Out>, Error> {
        let stall = self.stall;
        socks5_connect_with(details, chained, |addrs, timeout| dial_happy(details, addrs, timeout, stall))
    }
}

/// The TCP step of [`connector`].
#[derive(Debug)]
struct HappyConnector {
    stall: Duration,
}

impl<In: Transport> Connector<In> for HappyConnector {
    type Out = Either<In, TcpTransport>;

    fn connect(&self, details: &ConnectionDetails, chained: Option<In>) -> Result<Option<Self::Out>, Error> {
        // A proxy connector already made the connection.
        if chained.is_some() {
            return Ok(chained.map(Either::A));
        }
        Ok(Some(Either::B(dial_happy(details, &details.addrs, details.timeout, self.stall)?)))
    }
}

/// A plain TCP connection, as ureq's own `TcpTransport` (which it does not
/// export) handles one.
struct TcpTransport {
    /// Shared with the agent's shutdown handle, which holds it weakly.
    stream: Arc<TcpStream>,
    buffers: LazyBuffers,
    timeout_read: Option<Duration>,
    timeout_write: Option<Duration>,
    /// See [`STALL`].
    stall: Duration,
}

impl fmt::Debug for TcpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpTransport").field("addr", &self.stream.peer_addr().ok()).finish()
    }
}

/// The timeout left, or the error to give when it has run out.
fn remaining(timeout: NextTimeout) -> Result<Option<Duration>, Error> {
    if !timeout.after.is_not_happening() && timeout.after.is_zero() {
        return Err(Error::Timeout(timeout.reason));
    }
    Ok(timeout.not_zero().map(|t| *t))
}

/// `limit`, never longer than `stall`.
fn capped(limit: Option<Duration>, stall: Duration) -> Option<Duration> {
    Some(limit.map_or(stall, |l| l.min(stall)))
}

/// Socket I/O errors as ureq reports them: a timeout (which a socket
/// timeout shows as `WouldBlock` on some systems) names its reason.
fn io_error(e: io::Error, reason: Timeout) -> Error {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Error::Timeout(reason),
        _ => Error::Io(e),
    }
}

impl Transport for TcpTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), Error> {
        let timeout = timeout.for_write();
        let limit = capped(remaining(timeout)?, self.stall);
        if limit != self.timeout_write {
            self.stream.set_write_timeout(limit)?;
            self.timeout_write = limit;
        }
        crate::cancel::watch(&self.stream)?;
        let output = &self.buffers.output()[..amount];
        (&*self.stream).write_all(output).map_err(|e| io_error(e, timeout.reason))
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        let timeout = timeout.for_read();
        let limit = capped(remaining(timeout)?, self.stall);
        if limit != self.timeout_read {
            self.stream.set_read_timeout(limit)?;
            self.timeout_read = limit;
        }
        // A cancelled pull's reads end here, or at once if already waiting.
        crate::cancel::watch(&self.stream)?;
        let started = Instant::now();
        let input = self.buffers.input_append_buf();
        // Windows inside a cancellable pull: a cross-thread `shutdown` may
        // leave the blocking recv asleep (verified: it waited out its whole
        // timeout past the shutdown), so read nonblocking and check the
        // cancel switch at most every POLL. `limit` stays the one full
        // budget for this call: a poll that finds nothing loops on, it does
        // not end the read; only `limit` running out does. Everywhere else
        // the plain blocking read below keeps the socket timeout semantics
        // unchanged.
        if crate::cancel::polling() {
            self.stream.set_nonblocking(true)?;
            let result = loop {
                if crate::cancel::current_cancelled() {
                    break Err(Error::Io(io::Error::other("pull cancelled")));
                }
                match (&*self.stream).read(input) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    // Nothing yet: wait one poll, then check the switch again.
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        let left = limit.map(|l| l.saturating_sub(started.elapsed()));
                        if left.is_some_and(|l| l.is_zero()) {
                            break Err(Error::Timeout(timeout.reason));
                        }
                        std::thread::sleep(left.map_or(crate::cancel::POLL, |l| l.min(crate::cancel::POLL)));
                    }
                    // EOF, or a real error (a shutdown from the cancel side
                    // reads as ConnectionAborted/Reset): restore the mode,
                    // and report a cancelled pull as its own error.
                    Ok(n) => break Ok(n),
                    Err(_) if crate::cancel::current_cancelled() => {
                        break Err(Error::Io(io::Error::other("pull cancelled")));
                    }
                    Err(e) => break Err(io_error(e, timeout.reason)),
                }
            };
            let restore = self.stream.set_nonblocking(false);
            let amount = result?;
            restore?;
            self.buffers.input_appended(amount);
            return Ok(amount > 0);
        }
        let amount = loop {
            match (&*self.stream).read(input) {
                // A signal: Linux does not restart a socket read that has a
                // timeout, so go again with what is left of it.
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    let Some(limit) = limit else {
                        return Err(Error::Io(e));
                    };
                    let left = limit.saturating_sub(started.elapsed());
                    if left.is_zero() {
                        return Err(Error::Timeout(timeout.reason));
                    }
                    self.stream.set_read_timeout(Some(left))?;
                    self.timeout_read = Some(left);
                }
                result => {
                    break result.map_err(|e| {
                        if crate::cancel::current_cancelled()
                            && matches!(
                                e.kind(),
                                io::ErrorKind::TimedOut
                                    | io::ErrorKind::WouldBlock
                                    | io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::ConnectionAborted
                                    | io::ErrorKind::BrokenPipe
                            )
                        {
                            Error::Io(io::Error::other("pull cancelled"))
                        } else {
                            io_error(e, timeout.reason)
                        }
                    })?;
                }
            }
        };
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        // Nothing should be waiting on an idle connection: a byte means the
        // server sent something unasked, an error or EOF that it closed.
        let stream = &*self.stream;
        if stream.set_nonblocking(true).is_err() {
            return false;
        }
        let open = matches!((&*self.stream).read(&mut [0]), Err(e) if e.kind() == io::ErrorKind::WouldBlock);
        open && stream.set_nonblocking(false).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn families_take_turns_led_by_the_first() {
        let got = interleave(&[addr("[2001:db8::1]:443"), addr("[2001:db8::2]:443"), addr("[2001:db8::3]:443"), addr("192.0.2.1:443"), addr("192.0.2.2:443")]);
        let want = [addr("[2001:db8::1]:443"), addr("192.0.2.1:443"), addr("[2001:db8::2]:443"), addr("192.0.2.2:443"), addr("[2001:db8::3]:443")];
        assert_eq!(got, want);
        // The resolver put IPv4 first: it leads.
        let got = interleave(&[addr("192.0.2.1:443"), addr("[2001:db8::1]:443"), addr("[2001:db8::2]:443")]);
        assert_eq!(got, [addr("192.0.2.1:443"), addr("[2001:db8::1]:443"), addr("[2001:db8::2]:443")]);
        assert_eq!(interleave(&[addr("192.0.2.1:443")]), [addr("192.0.2.1:443")]);
        assert!(interleave(&[]).is_empty());
    }

    /// A fake connect: IPv6 per `v6`, IPv4 connects after 20 ms.
    fn fake(v6: fn(Duration) -> io::Result<SocketAddr>) -> Arc<Attempt<SocketAddr>> {
        Arc::new(move |a: SocketAddr, limit| {
            if a.is_ipv6() {
                v6(limit).map(|_| a)
            } else {
                thread::sleep(Duration::from_millis(20));
                Ok(a)
            }
        })
    }

    #[test]
    fn an_unreachable_ipv6_hands_over_to_ipv4_at_once() {
        let addrs = [addr("[2001:db8::1]:443"), addr("[2001:db8::2]:443"), addr("192.0.2.1:443")];
        let start = Instant::now();
        let delay = Duration::from_secs(10);
        let won = race(&addrs, delay, Some(Duration::from_secs(60)), fake(|_| Err(io::ErrorKind::NetworkUnreachable.into()))).unwrap();
        assert_eq!(won, addr("192.0.2.1:443"));
        // The delay was not waited out: the failure started the next attempt.
        assert!(start.elapsed() < delay, "{:?}", start.elapsed());
    }

    #[test]
    fn a_silent_ipv6_gives_ipv4_its_turn_after_the_delay() {
        let addrs = [addr("[2001:db8::1]:443"), addr("192.0.2.1:443")];
        let start = Instant::now();
        let won = race(
            &addrs,
            ATTEMPT_DELAY,
            Some(Duration::from_secs(15)),
            fake(|limit| {
                // A dropped SYN: nothing until the attempt's timeout.
                thread::sleep(limit.min(Duration::from_secs(3)));
                Err(io::ErrorKind::TimedOut.into())
            }),
        )
        .unwrap();
        assert_eq!(won, addr("192.0.2.1:443"));
        let took = start.elapsed();
        assert!(took >= ATTEMPT_DELAY && took < Duration::from_secs(3), "{took:?}");
    }

    #[test]
    fn a_working_ipv6_wins_before_ipv4_starts() {
        let addrs = [addr("[2001:db8::1]:443"), addr("192.0.2.1:443")];
        let tried = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = tried.clone();
        let won = race(
            &addrs,
            ATTEMPT_DELAY,
            None,
            Arc::new(move |a: SocketAddr, _| {
                seen.lock().unwrap().push(a);
                Ok(a)
            }),
        )
        .unwrap();
        assert_eq!(won, addr("[2001:db8::1]:443"));
        assert_eq!(*tried.lock().unwrap(), [won]);
    }

    #[test]
    fn every_address_failing_reports_the_last_error() {
        let addrs = [addr("[2001:db8::1]:443"), addr("192.0.2.1:443")];
        let err = race(&addrs, ATTEMPT_DELAY, None, Arc::new(|_, _| Err::<(), _>(io::ErrorKind::ConnectionRefused.into()))).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[test]
    fn the_budget_bounds_the_whole_race() {
        let addrs = [addr("[2001:db8::1]:443"), addr("192.0.2.1:443")];
        let start = Instant::now();
        let err = race(
            &addrs,
            Duration::from_millis(50),
            Some(Duration::from_millis(300)),
            Arc::new(|_, limit| {
                thread::sleep(limit);
                Err::<(), _>(io::ErrorKind::TimedOut.into())
            }),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(1), "{:?}", start.elapsed());
    }

    #[test]
    fn connects_past_a_refused_address_for_real() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap();
        // A port just freed: nothing listens there, so it is refused (or,
        // without IPv6 on loopback, unavailable); either way, move on.
        let closed = TcpListener::bind("[::1]:0").ok().map(|l| l.local_addr().unwrap()).unwrap_or(addr("[::1]:9"));
        let stream = race(&[closed, open], ATTEMPT_DELAY, Some(Duration::from_secs(5)), Arc::new(|a, limit| connect_one(a, limit, true))).unwrap();
        assert_eq!(stream.peer_addr().unwrap(), open);
    }
}
