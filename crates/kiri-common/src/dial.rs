//! Connecting to a port of this machine.

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// `TcpStream::connect_timeout`, but a closed port is always refused (see
/// [`not_itself`]).
pub fn connect_timeout(addr: &SocketAddr, wait: Duration) -> io::Result<TcpStream> {
    not_itself(TcpStream::connect_timeout(addr, wait)?)
}

/// `s`, just connected, unless it reached itself. The system can give a
/// connection the very port it calls as its own; TCP then connects it to
/// itself, and it looks like a service that sends back what it gets. Nobody
/// listens there: a listener would hold the port.
pub fn not_itself(s: TcpStream) -> io::Result<TcpStream> {
    match (s.local_addr(), s.peer_addr()) {
        (Ok(a), Ok(b)) if a == b => Err(io::Error::new(io::ErrorKind::ConnectionRefused, ITSELF)),
        // Also when it can't tell, as a peer that has left already: it was open.
        _ => Ok(s),
    }
}

const ITSELF: &str = "connection refused (it reached itself)";

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::{Domain, Socket, Type};
    use std::net::TcpListener;

    #[test]
    fn an_open_port_connects_and_a_closed_one_is_refused() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        connect_timeout(&addr, Duration::from_secs(5)).unwrap();
        drop(l);
        assert_eq!(connect_timeout(&addr, Duration::from_secs(5)).unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
    }

    /// A socket that calls its own address always reaches itself. macOS
    /// refuses that by itself on IPv4, not on IPv6.
    #[test]
    fn a_connection_that_reaches_itself_is_refused() {
        let mut met = 0;
        for ip in ["127.0.0.1", "::1"] {
            let addr = SocketAddr::new(ip.parse().unwrap(), 0);
            let s = Socket::new(Domain::for_address(addr), Type::STREAM, None).and_then(|s| s.bind(&addr.into()).map(|()| s));
            let Ok(s) = s else { continue }; // No IPv6 here.
            if s.connect(&s.local_addr().unwrap()).is_err() {
                assert!(cfg!(target_os = "macos") && addr.is_ipv4(), "{ip} did not reach itself");
                continue;
            }
            met += 1;
            let e = not_itself(s.into()).expect_err("a closed port looked open");
            assert_eq!((e.kind(), e.to_string().as_str()), (io::ErrorKind::ConnectionRefused, ITSELF));
        }
        assert!(met > 0, "no connection met itself: nothing was tested");
    }

    /// The same as it happens by itself: Linux gives a destination's
    /// connections one port after another, almost in order, so calling a
    /// closed one of them soon goes round to it.
    #[cfg(target_os = "linux")]
    #[test]
    fn calling_a_closed_port_again_and_again_never_opens_it() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        // One the system gives to callers: its range may be all odd or even first.
        let given = TcpStream::connect(l.local_addr().unwrap()).unwrap().local_addr().unwrap();
        drop(l);
        let end = std::time::Instant::now() + Duration::from_secs(20);
        while connect_timeout(&given, Duration::from_secs(5)).expect_err("a closed port looked open").to_string() != ITSELF {
            assert!(std::time::Instant::now() < end, "no connection met itself: nothing was tested");
        }
    }
}
