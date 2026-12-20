//! Connecting to a port of this machine.

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// `TcpStream::connect_timeout`, but a closed port is always refused. The
/// system can give the connection that very port as its own; TCP then
/// connects it to itself, and it looks like a service that sends back what
/// it gets. Nobody listens there: a listener would hold the port.
pub fn connect_timeout(addr: &SocketAddr, wait: Duration) -> io::Result<TcpStream> {
    let s = TcpStream::connect_timeout(addr, wait)?;
    if s.local_addr()? == s.peer_addr()? {
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused, ITSELF));
    }
    Ok(s)
}

const ITSELF: &str = "connection refused (it reached itself)";

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn an_open_port_connects_and_a_closed_one_is_refused() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        connect_timeout(&addr, Duration::from_secs(5)).unwrap();
        drop(l);
        assert_eq!(connect_timeout(&addr, Duration::from_secs(5)).unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
    }

    /// Linux gives a destination's connections one port after another, almost
    /// in order, so calling a closed port soon goes round to it. Windows
    /// does the same for all, but takes 2 s to refuse each: from threads,
    /// and with a port just ahead.
    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn a_connection_that_reaches_itself_is_refused() {
        let itself = |addr: SocketAddr| {
            let e = connect_timeout(&addr, Duration::from_secs(5)).expect_err("a closed port looked open");
            e.to_string() == ITSELF
        };
        let free = || TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let met = if cfg!(windows) {
            (0..5).any(|_| {
                let mut addr = free();
                addr.set_port(addr.port().checked_add(40).unwrap_or(49_200));
                let calls: Vec<_> = (0..200).map(|_| std::thread::spawn(move || itself(addr))).collect();
                calls.into_iter().map(|c| c.join().unwrap()).fold(false, |a, b| a | b)
            })
        } else {
            let mut addr = free();
            addr.set_port(addr.port() & !1);
            (0..1_000_000).any(|_| itself(addr))
        };
        assert!(met, "no connection met itself: nothing was tested");
    }
}
