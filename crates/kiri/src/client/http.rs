//! HTTP as the engine's clients read and write it, over any connection: the
//! unix socket and the CLI's pipe (client.rs), and the Windows app's pipe
//! (crates/kiri-win, by `#[path]`). Opening the connection is each one's own,
//! and so is `NO_STATUS`, what it says when the answer isn't HTTP.

use std::io::{self, BufRead, BufReader, Read, Write};

use serde_json::Value;

use super::NO_STATUS;

/// An answer: status and body.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    /// The daemon's `{"message": …}` on failure, or the body as text, trimmed;
    /// `HTTP <status>` when that is blank.
    pub fn error(&self) -> String {
        let json = self.json();
        let text = String::from_utf8_lossy(&self.body);
        match json["message"].as_str().unwrap_or(&text).trim() {
            "" => format!("HTTP {}", self.status),
            said => said.to_owned(),
        }
    }

    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// A value for the request line or a header must not carry a line break, or
/// it would inject headers or a second request.
pub fn line_safe(v: &str) -> io::Result<()> {
    if v.contains(['\r', '\n']) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "request contains a line break"));
    }
    Ok(())
}

/// The status line and the headers that matter here: the status, the body's
/// length, and whether it is chunked.
pub fn head(r: &mut impl BufRead) -> io::Result<(u16, Option<usize>, bool)> {
    let mut line = String::new();
    r.read_line(&mut line)?;
    let status = line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, NO_STATUS))?;
    let (mut len, mut chunked) = (None, false);
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            break;
        }
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            match k.to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().ok(),
                "transfer-encoding" => chunked = v.trim().eq_ignore_ascii_case("chunked"),
                _ => {}
            }
        }
    }
    Ok((status, len, chunked))
}

/// Reads one chunk of a chunked body; `None` at the end.
pub fn chunk(r: &mut impl BufRead) -> io::Result<Option<Vec<u8>>> {
    let mut line = String::new();
    if r.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let n = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk"))?;
    if n == 0 {
        return Ok(None);
    }
    let mut buf = vec![0; n + 2];
    r.read_exact(&mut buf)?;
    buf.truncate(n);
    Ok(Some(buf))
}

/// The answer to a request just sent; the whole body is read, chunked or not.
pub fn answer(s: impl Read) -> io::Result<Response> {
    let mut r = BufReader::new(s);
    let (status, len, chunked) = head(&mut r)?;
    let mut body = Vec::new();
    // These never have a body, and the daemon keeps the connection open.
    if status == 204 || status == 304 {
        return Ok(Response { status, body });
    }
    if chunked {
        while let Some(c) = chunk(&mut r)? {
            body.extend_from_slice(&c);
        }
    } else if let Some(n) = len {
        body.resize(n, 0);
        r.read_exact(&mut body)?;
    } else {
        r.read_to_end(&mut body)?;
    }
    Ok(Response { status, body })
}

/// Reads an answer that is JSON lines arriving over time, giving each to
/// `on_line` as it comes; returns the HTTP status.
pub fn lines(s: impl Read, on_line: impl FnMut(Value)) -> io::Result<u16> {
    let mut on_line = on_line;
    let mut r = BufReader::new(s);
    let (status, len, chunked) = head(&mut r)?;
    let mut pending = Vec::new();
    let mut each = |pending: &mut Vec<u8>| {
        drain_lines(pending, |v| {
            on_line(v);
            true
        });
    };
    if chunked {
        while let Some(c) = chunk(&mut r)? {
            pending.extend_from_slice(&c);
            each(&mut pending);
        }
    } else if let Some(n) = len {
        pending.resize(n, 0);
        r.read_exact(&mut pending)?;
    } else if status != 204 {
        r.read_to_end(&mut pending)?;
    }
    // A last line with no newline, or a plain error body.
    pending.push(b'\n');
    each(&mut pending);
    Ok(status)
}

/// Gives `on_event` the JSON lines of the chunks `next` reads, until they
/// end or it returns false.
pub fn events(mut next: impl FnMut() -> io::Result<Option<Vec<u8>>>, mut on_event: impl FnMut(Value) -> bool) -> io::Result<()> {
    let mut pending = Vec::new();
    while let Some(c) = next()? {
        pending.extend_from_slice(&c);
        if !drain_lines(&mut pending, &mut on_event) {
            break;
        }
    }
    Ok(())
}

/// Takes the whole lines out of `pending`, giving `on_line` each that is
/// JSON; false once it returns false. A buffer a long line grew is given back.
fn drain_lines(pending: &mut Vec<u8>, mut on_line: impl FnMut(Value) -> bool) -> bool {
    while let Some(i) = pending.iter().position(|&b| b == b'\n') {
        let line: Vec<u8> = pending.drain(..=i).collect();
        if let Ok(v) = serde_json::from_slice::<Value>(&line)
            && !on_line(v)
        {
            return false;
        }
    }
    if pending.is_empty() && pending.capacity() > 64 * 1024 {
        pending.shrink_to(16 * 1024);
    }
    true
}

/// Writes a body chunked, in chunks of up to 256 KiB, and ends it only when
/// `write` succeeds.
pub fn stream_body(to: impl Write, write: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> io::Result<()> {
    let mut body = io::BufWriter::with_capacity(256 << 10, Chunked(to));
    write(&mut body)?;
    let mut chunked = body.into_inner().map_err(io::IntoInnerError::into_error)?;
    chunked.0.write_all(b"0\r\n\r\n")?;
    chunked.0.flush()
}

/// Whether a write failed because the other end closed: the daemon may
/// have answered before reading the whole body.
pub fn refused(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted)
}

/// HTTP/1.1 chunked transfer coding: each write is one chunk.
struct Chunked<W: Write>(W);

impl<W: Write> Write for Chunked<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        write!(self.0, "{:x}\r\n", buf.len())?;
        self.0.write_all(buf)?;
        self.0.write_all(b"\r\n")?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Kiri's own version from a `/version` answer: `KiriVersion`, or `Version`
/// from an engine older than that field (it reported Kiri's version there;
/// it is now the Docker Engine version clients gate on).
pub fn kiri_version(version: &Value) -> Option<&str> {
    version["KiriVersion"].as_str().or_else(|| version["Version"].as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `kiri import` streams a container's writable layer (#410): the body
    /// is chunked, and ended only when all of it was written, so the daemon
    /// never takes a copy cut short for a whole one.
    #[test]
    fn a_streamed_body_is_chunked_and_ended_only_when_whole() {
        let mut wire = Vec::new();
        stream_body(&mut wire, |w| {
            w.write_all(b"hello")?;
            w.write_all(b" world")
        })
        .unwrap();
        assert_eq!(wire, b"b\r\nhello world\r\n0\r\n\r\n");
        let mut wire = Vec::new();
        let e = stream_body(&mut wire, |w| {
            w.write_all(b"part")?;
            Err(io::Error::other("the source failed"))
        })
        .unwrap_err();
        assert_eq!(e.to_string(), "the source failed");
        assert!(!wire.ends_with(b"0\r\n\r\n"), "{:?}", String::from_utf8_lossy(&wire));
        assert!(refused(&io::Error::from(io::ErrorKind::BrokenPipe)) && !refused(&io::Error::other("x")));
    }

    #[test]
    fn response_error_falls_back_to_http_status_when_message_or_body_is_empty() {

        let resp = |status: u16, body: &[u8]| Response { status, body: body.to_vec() };
        assert_eq!(resp(500, b"").error(), "HTTP 500");
        assert_eq!(resp(502, b"   \r\n\t ").error(), "HTTP 502");
        assert_eq!(resp(500, br#"{"message":""}"#).error(), "HTTP 500");
        assert_eq!(resp(503, br#"{"message":"   "}"#).error(), "HTTP 503");
        assert_eq!(resp(404, br#"{"message":"No such container: web"}"#).error(), "No such container: web");
        assert_eq!(resp(400, b"plain failure").error(), "plain failure");
        // No stray spaces or line ends around what the window or the terminal shows.
        assert_eq!(resp(409, br#"{"message":"  port is already allocated \n"}"#).error(), "port is already allocated");
        assert_eq!(resp(502, b"  bad gateway\r\n").error(), "bad gateway");
        assert_eq!(resp(401, br#"{"error":"unauthorized"}"#).error(), r#"{"error":"unauthorized"}"#);
    }

    #[test]
    fn json_lines_come_whole_whatever_the_chunks() {
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n{\"a\":1\r\n9\r\n}\nnot\n{\"b\r\n4\r\n\":2}\r\n0\r\n\r\n";
        let mut got = Vec::new();
        assert_eq!(lines(&wire[..], |v| got.push(v.to_string())).unwrap(), 200);
        assert_eq!(got, [r#"{"a":1}"#, r#"{"b":2}"#], "the last one has no newline");
        // An error body that isn't lines comes as one value.
        let mut got = Vec::new();
        assert_eq!(lines(&b"HTTP/1.1 404 Not Found\r\nContent-Length: 15\r\n\r\n{\"message\":\"x\"}"[..], |v| got.push(v.to_string())).unwrap(), 404);
        assert_eq!(got, [r#"{"message":"x"}"#]);

        let mut chunks = vec![Some(b"{\"n\":1}\n{\"n\":2}\n".to_vec()), Some(b"{\"n\":3}\n".to_vec()), None].into_iter();
        let mut seen = 0;
        events(
            || Ok(chunks.next().flatten()),
            |_| {
                seen += 1;
                seen < 2
            },
        )
        .unwrap();
        assert_eq!(seen, 2, "it stops when told to");
        assert_eq!(answer(&b"nonsense\r\n\r\n"[..]).unwrap_err().to_string(), NO_STATUS);
    }
}
