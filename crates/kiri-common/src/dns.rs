//! The answers of `*.kiri.local`, for the DNS server each system runs on
//! loopback.

/// The domain Kiri answers for.
pub const SUFFIX: &str = "kiri.local";

/// One reply for one query: A → 127.0.0.1 under kiri.local, kept `ttl`
/// seconds, an empty answer for other types there (so AAAA falls back to A),
/// REFUSED elsewhere.
pub fn answer(q: &[u8], ttl: u32) -> Option<Vec<u8>> {
    if q.len() < 12 || q[2] & 0x80 != 0 || u16::from_be_bytes([q[4], q[5]]) != 1 {
        return None;
    }
    // The question: labels, then type and class.
    let mut i = 12;
    let mut labels = Vec::new();
    loop {
        let len = *q.get(i)? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        labels.push(String::from_utf8_lossy(q.get(i..i + len)?).to_ascii_lowercase());
        i += len;
    }
    let qtype = u16::from_be_bytes([*q.get(i)?, *q.get(i + 1)?]);
    let question = q.get(12..i + 4)?;
    let name = labels.join(".");
    let ours = name == SUFFIX || name.ends_with(&format!(".{SUFFIX}"));
    let a = ours && qtype == 1;
    let mut r = Vec::with_capacity(question.len() + 28);
    r.extend_from_slice(&q[..2]);
    // Response, the query's opcode and RD, authoritative; REFUSED if not ours.
    r.extend_from_slice(&[0x84 | (q[2] & 0x79), if ours { 0 } else { 5 }]);
    r.extend_from_slice(&[0, 1, 0, u8::from(a), 0, 0, 0, 0]);
    r.extend_from_slice(question);
    if a {
        // The name (a pointer to the question's), A, IN, TTL, 127.0.0.1.
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&[0, 4, 127, 0, 0, 1]);
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::answer;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        q
    }

    #[test]
    fn answers_kiri_local_only() {
        let r = answer(&query("Web.Kiri.Local", 1), 60).unwrap();
        assert_eq!((&r[..4], r[7]), (&[0x12, 0x34, 0x85, 0][..], 1));
        assert_eq!(&r[r.len() - 10..], &[0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
        let aaaa = answer(&query("web.kiri.local", 28), 60).unwrap();
        assert_eq!((aaaa[3], aaaa[7]), (0, 0));
        for other in ["example.com", "notkiri.local", "evil.kiri.local.example.com"] {
            assert_eq!(answer(&query(other, 1), 60).unwrap()[3], 5, "{other}");
        }
        assert!(answer(&[0; 5], 60).is_none());
        assert!(answer(&r, 60).is_none(), "a reply is not a query");
    }
}
