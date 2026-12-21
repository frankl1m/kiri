//! Percent-encoding, for the paths and queries Kiri's programs send each other.

/// `s` with every byte but a-z, A-Z, 0-9 and those in `keep` as `%XX`.
pub fn escape(s: &str, keep: &[u8]) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || keep.contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// One value of a query: only what never means anything there stays.
pub fn escape_query(s: &str) -> String {
    escape(s, b"-._~")
}

/// Percent-decodes `s`; `+` is a space if `plus_space`. An invalid escape
/// stays written.
pub fn unescape(s: &str, plus_space: bool) -> String {
    let b = s.as_bytes();
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' if plus_space => out.push(b' '),
            b'%' if i + 2 < b.len() && hex(b[i + 1]).is_some() && hex(b[i + 2]).is_some() => {
                out.push(hex(b[i + 1]).unwrap_or(0) << 4 | hex(b[i + 2]).unwrap_or(0));
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_escaped_comes_back() {
        assert_eq!(escape_query("a-b._~c/d:e@f g+ñ"), "a-b._~c%2Fd%3Ae%40f%20g%2B%C3%B1");
        assert_eq!(escape("/a b", b"/"), "/a%20b");
        for s in ["", "a b+c%zz/ñ", "100%"] {
            assert_eq!(unescape(&escape_query(s), true), s);
            assert_eq!(unescape(&escape_query(s), false), s);
        }
        assert_eq!((unescape("a+b%", true), unescape("a+b%2", false)), ("a b%".into(), "a+b%2".into()));
    }
}
