//! Text for a POSIX shell.

/// `s` as one sh word, in single quotes.
pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn quotes_one_word() {
        assert_eq!(super::quote("/Users/o'neil/.kiri"), r"'/Users/o'\''neil/.kiri'");
        assert_eq!(super::quote("$(id) `id` \"x\""), "'$(id) `id` \"x\"'");
        assert_eq!(super::quote(""), "''");
    }
}
