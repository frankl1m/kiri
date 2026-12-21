//! Text made safe inside a POSIX shell command or in markup.

/// `s` as one sh word, in single quotes.
pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// `s` as text or a quoted value in XML or HTML.
pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    #[test]
    fn quotes_one_word() {
        assert_eq!(super::quote("/Users/o'neil/.kiri"), r"'/Users/o'\''neil/.kiri'");
        assert_eq!(super::quote("$(id) `id` \"x\""), "'$(id) `id` \"x\"'");
        assert_eq!(super::quote(""), "''");
    }

    #[test]
    fn markup_stays_text() {
        assert_eq!(super::xml_escape(r#"<a b="c">&lt;"#), "&lt;a b=&quot;c&quot;&gt;&amp;lt;");
    }
}
