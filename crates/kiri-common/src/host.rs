//! What a plugin may be called, the host names it may have the window open,
//! and the name of a WSL distro.

/// Strips embedded UTF-16 NULs (`\0`), byte-order marks (`\u{feff}`), and
/// surrounding whitespace from a persisted WSL distro name.
pub fn clean_distro_name(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|&c| c != '\0' && c != '\u{feff}').collect();
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// A public DNS host name: at least two lowercase a-z/0-9/"-" labels with no
/// leading or trailing "-", a last label of at least two a-z letters or an
/// `xn--` IDN top level, no `localhost`, `localhost4` or `localhost6` label,
/// and not `.localdomain`, `.localhost`, `.local`, `.internal`, `.lan`,
/// `.home`, `.corp`, `home.arpa` or `.home.arpa`.
pub fn public_host(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    if s.len() > 253 || labels.len() < 2 {
        return false;
    }
    let valid_label = |l: &&str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
            && !matches!(*l, "localhost" | "localhost4" | "localhost6")
    };
    if !labels.iter().all(valid_label) {
        return false;
    }
    let Some(&tld) = labels.last() else {
        return false;
    };
    let valid_tld = (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase()))
        || tld
            .strip_prefix("xn--")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
    valid_tld
        && !matches!(tld, "localdomain" | "localhost" | "local" | "internal" | "lan" | "home" | "corp")
        && s != "home.arpa"
        && !s.ends_with(".home.arpa")
}

/// A plugin's id: `a-z 0-9 -`, starting with a letter or digit: an id safe as a file name.
pub fn valid_plugin_id(s: &str) -> bool {
    (2..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && !s.starts_with('-') && !s.ends_with('-')
}
