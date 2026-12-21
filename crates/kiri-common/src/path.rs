//! Paths, changed as text: nothing here looks at the disk.

use std::path::{Path, PathBuf};

/// Normalizes `path` lexically by collapsing `//`, `.`, and `..`.
pub fn lexical_clean(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut parts: Vec<Component<'_>> = Vec::new();
    let mut is_abs = false;
    for c in path.components() {
        match c {
            Component::RootDir => {
                is_abs = true;
                parts.clear();
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(parts.last(), Some(Component::Normal(_))) {
                    parts.pop();
                } else if !is_abs {
                    parts.push(c);
                }
            }
            Component::Normal(_) | Component::Prefix(_) => parts.push(c),
        }
    }
    let mut out = PathBuf::new();
    if is_abs {
        out.push("/");
    }
    for p in parts {
        out.push(p.as_os_str());
    }
    out
}

/// Whether a volume's `Subpath` stays inside the volume, by the rules of Go's
/// `filepath.IsLocal` plus separator and wire control-character guards:
/// - must be relative (no leading `/`)
/// - no Windows backslashes or NUL/tab/CR/LF control characters
/// - no `..` path traversal segment that escapes above the volume root
pub fn local_subpath(subpath: &str) -> bool {
    if subpath.is_empty()
        || subpath.starts_with('/')
        || subpath.bytes().any(|b| matches!(b, b'\\' | b'\0' | b'\t' | b'\n' | b'\r'))
    {
        return false;
    }
    let mut depth = 0usize;
    for seg in subpath.split('/') {
        match seg {
            "" | "." => {}
            ".." => match depth.checked_sub(1) {
                Some(d) => depth = d,
                None => return false,
            },
            _ => depth += 1,
        }
    }
    true
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_subpath_never_leaves_its_volume() {
        for ok in ["a", "a/b", "a/../b", "./a", "a//b"] {
            assert!(local_subpath(ok), "{ok}");
        }
        for bad in ["", "/a", "..", "a/../..", "a\\b", "a\0", "a\tb", "a\nb", "a\rb"] {
            assert!(!local_subpath(bad), "{bad:?}");
        }
    }

    #[test]
    fn dots_and_double_slashes_go_and_an_absolute_path_never_leaves_the_root() {
        for (from, to) in [
            ("/a//b/./c", "/a/b/c"),
            ("/a/b/../c/", "/a/c"),
            ("/../../etc", "/etc"),
            ("/", "/"),
            ("a/../../b", "../b"),
        ] {
            assert_eq!(lexical_clean(Path::new(from)), Path::new(to), "{from}");
        }
    }
}
