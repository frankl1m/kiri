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

#[cfg(all(test, unix))]
mod tests {
    use super::*;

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
