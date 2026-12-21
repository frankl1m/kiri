//! Reading a small file another process writes.

use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// The text of `path`, opened with the extra open(2) `flags`. `None` if it is
/// missing, over `max` bytes or not UTF-8; never more than that is read.
pub fn read_text(path: &Path, flags: i32, max: usize) -> io::Result<Option<String>> {
    let f = match OpenOptions::new().read(true).custom_flags(flags).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut buf = Vec::new();
    f.take(max as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > max {
        return Ok(None);
    }
    Ok(String::from_utf8(buf).ok())
}

#[cfg(test)]
mod tests {
    use super::read_text;

    #[test]
    fn only_a_small_utf8_file_is_read() {
        let p = std::env::temp_dir().join(format!("kiri-smallfile-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        assert_eq!(read_text(&p, 0, 4).unwrap(), None, "missing");
        std::fs::write(&p, "1234").unwrap();
        assert_eq!(read_text(&p, 0, 4).unwrap().as_deref(), Some("1234"));
        assert_eq!(read_text(&p, 0, 3).unwrap(), None, "too big");
        std::fs::write(&p, [0xff]).unwrap();
        assert_eq!(read_text(&p, 0, 4).unwrap(), None, "not UTF-8");
        std::fs::remove_file(&p).unwrap();
        assert!(read_text(&std::env::temp_dir(), 0, 4).is_err(), "a folder");
    }
}
