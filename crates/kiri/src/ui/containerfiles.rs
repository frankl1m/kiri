//! A container's files through the engine's API, for the Files tab where
//! they aren't on the host: a Linux host has no `~/Kiri` mount (#1346). As
//! kiri-win reads them, a folder is listed with `stat` in the running
//! container, and a file is read as `docker cp` reads it, so a stopped
//! container's files can be read too. A file is streamed: a preview reads
//! no more than it shows, and a download is never held in memory.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use serde_json::{Value, json};

use crate::client;

/// `link|type|size|mtime|name` for each entry of the folder `$1`, the name
/// last as it may hold `|`; a link's type, size and time are its target's.
const LIST: &str = r#"cd -- "$1" || exit 2
for f in .* *; do
  case "$f" in .|..) continue;; esac
  [ -e "$f" ] || [ -L "$f" ] || continue
  if [ -L "$f" ]; then l=L; else l=-; fi
  s=$(stat -L -c '%F|%s|%Y' -- "$f" 2>/dev/null || stat -c '%F|%s|%Y' -- "$f") && printf '%s|%s|%s\n' "$l" "$s" "$f"
done"#;

/// Links followed from the file asked for before giving up.
const MAX_LINKS: usize = 8;

/// A container's name or ID as the engine takes it in a URL.
fn container(name: &str) -> io::Result<&str> {
    let ok = !name.is_empty() && !name.starts_with(['.', '-']) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    ok.then_some(name).ok_or_else(|| io::Error::other("not a container name"))
}

/// A path inside the container as the page gives it, absolute and with
/// plain components only (no `..`).
fn container_path(path: &str) -> io::Result<String> {
    let rel = Path::new(path.trim_start_matches('/'));
    let parts: Option<Vec<&str>> = rel
        .components()
        .map(|c| match c {
            Component::Normal(p) => p.to_str(),
            _ => None,
        })
        .collect();
    parts.map(|p| format!("/{}", p.join("/"))).ok_or_else(|| io::Error::other("not a path in the container"))
}

/// The folder's entries, folders first, as the Files tab shows them.
pub fn list(name: &str, path: &str) -> io::Result<Vec<Value>> {
    let dir = container_path(path)?;
    match client::exec(container(name)?, &["sh", "-c", LIST, "sh", &dir]) {
        Ok((0, out)) => Ok(listing(&out)),
        Ok((_, out)) => Err(io::Error::other(if out.trim().is_empty() { "cannot open this folder".to_owned() } else { out.trim().to_owned() })),
        Err(e) => Err(io::Error::other(format!("{e} (a container's files can be browsed while it runs)"))),
    }
}

/// [`LIST`]'s output as entries; lines that aren't its are left out.
fn listing(out: &str) -> Vec<Value> {
    let mut entries: Vec<Value> = out
        .lines()
        .filter_map(|l| {
            let l = l.strip_suffix('\r').unwrap_or(l);
            let mut p = l.splitn(5, '|');
            let (link, kind, size, mtime, name) = (p.next()?, p.next()?, p.next()?, p.next()?, p.next()?);
            if !matches!(link, "L" | "-") || name.is_empty() {
                return None;
            }
            Some(json!({"name": name, "dir": kind == "directory", "size": size.parse::<u64>().ok()?, "mtime": mtime.parse::<u64>().unwrap_or(0), "link": link == "L"}))
        })
        .collect();
    entries.sort_by(|a, b| b["dir"].as_bool().cmp(&a["dir"].as_bool()).then_with(|| a["name"].as_str().cmp(&b["name"].as_str())));
    entries
}

/// The file's text, or `None` when it is binary or larger than `max`, in
/// which case no more than its archive header is read.
pub fn read_text(name: &str, path: &str, max: u64) -> io::Result<Option<String>> {
    let (mut body, size) = open(name, path)?;
    if size > max {
        return Ok(None);
    }
    let mut bytes = vec![0; usize::try_from(size).map_err(io::Error::other)?];
    body.read_exact(&mut bytes)?;
    Ok(String::from_utf8(bytes).ok().filter(|t| !t.contains('\0')))
}

/// Strips control characters, Unicode bidi override/isolate characters (such as
/// U+202E right-to-left override), and path separators from a container filename
/// before saving it into Downloads.
fn sanitize_download_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| {
            !c.is_control()
                && c != '/'
                && c != '\0'
                && !matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}')
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "file".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Saves the file into `downloads` under its own name, or `name 2.ext`
/// (then 3…) when one is there already, and says where.
pub fn download(name: &str, path: &str, downloads: &Path) -> io::Result<PathBuf> {
    let raw_leaf = container_path(path)?.rsplit('/').next().unwrap_or_default().to_owned();
    if raw_leaf.is_empty() {
        return Err(io::Error::other("not a file"));
    }
    let leaf = sanitize_download_name(&raw_leaf);
    let (mut body, size) = open(name, path)?;
    std::fs::create_dir_all(downloads)?;
    let (to, mut file) = free_file(downloads, &leaf)?;
    match io::copy(&mut (&mut body).take(size), &mut file) {
        Ok(n) if n == size => Ok(to),
        done => {
            drop(file);
            let _ = std::fs::remove_file(&to);
            Err(done.err().unwrap_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "the file ended early")))
        }
    }
}

/// A new file in `dir` named `leaf`, or `stem 2.ext`, `stem 3.ext`…: made
/// with `create_new`, so one already there is never written over.
fn free_file(dir: &Path, leaf: &str) -> io::Result<(PathBuf, std::fs::File)> {
    let (stem, ext) = (Path::new(leaf).file_stem().unwrap_or_default().to_string_lossy().into_owned(), Path::new(leaf).extension().map(|e| format!(".{}", e.to_string_lossy())));
    for n in 1..1000 {
        let to = dir.join(if n == 1 { leaf.to_owned() } else { format!("{stem} {n}{}", ext.as_deref().unwrap_or("")) });
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&to) {
            Ok(f) => return Ok((to, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("no free name in Downloads"))
}

/// The regular file at `path`, links followed, as the archive's body after
/// its header, and its size.
fn open(name: &str, path: &str) -> io::Result<(Body, u64)> {
    let name = container(name)?;
    let mut file = container_path(path)?;
    for _ in 0..=MAX_LINKS {
        let mut body = archive(name, &file)?;
        match entry(&mut body)? {
            Entry::File(size) => return Ok((body, size)),
            Entry::Dir => return Err(io::Error::other("a folder, not a file")),
            Entry::Link(to) => file = resolve(&file, &to),
            Entry::Other => return Err(io::Error::other("not a regular file")),
        }
    }
    Err(io::Error::other("too many links"))
}

/// Where the link `from` points, `to` read as the container reads it: from
/// its folder, or from `/`; `..` stops at `/`.
fn resolve(from: &str, to: &str) -> String {
    let mut parts: Vec<&str> = if to.starts_with('/') { Vec::new() } else { from.split('/').filter(|p| !p.is_empty()).collect() };
    if !to.starts_with('/') {
        parts.pop();
    }
    for p in to.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

/// `GET /containers/{name}/archive?path=…`'s body, as it streams.
fn archive(name: &str, file: &str) -> io::Result<Body> {
    let url = format!("/containers/{name}/archive?path={}", escape(file));
    match client::Stream::open(&url) {
        Ok(s) => Ok(Body { s, buf: Vec::new(), at: 0 }),
        // The engine's reason (no such file…), which a stream doesn't give.
        Err(e) => Err(match client::request("GET", &url, None) {
            Ok(r) if !r.ok() => io::Error::other(r.error()),
            _ => e,
        }),
    }
}

fn escape(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// A streamed response's chunks as one reader.
struct Body {
    s: client::Stream,
    buf: Vec<u8>,
    at: usize,
}

impl Read for Body {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.at == self.buf.len() {
            match self.s.next() {
                Some(b) => (self.buf, self.at) = (b, 0),
                None => return Ok(0),
            }
        }
        let n = out.len().min(self.buf.len() - self.at);
        out[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

#[derive(Debug, PartialEq)]
enum Entry {
    /// A regular file of this size; its bytes come next.
    File(u64),
    Dir,
    /// A symbolic link to this path.
    Link(String),
    Other,
}

/// The largest PAX or GNU long-name record read, as a bad archive's size
/// field must not make one allocate without bound.
const MAX_META: u64 = 1 << 20;

/// The archive's first real entry. PAX headers and GNU long names (a name,
/// size, or link past 100 bytes) come before it and are read past; a PAX `size`
/// or long link they give overrides the ustar header field.
fn entry(r: &mut impl Read) -> io::Result<Entry> {
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_owned());
    let mut long_link = None;
    let mut pax_size: Option<u64> = None;
    loop {
        let mut h = [0u8; 512];
        r.read_exact(&mut h)?;
        if h.iter().all(|&b| b == 0) {
            return Err(bad("an empty archive"));
        }
        let size = tar_number(&h[124..136]).ok_or_else(|| bad("a bad archive header"))?;
        match h[156] {
            kind @ (b'x' | b'g' | b'L' | b'K') => {
                if size > MAX_META {
                    return Err(bad("a bad archive header"));
                }
                let mut meta = vec![0; size as usize + padding(size)];
                r.read_exact(&mut meta)?;
                meta.truncate(size as usize);
                match kind {
                    b'K' => long_link = Some(text(&meta)),
                    b'x' => {
                        long_link = pax(&meta, "linkpath").or(long_link);
                        pax_size = pax(&meta, "size").and_then(|s| s.parse::<u64>().ok()).or(pax_size);
                    }
                    _ => {}
                }
            }
            b'0' | 0 | b'7' => return Ok(Entry::File(pax_size.unwrap_or(size))),
            b'5' => return Ok(Entry::Dir),
            b'2' => return Ok(Entry::Link(long_link.unwrap_or_else(|| text(&h[157..257])))),
            _ => return Ok(Entry::Other),
        }
    }
}

fn padding(size: u64) -> usize {
    ((512 - size % 512) % 512) as usize
}

/// A header's number: octal, or base-256 (the top bit set) past 8 GiB.
fn tar_number(f: &[u8]) -> Option<u64> {
    if f.first().is_some_and(|b| b & 0x80 != 0) {
        return f[1..].iter().try_fold(u64::from(f[0] & 0x7f), |n, &b| n.checked_mul(256)?.checked_add(u64::from(b)));
    }
    let s = std::str::from_utf8(f).ok()?.trim_matches(|c: char| c == '\0' || c == ' ');
    if s.is_empty() { Some(0) } else { u64::from_str_radix(s, 8).ok() }
}

/// A NUL-ended header field or record as text.
fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap_or_default()).into_owned()
}

/// The value of `key` in PAX records (`<len> key=value\n`).
fn pax(meta: &[u8], key: &str) -> Option<String> {
    let mut rest = meta;
    while !rest.is_empty() {
        let space = rest.iter().position(|&b| b == b' ')?;
        let len: usize = std::str::from_utf8(&rest[..space]).ok()?.parse().ok()?;
        let record = rest.get(space + 1..len)?;
        let record = record.strip_suffix(b"\n").unwrap_or(record);
        if let Some(v) = record.strip_prefix(format!("{key}=").as_bytes()) {
            return Some(String::from_utf8_lossy(v).into_owned());
        }
        rest = &rest[len..];
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One ustar header: `name`, `kind`, `size`, `link`.
    fn header(name: &str, kind: u8, size: u64, link: &str) -> Vec<u8> {
        let mut h = vec![0u8; 512];
        h[..name.len().min(100)].copy_from_slice(&name.as_bytes()[..name.len().min(100)]);
        h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
        h[156] = kind;
        h[157..157 + link.len().min(100)].copy_from_slice(&link.as_bytes()[..link.len().min(100)]);
        h[257..263].copy_from_slice(b"ustar\0");
        h
    }

    fn with_body(mut h: Vec<u8>, body: &[u8]) -> Vec<u8> {
        h.extend_from_slice(body);
        h.resize(h.len() + padding(body.len() as u64), 0);
        h
    }

    #[test]
    fn the_first_real_entry_of_an_archive_is_read() {
        let mut a = with_body(header("hello.txt", b'0', 3, ""), b"hi\n");
        let mut r = &a[..];
        assert_eq!(entry(&mut r).unwrap(), Entry::File(3));
        assert_eq!(&r[..3], b"hi\n", "the file's bytes come next");
        // An old tar's NUL type is a file too; a folder, a link and a device are not.
        a[156] = 0;
        assert_eq!(entry(&mut &a[..]).unwrap(), Entry::File(3));
        assert_eq!(entry(&mut &header("etc", b'5', 0, "")[..]).unwrap(), Entry::Dir);
        assert_eq!(entry(&mut &header("link", b'2', 0, "../hello.txt")[..]).unwrap(), Entry::Link("../hello.txt".into()));
        assert_eq!(entry(&mut &header("null", b'3', 0, "")[..]).unwrap(), Entry::Other);
        assert!(entry(&mut &[0u8; 1024][..]).is_err(), "an empty archive");
        assert!(entry(&mut &a[..100]).is_err(), "a short one");
    }

    #[test]
    fn long_names_and_links_are_read_past() {
        let long = format!("{}.txt", "l".repeat(150));
        // GNU: an `L` record with the name, then the file.
        let mut a = with_body(header("././@LongLink", b'L', long.len() as u64 + 1, ""), format!("{long}\0").as_bytes());
        a.extend(with_body(header(&long[..100], b'0', 5, ""), b"long\n"));
        let mut r = &a[..];
        assert_eq!(entry(&mut r).unwrap(), Entry::File(5));
        assert_eq!(&r[..5], b"long\n");
        // PAX: a path record, then the file; a linkpath record names a long link.
        let target = format!("/{}", "t".repeat(120));
        let rec = |k: &str, v: &str| {
            let body = format!(" {k}={v}\n");
            let mut n = body.len() + 1;
            while format!("{n}{body}").len() != n {
                n += 1;
            }
            format!("{n}{body}")
        };
        let meta = format!("{}{}", rec("path", &long), rec("linkpath", &target));
        let mut a = with_body(header("PaxHeaders/x", b'x', meta.len() as u64, ""), meta.as_bytes());
        a.extend(header("x", b'2', 0, &target[..100]));
        assert_eq!(entry(&mut &a[..]).unwrap(), Entry::Link(target.clone()));
        assert_eq!(pax(meta.as_bytes(), "path").as_deref(), Some(long.as_str()));
        assert_eq!(pax(meta.as_bytes(), "size"), None);
        // GNU `K`: a long link.
        let mut a = with_body(header("././@LongLink", b'K', target.len() as u64, ""), target.as_bytes());
        a.extend(header("x", b'2', 0, ""));
        assert_eq!(entry(&mut &a[..]).unwrap(), Entry::Link(target));
        // A record that claims to be huge is refused, not allocated.
        assert!(entry(&mut &header("x", b'x', 0o77777777777, "")[..]).is_err());
    }

    #[test]
    fn header_numbers_are_octal_or_base_256() {
        assert_eq!(tar_number(b"00000000003\0"), Some(3));
        assert_eq!(tar_number(b"     17 \0\0\0\0"), Some(15));
        assert_eq!(tar_number(b"\0\0\0\0\0\0\0\0\0\0\0\0"), Some(0));
        // 16 GiB, past what 11 octal digits hold.
        let mut big = [0u8; 12];
        big[0] = 0x80;
        big[7] = 0x04;
        assert_eq!(tar_number(&big), Some(16 << 30));
        assert_eq!(tar_number(b"0000000009\0\0"), None, "not octal");
    }

    #[test]
    fn a_listing_reads_every_kind_of_name_and_sorts_folders_first() {
        let out = "-|regular file|3|1700000000|hello.txt\r\n\
                   -|directory|4096|1700000001|sub\r\n\
                   L|regular file|3|1700000000|link\r\n\
                   L|symbolic link|9|1700000002|dangling\r\n\
                   -|regular file|2|1700000003|with space|bar\r\n\
                   -|regular empty file|0|1700000004|.hidden\n\
                   sh: stat: not found\n\
                   -|regular file|x|1|bad-size\n";
        let e = listing(out);
        let names: Vec<&str> = e.iter().map(|e| e["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["sub", ".hidden", "dangling", "hello.txt", "link", "with space|bar"]);
        assert_eq!(e[0], json!({"name": "sub", "dir": true, "size": 4096, "mtime": 1700000001, "link": false}));
        assert_eq!(e[4], json!({"name": "link", "dir": false, "size": 3, "mtime": 1700000000, "link": true}));
        assert_eq!(e[5]["size"], 2, "a `|` in a name stays the name's");
    }

    #[test]
    fn paths_and_links_stay_in_the_container() {
        assert_eq!(container_path("/").unwrap(), "/");
        assert_eq!(container_path("").unwrap(), "/");
        assert_eq!(container_path("/etc//nginx/./nginx.conf").unwrap(), "/etc/nginx/nginx.conf");
        assert!(container_path("/etc/../root").is_err());
        assert!(container_path("/..").is_err());
        assert_eq!(resolve("/data/link", "hello.txt"), "/data/hello.txt");
        assert_eq!(resolve("/data/sub/up", "../hello.txt"), "/data/hello.txt");
        assert_eq!(resolve("/etc/localtime", "/usr/share/zoneinfo/UTC"), "/usr/share/zoneinfo/UTC");
        assert_eq!(resolve("/a", "../../../../etc/passwd"), "/etc/passwd", "`..` stops at the container's /");
        assert!(container("web-1").is_ok() && container("3f2a9c").is_ok());
        for bad in ["", "../x", "a/b", "a?b", "-x", ".x", "a b"] {
            assert!(container(bad).is_err(), "{bad:?}");
        }
        assert_eq!(escape("/data/with space|bar"), "/data/with%20space%7Cbar");
    }

    #[test]
    fn a_download_never_writes_over_a_file_already_there() {
        let d = std::env::temp_dir().join(format!("kiri-1346-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("app.log"), "mine").unwrap();
        let names: Vec<PathBuf> = (0..2).map(|_| free_file(&d, "app.log").unwrap().0).collect();
        assert_eq!(names, [d.join("app 2.log"), d.join("app 3.log")]);
        assert_eq!(free_file(&d, ".hidden").unwrap().0, d.join(".hidden"));
        assert_eq!(std::fs::read_to_string(d.join("app.log")).unwrap(), "mine");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn download_names_strip_bidi_and_control_chars_and_pax_size_overrides_ustar() {
        assert_eq!(sanitize_download_name("invoice\u{202E}txt.sh"), "invoicetxt.sh");
        assert_eq!(sanitize_download_name("bad\nname\r\t.log"), "badname.log");
        assert_eq!(sanitize_download_name(".."), "file");
        assert_eq!(sanitize_download_name("\u{202E}"), "file");
        assert_eq!(sanitize_download_name("report.pdf"), "report.pdf");

        let rec = |k: &str, v: &str| {
            let body = format!(" {k}={v}\n");
            let mut n = body.len() + 1;
            while format!("{n}{body}").len() != n {
                n += 1;
            }
            format!("{n}{body}")
        };
        let meta = rec("size", "9000000000");
        let mut a = with_body(header("PaxHeaders/big", b'x', meta.len() as u64, ""), meta.as_bytes());
        a.extend(header("big.bin", b'0', 0, ""));
        assert_eq!(entry(&mut &a[..]).unwrap(), Entry::File(9_000_000_000));
    }
}
