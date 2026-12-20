//! Layers leave the store compressed the way BuildKit's do: a layer the store keeps as a plain tar (one the
//! builder or `docker commit` made) is gzipped at level 6 on its way out,
//! by `docker save` or a push, with the port of Go's `compress/gzip` in
//! goflate.rs, so the blob is the one BuildKit writes for the same tar.
//! Compressed layers (pulled ones) go out as they are.
//!
//! The gzip copy is a temporary file, removed when the save or push is
//! done, so the store never holds a layer twice. The same
//! tar always gives the same bytes, so a pushed layer keeps its digest from
//! one push to the next.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use sha2::{Digest as _, Sha256};

use crate::roots::hex;
use crate::stamps::Stat;
use crate::store::{Layer, Store, digest_hex};

/// The media type of a layer that goes out gzipped.
pub const GZIP_LAYER: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

/// Go's level-6 gzip of the empty layer (1024 zero bytes): the 32-byte blob
/// `sha256:4f4fb700…` every BuildKit image with an empty RUN carries. goflate.rs gives the same bytes; this constant is the
/// shortcut for the most common layer there is.
const EMPTY_TAR_GZIP: [u8; 32] = [
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x62, 0x18, 0x05, 0xa3, 0x60, 0x14, 0x8c, 0x58, 0x00, 0x08, 0x00, 0x00, 0xff,
    0xff, 0x2e, 0xaf, 0xb5, 0xef, 0x00, 0x04, 0x00, 0x00,
];

/// BuildKit's default level (`gzip.DefaultCompression`).
const LEVEL: u32 = 6;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A zstd stream decompressed whole, as `zstd -d` and the decoder registries'
/// clients use read it: every frame one after the other (`zstd -T0`,
/// `pzstd` and zstd:chunked write many), skippable frames passed over
/// (zstd:chunked keeps its table of contents and footer in them). ruzstd's
/// own reader stops at the end of the first frame.
pub struct ZstdFrames<R: BufRead> {
    src: R,
    dec: ruzstd::decoding::FrameDecoder,
    in_frame: bool,
}

impl<R: BufRead> std::fmt::Debug for ZstdFrames<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZstdFrames").field("in_frame", &self.in_frame).finish_non_exhaustive()
    }
}

impl<R: BufRead> ZstdFrames<R> {
    pub fn new(src: R) -> ZstdFrames<R> {
        ZstdFrames { src, dec: ruzstd::decoding::FrameDecoder::new(), in_frame: false }
    }
}

impl<R: BufRead> Read for ZstdFrames<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
        let bad = |e: FrameDecoderError| io::Error::new(io::ErrorKind::InvalidData, format!("zstd: {e}"));
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.in_frame {
                while self.dec.can_collect() == 0 && !self.dec.is_finished() {
                    self.dec.decode_blocks(&mut self.src, ruzstd::decoding::BlockDecodingStrategy::UptoBlocks(1)).map_err(bad)?;
                }
                let n = self.dec.read(buf)?;
                if n > 0 {
                    return Ok(n);
                }
                if self.dec.can_collect() == 0 {
                    self.in_frame = false;
                }
                continue;
            }
            if self.src.fill_buf()?.is_empty() {
                return Ok(0);
            }
            match self.dec.init(&mut self.src) {
                Ok(()) => self.in_frame = true,
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame { length, .. })) => {
                    let skipped = io::copy(&mut (&mut self.src).take(u64::from(length)), &mut io::sink())?;
                    if skipped < u64::from(length) {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "zstd: a skippable frame is cut short"));
                    }
                }
                Err(e) => return Err(bad(e)),
            }
        }
    }
}

/// Whether a layer of this media type is an uncompressed tar.
pub fn is_plain_tar(media_type: &str) -> bool {
    matches!(media_type, "application/vnd.oci.image.layer.v1.tar" | "application/vnd.docker.image.rootfs.diff.tar")
}

/// Whether [`outgoing`] will gzip `layer` on its way out of `store`.
pub fn will_gzip(store: &Store, layer: &Layer) -> bool {
    is_plain_tar(&layer.media_type) && store.native_checks()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GzipMeta {
    stat: Stat,
    gzip_digest: String,
    gzip_size: u64,
}

#[derive(Debug, Default)]
struct GzipRecords {
    by_hex: HashMap<String, GzipMeta>,
    lines: usize,
    file_stamp: Option<(u64, Option<SystemTime>)>,
    compressed: u64,
}

static GZIP_META: Mutex<Option<HashMap<PathBuf, GzipRecords>>> = Mutex::new(None);

fn gzip_stamps_path(root: &Path) -> PathBuf {
    root.join("blobs/gzip-stamps")
}

fn file_stamp(path: &Path) -> Option<(u64, Option<SystemTime>)> {
    fs::metadata(path).ok().map(|m| (m.len(), m.modified().ok()))
}

fn line_check(body: &str) -> String {
    hex(&Sha256::digest(body.as_bytes())[..8])
}

fn format_gzip_line(plain_hex: &str, m: &GzipMeta) -> String {
    let body = format!(
        "{plain_hex} {} {} {} {} {} {}",
        m.stat.size, m.stat.mtime_ns, m.stat.ctime_ns, m.stat.ino, m.gzip_digest, m.gzip_size
    );
    let sum = line_check(&body);
    format!("{body} {sum}\n")
}

fn parse_gzip_line(line: &str) -> Option<(String, GzipMeta)> {
    let (body, sum) = line.rsplit_once(' ')?;
    if line_check(body) != sum {
        return None;
    }
    let f: Vec<&str> = body.split(' ').collect();
    let [plain_hex, size, mtime, ctime, ino, gz_digest, gz_size] = f[..] else {
        return None;
    };
    if plain_hex.len() != 64
        || !plain_hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || !crate::diffid::is_lowercase_sha256(gz_digest)
    {
        return None;
    }
    let stat = Stat {
        size: size.parse().ok()?,
        mtime_ns: mtime.parse().ok()?,
        ctime_ns: ctime.parse().ok()?,
        ino: ino.parse().ok()?,
    };
    Some((
        plain_hex.to_owned(),
        GzipMeta {
            stat,
            gzip_digest: gz_digest.to_owned(),
            gzip_size: gz_size.parse().ok()?,
        },
    ))
}

fn with_gzip_records<T>(root: &Path, f: impl FnOnce(&mut GzipRecords) -> T) -> T {
    let mut guard = GZIP_META.lock().unwrap_or_else(|e| e.into_inner());
    let path = gzip_stamps_path(root);
    let now = file_stamp(&path);
    let r = guard.get_or_insert_default().entry(root.to_owned()).or_default();
    if r.file_stamp != now {
        r.by_hex.clear();
        r.lines = 0;
        if let Ok(bytes) = fs::read(&path) {
            for l in String::from_utf8_lossy(&bytes).lines() {
                r.lines += 1;
                if let Some((h, m)) = parse_gzip_line(l) {
                    r.by_hex.insert(h, m);
                }
            }
        }
        r.file_stamp = now;
        if r.lines > 2 * r.by_hex.len() + 64 {
            compact_gzip_records(&path, r);
        }
    }
    f(r)
}

fn compact_gzip_records(path: &Path, r: &mut GzipRecords) {
    let mut lines: Vec<String> = r.by_hex.iter().map(|(h, m)| format_gzip_line(h, m)).collect();
    lines.sort();
    if crate::jsonfile::replace(path, lines.concat().as_bytes(), crate::jsonfile::Durable::Later).is_ok() {
        r.lines = r.by_hex.len();
    }
    r.file_stamp = file_stamp(path);
}

fn record_gzip_meta(root: &Path, plain_hex: &str, meta: GzipMeta) {
    let path = gzip_stamps_path(root);
    with_gzip_records(root, |r| {
        if r.by_hex.get(plain_hex) == Some(&meta) {
            return;
        }
        let l = format_gzip_line(plain_hex, &meta);
        r.by_hex.insert(plain_hex.to_owned(), meta);
        let _ = OpenOptions::new().create(true).append(true).open(&path).and_then(|mut f| f.write_all(l.as_bytes()));
        r.lines += 1;
        r.file_stamp = file_stamp(&path);
        if r.lines > 2 * r.by_hex.len() + 64 {
            compact_gzip_records(&path, r);
        }
    });
}

pub(crate) fn forget_gzip_meta(root: &Path, digests: &[String]) {
    let gone: HashSet<&str> = digests.iter().filter_map(|d| digest_hex(d).ok()).collect();
    if gone.is_empty() {
        return;
    }
    let path = gzip_stamps_path(root);
    with_gzip_records(root, |r| {
        let before = r.by_hex.len();
        r.by_hex.retain(|h, _| !gone.contains(h.as_str()));
        if r.by_hex.len() != before {
            compact_gzip_records(&path, r);
        }
    });
}

/// Returns the cached outgoing gzip descriptor `(digest, size, media_type)` for a verified
/// plain-tar layer when its on-disk `Stat` still matches the stamp from a previous compression
/// (`#1070`), allowing `Client::push` to `HEAD` the registry before compressing anything.
pub fn cached_outgoing_layer(store: &Store, layer: &Layer) -> io::Result<Option<Layer>> {
    if !will_gzip(store, layer) {
        return Ok(None);
    }
    let plain_hex = digest_hex(&layer.digest)?;
    let src = store.verified_blob_path(&layer.digest)?;
    let stat = Stat::of(&src)?;
    Ok(with_gzip_records(store.root(), |r| {
        r.by_hex
            .get(plain_hex)
            .filter(|m| m.stat == stat)
            .map(|m| Layer::new(m.gzip_digest.clone(), m.gzip_size, GZIP_LAYER.into()))
    }))
}

#[cfg(test)]
pub fn layers_gzipped(store: &Store) -> u64 {
    with_gzip_records(store.root(), |r| r.compressed)
}

#[cfg(test)]
pub fn reset_gzip_cache_for_test() {
    *GZIP_META.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// A layer as it leaves the store: its descriptor and the file to send.
#[derive(Debug)]
pub struct Outgoing {
    pub layer: Layer,
    pub path: PathBuf,
    temporary: bool,
}

impl Drop for Outgoing {
    fn drop(&mut self) {
        if self.temporary {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Counts and hashes what passes through.
struct Hashing<W> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The layer as a save or a push sends it.
pub fn outgoing(store: &Store, layer: &Layer) -> io::Result<Outgoing> {
    // Checked as every read of a blob that leaves the engine is: a blob
    // changed on disk since it was verified is hashed again.
    let src = store.verified_blob_path(&layer.digest)?;
    // With the builder switched off, every layer leaves as it is kept, as
    // it did before the builder.
    if !will_gzip(store, layer) {
        return Ok(Outgoing { layer: layer.clone(), path: src, temporary: false });
    }
    let stat_before = Stat::of(&src).ok();
    // In the store's own tmp folder (same disk), named so a crash leaves
    // something the store's cleanup recognises.
    let path = store.root().join("tmp").join(format!("gzip.{}.{}.tmp", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let out = Outgoing { layer: layer.clone(), path, temporary: true };
    let file = File::create(&out.path)?;
    let mut sink = Hashing { inner: BufWriter::with_capacity(256 * 1024, file), hasher: Sha256::new(), written: 0 };
    let mut input = File::open(&src)?;
    if input.metadata()?.len() == 1024 && is_zero(&mut input)? {
        sink.write_all(&EMPTY_TAR_GZIP)?;
    } else {
        let mut input = BufReader::with_capacity(256 * 1024, File::open(&src)?);
        let mut gz = crate::goflate::GzipWriter::new(&mut sink, LEVEL)?;
        io::copy(&mut input, &mut gz)?;
        gz.finish()?;
    }
    sink.flush()?;
    with_gzip_records(store.root(), |r| r.compressed += 1);
    let digest = format!("sha256:{}", hex(&sink.hasher.finalize()));
    let size = sink.written;
    if let (Ok(plain_hex), Some(stat)) = (digest_hex(&layer.digest), stat_before)
        && Stat::of(&src).ok().as_ref() == Some(&stat)
    {
        record_gzip_meta(
            store.root(),
            plain_hex,
            GzipMeta {
                stat,
                gzip_digest: digest.clone(),
                gzip_size: size,
            },
        );
    }
    let mut out = out;
    out.layer = Layer::new(digest, size, GZIP_LAYER.into());
    Ok(out)
}

/// Callback type that reconstructs an uncompressed tar stream for an evicted
/// layer digest from the guest VM into `out`, returning written byte count.
pub type PackLayerFn<'a> = &'a dyn Fn(&str, &mut dyn Write) -> io::Result<u64>;

struct TarIntoGzip<W: Write> {
    gz: crate::goflate::GzipWriter<Hashing<W>>,
    tar_hasher: Sha256,
    tar_bytes: u64,
}

impl<W: Write> Write for TarIntoGzip<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.gz.write(buf)?;
        self.tar_hasher.update(&buf[..n]);
        self.tar_bytes = self.tar_bytes.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.gz.flush()
    }
}

/// Reconstructs an evicted layer via `pack` and gzip-compresses it with Go's
/// level-6 deflate (`goflate`) into a temporary file inside `<store>/tmp/`,
/// returning an [`Outgoing`] whose `layer.diff_id` holds the uncompressed tar
/// SHA-256 of the packed stream (`layer.unpacked_bytes` holds its tar length).
/// The temporary file is removed when [`Outgoing`] drops.
pub fn outgoing_packed_gzip(
    store: &Store,
    layer_digest: &str,
    pack: impl FnOnce(&str, &mut dyn Write) -> io::Result<u64>,
) -> io::Result<Outgoing> {
    let path = store.root().join("tmp").join(format!(
        "pack.{}.{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let mut out = Outgoing {
        layer: Layer::new(String::new(), 0, GZIP_LAYER.into()),
        path,
        temporary: true,
    };
    let file = File::create(&out.path)?;
    let gz_sink = Hashing {
        inner: BufWriter::with_capacity(256 * 1024, file),
        hasher: Sha256::new(),
        written: 0,
    };
    let mut sink = TarIntoGzip {
        gz: crate::goflate::GzipWriter::new(gz_sink, LEVEL)?,
        tar_hasher: Sha256::new(),
        tar_bytes: 0,
    };
    pack(layer_digest, &mut sink)?;
    let mut gz_sink = sink.gz.finish()?;
    gz_sink.flush()?;
    with_gzip_records(store.root(), |r| r.compressed += 1);
    let gz_digest = format!("sha256:{}", hex(&gz_sink.hasher.finalize()));
    let gz_size = gz_sink.written;
    let diff_id = format!("sha256:{}", hex(&sink.tar_hasher.finalize()));
    let mut layer = Layer::new(gz_digest, gz_size, GZIP_LAYER.into());
    layer.diff_id = Some(diff_id);
    layer.unpacked_bytes = Some(sink.tar_bytes);
    out.layer = layer;
    Ok(out)
}

fn is_zero(f: &mut File) -> io::Result<bool> {
    let mut buf = [0u8; 1024];
    f.read_exact(&mut buf)?;
    Ok(buf.iter().all(|&b| b == 0))
}

#[cfg(test)]
mod tests {
    /// The shortcut is what the compressor would write anyway.
    #[test]
    fn the_empty_layer_constant_is_what_goflate_writes() {
        let mut g = crate::goflate::GzipWriter::new(Vec::new(), 6).unwrap();
        g.write_all(&[0u8; 1024]).unwrap();
        assert_eq!(g.finish().unwrap(), EMPTY_TAR_GZIP);
    }

    use super::*;

    fn unzstd(bytes: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        ZstdFrames::new(io::BufReader::with_capacity(7, bytes)).read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn every_zstd_frame_is_read_and_skippable_ones_passed_over() {
        let z = |b: &[u8]| ruzstd::encoding::compress_to_vec(b, ruzstd::encoding::CompressionLevel::Fastest);
        let skip = |p: &[u8]| [&0x184D_2A53u32.to_le_bytes()[..], &(p.len() as u32).to_le_bytes(), p].concat();
        let data: Vec<u8> = (0..50_000u32).map(|i| (i % 97) as u8).collect();
        let mut s = skip(b"head");
        for part in data.chunks(7_000) {
            s.extend(z(part));
            s.extend(skip(b"between"));
        }
        assert_eq!(unzstd(&s).unwrap(), data);
        assert_eq!(unzstd(&[]).unwrap(), b"");
        // Cut short anywhere: an error, never a shorter stream read as whole.
        let whole = [z(&data), skip(b"tail")].concat();
        for cut in [3, 20, whole.len() / 2, whole.len() - 3] {
            assert!(unzstd(&whole[..cut]).is_err(), "cut at {cut}");
        }
        assert!(unzstd(b"not zstd at all").is_err());
    }

    fn scratch() -> (PathBuf, Store) {
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!("kiri-compress-test-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let s = Store::open(&d).unwrap();
        (d, s)
    }

    fn put(store: &Store, bytes: &[u8], media_type: &str) -> Layer {
        let mut w = store.ingest().unwrap();
        w.write_all(bytes).unwrap();
        let (digest, size) = w.finish().unwrap();
        Layer::new(digest, size, media_type.into())
    }

    fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, data) in files {
            let mut h = tar::Header::new_ustar();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            b.append_data(&mut h, name, *data).unwrap();
        }
        b.into_inner().unwrap()
    }

    fn blobs(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir.join("blobs/sha256")).unwrap().count() + std::fs::read_dir(dir.join("tmp")).unwrap().count()
    }

    #[test]
    fn a_plain_layer_goes_out_as_go_style_level_6_gzip() {
        let (dir, store) = scratch();
        store.use_native_checks();
        let text: Vec<u8> = (0..20000).flat_map(|i| format!("line {i} of a compressible file\n").into_bytes()).collect();
        let tar = tar_of(&[("nums", &text)]);
        let layer = put(&store, &tar, "application/vnd.oci.image.layer.v1.tar");
        let before = blobs(&dir);
        let out = outgoing(&store, &layer).unwrap();
        let bytes = std::fs::read(&out.path).unwrap();
        assert_eq!(out.layer.media_type, GZIP_LAYER);
        assert_eq!(out.layer.size, bytes.len() as u64);
        assert_eq!(out.layer.digest, crate::store::sha256_digest(&bytes));
        // Header as Go writes it at the default level: no name, mtime 0, XFL 0, OS 255.
        assert_eq!(bytes[..10], [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff]);
        let mut back = Vec::new();
        flate2::read::GzDecoder::new(&bytes[..]).read_to_end(&mut back).unwrap();
        assert_eq!(back, tar);
        assert!(bytes.len() * 4 < tar.len(), "{} of {}", bytes.len(), tar.len());
        // The same tar gives the same blob; the copies do not stay.
        let again = outgoing(&store, &layer).unwrap();
        assert_eq!(again.layer.digest, out.layer.digest);
        drop((out, again));
        assert_eq!(blobs(&dir), before);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_empty_layer_is_the_well_known_blob() {
        let (dir, store) = scratch();
        store.use_native_checks();
        let layer = put(&store, &[0u8; 1024], "application/vnd.oci.image.layer.v1.tar");
        let out = outgoing(&store, &layer).unwrap();
        assert_eq!(out.layer.digest, "sha256:4f4fb700ef54461cfa02571ae0db9a0dc1e0cdb5577484a6d75e68dc38e8acc1");
        assert_eq!(out.layer.size, 32);
        let mut back = Vec::new();
        flate2::read::GzDecoder::new(File::open(&out.path).unwrap()).read_to_end(&mut back).unwrap();
        assert_eq!(back, [0u8; 1024]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// With the builder switched off a plain-tar layer (one `docker commit`
    /// made) leaves as it is kept, as before the builder.
    #[test]
    fn without_the_builder_a_plain_layer_goes_out_as_it_is() {
        let (dir, store) = scratch();
        let tar = tar_of(&[("f", b"committed")]);
        let layer = put(&store, &tar, "application/vnd.oci.image.layer.v1.tar");
        let out = outgoing(&store, &layer).unwrap();
        assert_eq!(out.layer, layer);
        assert_eq!(out.path, store.blob_path(&layer.digest).unwrap());
        drop(out);
        assert!(store.blob_path(&layer.digest).unwrap().exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn compressed_layers_go_out_as_they_are() {
        let (dir, store) = scratch();
        let layer = put(&store, b"\x1f\x8bpulled", GZIP_LAYER);
        let out = outgoing(&store, &layer).unwrap();
        assert_eq!(out.layer.digest, layer.digest);
        assert_eq!(out.path, store.blob_path(&layer.digest).unwrap());
        drop(out);
        assert!(store.blob_path(&layer.digest).unwrap().exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
