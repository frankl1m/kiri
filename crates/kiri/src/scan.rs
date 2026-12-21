//! Builds → Security: known vulnerabilities in an image, found by Grype
//! (Anchore's scanner) with the packages it finds as a CycloneDX SBOM.
//!
//! Grype is downloaded on the first scan, at the pinned version and
//! checksum (cli_pins.rs), with its vulnerability database (about 200 MB
//! to download, 3 GB unpacked). It reads the image from Kiri's own store,
//! through an OCI layout of hard links, so the VM isn't woken. Every scan
//! is kept, under `scans/<image ID>/<unix time>` with a summary for the
//! history list; the newest `KEEP` per image.
//!
//! On Windows the engine in WSL runs this, where the store is, for the
//! window (daemon/api.rs), with Grype's Linux build.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use serde_json::{json, Value};

use crate::cli_pins;

/// Grype's version and the SHA-256 of its download, and where it is.
#[cfg(target_os = "macos")]
const GRYPE: (&str, &str) = cli_pins::MacArch::HOST.grype();
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const GRYPE: (&str, &str) = cli_pins::LINUX_ARM64_GRYPE;
#[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
const GRYPE: (&str, &str) = cli_pins::LINUX_GRYPE;

fn grype_url(v: &str) -> String {
    if cfg!(target_os = "macos") { cli_pins::MacArch::HOST.grype_url(v) } else { cli_pins::linux_grype_url(v, if cfg!(target_arch = "aarch64") { "arm64" } else { "amd64" }) }
}

/// Images being scanned now, so a second click doesn't start another.
static RUNNING: Mutex<Option<HashSet<String>>> = Mutex::new(None);
/// Advisory pages from the scans shown so far: the only addresses `open_advisory` opens.
static LINKS: Mutex<Option<HashSet<String>>> = Mutex::new(None);

fn root() -> io::Result<PathBuf> {
    kiri_image::Store::default_root()
}

fn grype_in(root: &Path) -> PathBuf {
    root.join("scanner/grype")
}

/// Scans kept per image.
const KEEP: usize = 20;

/// An image's scans, one folder each: Grype's JSON report, the SBOM and a summary.
fn scan_dir_in(root: &Path, config_digest: &str) -> io::Result<PathBuf> {
    Ok(root.join("scans").join(kiri_image::store::digest_hex(config_digest)?))
}

/// Strips ANSI CSI escape sequences (`\x1b[...<final>`) from a line.
pub(crate) fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for n in chars.by_ref() {
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The image's scans, newest first, by their time. A scan kept before there
/// was a history (the files straight in the image's folder) moves into one.
fn scan_times(dir: &Path) -> Vec<u64> {
    if let Ok(m) = std::fs::metadata(dir.join("grype.json")) {
        let at = m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
        let to = dir.join(at.to_string());
        if std::fs::create_dir_all(&to).is_ok() {
            let _ = std::fs::rename(dir.join("grype.json"), to.join("grype.json"));
            let _ = std::fs::rename(dir.join("sbom.cdx.json"), to.join("sbom.cdx.json"));
        }
    }
    let mut at: Vec<u64> = std::fs::read_dir(dir).into_iter().flatten().flatten()
        .filter(|e| e.path().join("grype.json").is_file())
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    at.sort_unstable_by(|a, b| b.cmp(a));
    at
}

/// Grype's environment: its own database folder, no update nag, Kiri's proxy.
fn command_in(root: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(grype_in(root));
    c.args(args)
        .env("GRYPE_DB_CACHE_DIR", root.join("scanner/db"))
        .env("GRYPE_CHECK_FOR_APP_UPDATE", "false");
    if crate::daemon::proxy::is_disabled() {
        for k in ["ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"] {
            c.env_remove(k);
        }
        return c;
    }
    let p = crate::daemon::proxy::effective_dialled();
    if let Some(u) = p.https.as_deref().or(p.http.as_deref()) {
        c.env("HTTPS_PROXY", u);
    }
    if let Some(u) = &p.http {
        c.env("HTTP_PROXY", u);
    }
    if !p.no_proxy.is_empty() {
        c.env("NO_PROXY", p.no_proxy.join(","));
    }
    c
}

fn run(mut c: Command, what: &str) -> io::Result<()> {
    let out = c.output()?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    // Grype's log lines carry colour codes; keep the last plain line, redacted.
    let line = err.lines().rev().map(strip_ansi).find(|l| !l.trim().is_empty()).unwrap_or_default();
    let msg = crate::diag::redact::Redactor::home_only().apply(line.trim());
    if msg.is_empty() {
        Err(io::Error::other(what.to_owned()))
    } else {
        Err(io::Error::other(format!("{what}: {msg}")))
    }
}

/// Downloads Grype if it isn't there yet, checked against its pinned SHA-256.
fn ensure_grype_in(root: &Path, progress: &mut dyn FnMut(u8)) -> io::Result<()> {
    let dest = grype_in(root);
    if dest.is_file() {
        return Ok(());
    }
    let dir = dest.parent().unwrap().to_owned();
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join(format!(".download-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let result = (|| {
        let (v, sum) = GRYPE;
        let part = tmp.join("grype.tar.gz");
        crate::tools::download(&crate::tools::agent(), &grype_url(v), &part, progress)?;
        crate::tools::verify(&part, sum)?;
        // busybox's tar in Kiri Linux; /bin/tar on Ubuntu, PATH / NixOS system profile on NixOS.
        let tar = if cfg!(target_os = "macos") {
            PathBuf::from("/usr/bin/tar")
        } else {
            ["/bin/tar", "/usr/bin/tar", "/run/current-system/sw/bin/tar"]
                .into_iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())
                .unwrap_or_else(|| PathBuf::from("tar"))
        };
        let st = Command::new(tar).arg("-xzf").arg(&part).arg("-C").arg(&tmp).arg("grype").status()?;
        if !st.success() {
            return Err(io::Error::other("could not unpack Grype"));
        }
        std::fs::set_permissions(tmp.join("grype"), std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        std::fs::rename(tmp.join("grype"), &dest)
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    result
}

/// The image as an OCI layout Grype can read: hard links to the store's
/// blobs (a copy if they can't be linked) and a manifest written for it.
/// When a layer blob was evicted from host disk (`diff_id.is_some()`), calls
/// `pack` to stream an uncompressed tar into the temporary OCI layout,
/// rewrites the temporary layout's config `diff_ids` if needed, and returns
/// `(repacked_diff_id -> original_diff_id)` pairs for restoring `layerID`
/// attribution in `grype.json`.
fn layout_with_pack(
    store: &kiri_image::Store,
    i: &kiri_image::Image,
    to: &Path,
    pack: Option<kiri_image::compress::PackLayerFn<'_>>,
) -> io::Result<std::collections::HashMap<String, String>> {
    use sha2::{Digest as _, Sha256};
    use std::io::Write as _;

    let _held = store.hold_image(i);
    let blobs = to.join("blobs/sha256");
    std::fs::create_dir_all(&blobs)?;
    let put = |digest: &str| -> io::Result<u64> {
        let from = store.blob_path(digest)?;
        let at = blobs.join(kiri_image::store::digest_hex(digest)?);
        if !at.exists() && std::fs::hard_link(&from, &at).is_err() {
            std::fs::copy(&from, &at)?;
        }
        Ok(std::fs::metadata(&at)?.len())
    };
    struct HashWriter<W> {
        inner: W,
        hasher: Sha256,
        written: u64,
    }
    impl<W: io::Write> io::Write for HashWriter<W> {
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

    let mut layers = Vec::with_capacity(i.layers.len());
    let mut replacements: Vec<Option<String>> = Vec::with_capacity(i.layers.len());
    let mut packed_by_digest: std::collections::HashMap<String, (String, u64)> =
        std::collections::HashMap::new();
    for (idx, l) in i.layers.iter().enumerate() {
        let host_present = store.blob_path(&l.digest).is_ok_and(|p| p.is_file());
        if host_present {
            put(&l.digest)?;
            layers.push(json!({"mediaType": l.media_type, "digest": l.digest, "size": l.size}));
            replacements.push(None);
        } else if let Some((repacked_diff_id, tar_size)) = packed_by_digest.get(&l.digest) {
            layers.push(json!({
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": repacked_diff_id,
                "size": tar_size,
            }));
            replacements.push(Some(repacked_diff_id.clone()));
        } else if let Some(pack_fn) = pack
            && l.diff_id.is_some()
        {
            let part = blobs.join(format!(".part-{idx}"));
            let file = std::fs::File::create(&part)?;
            let mut hw = HashWriter {
                inner: io::BufWriter::with_capacity(256 * 1024, file),
                hasher: Sha256::new(),
                written: 0,
            };
            let pack_res = pack_fn(&l.digest, &mut hw).and_then(|_| hw.flush());
            if let Err(e) = pack_res {
                drop(hw);
                let _ = std::fs::remove_file(&part);
                return Err(e);
            }
            let HashWriter { hasher, written: tar_size, .. } = hw;
            let hex: String = kiri_image::hex(&hasher.finalize());
            let final_path = blobs.join(&hex);
            if !final_path.exists() {
                std::fs::rename(&part, &final_path)?;
            } else {
                let _ = std::fs::remove_file(&part);
            }
            let repacked_diff_id = format!("sha256:{hex}");
            packed_by_digest.insert(l.digest.clone(), (repacked_diff_id.clone(), tar_size));
            layers.push(json!({
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": repacked_diff_id,
                "size": tar_size,
            }));
            replacements.push(Some(repacked_diff_id));
        } else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("not found: layer blob {}", l.digest),
            ));
        }
    }

    let mut diff_id_map = std::collections::HashMap::new();
    let (config_digest, config_size) = if replacements.iter().any(Option::is_some) {
        let orig_cfg = store.read_config(&i.config_digest)?;
        if let Some(orig_ids) = serde_json::from_slice::<Value>(&orig_cfg)
            .ok()
            .and_then(|v| {
                kiri_image::diffid::parse_config_diff_ids(&v)
                    .ok()
                    .map(|ids| ids.into_iter().map(str::to_owned).collect::<Vec<_>>())
            })
        {
            for (orig_id, rep) in orig_ids.iter().zip(&replacements) {
                if let Some(new_id) = rep
                    && new_id != orig_id
                {
                    diff_id_map.insert(new_id.clone(), orig_id.clone());
                }
            }
        }
        match kiri_image::diffid::rewrite_config_if_changed(&orig_cfg, &replacements)? {
            Some((new_digest, new_bytes)) => {
                std::fs::write(blobs.join(kiri_image::store::digest_hex(&new_digest)?), &new_bytes)?;
                (new_digest, new_bytes.len() as u64)
            }
            None => {
                let sz = put(&i.config_digest)?;
                (i.config_digest.clone(), sz)
            }
        }
    } else {
        let sz = put(&i.config_digest)?;
        (i.config_digest.clone(), sz)
    };

    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config_digest, "size": config_size},
        "layers": layers,
    }))?;
    let digest = kiri_image::store::sha256_digest(&manifest);
    std::fs::write(blobs.join(kiri_image::store::digest_hex(&digest)?), &manifest)?;
    std::fs::write(to.join("oci-layout"), br#"{"imageLayoutVersion":"1.0.0"}"#)?;
    std::fs::write(
        to.join("index.json"),
        serde_json::to_vec(&json!({"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": digest, "size": manifest.len()}]}))?,
    )?;
    Ok(diff_id_map)
}

/// Optional callback acquiring extra pin guards while `INDEX_LOCK` is held
/// during image resolution in `scan_in`.
pub(crate) type OnImagePinFn<'a> = &'a dyn Fn(&kiri_image::Image) -> Box<dyn std::any::Any>;

/// Scans the image (a name or an ID). `progress(phase, percent)`, with phase
/// "scanner" (downloading Grype), "database" or "scanning".
pub fn scan(name: &str, progress: &mut dyn FnMut(&str, u8)) -> io::Result<Value> {
    scan_with_hooks(None, name, None, None, progress)
}

/// As [`scan`], reconstructing evicted layer blobs via `pack` and holding
/// guest layer pins via `pin_guest` against concurrent `docker rmi`.
pub(crate) fn scan_with_hooks(
    store_root: Option<&Path>,
    name: &str,
    pack: Option<kiri_image::compress::PackLayerFn<'_>>,
    pin_guest: Option<OnImagePinFn<'_>>,
    progress: &mut dyn FnMut(&str, u8),
) -> io::Result<Value> {
    let owned_root;
    let r = match store_root {
        Some(p) => p,
        None => {
            owned_root = root()?;
            &owned_root
        }
    };
    scan_in(r, name, pack, pin_guest, progress)
}

fn remap_grype_report_layer_ids(
    report_path: &Path,
    diff_id_map: &std::collections::HashMap<String, String>,
) -> io::Result<()> {
    if diff_id_map.is_empty() {
        return Ok(());
    }
    let raw = std::fs::read(report_path)?;
    let mut doc: Value = serde_json::from_slice(&raw).map_err(io::Error::other)?;
    if let Some(matches) = doc.get_mut("matches").and_then(Value::as_array_mut) {
        for m in matches {
            if let Some(locs) = m
                .get_mut("artifact")
                .and_then(|a| a.get_mut("locations"))
                .and_then(Value::as_array_mut)
            {
                for loc in locs {
                    if let Some(id) = loc.get("layerID").and_then(Value::as_str).map(str::to_owned)
                        && let Some(orig) = diff_id_map.get(&id)
                    {
                        loc["layerID"] = Value::String(orig.clone());
                    }
                }
            }
        }
    }
    std::fs::write(report_path, serde_json::to_vec(&doc).map_err(io::Error::other)?)
}

struct ScanTempGuard {
    tmp: PathBuf,
    dir: Option<PathBuf>,
}

impl Drop for ScanTempGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.tmp);
        if let Some(dir) = &self.dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn scan_in(
    root: &Path,
    name: &str,
    pack: Option<kiri_image::compress::PackLayerFn<'_>>,
    pin_guest: Option<OnImagePinFn<'_>>,
    progress: &mut dyn FnMut(&str, u8),
) -> io::Result<Value> {
    let store = kiri_image::Store::open(root)?;
    let (i, _, _, _blob_pins, _guest_pins) = crate::builds::stored_pinned_with(&store, name, pin_guest)?;
    {
        let mut r = RUNNING.lock().unwrap();
        if !r.get_or_insert_with(HashSet::new).insert(i.config_digest.clone()) {
            return Err(io::Error::other("this image is being scanned already"));
        }
    }
    let result = (|| {
        ensure_grype_in(root, &mut |pct| progress("scanner", pct))?;
        progress("database", 0);
        let has_db = root.join("scanner/db").read_dir().is_ok_and(|mut d| d.next().is_some());
        // Offline with a database already here: scan with what's here, and
        // Grype says so itself if it's too old.
        if let Err(e) = run(command_in(root, &["db", "update", "-q"]), "Could not update the vulnerability database")
            && !has_db
        {
            return Err(e);
        }
        progress("scanning", 0);
        let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let dir = scan_dir_in(root, &i.config_digest)?.join(at.to_string());
        std::fs::create_dir_all(&dir)?;
        let tmp = store.root().join("tmp").join(format!("scan-{}-{}", std::process::id(), kiri_image::store::digest_hex(&i.config_digest)?));
        let _ = std::fs::remove_dir_all(&tmp);
        let mut temp_guard = ScanTempGuard {
            tmp: tmp.clone(),
            dir: Some(dir.clone()),
        };
        let diff_id_map = layout_with_pack(&store, &i, &tmp, pack)?;
        let report = dir.join("grype.json.part");
        let sbom = dir.join("sbom.cdx.json.part");
        let target = format!("oci-dir:{}", tmp.display());
        let mut c = command_in(root, &["-q", &target, "-o", &format!("json={}", report.display()), "-o", &format!("cyclonedx-json={}", sbom.display())]);
        c.env("GRYPE_DB_AUTO_UPDATE", "false");
        run(c, "The scan failed")?;
        let _ = std::fs::remove_dir_all(&tmp);
        remap_grype_report_layer_ids(&report, &diff_id_map)?;
        std::fs::rename(&report, dir.join("grype.json"))?;
        std::fs::rename(&sbom, dir.join("sbom.cdx.json"))?;
        temp_guard.dir = None;
        // Invalidate any cached summary if a second scan ran in the same second.
        let _ = std::fs::remove_file(dir.join("summary.json"));
        // Only the newest KEEP.
        let all = scan_dir_in(root, &i.config_digest)?;
        for old in scan_times(&all).into_iter().skip(KEEP) {
            let _ = std::fs::remove_dir_all(all.join(old.to_string()));
        }
        open_in(root, name, Some(at))?.ok_or_else(|| io::Error::other("the scan wrote no report"))
    })();
    RUNNING.lock().unwrap().as_mut().map(|r| r.remove(&i.config_digest));
    result
}

/// The image's scans for the history list, newest first: when, the count
/// per severity, how many have a fix. Each summary is worked out once and kept.
pub fn history(name: &str) -> io::Result<Value> {
    history_in(&root()?, name)
}

fn history_in(root: &Path, name: &str) -> io::Result<Value> {
    let store = kiri_image::Store::open(root)?;
    let (i, ..) = crate::builds::stored(&store, name)?;
    let all = scan_dir_in(root, &i.config_digest)?;
    let mut list = Vec::new();
    for at in scan_times(&all) {
        let path = all.join(at.to_string()).join("summary.json");
        let summary = match std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) {
            Some(v) => v,
            None => {
                let Some(full) = open_in(root, name, Some(at))? else { continue };
                let mut counts = serde_json::Map::new();
                for v in full["vulns"].as_array().into_iter().flatten() {
                    let k = v["severity"].as_str().unwrap_or("Unknown").to_owned();
                    let n = counts.get(&k).and_then(Value::as_u64).unwrap_or(0);
                    counts.insert(k, json!(n + 1));
                }
                let vulns = full["vulns"].as_array().map_or(0, Vec::len);
                let fixable = full["vulns"].as_array().into_iter().flatten().filter(|v| v["fixed"].as_array().is_some_and(|f| !f.is_empty())).count();
                let v = json!({"scanned": at, "counts": counts, "vulns": vulns, "fixable": fixable, "packages": full["packages"], "db": full["db"], "grype": full["grype"]});
                let _ = std::fs::write(&path, v.to_string());
                v
            }
        };
        list.push(summary);
    }
    Ok(json!({"id": i.config_digest, "scans": list}))
}

/// One of the image's scans in full (the newest when `at` is None), or None
/// if it has none.
pub fn open(name: &str, at: Option<u64>) -> io::Result<Option<Value>> {
    open_in(&root()?, name, at)
}

fn open_in(root: &Path, name: &str, at: Option<u64>) -> io::Result<Option<Value>> {
    let store = kiri_image::Store::open(root)?;
    let (i, manifest, config) = crate::builds::stored(&store, name)?;
    let all = scan_dir_in(root, &i.config_digest)?;
    let Some(when) = at.or_else(|| scan_times(&all).first().copied()) else { return Ok(None) };
    let dir = all.join(when.to_string());
    let Ok(raw) = std::fs::read(dir.join("grype.json")) else { return Ok(None) };
    let report: Value = serde_json::from_slice(&raw).map_err(io::Error::other)?;
    let packages = std::fs::read(dir.join("sbom.cdx.json")).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|s| s["components"].as_array().map(|c| c.len())).unwrap_or(0);
    let s = summarize(&report, &image_lines(&manifest, &config, &i.platform), &config);
    let mut links = LINKS.lock().unwrap();
    let links = links.get_or_insert_with(HashSet::new);
    for v in s["vulns"].as_array().into_iter().flatten() {
        if let Some(u) = v["url"].as_str() {
            links.insert(u.to_owned());
        }
    }
    Ok(Some(json!({"id": i.config_digest, "scanned": when, "packages": packages, "db": report["descriptor"]["db"]["status"]["built"], "grype": GRYPE.0, "vulns": s["vulns"]})))
}

/// The layer lines with a layer, in order, as builds::image pairs them.
fn image_lines(manifest: &Value, config: &Value, platform: &str) -> Vec<Value> {
    let im = crate::builds::image(manifest, config, Some(platform));
    im["layers"].as_array().into_iter().flatten().filter(|l| l["empty"] != true).cloned().collect()
}

/// One row per vulnerability and package, worst first, each with the layer
/// it's in: Grype names the layer by its diff ID, the config's rootfs order.
fn summarize(report: &Value, lines: &[Value], config: &Value) -> Value {
    let diff_ids: Vec<&str> = kiri_image::diffid::config_diff_ids(config).into_iter().flatten().filter_map(Value::as_str).collect();
    let rank = |s: &str| ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"].iter().position(|x| *x == s).unwrap_or(9);
    let mut seen = HashSet::new();
    let mut vulns: Vec<Value> = Vec::new();
    for m in report["matches"].as_array().into_iter().flatten() {
        let (v, a) = (&m["vulnerability"], &m["artifact"]);
        let key = format!("{}|{}|{}", v["id"], a["name"], a["version"]);
        if !seen.insert(key) {
            continue;
        }
        let layer = a["locations"][0]["layerID"].as_str().and_then(|d| diff_ids.iter().position(|x| *x == d));
        let line = layer.and_then(|n| lines.get(n));
        let url = v["dataSource"].as_str().filter(|u| u.starts_with("https://")).unwrap_or_default();
        vulns.push(json!({
            "id": v["id"], "severity": v["severity"].as_str().unwrap_or("Unknown"),
            "package": a["name"], "version": a["version"], "kind": a["type"],
            "fixed": if v["fix"]["state"] == "fixed" { v["fix"]["versions"].clone() } else { json!([]) },
            "url": url, "description": v["description"],
            "layer": layer, "by": line.map(|l| l["by"].clone()).unwrap_or(Value::Null),
            "base": line.map(|l| l["base"] == true),
        }));
    }
    vulns.sort_by(|a, b| {
        let fix = |v: &Value| v["fixed"].as_array().is_none_or(|f| f.is_empty());
        rank(a["severity"].as_str().unwrap_or_default()).cmp(&rank(b["severity"].as_str().unwrap_or_default())).then(fix(a).cmp(&fix(b))).then(a["package"].as_str().cmp(&b["package"].as_str()))
    });
    json!({"vulns": vulns})
}

/// One scan's SBOM, where it's kept.
pub fn sbom(name: &str, at: u64) -> io::Result<PathBuf> {
    let root = root()?;
    let store = kiri_image::Store::open(&root)?;
    let (i, ..) = crate::builds::stored(&store, name)?;
    let from = scan_dir_in(&root, &i.config_digest)?.join(at.to_string()).join("sbom.cdx.json");
    if !from.is_file() {
        return Err(io::Error::other("scan the image first"));
    }
    Ok(from)
}

/// Saves one scan's SBOM to Downloads as `<file>.cdx.json`, and returns where.
pub fn save_sbom(name: &str, at: u64, file: &str) -> io::Result<PathBuf> {
    let from = sbom(name, at)?;
    let stem: String = file.chars().map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '-' }).collect();
    let stem = if stem.trim_matches(['-', '.']).is_empty() { "image".to_owned() } else { stem };
    let downloads = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| io::Error::other("HOME is not set"))?.join("Downloads");
    let mut to = downloads.join(format!("{stem}.cdx.json"));
    let mut n = 2;
    while to.exists() {
        to = downloads.join(format!("{stem} {n}.cdx.json"));
        n += 1;
    }
    std::fs::copy(&from, &to)?;
    Ok(to)
}

/// The system's URL opener: the Mac's `open`, `xdg-open` elsewhere
/// (the same choice `ui::open` makes).
fn opener() -> &'static str {
    if cfg!(target_os = "macos") { "/usr/bin/open" } else { "xdg-open" }
}

fn advisory_command_with(
    links: Option<&HashSet<String>>,
    url: &str,
    restore_env: impl FnOnce(&mut Command),
) -> Option<Command> {
    if !links.is_some_and(|l| l.contains(url)) {
        return None;
    }
    let mut cmd = Command::new(opener());
    cmd.arg(url);
    restore_env(&mut cmd);
    Some(cmd)
}

fn advisory_command(url: &str) -> Option<Command> {
    let guard = LINKS.lock().unwrap_or_else(|e| e.into_inner());
    advisory_command_with(guard.as_ref(), url, |cmd| {
        #[cfg(target_os = "linux")]
        crate::fontconfig::restore_user_env(cmd);
        #[cfg(not(target_os = "linux"))]
        let _ = cmd;
    })
}

/// Opens an advisory page, only if a scan listed it.
pub fn open_advisory(url: &str) {
    if let Some(mut cmd) = advisory_command(url) {
        let _ = cmd.spawn();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_advisory_opens_with_the_platforms_opener() {
        use std::ffi::OsStr;

        const LISTED: &str = "https://nvd.nist.gov/vuln/detail/CVE-2026-42424";
        const UNLISTED: &str = "https://evil.example/CVE-2026-99999";

        // On Linux, re-enter once under an isolated fontconfig environment so
        // `advisory_command` exercises `fontconfig::restore_user_env` directly.
        #[cfg(target_os = "linux")]
        if std::env::var_os(crate::fontconfig::ISOLATED_ENV).is_some() {
            LINKS.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashSet::new).insert(LISTED.to_owned());
            let cmd = advisory_command(LISTED).expect("listed advisory command");
            assert_eq!(cmd.get_program(), OsStr::new("xdg-open"));
            let envs: std::collections::HashMap<_, _> = cmd.get_envs().collect();
            assert_eq!(envs.get(OsStr::new(crate::fontconfig::ISOLATED_ENV)).copied(), Some(None));
            assert_eq!(envs.get(OsStr::new("XDG_CACHE_HOME")).copied(), Some(Some(OsStr::new("/home/u/.cache"))));
            return;
        }

        // 1. Unlisted URLs are refused, both when no scan has run and when a scan listed other URLs.
        assert!(advisory_command_with(None, UNLISTED, |_| {}).is_none());
        let allowed = HashSet::from([LISTED.to_owned()]);
        assert!(advisory_command_with(Some(&allowed), UNLISTED, |_| {}).is_none());

        // 2. Listed URLs build a Command with `/usr/bin/open` on macOS and `xdg-open` elsewhere.
        LINKS.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashSet::new).insert(LISTED.to_owned());
        assert!(advisory_command(UNLISTED).is_none());
        let cmd = advisory_command(LISTED).expect("listed advisory must return a Command");
        #[cfg(target_os = "macos")]
        assert_eq!(cmd.get_program(), OsStr::new("/usr/bin/open"));
        #[cfg(not(target_os = "macos"))]
        assert_eq!(cmd.get_program(), OsStr::new("xdg-open"));
        let args: Vec<&OsStr> = cmd.get_args().collect();
        assert_eq!(args, vec![OsStr::new(LISTED)]);

        // 3. Isolated Linux fontconfig env (#1078) restores the user's XDG_CACHE_HOME on the browser command.
        let restored = advisory_command_with(Some(&allowed), LISTED, |c| {
            crate::fontconfig::restore_user_env_with(c, true, true, Some(OsStr::new("/home/u/.cache")));
        })
        .unwrap();
        let envs: std::collections::HashMap<_, _> = restored.get_envs().collect();
        assert_eq!(envs.get(OsStr::new(crate::fontconfig::ISOLATED_ENV)).copied(), Some(None));
        assert_eq!(envs.get(OsStr::new("XDG_CACHE_HOME")).copied(), Some(Some(OsStr::new("/home/u/.cache"))));

        #[cfg(target_os = "linux")]
        {
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "scan::tests::an_advisory_opens_with_the_platforms_opener"])
                .env(crate::fontconfig::ISOLATED_ENV, "1")
                .env(crate::fontconfig::ORIG_XDG_SET_ENV, "1")
                .env(crate::fontconfig::ORIG_XDG_VAL_ENV, "/home/u/.cache")
                .env("XDG_CACHE_HOME", "/tmp/kiri-isolated-cache")
                .status()
                .unwrap();
            assert!(status.success());
        }
    }

    #[test]
    fn rows_name_their_layer_worst_first() {
        let report = json!({"matches": [
            {"vulnerability": {"id": "CVE-1", "severity": "Medium", "fix": {"state": "not-fixed"}, "dataSource": "https://x/1"},
             "artifact": {"name": "zlib", "version": "1", "type": "apk", "locations": [{"layerID": "sha256:d0"}]}},
            {"vulnerability": {"id": "CVE-2", "severity": "Critical", "fix": {"state": "fixed", "versions": ["2"]}, "dataSource": "http://plain"},
             "artifact": {"name": "app", "version": "1", "type": "npm", "locations": [{"layerID": "sha256:d1"}]}},
            {"vulnerability": {"id": "CVE-2", "severity": "Critical", "fix": {"state": "fixed", "versions": ["2"]}},
             "artifact": {"name": "app", "version": "1", "type": "npm", "locations": [{"layerID": "sha256:d1"}]}},
        ]});
        let lines = [json!({"by": "ADD rootfs /", "base": true}), json!({"by": "COPY . /app", "base": false})];
        let config = json!({"rootfs": {"diff_ids": ["sha256:d0", "sha256:d1"]}});
        let v = summarize(&report, &lines, &config)["vulns"].as_array().unwrap().clone();
        assert_eq!(v.len(), 2, "the same CVE in the same package once");
        assert_eq!((v[0]["id"].as_str(), v[0]["base"].as_bool(), v[0]["by"].as_str()), (Some("CVE-2"), Some(false), Some("COPY . /app")));
        assert_eq!(v[0]["url"], "", "only https advisories");
        assert_eq!((v[1]["layer"].as_u64(), v[1]["base"].as_bool(), v[1]["fixed"].as_array().map(Vec::len)), (Some(0), Some(true), Some(0)));
    }

    #[test]
    fn grype_pins_and_urls_cover_macos_and_linux() {
        for (v, sum) in [GRYPE, cli_pins::LINUX_GRYPE, cli_pins::LINUX_ARM64_GRYPE] {
            assert!(!v.is_empty());
            assert_eq!(sum.len(), 64);
            assert!(sum.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        assert!(grype_url(GRYPE.0).starts_with("https://github.com/anchore/grype/releases/download/v"));
        assert_eq!(
            cli_pins::linux_grype_url("0.120.1", "amd64"),
            "https://github.com/anchore/grype/releases/download/v0.120.1/grype_0.120.1_linux_amd64.tar.gz"
        );
        assert_eq!(
            cli_pins::linux_grype_url("0.120.1", "arm64"),
            "https://github.com/anchore/grype/releases/download/v0.120.1/grype_0.120.1_linux_arm64.tar.gz"
        );
    }

    #[test]
    fn strips_ansi_and_redacts_failed_grype_output() {
        assert_eq!(strip_ansi("\x1b[31merror:\x1b[0m failed to fetch \x1b[1mdb\x1b[0m"), "error: failed to fetch db");
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "printf '\\033[31mproxy failed: http://bob:hunter2@proxy.example:3128\\033[0m\\n' >&2; exit 1"]);
        let err = run(c, "The scan failed").unwrap_err().to_string();
        assert!(err.starts_with("The scan failed: "), "{err}");
        assert!(!err.contains("hunter2"), "secret leaked: {err}");
        assert!(!err.contains('\x1b'), "ANSI leaked: {err}");
        assert!(err.contains("http://[redacted]@proxy.example:3128"), "{err}");
    }

    #[test]
    fn scan_open_and_history_end_to_end_with_mock_grype() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("kiri-scan-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = kiri_image::Store::open(&dir).unwrap();

        let layer_bytes = b"fake-layer-tar-bytes";
        let layer_digest = kiri_image::store::sha256_digest(layer_bytes);
        std::fs::write(store.blob_path(&layer_digest).unwrap(), layer_bytes).unwrap();

        let config_bytes = serde_json::to_vec(&json!({
            "architecture": "arm64",
            "os": "linux",
            "created": "2026-11-16T20:00:00Z",
            "rootfs": {"type": "layers", "diff_ids": ["sha256:diff0"]},
            "history": [{"created": "2026-11-16T20:00:00Z", "created_by": "ADD rootfs /"}]
        }))
        .unwrap();
        let config_digest = kiri_image::store::sha256_digest(&config_bytes);
        std::fs::write(store.blob_path(&config_digest).unwrap(), &config_bytes).unwrap();

        store
            .put_image(kiri_image::Image {
                name: "demo:1".to_owned(),
                digest: config_digest.clone(),
                index_digest: None,
                config_digest: config_digest.clone(),
                layers: vec![kiri_image::Layer::new(
                    layer_digest,
                    layer_bytes.len() as u64,
                    "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
                )],
                size: layer_bytes.len() as u64,
                platform: "linux/arm64".to_owned(),
                created: "2026-11-16T20:00:00Z".to_owned(),
                pulled_at: 1_794_859_620,
                config: kiri_image::RunConfig::default(),
                mirror: None,
            })
            .unwrap();

        let scanner = dir.join("scanner");
        std::fs::create_dir_all(scanner.join("db")).unwrap();
        let mock = scanner.join("grype");
        let script = r#"#!/bin/sh
set -eu
if [ "${1:-}" = "db" ] && [ "${2:-}" = "update" ]; then
  exit 0
fi
oci=""
json_out=""
sbom_out=""
while [ $# -gt 0 ]; do
  case "$1" in
    oci-dir:*) oci="${1#oci-dir:}" ;;
    -o)
      shift
      case "$1" in
        json=*) json_out="${1#json=}" ;;
        cyclonedx-json=*) sbom_out="${1#cyclonedx-json=}" ;;
      esac
      ;;
  esac
  shift
done
[ -f "$oci/oci-layout" ] && [ -f "$oci/index.json" ]
cat > "$json_out" <<'EOF'
{
  "descriptor": {"db": {"status": {"built": "2026-11-16T00:00:00Z"}}},
  "matches": [
    {
      "vulnerability": {"id": "CVE-2026-1001", "severity": "Critical", "fix": {"state": "fixed", "versions": ["3.1.1"]}, "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2026-1001", "description": "critical bug"},
      "artifact": {"name": "openssl", "version": "3.1.0", "type": "apk", "locations": [{"layerID": "sha256:diff0"}]}
    },
    {
      "vulnerability": {"id": "CVE-2026-1002", "severity": "Negligible", "fix": {"state": "not-fixed"}, "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2026-1002", "description": "minor"},
      "artifact": {"name": "musl", "version": "1.2.4", "type": "apk", "locations": [{"layerID": "sha256:diff0"}]}
    }
  ]
}
EOF
cat > "$sbom_out" <<'EOF'
{"components": [{"name": "openssl"}, {"name": "musl"}, {"name": "busybox"}]}
EOF
"#;
        std::fs::write(&mock, script).unwrap();
        std::fs::set_permissions(&mock, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut phases = Vec::new();
        let report = scan_in(&dir, "demo:1", None, None, &mut |phase, pct| phases.push((phase.to_owned(), pct))).unwrap();
        assert!(phases.iter().any(|(p, _)| p == "database"), "{phases:?}");
        assert!(phases.iter().any(|(p, _)| p == "scanning"), "{phases:?}");

        // `--json` output from `scan` must match `GET /kiri/images/scan` (`open`).
        let opened = open_in(&dir, "demo:1", None).unwrap().unwrap();
        assert_eq!(report, opened);
        assert_eq!(report["id"], config_digest);
        assert_eq!(report["packages"], 3);
        assert_eq!(report["db"], "2026-11-16T00:00:00Z");
        assert_eq!(report["grype"], GRYPE.0);
        assert_eq!(report["vulns"].as_array().unwrap().len(), 2);

        let table = crate::scan_cli::format_report("demo:1", &report).unwrap();
        assert!(table.contains("demo:1: 3 packages, 2 findings, 1 with a fix available, database built 2026-11-16T00:00:00Z"), "{table}");
        assert!(table.contains("1 Critical, 1 Negligible"), "{table}");
        assert!(table.contains("fixed in 3.1.1"), "{table}");

        let hist = history_in(&dir, "demo:1").unwrap();
        assert_eq!(hist["id"], config_digest);
        assert_eq!(hist["scans"].as_array().unwrap().len(), 1);
        let hist_table = crate::scan_cli::format_history(&hist).unwrap();
        assert!(hist_table.contains("1 Critical, 1 Negligible"), "{hist_table}");

        // Missing image gives a clear error.
        let missing = scan_in(&dir, "no-such-image:latest", None, None, &mut |_, _| {}).unwrap_err().to_string();
        assert_eq!(missing, "no image no-such-image:latest in Kiri");
        let missing_hist = history_in(&dir, "no-such-image:latest").unwrap_err().to_string();
        assert_eq!(missing_hist, "no image no-such-image:latest in Kiri");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A real scan of an image in a real store, Grype and its database downloaded on first use:
    /// `KIRI_LIVE_IMAGE=alpine:latest KIRI_DATA_DIR=... cargo test -p kiri scan_live -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn scan_live() {
        let name = std::env::var("KIRI_LIVE_IMAGE").unwrap();
        let r = scan(&name, &mut |phase, pct| if pct % 25 == 0 { eprintln!("{phase} {pct}%") }).unwrap();
        println!("{}", history(&name).unwrap());
        if let Some(out) = std::env::var_os("KIRI_LIVE_OUT") {
            std::fs::write(out, r.to_string()).unwrap();
        }
        let v = r["vulns"].as_array().unwrap();
        println!("{} vulnerabilities, {} packages, database {}", v.len(), r["packages"], r["db"]);
        for x in v.iter().take(5) {
            println!("  {} {} {} {} fixed {} layer {} base {}", x["severity"], x["id"], x["package"], x["version"], x["fixed"], x["layer"], x["base"]);
        }
    }

    #[test]
    fn layout_and_scan_reconstruct_evicted_layer_and_preserve_layer_attribution() {
        let dir = std::env::temp_dir().join(format!("kiri-scan-evicted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = kiri_image::Store::open(&dir).unwrap();
        let orig_diff = format!("sha256:{}", "1".repeat(64));
        let evicted_layer = format!("sha256:{}", "2".repeat(64));
        let cfg_bytes = serde_json::to_vec(&json!({
            "architecture": "arm64",
            "os": "linux",
            "created": "2026-11-16T20:00:00Z",
            "rootfs": {"type": "layers", "diff_ids": [&orig_diff]},
            "history": [{"created": "2026-11-16T20:00:00Z", "created_by": "ADD app /"}]
        }))
        .unwrap();
        let cfg_digest = kiri_image::store::sha256_digest(&cfg_bytes);
        std::fs::write(store.blob_path(&cfg_digest).unwrap(), &cfg_bytes).unwrap();

        let mut layer = kiri_image::Layer::new(
            evicted_layer.clone(),
            128,
            "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
        );
        layer.diff_id = Some(orig_diff.clone());
        layer.unpacked_bytes = Some(512);
        let img = kiri_image::archive::from_config("scan-evicted:1".into(), &cfg_digest, &serde_json::from_slice(&cfg_bytes).unwrap(), vec![layer]);
        store.put_image(img.clone()).unwrap();

        let repacked_tar = b"repacked tar for grype".to_vec();
        let repacked_diff = kiri_image::store::sha256_digest(&repacked_tar);
        let pack = |digest: &str, out: &mut dyn std::io::Write| -> io::Result<u64> {
            assert_eq!(digest, evicted_layer);
            out.write_all(&repacked_tar)?;
            Ok(repacked_tar.len() as u64)
        };

        let tmp = dir.join("oci-layout-out");
        let diff_map = layout_with_pack(&store, &img, &tmp, Some(&pack)).unwrap();
        assert_eq!(diff_map.get(&repacked_diff), Some(&orig_diff));

        // Verify temporary OCI layout config references repacked_diff and layer blob exists.
        let idx: Value = serde_json::from_slice(&std::fs::read(tmp.join("index.json")).unwrap()).unwrap();
        let man_digest = idx["manifests"][0]["digest"].as_str().unwrap();
        let man: Value = serde_json::from_slice(
            &std::fs::read(tmp.join("blobs/sha256").join(man_digest.strip_prefix("sha256:").unwrap())).unwrap(),
        )
        .unwrap();
        assert_eq!(man["layers"][0]["mediaType"], "application/vnd.oci.image.layer.v1.tar");
        assert_eq!(man["layers"][0]["digest"], repacked_diff);
        let tmp_cfg_digest = man["config"]["digest"].as_str().unwrap();
        let tmp_cfg: Value = serde_json::from_slice(
            &std::fs::read(tmp.join("blobs/sha256").join(tmp_cfg_digest.strip_prefix("sha256:").unwrap())).unwrap(),
        )
        .unwrap();
        assert_eq!(tmp_cfg["rootfs"]["diff_ids"], json!([repacked_diff]));

        // Verify grype.json layerID remapping restores `orig_diff`.
        let report_path = dir.join("report.json");
        std::fs::write(
            &report_path,
            serde_json::to_vec(&json!({
                "matches": [{
                    "vulnerability": {"id": "CVE-2026-1", "severity": "High", "fix": {"state": "not-fixed"}},
                    "artifact": {"name": "openssl", "version": "1", "type": "apk", "locations": [{"layerID": repacked_diff}]}
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        remap_grype_report_layer_ids(&report_path, &diff_map).unwrap();
        let remapped: Value = serde_json::from_slice(&std::fs::read(&report_path).unwrap()).unwrap();
        assert_eq!(remapped["matches"][0]["artifact"]["locations"][0]["layerID"], orig_diff);

        // If layout_with_pack fails inside scan_in (e.g. pack returns error), ScanTempGuard
        // removes the partial tmp directory and leaves no empty scan timestamp dir behind.
        std::fs::create_dir_all(dir.join("scanner/db")).unwrap();
        let bin = dir.join("scanner/grype");
        std::fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(dir.join("scanner/db/ready"), b"ok").unwrap();
        let fail_pack = |_d: &str, _out: &mut dyn std::io::Write| -> io::Result<u64> {
            Err(io::Error::other("simulated pack failure"))
        };
        let err = scan_in(&dir, "scan-evicted:1", Some(&fail_pack), None, &mut |_, _| {}).unwrap_err();
        assert!(err.to_string().contains("simulated pack failure"), "{err}");
        let leftover_tmp: Vec<_> = std::fs::read_dir(store.root().join("tmp"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("scan-"))
            .collect();
        assert!(leftover_tmp.is_empty(), "scan temp layout should be cleaned up on error");
        let scans_dir = scan_dir_in(&dir, &cfg_digest).unwrap();
        assert_eq!(scan_times(&scans_dir).len(), 0, "failed scan must leave no empty scan timestamp dir");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
