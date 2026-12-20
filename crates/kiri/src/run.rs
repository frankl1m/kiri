//! `kiri raw run`: boots the guest, makes sure the image's layers are unpacked
//! there, runs one container and streams its output.

use std::io::{self, Write};
use std::time::{Duration, Instant};

use kiri_image::{Client, Image, Platform, Reference, Store};
use kiri_proto::{Stream, run_flags};

use crate::guest::{BootOptions, Guest, RunRequest};

const USAGE: &str = "usage: kiri raw run [--rm] [-e KEY=VALUE]... [-u USER] [-w DIR] [--timings] IMAGE [COMMAND [ARG...]]

Containers get their own network namespace with only loopback for now
(like docker run --network none); bridged networking comes next.";

#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    remove: bool,
    env: Vec<String>,
    user: Option<String>,
    workdir: Option<String>,
    timings: bool,
    image: String,
    command: Vec<String>,
}

fn parse(args: &[String]) -> io::Result<Option<Options>> {
    let bad = |m: String| io::Error::new(io::ErrorKind::InvalidInput, format!("{m}\n\n{USAGE}"));
    let mut o = Options::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |flag: &str| it.next().cloned().ok_or_else(|| bad(format!("{flag} needs a value")));
        match a.as_str() {
            "--rm" => o.remove = true,
            "--timings" => o.timings = true,
            "-e" | "--env" => o.env.push(value(a)?),
            "-u" | "--user" => o.user = Some(value(a)?),
            "-w" | "--workdir" => o.workdir = Some(value(a)?),
            "--network" | "--net" => {
                let v = value(a)?;
                if v != "none" {
                    return Err(bad(format!("--network {v} is not supported yet; only none")));
                }
            }
            "-h" | "--help" => return Ok(None),
            "--" => {
                if let Some(img) = it.next() {
                    o.image = img.clone();
                    o.command = it.cloned().collect();
                }
                break;
            }
            s if s.starts_with('-') => return Err(bad(format!("unknown option {s}"))),
            _ => {
                o.image = a.clone();
                o.command = it.cloned().collect();
                break;
            }
        }
    }
    if o.image.is_empty() {
        return Err(bad("no image given".into()));
    }
    Ok(Some(o))
}

/// Finds the image locally, pulling it first if needed, and holds every blob
/// it references ([`Store::hold_image`]) so a concurrent tag replacement or
/// removal cannot delete them before layers are sent to the guest.
pub fn image(store: &Store, name: &str) -> io::Result<(Image, Vec<kiri_image::store::Pin>)> {
    let reference = Reference::parse(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    if let Some(found) = store.find_pinned(&reference.short())? {
        return Ok(found);
    }
    eprintln!("Unable to find image '{}' locally; pulling", reference.short());
    let pulled = Client::new().pull(store, &reference, &Platform::host_linux(), &|_| {}).map_err(io::Error::other)?;
    let pins = store.hold_image(&pulled);
    Ok((pulled, pins))
}

trait LayerSync {
    fn has_layer(&mut self, digest: &str, expected_diff_id: &str) -> io::Result<bool>;
    fn send_layer(&mut self, digest: &str, expected_diff_id: &str, blob: &std::path::Path) -> io::Result<u64>;
}

impl LayerSync for Guest {
    fn has_layer(&mut self, digest: &str, expected_diff_id: &str) -> io::Result<bool> {
        Guest::has_layer(self, digest, expected_diff_id)
    }

    fn send_layer(&mut self, digest: &str, expected_diff_id: &str, blob: &std::path::Path) -> io::Result<u64> {
        Guest::send_layer(self, digest, expected_diff_id, blob)
    }
}

/// Makes sure every layer of `image` is durably unpacked in the guest with its
/// verified `diff_id`. Returns how many had to be sent.
pub fn ensure_layers(guest: &mut Guest, store: &Store, image: &Image) -> io::Result<usize> {
    ensure_layers_with(store, image, guest)
}

fn ensure_layers_with(
    store: &Store,
    image: &Image,
    target: &mut impl LayerSync,
) -> io::Result<usize> {
    let held = store.hold_image(image);
    let diff_ids = store.checked_diff_ids(image)?;
    let mut sent = 0;
    let mut unpacked: Vec<(String, String, u64)> = Vec::new();
    for (layer, want) in image.layers.iter().zip(&diff_ids) {
        let verified_done = store
            .verified_layer_entry(&layer.digest)
            .is_some_and(|e| e.diff_id.as_deref() == Some(want.as_str()));
        // Never skip `send_layer` or evict a host blob solely on `has_layer`:
        // `layers::present` also returns true for uncommitted `NO_SYNC` `.staging`
        // markers left by crashed or live builds.
        if !verified_done || !target.has_layer(&layer.digest, want)? {
            let unpacked_bytes = target.send_layer(&layer.digest, want, &store.verified_blob_path(&layer.digest)?)?;
            unpacked.push((layer.digest.clone(), want.clone(), unpacked_bytes));
            sent += 1;
        } else if store.blob_path(&layer.digest).is_ok_and(|p| p.is_file()) {
            let unpacked_bytes = store.known_unpacked_len(&layer.digest).unwrap_or(layer.size);
            unpacked.push((layer.digest.clone(), want.clone(), unpacked_bytes));
        }
    }
    let mut evict = Vec::new();
    if !unpacked.is_empty() {
        let marked = store.mark_layers_unpacked_matching(&unpacked)?;
        for (digest, _, _) in &unpacked {
            if kiri_image::store::digest_hex(digest)
                .ok()
                .is_some_and(|h| marked.contains(&format!("sha256:{}", h.to_ascii_lowercase())))
            {
                evict.push(digest.clone());
            }
        }
    }
    drop(held);
    for digest in &evict {
        store.evict_refetchable_blob(digest);
    }
    Ok(sent)
}

/// Docker's rule: the command replaces the image's Cmd; the entrypoint stays.
pub fn argv(image: &Image, command: &[String]) -> Vec<String> {
    let cmd = if command.is_empty() { &image.config.cmd } else { command };
    image.config.entrypoint.iter().chain(cmd).cloned().collect()
}

/// Top layer first, as overlayfs lists lower directories.
pub fn layers_top_down(image: &Image) -> Vec<String> {
    image.layers.iter().rev().map(|l| l.digest.clone()).collect()
}

/// A fresh 12-hex-digit container id.
pub fn new_id() -> String {
    let mut b = [0u8; 6];
    let filled = std::fs::File::open("/dev/urandom").and_then(|mut f| io::Read::read_exact(&mut f, &mut b));
    if filled.is_err() {
        let t = Instant::now().elapsed().as_nanos() as u64 ^ std::process::id() as u64;
        b.copy_from_slice(&t.to_le_bytes()[..6]);
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn run(args: &[String]) -> io::Result<()> {
    let Some(o) = parse(args)? else {
        println!("{USAGE}");
        return Ok(());
    };
    let t0 = Instant::now();
    let store = Store::open(Store::default_root()?)?;
    let (image, _blob_pins) = image(&store, &o.image)?;
    let argv = argv(&image, &o.command);
    if argv.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} has no default command; give one", image.name)));
    }

    let mut guest = Guest::boot(&BootOptions { data_disk: true, ..Default::default() })?;
    let booted = t0.elapsed();
    let sent = ensure_layers(&mut guest, &store, &image)?;
    let layers_ready = t0.elapsed();

    let mut env = image.config.env.clone();
    env.extend(o.env.iter().cloned());
    let id = new_id();
    let layers = layers_top_down(&image);
    let req = RunRequest {
        id: &id,
        layers: &layers,
        argv: &argv,
        env: &env,
        cwd: o.workdir.as_deref().unwrap_or(&image.config.working_dir),
        user: o.user.as_deref().unwrap_or(&image.config.user),
        hostname: &id,
        flags: run_flags::NET_NONE | if o.remove { run_flags::REMOVE } else { 0 },
    };
    let (mut stdout, mut stderr) = (io::stdout().lock(), io::stderr().lock());
    let result = guest.run(&req, |stream, data| {
        let _ = match stream {
            Stream::Stdout => stdout.write_all(data),
            Stream::Stderr => stderr.write_all(data),
        };
    });
    let _ = stdout.flush();
    drop((stdout, stderr));
    let shutdown = guest.shutdown();
    let r = result?;

    if o.timings {
        let ms = |d: Duration| d.as_secs_f64() * 1e3;
        eprintln!("kiri raw run timings");
        eprintln!("  VM boot                  {:7.1} ms", ms(booted));
        eprintln!("  layers ready ({sent} sent)    {:7.1} ms", ms(layers_ready - booted));
        eprintln!("  container start → exit   {:7.2} ms  (guest: setup {:.2} ms, process {:.2} ms)",
            ms(r.total), ms(r.guest_setup), ms(r.guest_run));
        eprintln!("  total                    {:7.1} ms", ms(t0.elapsed()));
    }
    if let Err(e) = shutdown {
        eprintln!("kiri: shutdown: {e}");
    }
    std::process::exit(r.code);
}

#[cfg(test)]
mod tests {
    use super::{Options, parse};

    fn s(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    #[test]
    fn help_before_image_returns_none_while_help_after_image_stays_in_command() {
        assert_eq!(parse(&s(&["--help"])).unwrap(), None);
        assert_eq!(parse(&s(&["-h"])).unwrap(), None);
        assert_eq!(parse(&s(&["--rm", "--help"])).unwrap(), None);

        let with_cmd_help = parse(&s(&["--rm", "alpine:latest", "ls", "--help"])).unwrap().unwrap();
        assert!(with_cmd_help.remove);
        assert_eq!(with_cmd_help.image, "alpine:latest");
        assert_eq!(with_cmd_help.command, s(&["ls", "--help"]));

        let direct_help = parse(&s(&["alpine", "--help"])).unwrap().unwrap();
        assert_eq!(direct_help.image, "alpine");
        assert_eq!(direct_help.command, s(&["--help"]));

        let double_dash = parse(&s(&["--", "alpine", "-h"])).unwrap().unwrap();
        assert_eq!(
            double_dash,
            Options { image: "alpine".into(), command: s(&["-h"]), ..Options::default() }
        );

        assert!(parse(&[]).is_err());
        assert!(parse(&s(&["--unknown", "alpine"])).is_err());
    }

    #[test]
    fn ensure_layers_does_not_trust_or_evict_uncommitted_staging_without_send_layer() {
        use std::io::Write as _;

        let root = std::env::temp_dir().join(format!("kiri-run-staging-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store = kiri_image::Store::open(&root).unwrap();
        store.use_native_checks();

        let tar = vec![0x5au8; 1024];
        let diff = kiri_image::store::sha256_digest(&tar);
        let mut lw = store.ingest().unwrap();
        lw.write_all(&tar).unwrap();
        let (layer_digest, layer_size) = lw.finish().unwrap();

        let cfg = serde_json::json!({
            "os": "linux",
            "architecture": "amd64",
            "config": {},
            "rootfs": {"type": "layers", "diff_ids": [&diff]},
        });
        let mut cw = store.ingest().unwrap();
        cw.write_all(&serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (cfg_digest, _) = cw.finish().unwrap();

        let mut layer = kiri_image::Layer::new(
            layer_digest.clone(),
            layer_size,
            "application/vnd.oci.image.layer.v1.tar".into(),
        );
        layer.source = Some("registry.example/test".into());
        let img = kiri_image::archive::from_config("raw-staging:1".into(), &cfg_digest, &cfg, vec![layer]);
        store.put_image(img.clone()).unwrap();

        struct StubTarget {
            expected_digest: String,
            expected_diff: String,
            unpacked_len: u64,
            fail_send: bool,
            panic_on_send: bool,
            has_calls: usize,
            sent_calls: usize,
        }
        impl super::LayerSync for StubTarget {
            fn has_layer(&mut self, d: &str, w: &str) -> std::io::Result<bool> {
                self.has_calls += 1;
                Ok(d == self.expected_digest && w == self.expected_diff)
            }
            fn send_layer(&mut self, d: &str, w: &str, p: &std::path::Path) -> std::io::Result<u64> {
                assert!(!self.panic_on_send, "durable .done layer must not re-send");
                self.sent_calls += 1;
                if self.fail_send {
                    return Err(std::io::Error::other("simulated aborted send_layer"));
                }
                assert_eq!(d, self.expected_digest);
                assert_eq!(w, self.expected_diff);
                assert!(p.is_file());
                Ok(self.unpacked_len)
            }
        }

        // Guest reports `has_layer == true` for an uncommitted `.staging` marker,
        // while `images.json` has `diff_id: None`. `ensure_layers_with` must NOT
        // skip `send_layer`: failing `send_layer` leaves the host blob intact and
        // `diff_id: None`; succeeding `send_layer` promotes `.done`, marks `diff_id`,
        // and evicts the host blob. Once committed in `images.json`, a second call
        // skips `send_layer` (`sent == 0`).
        let mut fail_target = StubTarget {
            expected_digest: layer_digest.clone(),
            expected_diff: diff.clone(),
            unpacked_len: tar.len() as u64,
            fail_send: true,
            panic_on_send: false,
            has_calls: 0,
            sent_calls: 0,
        };
        let err = super::ensure_layers_with(&store, &img, &mut fail_target).unwrap_err();
        assert!(err.to_string().contains("simulated aborted send_layer"));
        assert_eq!(fail_target.has_calls, 0);
        assert!(store.has_blob(&layer_digest, layer_size));
        assert_eq!(store.find("raw-staging:1").unwrap().unwrap().layers[0].diff_id, None);

        let mut ok_target = StubTarget {
            expected_digest: layer_digest.clone(),
            expected_diff: diff.clone(),
            unpacked_len: tar.len() as u64,
            fail_send: false,
            panic_on_send: false,
            has_calls: 0,
            sent_calls: 0,
        };
        let sent = super::ensure_layers_with(&store, &img, &mut ok_target).unwrap();
        assert_eq!(sent, 1);
        assert_eq!(ok_target.sent_calls, 1);
        let updated = store.find("raw-staging:1").unwrap().unwrap();
        assert_eq!(updated.layers[0].diff_id.as_deref(), Some(diff.as_str()));
        assert!(!store.blob_path(&layer_digest).unwrap().exists());

        let mut durable_target = StubTarget {
            expected_digest: layer_digest.clone(),
            expected_diff: diff.clone(),
            unpacked_len: tar.len() as u64,
            fail_send: false,
            panic_on_send: true,
            has_calls: 0,
            sent_calls: 0,
        };
        let sent_after = super::ensure_layers_with(&store, &updated, &mut durable_target).unwrap();
        assert_eq!(sent_after, 0);
        assert_eq!(durable_target.has_calls, 1);
        assert_eq!(durable_target.sent_calls, 0);

        let _ = std::fs::remove_dir_all(&root);
    }
}
