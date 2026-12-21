//! Kiri Lite's docker CLI, Compose and buildx. Kiri.app bundles them; Kiri
//! Lite downloads the same pinned versions (cli_pins.rs) on first launch
//! into `~/Library/Application Support/Kiri/cli`, checks each against its
//! SHA-256 before anything is put in place, and moves it there atomically.
//! Downloads go through Kiri's proxy settings (Settings → Network).

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};

#[cfg(any(target_os = "linux", test))]
use crate::cli_pins::LinuxArch;
use crate::cli_pins::MacArch;

/// Where Kiri Lite keeps the tools.
pub fn dir() -> io::Result<PathBuf> {
    Ok(kiri_image::Store::default_root()?.join("cli"))
}

/// The three files, as they sit in `dir()`.
const FILES: [&str; 3] = ["docker", "cli-plugins/docker-compose", "cli-plugins/docker-buildx"];

pub fn installed() -> bool {
    dir().is_ok_and(|d| FILES.iter().all(|f| d.join(f).is_file()))
}

/// Whether this is Kiri Lite: the app bundle without the bundled CLI.
pub fn lite() -> bool {
    std::env::current_exe()
        .ok()
        .map(|e| e.canonicalize().unwrap_or(e))
        .and_then(|e| e.parent().map(|m| m.join("../Resources")))
        .is_some_and(|r| r.join("guest").join(crate::guest::KERNEL).is_file() && !r.join("bin/docker").is_file())
}

/// The longest one read may sit silent, the same guard the registry client
/// (`kiri-image/src/connect.rs`) puts on pulls: a server that stops sending
/// mid-download fails the download instead of hanging it forever.
const STALL: Duration = Duration::from_secs(60);

pub(crate) fn agent() -> ureq::Agent {
    agent_with_proxy(crate::daemon::proxy::ureq_proxy())
}

fn agent_with_proxy(proxy: Option<Option<ureq::Proxy>>) -> ureq::Agent {
    let mut cfg = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_per_read(Some(STALL))
        .user_agent(concat!("kiri/", env!("CARGO_PKG_VERSION")))
        // The system's roots merged with webpki's, like the registry client
        // (#303); downloads run behind the same corporate proxies.
        .tls_config(kiri_image::tls_config(&kiri_image::roots::trusted()));
    if let Some(p) = proxy {
        cfg = cfg.proxy(p);
    }
    kiri_image::agent_from_config(cfg.build())
}

/// The file's SHA-256, as lowercase hex.
pub fn sha256(path: &Path) -> io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(kiri_image::hex(&h.finalize()))
}

/// Refuses a file whose SHA-256 is not the pinned one, and deletes it.
pub fn verify(path: &Path, want: &str) -> io::Result<()> {
    let got = sha256(path)?;
    if got != want {
        let _ = std::fs::remove_file(path);
        return Err(io::Error::other(format!("{}: checksum {got} is not the expected {want}", path.file_name().unwrap_or_default().to_string_lossy())));
    }
    Ok(())
}

/// One download into `to`, reporting percent as it goes.
pub(crate) fn download(agent: &ureq::Agent, url: &str, to: &Path, progress: &mut dyn FnMut(u8)) -> io::Result<()> {
    let bypass;
    let use_agent = if agent.config().proxy().is_some() && matches!(crate::daemon::proxy::ureq_for_url(url), Some(None)) {
        bypass = agent_with_proxy(Some(None));
        &bypass
    } else {
        agent
    };
    let resp = use_agent.get(url).call().map_err(|e| io::Error::other(format!("{url}: {e}")))?;
    let total: Option<u64> = resp.headers().get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
    let mut body = resp.into_body().into_reader();
    let mut out = std::fs::File::create(to)?;
    let (mut got, mut last) = (0u64, 255u8);
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = body.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        got += n as u64;
        if let Some(t) = total.filter(|t| *t > 0) {
            let pct = (got * 100 / t).min(100) as u8;
            if pct != last {
                last = pct;
                progress(pct);
            }
        }
    }
    out.sync_all()?;
    Ok(())
}

/// Downloads whatever is missing. `progress(file, index, count, percent)`.
pub fn ensure(progress: &mut dyn FnMut(&str, usize, usize, u8)) -> io::Result<()> {
    let dir = dir()?;
    std::fs::create_dir_all(dir.join("cli-plugins"))?;
    let tmp = dir.join(format!(".download-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let result = (|| {
        let agent = agent();
        // This Mac's builds: Apple Silicon or Intel.
        let mac = MacArch::HOST;
        let [(dv, dsum), (cv, csum), (bv, bsum)] = mac.tools();
        let items = [("docker", mac.docker_url(dv), dsum, FILES[0]), ("Compose", mac.compose_url(cv), csum, FILES[1]), ("buildx", mac.buildx_url(bv), bsum, FILES[2])];
        for (i, (label, url, sum, file)) in items.iter().enumerate() {
            let dest = dir.join(file);
            if dest.is_file() {
                progress(label, i + 1, items.len(), 100);
                continue;
            }
            let part = tmp.join(format!("{i}.part"));
            download(&agent, url, &part, &mut |pct| progress(label, i + 1, items.len(), pct))?;
            verify(&part, sum)?;
            let ready = if *file == "docker" {
                // The CLI is docker/docker inside the release tarball.
                let st = std::process::Command::new("/usr/bin/tar").arg("-xzf").arg(&part).arg("-C").arg(&tmp).arg("docker/docker").status()?;
                if !st.success() {
                    return Err(io::Error::other("could not unpack the docker CLI"));
                }
                tmp.join("docker/docker")
            } else {
                part
            };
            std::fs::set_permissions(&ready, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
            std::fs::rename(&ready, &dest)?;
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    result
}

#[cfg(any(target_os = "linux", test))]
pub const INSTALL_CLI_USAGE: &str = "usage: kiri install-cli [--if-missing] [--managed] [--root DIR]";

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallCliOpts {
    pub if_missing: bool,
    pub managed: bool,
    pub root: PathBuf,
}

#[cfg(any(target_os = "linux", test))]
pub fn parse_install_cli_args(args: &[String]) -> io::Result<Option<InstallCliOpts>> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
        || matches!(args.first().map(String::as_str), Some("help"))
    {
        return Ok(None);
    }
    let mut opts = InstallCliOpts {
        if_missing: false,
        managed: false,
        root: PathBuf::from("/"),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--if-missing" => opts.if_missing = true,
            "--managed" => opts.managed = true,
            "--root" => {
                let dir = it
                    .next()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, INSTALL_CLI_USAGE))?;
                opts.root = PathBuf::from(dir);
            }
            s if s.starts_with("--root=") => {
                let dir = &s["--root=".len()..];
                if dir.is_empty() {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, INSTALL_CLI_USAGE));
                }
                opts.root = PathBuf::from(dir);
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, INSTALL_CLI_USAGE)),
        }
    }
    Ok(Some(opts))
}

/// Whether `path` is Docker Desktop's inactive WSL stub script or a dangling
/// symlink into `/mnt/wsl/docker-desktop`.
pub fn is_docker_desktop_stub(path: &Path) -> bool {
    if let Ok(target) = std::fs::read_link(path) {
        let t = target.to_string_lossy();
        if t.contains("/mnt/wsl/docker-desktop") && !path.exists() {
            return true;
        }
    }
    let Ok(m) = std::fs::metadata(path) else {
        return false;
    };
    if !m.is_file() || m.len() > 8192 {
        return false;
    }
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    let lower = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
    lower.contains("could not be found in this wsl")
}

/// Whether `path` is an executable regular file (following symlinks) and not
/// Docker Desktop's inactive WSL stub.
pub fn is_usable_docker_cli(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let Ok(m) = std::fs::metadata(path) else {
        return false;
    };
    m.is_file() && (m.permissions().mode() & 0o111) != 0 && !is_docker_desktop_stub(path)
}

#[cfg(any(target_os = "linux", test))]
fn is_kiri_owned_link(path: &Path, kiri_cli: &Path, root: &Path) -> bool {
    let Ok(target) = std::fs::read_link(path) else {
        return false;
    };
    let resolved = if target.is_absolute() {
        target.clone()
    } else {
        path.parent().unwrap_or_else(|| Path::new("/")).join(&target)
    };
    let prefixes = [
        kiri_cli.to_path_buf(),
        PathBuf::from("/usr/local/lib/kiri/cli"),
        root.join("usr/libexec/kiri"),
        PathBuf::from("/usr/libexec/kiri"),
    ];
    prefixes.iter().any(|p| target.starts_with(p) || resolved.starts_with(p))
}

#[cfg(any(target_os = "linux", test))]
fn slot_replaceable(slot: &Path, kiri_cli: &Path, root: &Path) -> bool {
    let Ok(sm) = std::fs::symlink_metadata(slot) else {
        return true;
    };
    if sm.file_type().is_symlink() {
        if !slot.exists() || is_kiri_owned_link(slot, kiri_cli, root) {
            return true;
        }
        if let Ok(t) = std::fs::read_link(slot)
            && t.to_string_lossy().contains("/mnt/wsl/docker-desktop")
        {
            return !is_running_version_ok(slot);
        }
        return false;
    }
    is_docker_desktop_stub(slot)
}

#[cfg(any(target_os = "linux", test))]
fn is_running_version_ok(bin: &Path) -> bool {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(bin);
    cmd.arg("--version").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    once_written(|| cmd.status()).is_ok_and(|s| s.success())
}

/// `run`, which starts a program that may have just been written, again while
/// its file is busy: a child started meanwhile has it open for writing until
/// it runs its own program.
pub fn once_written<T>(mut run: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    for _ in 0..200 {
        match run() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => std::thread::sleep(std::time::Duration::from_millis(10)),
            done => return done,
        }
    }
    run()
}

/// Whether a working non-Kiri `docker` CLI is already installed on `PATH` (or
/// in standard system `bin` directories under `root`).
#[cfg(any(target_os = "linux", test))]
pub fn has_external_working_docker(root: &Path, path_env: Option<&std::ffi::OsStr>) -> bool {
    let kiri_cli = root.join("usr/local/lib/kiri/cli");
    let mut dirs = Vec::new();
    let mut push = |p: PathBuf| {
        if !p.as_os_str().is_empty() && !dirs.contains(&p) {
            dirs.push(p);
        }
    };
    if root == Path::new("/")
        && let Some(raw) = path_env
    {
        for d in std::env::split_paths(raw) {
            push(d);
        }
    }
    for rel in ["usr/local/sbin", "usr/local/bin", "usr/sbin", "usr/bin", "sbin", "bin"] {
        push(root.join(rel));
    }
    for d in dirs {
        let cand = d.join("docker");
        if is_kiri_owned_link(&cand, &kiri_cli, root) || !is_usable_docker_cli(&cand) {
            continue;
        }
        if is_running_version_ok(&cand) {
            return true;
        }
    }
    false
}

#[cfg(any(target_os = "linux", test))]
fn unpack_docker_binary(tgz_path: &Path, out_path: &Path) -> io::Result<()> {
    const MAX_DOCKER_BIN: u64 = 256 << 20;
    let file = std::fs::File::open(tgz_path)?;
    let gz = flate2::read::GzDecoder::new(file);
    let mut archive = tar::Archive::new(gz);
    for entry in archive.entries()? {
        let entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        if entry.path()? == Path::new("docker/docker") {
            if entry.size() > MAX_DOCKER_BIN {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "docker binary in archive exceeds size limit"));
            }
            let mut out = std::fs::File::create(out_path)?;
            io::copy(&mut entry.take(MAX_DOCKER_BIN), &mut out)?;
            out.sync_all()?;
            std::fs::set_permissions(out_path, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
            return Ok(());
        }
    }
    Err(io::Error::other("docker/docker not found in release archive"))
}

#[cfg(any(target_os = "linux", test))]
fn linux_docker_wrapper(exec_bin: &Path) -> String {
    let quoted = kiri_common::sh::quote(&exec_bin.to_string_lossy());
    format!(
        "#!/bin/sh\n\
         if [ -z \"${{DOCKER_HOST:-}}\" ] && [ -z \"${{DOCKER_CONTEXT:-}}\" ]; then\n\
           cfg=${{DOCKER_CONFIG:-$HOME/.docker}}/config.json\n\
           if [ ! -f \"$cfg\" ] || ! grep -q '\"currentContext\"' \"$cfg\" 2>/dev/null; then\n\
             DOCKER_HOST=unix:///run/kiri/docker.sock\n\
             export DOCKER_HOST\n\
             if [ -z \"${{BUILDX_BUILDER:-}}\" ] && [ -f \"${{BUILDX_CONFIG:-${{DOCKER_CONFIG:-$HOME/.docker}}/buildx}}/instances/kiri-build\" ]; then\n\
               BUILDX_BUILDER=kiri-build\n\
               export BUILDX_BUILDER\n\
             fi\n\
           fi\n\
         fi\n\
         exec {quoted} \"$@\"\n"
    )
}

#[cfg(any(target_os = "linux", test))]
fn write_executable_atomic(tmp_dir: &Path, name: &str, contents: &[u8], dest: &Path) -> io::Result<()> {
    let tmp = tmp_dir.join(name);
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }
    std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    std::fs::rename(&tmp, dest)
}

#[cfg(any(target_os = "linux", test))]
fn replace_symlink(target: &Path, link: &Path) -> io::Result<()> {
    if let Some(parent) = link.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = link.with_extension(format!("kiri-ln-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(target, &tmp)?;
    if let Err(e) = std::fs::rename(&tmp, link) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Installs the pinned Linux `docker` CLI, `docker-compose`, and `docker-buildx`
/// under `opts.root`, verifying every download against `cli_pins.rs` SHA-256
/// before unpacking or placing it on disk. Returns `Ok(true)` if Kiri's CLI was
/// installed/linked, or `Ok(false)` when `--if-missing` found a working
/// external `docker` CLI already on `PATH`.
#[cfg(any(target_os = "linux", test))]
pub fn install_linux_cli_with(
    opts: &InstallCliOpts,
    arch: LinuxArch,
    path_env: Option<&std::ffi::OsStr>,
    fetch: &mut dyn FnMut(&str, &Path) -> io::Result<()>,
) -> io::Result<bool> {
    let [(dv, dsum), (cv, csum), (bv, bsum)] = arch.tools();
    install_linux_cli_pins(
        opts,
        [
            (arch.docker_url(dv), dsum),
            (arch.compose_url(cv), csum),
            (arch.buildx_url(bv), bsum),
        ],
        path_env,
        fetch,
    )
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn install_linux_cli_pins(
    opts: &InstallCliOpts,
    [(docker_url, dsum), (compose_url, csum), (buildx_url, bsum)]: [(String, &str); 3],
    path_env: Option<&std::ffi::OsStr>,
    fetch: &mut dyn FnMut(&str, &Path) -> io::Result<()>,
) -> io::Result<bool> {
    if opts.if_missing && has_external_working_docker(&opts.root, path_env) {
        return Ok(false);
    }
    let kiri_cli = opts.root.join("usr/local/lib/kiri/cli");
    let bin_dir = kiri_cli.join("bin");
    let plugins_dir = kiri_cli.join("cli-plugins");
    std::fs::create_dir_all(&bin_dir)?;
    std::fs::create_dir_all(&plugins_dir)?;

    let tmp = kiri_cli.join(format!(".download-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;

    let res = (|| {
        let docker_bin = bin_dir.join("docker");
        let stamp_path = bin_dir.join(".docker.tgz.sha256");
        let docker_current = docker_bin.is_file()
            && sha256(&docker_bin).ok().is_some_and(|bsha| {
                std::fs::read_to_string(&stamp_path)
                    .ok()
                    .is_some_and(|s| s.trim() == format!("{dsum}:{bsha}"))
            });
        if !docker_current {
            let tgz = tmp.join("docker.tgz.part");
            fetch(&docker_url, &tgz)?;
            verify(&tgz, dsum)?;
            let unpacked = tmp.join("docker.unpacked");
            unpack_docker_binary(&tgz, &unpacked)?;
            let bsha = sha256(&unpacked)?;
            std::fs::rename(&unpacked, &docker_bin)?;
            let _ = std::fs::write(&stamp_path, format!("{dsum}:{bsha}\n"));
        }

        let target_cli = if opts.root == Path::new("/") {
            PathBuf::from("/usr/local/lib/kiri/cli")
        } else {
            kiri_cli.clone()
        };
        let wrapper = linux_docker_wrapper(&target_cli.join("bin/docker"));
        write_executable_atomic(&tmp, "docker.wrapper", wrapper.as_bytes(), &kiri_cli.join("docker"))?;

        for (name, url, sum) in [
            ("docker-compose", compose_url, csum),
            ("docker-buildx", buildx_url, bsum),
        ] {
            let dest = plugins_dir.join(name);
            let current = dest.is_file() && sha256(&dest).ok().as_deref() == Some(sum);
            if !current {
                let part = tmp.join(format!("{name}.part"));
                fetch(&url, &part)?;
                verify(&part, sum)?;
                std::fs::set_permissions(&part, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
                std::fs::rename(&part, &dest)?;
            }
        }

        if !opts.managed {
            let _ = std::fs::write(kiri_cli.join(".explicit"), b"1\n");
        }

        let local_docker = opts.root.join("usr/local/bin/docker");
        if slot_replaceable(&local_docker, &kiri_cli, &opts.root) {
            replace_symlink(&target_cli.join("docker"), &local_docker)?;
        }

        let sys_plugin_dirs = [
            opts.root.join("run/current-system/sw/libexec/docker/cli-plugins"),
            opts.root.join("run/current-system/sw/lib/docker/cli-plugins"),
            opts.root.join("nix/var/nix/profiles/default/libexec/docker/cli-plugins"),
            opts.root.join("usr/local/libexec/docker/cli-plugins"),
            opts.root.join("usr/lib/docker/cli-plugins"),
            opts.root.join("usr/libexec/docker/cli-plugins"),
        ];
        let local_plugins = opts.root.join("usr/local/lib/docker/cli-plugins");
        for plugin in ["docker-compose", "docker-buildx"] {
            let external_plugin = sys_plugin_dirs.iter().any(|d| {
                let p = d.join(plugin);
                !is_kiri_owned_link(&p, &kiri_cli, &opts.root) && is_usable_docker_cli(&p)
            });
            let slot = local_plugins.join(plugin);
            if !external_plugin && slot_replaceable(&slot, &kiri_cli, &opts.root) {
                replace_symlink(&target_cli.join("cli-plugins").join(plugin), &slot)?;
            }
        }
        Ok(true)
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    res
}

#[cfg(target_os = "linux")]
pub fn run_install_cli(args: &[String]) -> io::Result<()> {
    let Some(opts) = parse_install_cli_args(args)? else {
        println!("{INSTALL_CLI_USAGE}");
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    crate::daemon::hostroots::load();
    let agent = agent();
    let path_env = std::env::var_os("PATH");
    let _ = install_linux_cli_with(&opts, LinuxArch::HOST, path_env.as_deref(), &mut |url, to| {
        download(&agent, url, to, &mut |_| {})
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn refuses_a_wrong_checksum() {
        let dir = std::env::temp_dir().join(format!("kiri-tools-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("x");
        std::fs::write(&f, b"hello").unwrap();
        let good = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert!(super::verify(&f, good).is_ok());
        assert!(super::verify(&f, &"0".repeat(64)).is_err());
        assert!(!f.exists(), "a refused file is deleted");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Downloads the real tools into `KIRI_DATA_DIR`:
    /// `KIRI_LIVE_TOOLS=1 KIRI_DATA_DIR=/tmp/x cargo test -p kiri tools_download -- --nocapture`.
    #[test]
    fn tools_download() {
        if std::env::var_os("KIRI_LIVE_TOOLS").is_none() {
            return;
        }
        let mut seen = 0;
        super::ensure(&mut |file, i, n, pct| {
            if pct % 25 == 0 {
                eprintln!("{file} ({i} of {n}): {pct}%");
            }
            seen += 1;
        })
        .unwrap();
        assert!(seen > 3 && super::installed());
    }

    #[test]
    fn linux_cli_installer_verifies_pins_replaces_stubs_and_preserves_external_docker() {
        use crate::cli_pins::{
            LINUX_ARM64_BUILDX, LINUX_ARM64_COMPOSE, LINUX_ARM64_DOCKER_CLI, LINUX_BUILDX,
            LINUX_COMPOSE, LINUX_DOCKER_CLI, LinuxArch,
        };
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;

        // 1. Argument parsing and help/error paths.
        assert_eq!(super::parse_install_cli_args(&["--help".into()]).unwrap(), None);
        assert!(super::parse_install_cli_args(&["--bogus".into()]).is_err());
        let parsed = super::parse_install_cli_args(&[
            "--if-missing".into(),
            "--managed".into(),
            "--root".into(),
            "/tmp/r".into(),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(
            parsed,
            super::InstallCliOpts {
                if_missing: true,
                managed: true,
                root: PathBuf::from("/tmp/r"),
            }
        );

        // 2. LinuxArch pins match cli_pins constants for both x86_64 and aarch64.
        assert_eq!(LinuxArch::X86_64.tools(), [LINUX_DOCKER_CLI, LINUX_COMPOSE, LINUX_BUILDX]);
        assert_eq!(
            LinuxArch::Arm64.tools(),
            [LINUX_ARM64_DOCKER_CLI, LINUX_ARM64_COMPOSE, LINUX_ARM64_BUILDX]
        );
        assert!(LinuxArch::X86_64.docker_url("29.9.2").contains("/linux/static/stable/x86_64/docker-29.9.2.tgz"));
        assert!(LinuxArch::Arm64.docker_url("29.9.2").contains("/linux/static/stable/aarch64/docker-29.9.2.tgz"));
        assert!(LinuxArch::Arm64.buildx_url("v0.38.1").ends_with("/buildx-v0.38.1.linux-arm64"));

        let base = std::env::temp_dir().join(format!("kiri-linux-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (srv, root) = (base.join("srv"), base.join("root"));
        std::fs::create_dir_all(&srv).unwrap();
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();

        // Build a valid docker-<ver>.tgz with `docker/docker` inside, plus compose and buildx binaries.
        let docker_payload = b"#!/bin/sh\necho \"DOCKER_HOST=${DOCKER_HOST:-unset} args=$*\"\n";
        let tgz_path = srv.join("docker.tgz");
        {
            let f = std::fs::File::create(&tgz_path).unwrap();
            let enc = flate2::write::GzEncoder::new(f, flate2::Compression::default());
            let mut ar = tar::Builder::new(enc);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(docker_payload.len() as u64);
            hdr.set_mode(0o755);
            hdr.set_cksum();
            ar.append_data(&mut hdr, "docker/docker", &docker_payload[..]).unwrap();
            ar.into_inner().unwrap().finish().unwrap();
        }
        let compose_path = srv.join("docker-compose");
        let buildx_path = srv.join("docker-buildx");
        std::fs::write(&compose_path, b"#!/bin/sh\necho compose-v5\n").unwrap();
        std::fs::write(&buildx_path, b"#!/bin/sh\necho buildx-v0.38\n").unwrap();
        let dsum = super::sha256(&tgz_path).unwrap();
        let csum = super::sha256(&compose_path).unwrap();
        let bsum = super::sha256(&buildx_path).unwrap();

        let opts = super::InstallCliOpts {
            if_missing: true,
            managed: true,
            root: root.clone(),
        };

        // 3. When a working external `docker` CLI exists in usr/bin/docker, `--if-missing` skips download.
        let ext_docker = root.join("usr/bin/docker");
        std::fs::write(&ext_docker, "#!/bin/sh\n[ \"$1\" = --version ] && exit 0\nexit 1\n").unwrap();
        std::fs::set_permissions(&ext_docker, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut fetches = 0usize;
        let installed = super::install_linux_cli_with(&opts, LinuxArch::X86_64, None, &mut |_, _| {
            fetches += 1;
            Ok(())
        })
        .unwrap();
        assert!(!installed && fetches == 0, "working external docker must not be shadowed");

        // 4. Docker Desktop's inactive WSL stub and dangling /mnt/wsl/docker-desktop symlinks are NOT
        //    treated as working external CLIs, and SHA-256 mismatch is rejected before unpacking.
        std::fs::write(
            &ext_docker,
            "#!/bin/sh\necho \"The command 'docker' could not be found in this WSL 2 distro.\"\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&ext_docker, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(super::is_docker_desktop_stub(&ext_docker));
        assert!(!super::is_usable_docker_cli(&ext_docker));

        let local_plugins = root.join("usr/local/lib/docker/cli-plugins");
        std::fs::create_dir_all(&local_plugins).unwrap();
        std::os::unix::fs::symlink(
            "/mnt/wsl/docker-desktop/cli-tools/usr/local/lib/docker/cli-plugins/docker-compose",
            local_plugins.join("docker-compose"),
        )
        .unwrap();

        let bad_err = super::install_linux_cli_pins(
            &opts,
            [("u://d".into(), &"f".repeat(64)), ("u://c".into(), &csum), ("u://b".into(), &bsum)],
            None,
            &mut |_, to| std::fs::copy(&tgz_path, to).map(|_| ()),
        )
        .unwrap_err();
        assert!(bad_err.to_string().contains("checksum"), "{bad_err}");
        assert!(!root.join("usr/local/bin/docker").exists(), "bad checksum must not install docker");

        // 5. Valid pins unpack `docker/docker`, write wrapper, replace dangling plugin symlink, and run idempotently.
        let fetches = std::cell::Cell::new(0usize);
        let mut serve_local = |url: &str, to: &std::path::Path| -> std::io::Result<()> {
            fetches.set(fetches.get() + 1);
            let src = match url {
                "u://d" => &tgz_path,
                "u://c" => &compose_path,
                "u://b" => &buildx_path,
                other => panic!("unexpected url {other}"),
            };
            let mut f = std::fs::File::create(to)?;
            f.write_all(&std::fs::read(src)?)
        };
        assert!(
            super::install_linux_cli_pins(
                &opts,
                [("u://d".into(), &dsum), ("u://c".into(), &csum), ("u://b".into(), &bsum)],
                None,
                &mut serve_local,
            )
            .unwrap()
        );
        assert_eq!(fetches.get(), 3);
        assert!(!root.join("usr/local/lib/kiri/cli/.explicit").exists(), "managed install must not set .explicit");

        let docker_link = root.join("usr/local/bin/docker");
        assert!(docker_link.is_file());
        let out = {
            let mut last = None;
            for _ in 0..50 {
                match std::process::Command::new(&docker_link)
                    .arg("ps")
                    .env("HOME", root.join("home/empty"))
                    .env_remove("DOCKER_HOST")
                    .env_remove("DOCKER_CONTEXT")
                    .output()
                {
                    Ok(o) if o.status.code() == Some(126) => {
                        last = Some(o);
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Ok(o) => {
                        last = Some(o);
                        break;
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(e) => panic!("spawn docker wrapper: {e}"),
                }
            }
            last.expect("docker wrapper output")
        };
        assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "DOCKER_HOST=unix:///run/kiri/docker.sock args=ps"
        );
        assert!(local_plugins.join("docker-compose").is_file());
        assert!(local_plugins.join("docker-buildx").is_file());

        // Second run with matching SHA-256 stamps performs zero network fetches.
        fetches.set(0);
        assert!(
            super::install_linux_cli_pins(
                &opts,
                [("u://d".into(), &dsum), ("u://c".into(), &csum), ("u://b".into(), &bsum)],
                None,
                &mut serve_local,
            )
            .unwrap()
        );
        assert_eq!(fetches.get(), 0, "verified CLI already on disk must not be re-downloaded");

        let _ = std::fs::remove_dir_all(&base);
    }
}
