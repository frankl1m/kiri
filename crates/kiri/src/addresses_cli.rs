//! `kiri addresses`: container network address pool from the terminal, the same
//! setting as Settings -> Network -> Container addresses (`addresses.json`).
//!
//! On Windows it runs in WSL, by the engine's own `kiri` (wsl.rs). When the
//! daemon is running it talks to `/kiri/addresses` so systemd hosts write to
//! the daemon's own state directory and live bridge/host overlaps are shown.

use std::io;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::client;
use crate::daemon::pool;

pub(crate) const USAGE: &str = "\
usage: kiri addresses [status] [--json]   show the container address pool and default bridge
       kiri addresses set CIDR [--json]   set the pool for new container networks (e.g. 10.200.0.0/16)
       kiri addresses reset [--json]      reset to the default range (172.16.0.0/12)";

#[derive(Debug, PartialEq, Eq)]
enum Cmd {
    Help,
    Show { json: bool },
    Set { pool: ([u8; 4], u8), json: bool },
    Reset { json: bool },
}

fn parse(args: &[String]) -> Result<Cmd, String> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
        || matches!(args.first().map(String::as_str), Some("help"))
    {
        return Ok(Cmd::Help);
    }
    let mut json = false;
    let mut rest = Vec::with_capacity(args.len());
    for a in args {
        if a == "--json" {
            json = true;
        } else {
            rest.push(a.as_str());
        }
    }
    match rest.as_slice() {
        [] | ["status"] | ["show"] => Ok(Cmd::Show { json }),
        ["reset"] => Ok(Cmd::Reset { json }),
        ["set", cidr] => Ok(Cmd::Set { pool: pool::parse(cidr)?, json }),
        _ => Err(USAGE.into()),
    }
}

fn format_report(v: &Value) -> String {
    let pool_str = v["pool"].as_str().unwrap_or("172.16.0.0/12");
    let def_str = v["default"].as_str().unwrap_or("172.16.0.0/12");
    let parsed_pool = pool::parse(pool_str).ok();

    let mut out = String::new();
    match parsed_pool {
        Some(p) => {
            let n = pool::room(p);
            let block = pool::block(p);
            let unit = if n == 1 { "network" } else { "networks" };
            let cap = format!("up to {n} /{block} {unit}");
            if pool_str == def_str {
                out.push_str(&format!("pool:    {pool_str} (default; {cap})\n"));
            } else {
                out.push_str(&format!("pool:    {pool_str} ({cap})\n"));
            }
        }
        None => out.push_str(&format!("pool:    {pool_str}\n")),
    }

    match v["bridge"].as_str() {
        Some(b) => {
            let moves = match (pool::parse_cidr(b), parsed_pool) {
                (Some(br), Some(p)) if !pool::inside(br, p) => " (moves on next restart)",
                _ => "",
            };
            out.push_str(&format!("bridge:  {b}{moves}\n"));
        }
        None => out.push_str("bridge:  (engine stopped)\n"),
    }

    if let (Some(p), Some(host)) = (parsed_pool, v["host"].as_array()) {
        for h in host {
            let Some(net_s) = h["net"].as_str() else { continue };
            let Some(net) = pool::parse_cidr(net_s) else { continue };
            if pool::overlaps(p, net) {
                let name = h["name"].as_str().unwrap_or("host");
                out.push_str(&format!("warning: overlaps {name} ({net_s}). New networks will skip those addresses.\n"));
            }
        }
    }

    if let Some(path) = v["path"].as_str().filter(|p| !p.is_empty()) {
        out.push_str(&format!("in {path}\n"));
    }
    out
}

fn has_ignored_local_config(daemon_path: Option<&str>, base_dir: Option<&Path>) -> bool {
    let Some(daemon_path) = daemon_path.filter(|p| !p.is_empty()) else { return false };
    let Some(base) = base_dir else { return false };
    let local_file = base.join(crate::flavor::STATE.get()).join("addresses.json");
    local_file != Path::new(daemon_path) && local_file.is_file()
}

fn answer(r: client::Response) -> io::Result<Value> {
    if r.ok() { Ok(r.json()) } else { Err(io::Error::other(r.error())) }
}

/// On Linux systemd hosts (`kiri.service`), `HOME` is `/var/lib/kiri-daemon` for
/// the daemon, not the caller's `$HOME`. The service directory is `0700`, so
/// checking a child with `is_dir()` returns `false` on `EACCES`; check the root
/// directory existence (and `PermissionDenied` on the child) so a stopped
/// service never lets an ordinary user write an ignored `~/.kiri/addresses.json`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn systemd_state_differs_at(daemon_root: &Path, caller_home: Option<&Path>) -> bool {
    if caller_home == Some(daemon_root) {
        return false;
    }
    if daemon_root.exists() {
        return true;
    }
    let child = daemon_root.join(crate::flavor::STATE.get());
    match std::fs::metadata(child) {
        Ok(_) => true,
        Err(e) => e.kind() == io::ErrorKind::PermissionDenied,
    }
}

fn systemd_state_differs() -> bool {
    #[cfg(target_os = "linux")]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        return systemd_state_differs_at(Path::new("/var/lib/kiri-daemon"), home.as_deref());
    }
    #[cfg(not(target_os = "linux"))]
    false
}

pub fn run(args: &[String]) -> io::Result<()> {
    run_with(args, client::alive)
}

fn run_with(args: &[String], alive: impl FnOnce() -> bool) -> io::Result<()> {
    let cmd = parse(args).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if matches!(cmd, Cmd::Help) {
        println!("{USAGE}");
        return Ok(());
    }
    let json_out = matches!(cmd, Cmd::Show { json: true } | Cmd::Set { json: true, .. } | Cmd::Reset { json: true });
    let v = if alive() {
        match cmd {
            Cmd::Help => unreachable!(),
            Cmd::Show { .. } => client::get("/kiri/addresses")?,
            Cmd::Set { pool: p, .. } => {
                let body = json!({"pool": pool::cidr(p)});
                answer(client::request("PUT", "/kiri/addresses", Some(&body))?)?
            }
            Cmd::Reset { .. } => {
                let body = json!({"pool": pool::cidr(pool::DEFAULT)});
                answer(client::request("PUT", "/kiri/addresses", Some(&body))?)?
            }
        }
    } else {
        if let Some(sock) = std::env::var_os("KIRI_SOCKET").filter(|s| !s.is_empty()) {
            return Err(io::Error::other(format!(
                "kiri daemon is not running at {}",
                Path::new(&sock).display()
            )));
        }
        if systemd_state_differs() {
            return Err(io::Error::other("kiri daemon is not running: start kiri.service (for example `sudo systemctl start kiri`)"));
        }
        match cmd {
            Cmd::Help => unreachable!(),
            Cmd::Show { .. } => pool::report(None),
            Cmd::Set { pool: p, .. } => {
                pool::save(p)?;
                pool::report(None)
            }
            Cmd::Reset { .. } => {
                pool::save(pool::DEFAULT)?;
                pool::report(None)
            }
        }
    };
    if json_out {
        println!("{v}");
    } else {
        print!("{}", format_report(&v));
        let base = std::env::var_os("HOME").map(PathBuf::from);
        if let Some(daemon_path) = v["path"].as_str().filter(|p| !p.is_empty())
            && has_ignored_local_config(Some(daemon_path), base.as_deref())
        {
            eprintln!(
                "note: ~/{}/addresses.json is not read by this daemon (it reads {daemon_path}); use `kiri addresses set` instead",
                crate::flavor::STATE.get(),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Cmd, format_report, has_ignored_local_config, parse, systemd_state_differs_at};
    use serde_json::json;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parses_show_set_reset_and_help() {
        assert_eq!(parse(&[]), Ok(Cmd::Show { json: false }));
        assert_eq!(parse(&args("status")), Ok(Cmd::Show { json: false }));
        assert_eq!(parse(&args("show --json")), Ok(Cmd::Show { json: true }));
        assert_eq!(parse(&args("--json")), Ok(Cmd::Show { json: true }));
        assert_eq!(parse(&args("reset")), Ok(Cmd::Reset { json: false }));
        assert_eq!(parse(&args("reset --json")), Ok(Cmd::Reset { json: true }));
        assert_eq!(parse(&args("set 10.200.0.0/16")), Ok(Cmd::Set { pool: ([10, 200, 0, 0], 16), json: false }));
        assert_eq!(parse(&args("--json set 10.200.7.9/16")), Ok(Cmd::Set { pool: ([10, 200, 0, 0], 16), json: true }));
        for h in ["--help", "-h", "help", "set --help", "set -h"] {
            assert_eq!(parse(&args(h)), Ok(Cmd::Help), "{h}");
        }
    }

    #[test]
    fn refuses_bad_ranges_and_unknown_subcommands() {
        assert!(parse(&args("set 8.8.0.0/16")).unwrap_err().contains("not a private range"));
        assert!(parse(&args("set 10.200.0.0/25")).unwrap_err().contains("Write it like 10.200.0.0/16"));
        assert!(parse(&args("set 10.200.0.0")).unwrap_err().contains("Write it like 10.200.0.0/16"));
        for bad in ["set", "set 10.200.0.0/16 extra", "reset now", "status extra", "bogus"] {
            assert!(parse(&args(bad)).unwrap_err().starts_with("usage:"), "{bad}");
        }
    }

    #[test]
    fn not_a_docker_command() {
        assert!(!crate::docker::handles("addresses"));
    }

    #[test]
    fn formats_default_custom_overlap_and_stopped() {
        let def_warn = json!({
            "pool": "172.16.0.0/12",
            "default": "172.16.0.0/12",
            "bridge": "172.17.0.0/16",
            "host": [
                {"name": "VPN (utun4)", "net": "172.20.0.0/16"},
                {"name": "Wi-Fi (en0)", "net": "192.168.1.0/24"}
            ],
            "path": "/Users/alice/.kiri/addresses.json"
        });
        assert_eq!(
            format_report(&def_warn),
            "pool:    172.16.0.0/12 (default; up to 16 /16 networks)\n\
             bridge:  172.17.0.0/16\n\
             warning: overlaps VPN (utun4) (172.20.0.0/16). New networks will skip those addresses.\n\
             in /Users/alice/.kiri/addresses.json\n"
        );

        let moved_pending = json!({
            "pool": "10.200.0.0/16",
            "default": "172.16.0.0/12",
            "bridge": "172.17.0.0/16",
            "host": [{"name": "VPN (utun4)", "net": "172.20.0.0/16"}],
            "path": "/var/lib/kiri-daemon/.kiri/addresses.json"
        });
        assert_eq!(
            format_report(&moved_pending),
            "pool:    10.200.0.0/16 (up to 256 /24 networks)\n\
             bridge:  172.17.0.0/16 (moves on next restart)\n\
             in /var/lib/kiri-daemon/.kiri/addresses.json\n"
        );

        let tiny_stopped = json!({
            "pool": "192.168.5.0/24",
            "default": "172.16.0.0/12",
            "bridge": null,
            "host": [],
            "path": null
        });
        assert_eq!(
            format_report(&tiny_stopped),
            "pool:    192.168.5.0/24 (up to 1 /24 network)\n\
             bridge:  (engine stopped)\n"
        );
    }

    #[test]
    fn detects_ignored_local_config_file() {
        let dir = std::env::temp_dir().join(format!("kiri-addr-note-{}", std::process::id()));
        let state = dir.join(crate::flavor::STATE.get());
        std::fs::create_dir_all(&state).unwrap();
        let local_file = state.join("addresses.json");
        std::fs::write(&local_file, "{\"pool\":\"10.200.0.0/16\"}\n").unwrap();

        assert!(has_ignored_local_config(Some("/var/lib/kiri-daemon/.kiri/addresses.json"), Some(&dir)));
        assert!(!has_ignored_local_config(Some(&local_file.display().to_string()), Some(&dir)));
        assert!(!has_ignored_local_config(None, Some(&dir)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn systemd_guard_detects_restricted_service_root() {
        let dir = std::env::temp_dir().join(format!("kiri-addr-sysd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Existing service root with a different caller home triggers the guard
        // even without a readable `.kiri` child inside it.
        assert!(systemd_state_differs_at(&dir, Some(std::path::Path::new("/home/alice"))));
        assert!(!systemd_state_differs_at(&dir, Some(&dir)));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!systemd_state_differs_at(&dir, Some(std::path::Path::new("/home/alice"))));
    }
}
