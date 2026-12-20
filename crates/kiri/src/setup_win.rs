//! `kiri setup` on Windows: links or copies Kiri's CLI plugins (`docker compose`,
//! `docker buildx`) into `%USERPROFILE%\.docker\cli-plugins` only when no plugin
//! of that name is already installed (removing any legacy Kiri entry from
//! `cliPluginsExtraDirs` so other engines keep their own plugins, #1138), writes
//! the `kiri` Docker context (`npipe:////./pipe/kiri`), and sets `currentContext`
//! to `kiri` when `--use` is given or when `currentContext` is empty or points
//! at a removed engine such as `desktop-linux` after uninstalling Docker
//! Desktop (#984).

#![cfg_attr(not(windows), allow(dead_code))]

use std::io;
use std::path::{Path, PathBuf};

use crate::dockerctx::{
    WindowsRepair, WindowsRepairOpts, ensure_windows_forge_exe, find_windows_cli_plugins,
    repair_windows_config, windows_system_plugin_dirs,
};

const USAGE: &str = "usage: kiri setup [--use]";

fn npipe_host(pipe: &str) -> String {
    crate::dockerctx::npipe_host(pipe)
}

/// Best-effort background self-heal of `%USERPROFILE%\.docker\config.json` and
/// Kiri's `kiri` Docker context before invoking `docker.exe --context kiri` on
/// Windows (#984, #1138).
#[cfg(windows)]
pub fn heal_quietly() {
    let Some(dir) = crate::dockerctx::docker_dir() else {
        return;
    };
    let exe = std::env::current_exe().ok();
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    if let Some(dir) = local.as_deref().map(|l| l.join("Kiri/bin")) {
        let kiri_exe = dir.join("kiri.exe");
        if kiri_exe.is_file() {
            let _ = ensure_windows_forge_exe(&dir, &kiri_exe);
        } else if let Some(ref cur) = exe
            && cur.file_name().is_some_and(|n| n.eq_ignore_ascii_case("kiri.exe"))
            && let Some(parent) = cur.parent()
        {
            let _ = ensure_windows_forge_exe(parent, cur);
        }
    }
    let plugins = find_windows_cli_plugins(exe.as_deref(), local.as_deref());
    let sys_dirs = windows_system_plugin_dirs();
    let sys_refs: Vec<&Path> = sys_dirs.iter().map(PathBuf::as_path).collect();
    let desktop = crate::dockerctx::docker_desktop_installed();
    let host = npipe_host(&crate::client::pipe());
    let _ = repair_windows_config(
        &dir,
        WindowsRepairOpts {
            ours: crate::flavor::CONTEXT.get(),
            description: "Kiri (WSL2)",
            host: &host,
            plugins_dir: plugins.as_deref(),
            local_app_data: local.as_deref(),
            system_plugin_dirs: &sys_refs,
            force_context_write: false,
            set_current_if_empty: false,
            force_use: false,
            desktop_installed: desktop,
        },
    );
}

pub fn run(args: &[String]) -> io::Result<()> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
        || matches!(args.first().map(String::as_str), Some("help"))
    {
        println!("{USAGE}");
        return Ok(());
    }
    let mut force_use = false;
    for a in args {
        match a.as_str() {
            "--use" => force_use = true,
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
        }
    }
    let dir =
        crate::dockerctx::docker_dir().ok_or_else(|| io::Error::other("USERPROFILE is not set"))?;
    let exe = std::env::current_exe().ok();
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    if let Some(dir) = local.as_deref().map(|l| l.join("Kiri/bin")) {
        let kiri_exe = dir.join("kiri.exe");
        if kiri_exe.is_file() {
            let _ = ensure_windows_forge_exe(&dir, &kiri_exe);
        } else if let Some(ref cur) = exe
            && cur.file_name().is_some_and(|n| n.eq_ignore_ascii_case("kiri.exe"))
            && let Some(parent) = cur.parent()
        {
            let _ = ensure_windows_forge_exe(parent, cur);
        }
    }
    let plugins = find_windows_cli_plugins(exe.as_deref(), local.as_deref());
    let sys_dirs = windows_system_plugin_dirs();
    let sys_refs: Vec<&Path> = sys_dirs.iter().map(PathBuf::as_path).collect();
    let desktop = crate::dockerctx::docker_desktop_installed();
    #[cfg(windows)]
    let host = npipe_host(&crate::client::pipe());
    #[cfg(not(windows))]
    let host = "npipe:////./pipe/kiri".to_owned();

    let mut out = Vec::new();
    run_in(
        &dir,
        &host,
        plugins.as_deref(),
        local.as_deref(),
        &sys_refs,
        force_use,
        desktop,
        &mut out,
    )?;
    print!("{}", String::from_utf8_lossy(&out));

    #[cfg(windows)]
    if crate::client::alive() {
        match crate::builds::builder() {
            Ok(true) => match crate::buildwith::places().map(|p| p.saved()) {
                Ok(Some(crate::buildwith::With::Kiri)) => {
                    println!(
                        "docker build uses BuildKit in Kiri (builder `{}`)",
                        crate::builds::BUILDER
                    );
                }
                _ => println!(
                    "docker build follows docker's context, and builds on Kiri when docker uses Kiri (`kiri build-with kiri` sends every build to Kiri)"
                ),
            },
            Ok(false) => {}
            Err(e) => println!(
                "docker build: the `{}` builder comes later ({e})",
                crate::builds::BUILDER
            ),
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_in(
    dir: &Path,
    host: &str,
    plugins: Option<&Path>,
    local_app_data: Option<&Path>,
    system_plugin_dirs: &[&Path],
    force_use: bool,
    desktop_installed: bool,
    out: &mut impl io::Write,
) -> io::Result<WindowsRepair> {
    let ours = crate::flavor::CONTEXT.get();
    let r = repair_windows_config(
        dir,
        WindowsRepairOpts {
            ours,
            description: "Kiri (WSL2)",
            host,
            plugins_dir: plugins,
            local_app_data,
            system_plugin_dirs,
            force_context_write: true,
            set_current_if_empty: true,
            force_use,
            desktop_installed,
        },
    )?;
    writeln!(out, "docker context `{ours}` → {host}")?;
    if r.current_context_set || force_use {
        writeln!(
            out,
            "docker now uses Kiri by default (`docker context use default` to switch back)"
        )?;
    }
    for (name, origin) in &r.kept_plugins {
        writeln!(out, "{name}: keeping existing plugin ({})", origin.display())?;
    }
    if plugins.is_some() && r.kept_plugins.len() < 2 {
        writeln!(out, "docker cli-plugins → {}", dir.join("cli-plugins").display())?;
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dockerctx::{context_meta, read_json, write_context, write_json};
    use serde_json::json;

    fn scratch(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "kiri-setup-win-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn help_and_invalid_flags_have_no_side_effects() {
        for h in [&["--help"][..], &["-h"], &["help"], &["--use", "--help"]] {
            let v: Vec<String> = h.iter().map(|s| (*s).to_owned()).collect();
            run(&v).unwrap();
        }
        for bad in [&["--bogus"][..], &["--uninstall"], &["extra"]] {
            let v: Vec<String> = bad.iter().map(|s| (*s).to_owned()).collect();
            let err = run(&v).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(err.to_string(), USAGE);
        }
    }

    #[test]
    fn repairs_wiped_docker_config_and_dangling_desktop_linux_context() {
        assert_eq!(npipe_host(r"\\.\pipe\kiri"), "npipe:////./pipe/kiri");
        assert_eq!(npipe_host("//./pipe/kiri"), "npipe:////./pipe/kiri");
        assert_eq!(npipe_host(r"\\.\pipe\kiri-dev"), "npipe:////./pipe/kiri-dev");

        let root = scratch("repair");
        let docker = root.join(".docker");
        let plugins = root.join("Kiri/bin/cli-plugins");
        std::fs::create_dir_all(&plugins).unwrap();
        std::fs::write(plugins.join("docker-compose.exe"), b"compose-bin").unwrap();
        std::fs::write(plugins.join("docker-buildx.exe"), b"buildx-bin").unwrap();

        // 1. Fresh / wiped config.json after Docker Desktop uninstall: creates `kiri` context,
        //    installs Kiri's plugins into `.docker/cli-plugins` without `cliPluginsExtraDirs`,
        //    and sets `currentContext = "kiri"`.
        let mut out = Vec::new();
        let r = run_in(
            &docker,
            "npipe:////./pipe/kiri",
            Some(&plugins),
            Some(&root),
            &[],
            false,
            false,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            r,
            WindowsRepair {
                context_written: true,
                plugins_added: true,
                current_context_set: true,
                kept_plugins: Vec::new(),
            }
        );
        let cfg = read_json(&docker.join("config.json")).unwrap();
        assert_eq!(cfg["currentContext"], "kiri");
        assert!(cfg.get("cliPluginsExtraDirs").is_none(), "{cfg}");
        assert_eq!(std::fs::read(docker.join("cli-plugins/docker-compose.exe")).unwrap(), b"compose-bin");
        assert_eq!(std::fs::read(docker.join("cli-plugins/docker-buildx.exe")).unwrap(), b"buildx-bin");
        let meta = read_json(&context_meta(&docker, "kiri").join("meta.json")).unwrap();
        assert_eq!(meta["Endpoints"]["docker"]["Host"], "npipe:////./pipe/kiri");
        let printed = String::from_utf8(out).unwrap();
        assert!(
            printed.contains("docker context `kiri` → npipe:////./pipe/kiri"),
            "{printed}"
        );
        assert!(
            printed.contains("docker now uses Kiri by default"),
            "{printed}"
        );
        assert!(printed.contains("docker cli-plugins →"), "{printed}");

        // 2. Existing config with logins and an active `desktop-linux` context while Docker Desktop
        //    is still installed (with system plugins in `Program Files\Docker\cli-plugins`):
        //    keeps `desktop-linux`, strips any Kiri `cliPluginsExtraDirs`, yields `.docker/cli-plugins`
        //    to Docker Desktop's system plugins, and reports kept plugins!
        let desktop_sys = root.join("Program Files/Docker/cli-plugins");
        std::fs::create_dir_all(&desktop_sys).unwrap();
        std::fs::write(desktop_sys.join("docker-compose.exe"), b"dd-compose").unwrap();
        std::fs::write(desktop_sys.join("docker-buildx.exe"), b"dd-buildx").unwrap();
        write_context(
            &context_meta(&docker, "desktop-linux"),
            "desktop-linux",
            "Docker Desktop",
            "npipe:////./pipe/dockerDesktopLinuxEngine",
        )
        .unwrap();
        write_json(
            &docker.join("config.json"),
            &json!({
                "auths": {"ghcr.io": {"auth": "dG9rZW4="}},
                "cliPluginsExtraDirs": [plugins.to_string_lossy()],
                "currentContext": "desktop-linux",
            }),
        )
        .unwrap();
        let mut out = Vec::new();
        let sys_refs = [desktop_sys.as_path()];
        let r = run_in(
            &docker,
            "npipe:////./pipe/kiri",
            Some(&plugins),
            Some(&root),
            &sys_refs,
            false,
            true,
            &mut out,
        )
        .unwrap();
        assert!(!r.current_context_set);
        let cfg = read_json(&docker.join("config.json")).unwrap();
        assert_eq!(cfg["currentContext"], "desktop-linux");
        assert_eq!(cfg["auths"]["ghcr.io"]["auth"], "dG9rZW4=");
        assert!(cfg.get("cliPluginsExtraDirs").is_none(), "{cfg}");
        assert!(!docker.join("cli-plugins/docker-compose.exe").exists());
        assert!(!docker.join("cli-plugins/docker-buildx.exe").exists());
        let side_by_side_out = String::from_utf8(out).unwrap();
        assert!(side_by_side_out.contains("docker-compose: keeping existing plugin"), "{side_by_side_out}");
        assert!(side_by_side_out.contains("docker-buildx: keeping existing plugin"), "{side_by_side_out}");

        // Docker Desktop uninstalled (`desktop_installed = false` and `desktop_sys` gone),
        // leaving stale `desktop-linux`: `kiri setup` heals `currentContext` to `kiri`
        // and restores Kiri's plugins in `.docker/cli-plugins`!
        let mut out = Vec::new();
        let r = run_in(
            &docker,
            "npipe:////./pipe/kiri",
            Some(&plugins),
            Some(&root),
            &[],
            false,
            false,
            &mut out,
        )
        .unwrap();
        assert!(r.current_context_set);
        assert!(r.plugins_added);
        assert_eq!(
            read_json(&docker.join("config.json")).unwrap()["currentContext"],
            "kiri"
        );
        assert!(docker.join("cli-plugins/docker-compose.exe").is_file());

        // With Docker Desktop installed and `--use`: explicitly switches to `kiri`
        // while still keeping Docker Desktop's CLI plugins unshadowed.
        write_json(
            &docker.join("config.json"),
            &json!({"currentContext": "desktop-linux"}),
        )
        .unwrap();
        let mut out = Vec::new();
        let r = run_in(
            &docker,
            "npipe:////./pipe/kiri",
            Some(&plugins),
            Some(&root),
            &sys_refs,
            true,
            true,
            &mut out,
        )
        .unwrap();
        assert!(r.current_context_set);
        assert_eq!(
            read_json(&docker.join("config.json")).unwrap()["currentContext"],
            "kiri"
        );
        assert!(!docker.join("cli-plugins/docker-compose.exe").exists());

        let _ = std::fs::remove_dir_all(&root);
    }
}
