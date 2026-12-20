//! `kiri ps`, `kiri run`, `kiri compose up`…: Docker's own commands, run
//! by the docker CLI against Kiri's daemon, whatever docker context is
//! selected. `kiri run -d --name web nginx` is `docker --context kiri run
//! -d --name web nginx`.

use std::io;
#[cfg(unix)]
use std::os::unix::process::CommandExt;

#[cfg(unix)]
use crate::client;

/// The docker commands `kiri` answers. `import` is left out: `kiri import`
/// brings things over from OrbStack and Docker Desktop.
pub const COMMANDS: &[&str] = &[
    "attach", "build", "builder", "buildx", "commit", "compose", "container", "cp", "create", "diff", "events", "exec", "export", "history", "image", "images",
    "info", "inspect", "kill", "load", "login", "logout", "logs", "manifest", "network", "pause", "port", "ps", "pull", "push", "rename", "restart", "rm", "rmi",
    "run", "save", "search", "start", "stats", "stop", "system", "tag", "top", "unpause", "update", "version", "volume", "wait",
];

/// `kiri update` is two commands. Alone or with `--check` it updates Kiri;
/// with anything else it is Docker's `update`, which always names a
/// container (`kiri update --memory 256m web`). `--when-away` (Docker has
/// none) is Kiri's, with the on or off after it.
#[cfg(any(target_os = "macos", target_os = "linux", windows, test))]
pub fn is_container_update(args: &[String]) -> bool {
    if args.iter().any(|a| a == "--when-away" || a.starts_with("--when-away=")) {
        return false;
    }
    args.iter().any(|a| !matches!(a.as_str(), "--check" | "--forge" | "-y" | "--yes" | "-h" | "--help"))
}

pub fn handles(command: &str) -> bool {
    COMMANDS.contains(&command)
}

/// Replaces this process with `docker <args>`, so the terminal, signals and
/// the exit code are docker's own. Returns only if that fails.
#[cfg(unix)]
pub fn run(args: &[String]) -> io::Result<()> {
    Err(command(args)?.exec())
}

/// `docker <args>` against Kiri's daemon, as [`run`] runs it.
#[cfg(unix)]
pub fn command(args: &[String]) -> io::Result<std::process::Command> {
    let first = args.first().map(String::as_str);
    let docker = client::docker_cli();
    let socket = client::socket()?;
    client::check_alive()?;
    let mut cmd = if matches!(first, Some("build" | "buildx"))
        && !buildkit_disabled()
        && docker.as_deref().is_none_or(|d| !has_buildx(d))
        && let Some(BuildxBackend::Standalone { plugin, mode }) = resolve_buildx(docker.as_deref())
    {
        let mut c = std::process::Command::new(plugin);
        match (first, mode) {
            (Some("build"), StandaloneInvoke::Direct) => {
                c.args(args).env_remove("DOCKER_CLI_PLUGIN_ORIGINAL_CLI_COMMAND");
            }
            (Some("build"), StandaloneInvoke::PluginReexec) => {
                c.arg("buildx").args(args).env("DOCKER_CLI_PLUGIN_ORIGINAL_CLI_COMMAND", "docker");
            }
            (_, StandaloneInvoke::Direct) => {
                c.args(&args[1..]).env_remove("DOCKER_CLI_PLUGIN_ORIGINAL_CLI_COMMAND");
            }
            (_, StandaloneInvoke::PluginReexec) => {
                c.args(args).env("DOCKER_CLI_PLUGIN_ORIGINAL_CLI_COMMAND", "docker");
            }
        }
        c
    } else {
        let docker = docker.ok_or_else(|| io::Error::other("no docker CLI found; open Kiri once to set it up"))?;
        let mut c = std::process::Command::new(docker);
        c.args(args);
        c
    };
    cmd.env("DOCKER_HOST", format!("unix://{}", socket.display())).env_remove("DOCKER_CONTEXT");
    #[cfg(target_os = "macos")]
    ensure_kiri_bin_on_path(&mut cmd);
    // With DOCKER_HOST and no context, buildx would pick the endpoint's own
    // docker-driver builder, which needs BuildKit inside the engine: name
    // Kiri's, if buildx knows it (the window sets it up) and the person
    // hasn't picked one.
    if std::env::var_os("BUILDX_BUILDER").is_none()
        && !has_builder_arg(args)
        && let Some(bx_dir) = buildx_instance_dir(crate::builds::BUILDER.get())
    {
        cmd.env("BUILDX_BUILDER", crate::builds::BUILDER.get());
        if std::env::var_os("BUILDX_CONFIG").is_none() && std::env::var_os("DOCKER_CONFIG").is_some() {
            cmd.env("BUILDX_CONFIG", bx_dir);
        }
    }
    Ok(cmd)
}

/// Appends `~/.kiri/bin` (where `docker-credential-osxkeychain` lives) to the
/// child `docker` process's `PATH` if not already present, without shadowing
/// any earlier credential helper or binary on `PATH` (#1450).
#[cfg(target_os = "macos")]
fn ensure_kiri_bin_on_path(cmd: &mut std::process::Command) {
    let Some(home) = std::env::var_os("HOME") else { return };
    let bin = std::path::PathBuf::from(home).join(crate::flavor::STATE.get()).join("bin");
    if !bin.is_dir() {
        return;
    }
    let current = std::env::var_os("PATH").unwrap_or_default();
    let mut entries: Vec<std::path::PathBuf> = std::env::split_paths(&current).collect();
    if entries.iter().any(|p| p == &bin) {
        return;
    }
    entries.push(bin);
    if let Ok(joined) = std::env::join_paths(entries) {
        cmd.env("PATH", joined);
    }
}

/// On Windows: Kiri's docker.exe, beside this kiri.exe in
/// %LOCALAPPDATA%\Kiri\bin (else one on PATH), with the `kiri` context
/// setup made, which reaches the engine in WSL through kiri-win's pipe.
/// Exits with docker's exit code.
#[cfg(windows)]
pub fn run(args: &[String]) -> io::Result<()> {
    run_with_stdin(args, None)
}

#[cfg(windows)]
pub fn run_with_stdin(args: &[String], stdin_bytes: Option<&[u8]>) -> io::Result<()> {
    use std::io::Write as _;
    crate::setup_win::heal_quietly();
    let beside = std::env::current_exe().ok().and_then(|e| Some(e.parent()?.join("docker.exe"))).filter(|d| d.is_file());
    let mut cmd = std::process::Command::new(beside.unwrap_or_else(|| "docker.exe".into()));
    cmd.args(["--context", crate::flavor::CONTEXT.get()])
        .args(args)
        .env_remove("DOCKER_HOST")
        .env_remove("DOCKER_CONTEXT");
    if stdin_bytes.is_some() {
        cmd.stdin(std::process::Stdio::piped());
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| io::Error::other(format!("could not run docker.exe ({e}); open Kiri once to set it up")))?;
    if let (Some(bytes), Some(mut child_in)) = (stdin_bytes, child.stdin.take()) {
        let _ = child_in.write_all(bytes);
    }
    let status = child.wait()?;
    std::process::exit(status.code().unwrap_or(1))
}

/// What `kiri build`'s fallback lacks to reach BuildKit, as one line, or
/// None. `needs` is what in the build only buildx takes (a BuildKit option,
/// a Git context). Without the buildx plugin docker build is the legacy
/// builder: the engine's classic API serves it in the same BuildKit, but
/// the CLI stops at BuildKit's options ("unknown flag") and clones a Git
/// context here, by its own rules and through this machine's names. With
/// the plugin but without Kiri's builder, buildx picks the engine's own
/// docker-driver builder: Kiri serves that too (`POST /grpc`, `POST /session`,
/// in the same BuildKit), but `kiri` expects its named builder to exist.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StandaloneInvoke {
    Direct,
    PluginReexec,
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BuildxBackend {
    DockerCli(std::path::PathBuf),
    Standalone {
        plugin: std::path::PathBuf,
        mode: StandaloneInvoke,
    },
}

#[cfg(unix)]
const DEFAULT_SYSTEM_PLUGIN_DIRS: &[&str] = &[
    "/opt/homebrew/lib/docker/cli-plugins",
    "/run/current-system/sw/libexec/docker/cli-plugins",
    "/run/current-system/sw/lib/docker/cli-plugins",
    "/nix/var/nix/profiles/default/libexec/docker/cli-plugins",
    "/usr/local/lib/docker/cli-plugins",
    "/usr/local/libexec/docker/cli-plugins",
    "/usr/lib/docker/cli-plugins",
    "/usr/libexec/docker/cli-plugins",
];

#[cfg(unix)]
fn buildkit_disabled() -> bool {
    std::env::var("DOCKER_BUILDKIT").is_ok_and(|v| v == "0" || v.eq_ignore_ascii_case("false"))
}

#[cfg(unix)]
pub fn has_builder_arg(args: &[String]) -> bool {
    args.iter().any(|a| a == "--builder" || a.starts_with("--builder="))
}

#[cfg(unix)]
pub fn has_any_buildx() -> bool {
    resolve_buildx(client::docker_cli().as_deref()).is_some()
}

#[cfg(unix)]
pub fn buildkit_missing_for(needs: Option<&str>, explicit_builder: bool) -> Option<String> {
    let docker = client::docker_cli();
    let backend = resolve_buildx(docker.as_deref());
    if docker.is_none() && backend.is_none() {
        return Some("no docker CLI or docker-buildx plugin found; open Kiri once (or run `kiri setup`) to set it up".into());
    }
    let builder = explicit_builder
        || std::env::var_os("BUILDX_BUILDER").is_some()
        || buildx_instance_dir(crate::builds::BUILDER.get()).is_some();
    buildkit_gap(docker.as_deref().unwrap_or_else(|| std::path::Path::new("docker")), backend.is_some(), builder, needs)
}

#[cfg(unix)]
#[allow(dead_code)]
pub fn buildkit_missing(needs: Option<&str>) -> Option<String> {
    buildkit_missing_for(needs, false)
}

/// The docker CLI builds with buildx: the plugin answers, and
/// DOCKER_BUILDKIT does not ask for the legacy builder.
#[cfg(unix)]
fn has_buildx(docker: &std::path::Path) -> bool {
    if buildkit_disabled() {
        return false;
    }
    let quiet = std::process::Stdio::null;
    std::process::Command::new(docker).args(["buildx", "version"]).stdin(quiet()).stdout(quiet()).stderr(quiet()).status().is_ok_and(|s| s.success())
}

#[cfg(unix)]
fn expand_tilde(raw: &str, home: Option<&std::path::Path>) -> std::path::PathBuf {
    if raw == "~"
        && let Some(h) = home
    {
        return h.to_path_buf();
    }
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(h) = home
    {
        return h.join(rest);
    }
    std::path::PathBuf::from(raw)
}

#[cfg(unix)]
fn extra_plugin_dirs_from_config(config_path: &std::path::Path, home: Option<&std::path::Path>) -> Vec<std::path::PathBuf> {
    let Ok(bytes) = std::fs::read(config_path) else {
        return Vec::new();
    };
    let raw = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    let Ok(cfg) = serde_json::from_slice::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    cfg["cliPluginsExtraDirs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
        .map(|s| expand_tilde(s, home))
        .collect()
}

#[cfg(unix)]
fn candidate_buildx_dirs(
    docker: Option<&std::path::Path>,
    current_exe: Option<&std::path::Path>,
    docker_config: Option<&std::path::Path>,
    home: Option<&std::path::Path>,
    system_dirs: &[std::path::PathBuf],
    extra_bundled: &[std::path::PathBuf],
) -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    let mut push = |p: std::path::PathBuf| {
        if !p.as_os_str().is_empty() && !dirs.contains(&p) {
            dirs.push(p);
        }
    };
    if let Some(cfg_dir) = docker_config.filter(|d| !d.as_os_str().is_empty()) {
        for d in extra_plugin_dirs_from_config(&cfg_dir.join("config.json"), home) {
            push(d);
        }
        push(cfg_dir.join("cli-plugins"));
    }
    if let Some(h) = home.filter(|h| !h.as_os_str().is_empty()) {
        let def_cfg = h.join(".docker");
        if docker_config != Some(def_cfg.as_path()) {
            for d in extra_plugin_dirs_from_config(&def_cfg.join("config.json"), Some(h)) {
                push(d);
            }
            push(def_cfg.join("cli-plugins"));
        }
    }
    for sys in system_dirs {
        push(sys.clone());
    }
    for bin in [docker.map(std::path::Path::to_path_buf), docker.and_then(|d| d.canonicalize().ok())].into_iter().flatten() {
        if let Some(parent) = bin.parent() {
            push(parent.join("cli-plugins"));
            push(parent.join("../Resources/bin/cli-plugins"));
            push(parent.join("../lib/docker/cli-plugins"));
            push(parent.join("../libexec/docker/cli-plugins"));
        }
    }
    for exe in [current_exe.map(std::path::Path::to_path_buf), current_exe.and_then(|e| e.canonicalize().ok())].into_iter().flatten() {
        if let Some(parent) = exe.parent() {
            push(parent.join("../Resources/bin/cli-plugins"));
            push(parent.join("../libexec/kiri/cli-plugins"));
            push(parent.join("../libexec/docker/cli-plugins"));
            push(parent.join("cli-plugins"));
            push(parent.join("bin/cli-plugins"));
        }
    }
    for d in extra_bundled {
        push(d.clone());
    }
    dirs
}

#[cfg(unix)]
fn is_executable_file(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

#[cfg(unix)]
fn probe_standalone_buildx(plugin: &std::path::Path) -> Option<StandaloneInvoke> {
    if !is_executable_file(plugin) {
        return None;
    }
    let quiet = std::process::Stdio::null;
    let direct_ok = std::process::Command::new(plugin)
        .arg("version")
        .env_remove("DOCKER_CLI_PLUGIN_ORIGINAL_CLI_COMMAND")
        .stdin(quiet())
        .stdout(quiet())
        .stderr(quiet())
        .status()
        .is_ok_and(|s| s.success());
    if direct_ok {
        return Some(StandaloneInvoke::Direct);
    }
    let reexec_ok = std::process::Command::new(plugin)
        .args(["buildx", "version"])
        .env("DOCKER_CLI_PLUGIN_ORIGINAL_CLI_COMMAND", "docker")
        .stdin(quiet())
        .stdout(quiet())
        .stderr(quiet())
        .status()
        .is_ok_and(|s| s.success());
    reexec_ok.then_some(StandaloneInvoke::PluginReexec)
}

#[cfg(unix)]
fn system_plugin_dirs() -> Vec<std::path::PathBuf> {
    if let Some(override_dirs) = std::env::var_os("KIRI_CLI_PLUGIN_SYSTEM_DIRS") {
        return std::env::split_paths(&override_dirs).filter(|p| !p.as_os_str().is_empty()).collect();
    }
    let mut out = Vec::new();
    if let Some(bp) = std::env::var_os("HOMEBREW_PREFIX").filter(|p| !p.is_empty()) {
        out.push(std::path::PathBuf::from(bp).join("lib/docker/cli-plugins"));
    }
    out.extend(DEFAULT_SYSTEM_PLUGIN_DIRS.iter().map(std::path::PathBuf::from));
    out
}

#[cfg(unix)]
fn extra_bundled_plugin_dirs() -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    #[cfg(target_os = "macos")]
    if let Ok(d) = crate::tools::dir() {
        out.push(d.join("cli-plugins"));
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(exe) = std::env::current_exe().ok().map(|e| e.canonicalize().unwrap_or(e))
            && let Some(dir) = exe.parent()
        {
            out.push(dir.join("../libexec/kiri/cli-plugins"));
        }
        for p in ["/usr/local/lib/kiri/cli/cli-plugins", "/usr/libexec/kiri/cli-plugins", "/usr/lib/kiri/cli-plugins"] {
            out.push(std::path::PathBuf::from(p));
        }
    }
    out
}

#[cfg(unix)]
pub(crate) fn resolve_buildx(docker: Option<&std::path::Path>) -> Option<BuildxBackend> {
    if buildkit_disabled() {
        return None;
    }
    if let Some(d) = docker
        && has_buildx(d)
    {
        return Some(BuildxBackend::DockerCli(d.to_path_buf()));
    }
    let exe = std::env::current_exe().ok();
    let docker_cfg = std::env::var_os("DOCKER_CONFIG").filter(|v| !v.is_empty()).map(std::path::PathBuf::from);
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty()).map(std::path::PathBuf::from);
    let dirs = candidate_buildx_dirs(
        docker,
        exe.as_deref(),
        docker_cfg.as_deref(),
        home.as_deref(),
        &system_plugin_dirs(),
        &extra_bundled_plugin_dirs(),
    );
    for dir in dirs {
        let cand = dir.join("docker-buildx");
        if let Some(mode) = probe_standalone_buildx(&cand) {
            return Some(BuildxBackend::Standalone { plugin: cand, mode });
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("docker-buildx");
            if let Some(mode) = probe_standalone_buildx(&cand) {
                return Some(BuildxBackend::Standalone { plugin: cand, mode });
            }
        }
    }
    None
}

#[cfg(unix)]
fn buildkit_gap(docker: &std::path::Path, buildx: bool, builder: bool, needs: Option<&str>) -> Option<String> {
    let (b, c) = (crate::builds::BUILDER.get(), crate::flavor::CONTEXT.get());
    if buildx && !builder {
        return Some(format!(
            "buildx has no builder `{b}` (`kiri setup` makes it; by hand: docker context create {c} --docker host=unix://<Kiri's socket>, then docker buildx create --name {b} --driver docker-container --driver-opt default-load=true {c})"
        ));
    }
    match needs {
        Some(what) if !buildx => Some(format!(
            "{what} needs docker's buildx plugin, and {} has none (`docker buildx version` fails and no `docker-buildx` was found in cli-plugins or cliPluginsExtraDirs); run `kiri setup` or install `docker-buildx` in ~/.docker/cli-plugins",
            docker.display(),
        )),
        _ => None,
    }
}

/// buildx store directory containing an instance of `name`: checks
/// `BUILDX_CONFIG`, then `DOCKER_CONFIG/buildx`, then `~/.docker/buildx`.
#[cfg(unix)]
fn buildx_instance_dir(name: &str) -> Option<std::path::PathBuf> {
    if let Some(bx) = std::env::var_os("BUILDX_CONFIG").filter(|v| !v.is_empty()).map(std::path::PathBuf::from) {
        return bx.join("instances").join(name).is_file().then_some(bx);
    }
    if let Some(dc) = std::env::var_os("DOCKER_CONFIG").filter(|v| !v.is_empty()).map(std::path::PathBuf::from) {
        let bx = dc.join("buildx");
        if bx.join("instances").join(name).is_file() {
            return Some(bx);
        }
    }
    let bx = std::path::PathBuf::from(std::env::var_os("HOME")?).join(".docker/buildx");
    bx.join("instances").join(name).is_file().then_some(bx)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn fake_docker(name: &str, script: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("kiri-fake-docker-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("docker");
        std::fs::write(&p, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn buildx_is_found_by_asking_the_cli() {
        assert!(!has_buildx(&fake_docker("none", "exit 1")));
        assert!(has_buildx(&fake_docker("buildx", "[ \"$1 $2\" = \"buildx version\" ] && exit 0; exit 1")));
    }

    #[test]
    fn what_the_fallback_lacks_is_named_in_one_line() {
        let docker = Path::new("/opt/x/docker");
        assert_eq!(buildkit_gap(docker, true, true, Some("--ssh")), None);
        assert_eq!(buildkit_gap(docker, false, false, None), None, "the classic API serves a build that needs nothing of buildx");
        let no_plugin = buildkit_gap(docker, false, false, Some("--ssh")).unwrap();
        assert!(no_plugin.contains("/opt/x/docker") && no_plugin.contains("buildx plugin") && no_plugin.contains("--ssh"), "{no_plugin}");
        let no_builder = buildkit_gap(docker, true, false, None).unwrap();
        let b = crate::builds::BUILDER.get();
        assert!(no_builder.contains(&format!("docker buildx create --name {b} --driver docker-container --driver-opt default-load=true")), "{no_builder}");
        for line in [no_plugin, no_builder] {
            assert!(!line.contains('\n'), "{line}");
        }
    }

    #[test]
    fn discovers_buildx_across_extra_dirs_system_dirs_and_bundled_app_dirs() {
        let dir = std::env::temp_dir().join(format!("kiri-buildx-dirs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let home = dir.join("home");
        let docker_cfg = dir.join("custom-docker");
        let extra1 = dir.join("extra-one");
        let extra_tilde = home.join("tilde-plugins");
        let sys_brew = dir.join("homebrew/lib/docker/cli-plugins");
        let app_res_bin = dir.join("Kiri.app/Contents/Resources/bin");
        let app_plugins = app_res_bin.join("cli-plugins");
        let kiri_bin = home.join(".kiri/bin");
        for d in [&home.join(".docker"), &docker_cfg, &extra1, &extra_tilde, &sys_brew, &app_plugins, &kiri_bin] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(
            docker_cfg.join("config.json"),
            serde_json::json!({ "cliPluginsExtraDirs": [extra1.to_string_lossy(), "~/tilde-plugins"] }).to_string(),
        )
        .unwrap();
        let bundled_docker = app_res_bin.join("docker");
        std::fs::write(&bundled_docker, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&bundled_docker, std::fs::Permissions::from_mode(0o755)).unwrap();
        let linked_docker = kiri_bin.join("docker");
        std::os::unix::fs::symlink(&bundled_docker, &linked_docker).unwrap();

        let cands = candidate_buildx_dirs(
            Some(&linked_docker),
            None,
            Some(&docker_cfg),
            Some(&home),
            std::slice::from_ref(&sys_brew),
            &[],
        );
        let canon_app_plugins = app_plugins.canonicalize().unwrap();
        let i_extra1 = cands.iter().position(|p| p == &extra1).expect("extra1");
        let i_tilde = cands.iter().position(|p| p == &extra_tilde).expect("tilde expanded");
        let i_cfg_plugins = cands.iter().position(|p| p == &docker_cfg.join("cli-plugins")).expect("DOCKER_CONFIG/cli-plugins");
        let i_home_plugins = cands.iter().position(|p| p == &home.join(".docker/cli-plugins")).expect("~/.docker/cli-plugins");
        let i_brew = cands.iter().position(|p| p == &sys_brew).expect("system brew");
        let i_bundled = cands.iter().position(|p| p == &canon_app_plugins).expect("bundled Kiri.app cli-plugins via canonicalized docker symlink");
        assert!(i_extra1 < i_tilde && i_tilde < i_cfg_plugins && i_cfg_plugins < i_home_plugins && i_home_plugins < i_brew && i_brew < i_bundled);

        // Probe both standalone direct (`version`) and plugin-reexec (`buildx version`) plugins.
        let direct_plugin = extra1.join("docker-buildx");
        std::fs::write(&direct_plugin, "#!/bin/sh\n[ \"$1\" = version ] && [ -z \"$DOCKER_CLI_PLUGIN_ORIGINAL_CLI_COMMAND\" ] && exit 0\nexit 1\n").unwrap();
        std::fs::set_permissions(&direct_plugin, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(probe_standalone_buildx(&direct_plugin), Some(StandaloneInvoke::Direct));

        let reexec_plugin = app_plugins.join("docker-buildx");
        std::fs::write(
            &reexec_plugin,
            "#!/bin/sh\n[ \"$1\" = buildx ] && [ \"$2\" = version ] && [ \"$DOCKER_CLI_PLUGIN_ORIGINAL_CLI_COMMAND\" = docker ] && exit 0\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&reexec_plugin, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(probe_standalone_buildx(&reexec_plugin), Some(StandaloneInvoke::PluginReexec));

        // NixOS & Nix flake layouts: `<exe_dir>/../libexec/kiri/cli-plugins` and
        // `/run/current-system/sw/libexec/docker/cli-plugins` are discovered automatically.
        assert!(
            DEFAULT_SYSTEM_PLUGIN_DIRS.contains(&"/run/current-system/sw/libexec/docker/cli-plugins"),
            "NixOS system cli-plugins dir must be in DEFAULT_SYSTEM_PLUGIN_DIRS",
        );
        let nix_pkg = dir.join("nix-store-kiri");
        let nix_bin_kiri = nix_pkg.join("bin/kiri");
        let nix_libexec_plugins = nix_pkg.join("libexec/kiri/cli-plugins");
        std::fs::create_dir_all(nix_bin_kiri.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&nix_libexec_plugins).unwrap();
        std::fs::write(&nix_bin_kiri, "#!/bin/sh\n").unwrap();
        let nix_cands = candidate_buildx_dirs(None, Some(&nix_bin_kiri), None, None, &[], &[]);
        let canon_nix_libexec = nix_libexec_plugins.canonicalize().unwrap();
        assert!(
            nix_cands.iter().any(|p| p.canonicalize().ok().as_ref() == Some(&canon_nix_libexec)),
            "expected ../libexec/kiri/cli-plugins in {nix_cands:?}",
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod update_tests {
    use super::is_container_update;

    #[test]
    fn update_alone_is_kiris_and_with_a_container_is_dockers() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(!is_container_update(&a(&[])));
        assert!(!is_container_update(&a(&["--check"])));
        assert!(!is_container_update(&a(&["--help"])));
        assert!(is_container_update(&a(&["--memory", "256m", "web"])));
        assert!(is_container_update(&a(&["web"])));
        assert!(is_container_update(&a(&["--restart", "always", "web"])));
        // Update first after two weeks away: Kiri's, "off" is not a container.
        assert!(!is_container_update(&a(&["--when-away"])));
        assert!(!is_container_update(&a(&["--when-away", "off"])));
        assert!(!is_container_update(&a(&["--when-away", "on"])));
        assert!(!is_container_update(&a(&["--when-away=off"])));
    }
}
