//! `kiri setup`: makes this Mac use Kiri the way OrbStack's installer does,
//! without touching anything another engine owns.
//!
//! - a `kiri` docker context (`--use` also makes it the current one)
//! - a LaunchAgent that starts `kiri daemon` at login (`--no-agent` skips it)
//! - the app's bundled `docker`, Compose and buildx, when run from Kiri.app
//!   (Compose and buildx are linked into `~/.docker/cli-plugins` only when the
//!   Docker CLI would find no plugin of that name; any earlier Kiri entry in
//!   `cliPluginsExtraDirs` is removed)
//! - `docker` and `kiri` in `~/.kiri/bin`, which a marked line in the shell
//!   profiles (zsh's, bash's, and fish's if used) adds to the end of PATH
//!   once (`--no-profiles` skips the profile edits and takes back any Kiri
//!   added), so a docker CLI already installed keeps priority; and
//!   `/usr/local/bin/kiri` when that directory is the user's
//! - on a Mac with no other Docker engine, `kiri` as docker's default context
//! - a buildx builder, `kiri-build`, that loads what it builds into Kiri,
//!   and the choice of builder for plain `docker build` (src/buildwith.rs)
//! - `*.kiri.local` names for containers: `/etc/resolver/kiri.local`, which
//!   needs an administrator once (`--no-domains` skips it; `--domains` does
//!   only this)
//! - `/var/run/docker.sock` linked to Kiri's socket, for tools that ignore
//!   docker contexts (docker-py, Go's `client.FromEnv`, docker-java,
//!   Testcontainers, IDE plugins), when no other engine has it: asked for
//!   with `*.kiri.local`'s password (`--docker-socket` does only this), and
//!   put back at boot by a root-owned helper in `/Library/PrivilegedHelperTools`
//!   and LaunchDaemon attributed to `dev.kiri.app` in Login Items. Until then,
//!   or if the password is declined, `~/.testcontainers.properties` points
//!   Testcontainers at Kiri, unless the user has a file of their own there
//!
//! `kiri setup --uninstall` takes back exactly those, and the `kiri` kubectl
//! context that `kiri k8s` adds.
//!
//! Kiri Dev (src/flavor.rs) sets up only its own: the `kiri-dev` context,
//! its LaunchAgent, its builder and `~/.kiri-dev/bin`. PATH, docker's
//! default context and `*.kiri.local` stay the installed Kiri's.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

// The bundle identifier (`APP_ID`) named in the LaunchAgent makes macOS
// say "Kiri" in Login Items, rather than the name on the signing
// certificate.
use crate::flavor::{AGENT, APP_ID, CONTEXT, dev};

use crate::builds::{BUILDER, builder};
pub use crate::builds::ensure_builder;

/// `~/.kiri/bin`, or `~/.kiri-dev/bin`.
fn bin_dir() -> io::Result<PathBuf> {
    Ok(home()?.join(crate::flavor::STATE.get()).join("bin"))
}

use crate::dockerctx::{Endpoint, read_json, write_json};

fn home() -> io::Result<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| io::Error::other("HOME is not set"))
}

fn docker_dir() -> io::Result<PathBuf> {
    crate::dockerctx::docker_dir().ok_or_else(|| io::Error::other("HOME is not set"))
}

/// The docker CLI's directory for a context: named by the SHA-256 of its name.
fn context_dir(name: &str) -> io::Result<PathBuf> {
    let digest = kiri_image::store::sha256_digest(name.as_bytes());
    Ok(docker_dir()?.join("contexts/meta").join(digest.trim_start_matches("sha256:")))
}

fn resolved_exe() -> Option<PathBuf> {
    std::env::current_exe().ok().map(|e| e.canonicalize().unwrap_or(e))
}

fn persisted_exe() -> io::Result<PathBuf> {
    let exe = std::env::current_exe().map(|e| e.canonicalize().unwrap_or(e))?;
    Ok(crate::update::normalize_homebrew_cellar_path(&exe))
}

fn bundle_contents_for(exe: &Path) -> Option<PathBuf> {
    let resolved = exe.canonicalize().unwrap_or_else(|_| exe.to_path_buf());
    let contents = crate::update::normalize_homebrew_cellar_path(resolved.parent()?.parent()?);
    contents.join("Info.plist").is_file().then_some(contents)
}

/// Kiri.app's `Contents`, when this binary runs from the app, normalized to
/// `<prefix>/opt/kiri/libexec/Kiri.app/Contents` for Homebrew formula installs
/// so persisted CLI, plugin and LaunchAgent paths survive `brew upgrade kiri`.
fn bundle_contents() -> Option<PathBuf> {
    bundle_contents_for(&std::env::current_exe().ok()?)
}

/// Whether this process is Kiri.app being opened from Finder or the Dock:
/// the app's binary, started by launchd (LaunchServices), not from a shell,
/// where running it bare must not change anything.
pub fn launched_from_app() -> bool {
    // SAFETY: getppid cannot fail.
    bundle_contents().is_some() && unsafe { libc::getppid() } == 1
}

/// The first time the app opens: the same as `kiri setup`, quietly, except
/// `*.kiri.local`, which the window offers and the user chooses. It never
/// stops the window opening (#250): each step runs on its own, and the ones
/// that fail wait in the window's setup checklist (`undone`) with their
/// errors. Without the login item, the window starts the engine itself
/// (update::start_engine).
pub fn first_launch() {
    let set_up = if is_homebrew_service_active() {
        Ok(true)
    } else {
        agent_plist().and_then(|p| Ok(p.is_file() && agent_runs_this()?))
    }
    .map_err(step("checking how Kiri starts at login"));
    // Not knowing is not set up: the steps run, and say what failed.
    let set_up = set_up.unwrap_or_else(|e| {
        crate::diag::warn!("setup step failed", step = "check", error = e);
        false
    });
    if set_up {
        // Set up by an older Kiri: make sure the commands are there too,
        // without re-adding shell profile lines the user removed (#556).
        if !dev()
            && let Ok(h) = home()
        {
            mark_profiles_configured(&h);
        }
        if let Some(contents) = bundle_contents() {
            let _ = bundled_cli(&contents);
        }
        if !is_homebrew_service_active() {
            let _ = name_agent();
            let _ = convert_old_off_agent();
        }
        if !dev() {
            let _ = crate::daemon::socket_path().map(|s| docker_socket_fallback(&s));
        }
        // Nothing else is touched: a docker context this person removed
        // later stays removed.
        return;
    }
    let mut undone = Vec::new();
    for s in FIRST_STEPS {
        if let Err(e) = first_step(s) {
            crate::diag::warn!("setup step failed", step = s, error = e);
            undone.push((s, e.to_string()));
        }
    }
    // The builder needs the engine, which the login item has just started;
    // without it the window makes the builder once it starts the engine.
    if !undone.iter().any(|(s, _)| *s == "login") {
        let _ = builder();
    }
    if !dev() {
        let _ = crate::daemon::socket_path().map(|s| docker_socket_fallback(&s));
    }
    *UNDONE.lock().unwrap_or_else(|e| e.into_inner()) = undone;
}

/// The first launch's steps, as the window's checklist names them: the
/// docker context (docker reaches Kiri), the kiri and docker commands, and
/// starting the engine at login.
pub const FIRST_STEPS: [&str; 3] = ["context", "commands", "login"];

/// The first launch's steps that failed, with their errors.
static UNDONE: std::sync::Mutex<Vec<(&'static str, String)>> = std::sync::Mutex::new(Vec::new());

pub fn undone() -> Vec<(&'static str, String)> {
    UNDONE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// One of the steps, the same for `kiri setup` and the first launch, its
/// error saying which step it was (`step`).
fn first_step(name: &str) -> io::Result<()> {
    match name {
        "context" => crate::daemon::socket_path().map_err(step("finding the engine's socket")).and_then(|s| context(&s).map_err(step("adding the kiri docker context"))),
        "commands" => bundle_contents().map_or(Ok(()), |c| bundled_cli(&c).map_err(step("setting up the kiri and docker commands"))),
        "login" => agent_with_default(false).map(drop).map_err(step("starting the engine at login")),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("no setup step {name}"))),
    }
}

/// The checklist's Try again for one step.
pub fn retry(name: &str) -> io::Result<()> {
    let result = first_step(name);
    let mut undone = UNDONE.lock().unwrap_or_else(|e| e.into_inner());
    undone.retain(|(s, _)| *s != name);
    if let (Err(e), Some(s)) = (&result, FIRST_STEPS.iter().find(|s| **s == name)) {
        undone.push((s, e.to_string()));
    }
    result
}

/// Each step's error says which step it was: on first launch it is all the
/// log has to go on (#250).
fn step(what: &'static str) -> impl Fn(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), format!("{what}: {e}"))
}

const USAGE: &str = "usage: kiri setup [--use] [--no-agent] [--no-profiles] [--no-domains]\n       kiri setup --domains | --docker-socket | --uninstall";

pub fn run(args: &[String]) -> io::Result<()> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
        || matches!(args.first().map(String::as_str), Some("help"))
    {
        println!("{USAGE}");
        return Ok(());
    }
    for a in args {
        if !matches!(
            a.as_str(),
            "--uninstall" | "--domains" | "--docker-socket" | "--use" | "--no-profiles" | "--no-agent" | "--no-domains"
        ) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE));
        }
    }
    let flag = |f: &str| args.iter().any(|a| a == f);
    if flag("--uninstall") {
        return uninstall();
    }
    if flag("--domains") {
        return if dev() { Err(io::Error::other(format!("*.kiri.local belongs to the installed Kiri, not {}", crate::flavor::APP))) } else { domains() };
    }
    if flag("--docker-socket") {
        if dev() {
            return Err(io::Error::other(format!("/var/run/docker.sock belongs to the installed Kiri, not {}", crate::flavor::APP)));
        }
        let result = docker_socket();
        println!("{}", docker_socket_fallback(&crate::daemon::socket_path()?));
        return result;
    }
    let socket = crate::daemon::socket_path().map_err(step("finding the engine's socket"))?;
    first_step("context")?;
    println!("docker context `{CONTEXT}` → unix://{}", socket.display());
    if flag("--use") && !dev() {
        let path = docker_dir().map(|d| d.join("config.json")).map_err(step("making kiri docker's current context"))?;
        let mut cfg = read_json(&path).map_err(step("making kiri docker's current context"))?;
        if !cfg.is_object() {
            return Err(step("making kiri docker's current context")(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: not a JSON object", path.display()),
            )));
        }
        cfg["currentContext"] = CONTEXT.get().into();
        write_json(&path, &cfg).map_err(step("making kiri docker's current context"))?;
        println!("docker now uses Kiri by default (`docker context use default` to switch back)");
    }
    if !dev() {
        let h = home().map_err(step("setting up the kiri and docker commands"))?;
        let z = zdotdir(&h);
        if flag("--no-profiles") {
            opt_out_shell_path(&h, &z).map_err(step("setting up the kiri and docker commands"))?;
        } else if bundle_contents().is_some() {
            shell_path(&h, &z).map_err(step("setting up the kiri and docker commands"))?;
        }
    }
    first_step("commands")?;
    if !flag("--no-agent") {
        let plist = agent().map_err(step("starting the engine at login"))?;
        if is_homebrew_service_active() && !plist.is_file() {
            println!("kiri daemon is managed by brew services ({HOMEBREW_AGENT})");
        } else {
            let off = std::fs::read_to_string(&plist).ok().and_then(|x| plist_run_at_load(&x)) == Some(false);
            if off {
                println!("kiri daemon is installed but does not start at sign-in ({})", plist.display());
            } else {
                println!("kiri daemon starts at login ({})", plist.display());
            }
        }
    }
    match builder() {
        Ok(true) => match crate::buildwith::places().map(|p| p.saved()) {
            Ok(Some(crate::buildwith::With::Kiri)) => println!("docker build uses BuildKit in Kiri (builder `{BUILDER}`)"),
            _ => println!("docker build follows docker's context, and builds on Kiri when docker uses Kiri (`kiri build-with kiri` sends every build to Kiri)"),
        },
        Ok(false) => {}
        Err(e) => println!("docker build: the `{BUILDER}` builder comes later ({e}); the window makes it once Kiri is running"),
    }
    if !flag("--no-domains") && !dev() {
        // domains() asks for /var/run/docker.sock with the same password;
        // with the names already there, it is asked for on its own.
        let named = crate::daemon::dns::installed();
        if let Err(e) = domains() {
            println!("container names stay on *.kiri.localhost ({e}); `kiri setup --domains` tries again");
        } else if named {
            if let Err(e) = docker_socket() {
                println!("{DOCKER_SOCK} stays as it is ({e})");
            }
        }
    }
    if !dev() {
        println!("{}", docker_socket_fallback(&socket));
    }
    Ok(())
}

/// Points macOS at Kiri for `*.kiri.local`. Writing /etc/resolver needs an
/// administrator, so macOS asks for the password, once.
pub fn domains() -> io::Result<()> {
    use crate::daemon::dns;
    if dns::installed() {
        println!("containers answer at http://<name>.kiri.local");
        return Ok(());
    }
    // /var/run/docker.sock with the same password, when it is free (or when an
    // earlier LaunchDaemon plist needs migrating). Its failing must not undo
    // the names: how it went is read back after.
    let socket = crate::daemon::socket_path().ok();
    let claiming_sock = socket
        .as_deref()
        .is_some_and(|ours| !dev() && docker_sock_at_ours(ours) == Endpoint::Free);
    let link = docker_socket_script().ok().flatten();
    let command = resolver_install_command(dns::PORT, dns::RESOLVER, link.as_deref());
    let why = if claiming_sock && link.is_some() {
        "Kiri wants to give your containers names like myapp.kiri.local, and to answer at /var/run/docker.sock for tools that look for Docker there."
    } else {
        "Kiri wants to give your containers names like myapp.kiri.local."
    };
    let result = as_admin(&command, why);
    if claiming_sock
        && link.is_some()
        && let Some(ours) = socket.as_deref()
    {
        let _ = docker_socket_fallback(ours);
    }
    result?;
    println!("containers answer at http://<name>.kiri.local");
    Ok(())
}

fn resolver_install_command(port: u16, resolver: &str, link_cmd: Option<&str>) -> String {
    let r_new = sh_quote(&format!("{resolver}.new"));
    let r_dst = sh_quote(resolver);
    let base = format!(
        "/bin/mkdir -p /etc/resolver && printf '%s\\n' '# Kiri: container names (kiri setup --uninstall removes this)' 'nameserver 127.0.0.1' 'port {port}' > {r_new} && /usr/sbin/chown root:wheel {r_new} && /bin/chmod 644 {r_new} && /bin/mv -f {r_new} {r_dst}"
    );
    match link_cmd {
        Some(l) => format!("{base} && ({l} || true)"),
        None => base,
    }
}

/// Where tools that ignore docker contexts look for Docker: docker-py, Go's
/// `client.FromEnv`, docker-java, Testcontainers, many IDE plugins.
const DOCKER_SOCK: &str = "/var/run/docker.sock";
/// macOS empties /var/run at every boot, so a LaunchDaemon puts Kiri's link
/// back then, only if nothing else has taken the path by that time. Docker
/// Desktop's and OrbStack's helpers replace it when they start, as they
/// replace each other's.
const SOCKET_LABEL: &str = "dev.kiri.docker-socket";
const SOCKET_DAEMON: &str = "/Library/LaunchDaemons/dev.kiri.docker-socket.plist";
/// Root-owned copy of Kiri's standalone signed `kiri-docker-socket` helper, so
/// launchd never runs `/bin/sh` ("Unknown Developer") or user-writable code as
/// root (#1168).
const SOCKET_HELPER: &str = "/Library/PrivilegedHelperTools/dev.kiri.docker-socket";
const SOCKET_HELPER_BIN_NAME: &str = "kiri-docker-socket";

/// Who has `/var/run/docker.sock`.
pub fn docker_sock() -> Endpoint {
    let Ok(ours) = crate::daemon::socket_path() else { return Endpoint::Free };
    docker_sock_at_ours(&ours)
}

fn docker_sock_at_ours(ours: &Path) -> Endpoint {
    crate::dockerctx::sock_at(Path::new(DOCKER_SOCK), ours, &other_engine_dirs())
}

/// Settings → Network's Docker socket row for the Mac.
pub fn docker_sock_event() -> Value {
    let (endpoint, hint) = match crate::daemon::socket_path() {
        Ok(ours) => (docker_sock_at_ours(&ours), format!("unix://{}", ours.display())),
        Err(_) => (Endpoint::Free, format!("unix://~/{}/run/docker.sock", crate::flavor::STATE.get())),
    };
    crate::dockerctx::sock_event(DOCKER_SOCK, &endpoint, &hint, !dev())
}

/// The engines whose links stay theirs while the app is installed, running
/// or not: their socket is missing only until they start.
fn other_engine_dirs() -> Vec<PathBuf> {
    let Ok(h) = home() else { return Vec::new() };
    [("/Applications/Docker.app", ".docker"), ("/Applications/OrbStack.app", ".orbstack"), ("/Applications/Rancher Desktop.app", ".rd")]
        .iter()
        .filter(|(app, _)| Path::new(app).exists())
        .map(|(_, dir)| h.join(dir))
        .collect()
}

/// `'…'` for sh.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn validate_plist_path_arg<'a>(path: &'a Path, what: &str) -> io::Result<&'a str> {
    let Some(s) = path.to_str() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{what} is not valid UTF-8")));
    };
    if s.is_empty() || !path.is_absolute() || s.contains(['\0', '\n', '\r', '\'', '"']) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{what} contains unsupported characters or is not absolute")));
    }
    Ok(s)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn docker_socket_plist_xml_for(ours: &Path, helper_path: &Path, app_id: &str) -> io::Result<String> {
    let ours_s = validate_plist_path_arg(ours, "socket path")?;
    let helper_s = validate_plist_path_arg(helper_path, "helper path")?;
    if app_id.is_empty() || !app_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid bundle identifier"));
    }
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{SOCKET_LABEL}</string>
  <key>AssociatedBundleIdentifiers</key><array><string>{app_id}</string></array>
  <key>Program</key><string>{helper}</string>
  <key>ProgramArguments</key><array><string>{helper}</string><string>{ours}</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><false/>
</dict>
</plist>
"#,
        helper = xml_escape(helper_s),
        ours = xml_escape(ours_s),
    ))
}

#[cfg(test)]
fn docker_socket_plist_xml(ours: &Path) -> io::Result<String> {
    docker_socket_plist_xml_for(ours, Path::new(SOCKET_HELPER), APP_ID.get())
}

fn find_docker_socket_helper_in(bundle_contents: Option<&Path>, exe: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = bundle_contents
        .map(|c| c.join("Resources/bin").join(SOCKET_HELPER_BIN_NAME))
        .filter(|p| p.is_file())
    {
        return Some(p);
    }
    exe.and_then(|e| e.parent().map(|d| d.join(SOCKET_HELPER_BIN_NAME)))
        .filter(|p| p.is_file())
}

fn find_docker_socket_helper() -> io::Result<PathBuf> {
    let found = find_docker_socket_helper_in(bundle_contents().as_deref(), resolved_exe().as_deref())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{SOCKET_HELPER_BIN_NAME} helper binary not found")))?;
    Ok(found.canonicalize().unwrap_or(found))
}

fn sha256_file_hex(path: &Path) -> io::Result<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path)?;
    Ok(Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect())
}

fn parse_codesign_team_id(stderr: &str) -> Option<String> {
    let team = stderr
        .lines()
        .find_map(|l| l.strip_prefix("TeamIdentifier="))?
        .trim();
    if team.is_empty() || team == "not set" {
        return None;
    }
    (team.len() == 10 && team.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
        .then(|| team.to_owned())
}

fn exe_team_identifier(exe: &Path) -> Option<String> {
    let out = Command::new("/usr/bin/codesign")
        .args(["-dv"])
        .arg(exe)
        .stdout(std::process::Stdio::null())
        .output()
        .ok()?;
    parse_codesign_team_id(&String::from_utf8_lossy(&out.stderr))
}

fn helper_codesign_requirement(team_id: Option<&str>) -> io::Result<Option<String>> {
    let Some(team) = team_id else {
        return Ok(None);
    };
    if team.len() != 10 || !team.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid Apple TeamIdentifier"));
    }
    Ok(Some(format!(
        "anchor apple generic and identifier \"{SOCKET_LABEL}\" and certificate leaf[subject.OU] = \"{team}\""
    )))
}

fn verify_helper_signature(path: &Path, team_id: Option<&str>) -> io::Result<()> {
    let req = helper_codesign_requirement(team_id)?;
    let mut cmd = Command::new("/usr/bin/codesign");
    cmd.args(["--verify", "--strict"]);
    if let Some(r) = &req {
        cmd.arg(format!("-R={r}"));
    }
    let out = cmd.arg(path).output()?;
    if out.status.success() {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&out.stderr);
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("helper signature verification failed for {}: {}", path.display(), detail.trim()),
    ))
}

fn is_executable_regular_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path)
        .is_ok_and(|m| m.file_type().is_file() && (m.permissions().mode() & 0o111 != 0))
}

fn docker_socket_needs_migration_in(
    plist_path: &Path,
    helper_path: &Path,
    ours: &Path,
    app_id: &str,
    expected_team_id: Option<&str>,
) -> bool {
    match std::fs::symlink_metadata(plist_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
        Err(_) => return true,
        Ok(meta) if !meta.file_type().is_file() => return true,
        Ok(_) => {}
    }
    let Ok(plist_xml) = std::fs::read_to_string(plist_path) else {
        return true;
    };
    let Ok(expected_xml) = docker_socket_plist_xml_for(ours, helper_path, app_id) else {
        return true;
    };
    if plist_xml.trim() != expected_xml.trim() {
        return true;
    }
    if !is_executable_regular_file(helper_path) {
        return true;
    }
    if expected_team_id.is_some() && verify_helper_signature(helper_path, expected_team_id).is_err() {
        return true;
    }
    false
}

/// The commands for when `/var/run/docker.sock` is free, or when an existing
/// `/Library/LaunchDaemons/dev.kiri.docker-socket.plist` needs migrating to
/// the signed helper (#1168); `None` when nothing needs doing or for Kiri Dev.
fn docker_socket_script() -> io::Result<Option<String>> {
    if dev() {
        return Ok(None);
    }
    let ours = crate::daemon::socket_path()?;
    let endpoint = docker_sock_at_ours(&ours);
    let team_id = resolved_exe().and_then(|e| exe_team_identifier(&e));
    let (needed, link_now) = match &endpoint {
        Endpoint::Free => (true, true),
        Endpoint::Kiri => (
            docker_socket_needs_migration_in(
                Path::new(SOCKET_DAEMON),
                Path::new(SOCKET_HELPER),
                &ours,
                APP_ID.get(),
                team_id.as_deref(),
            ),
            true,
        ),
        Endpoint::Taken(_) => (
            docker_socket_needs_migration_in(
                Path::new(SOCKET_DAEMON),
                Path::new(SOCKET_HELPER),
                &ours,
                APP_ID.get(),
                team_id.as_deref(),
            ),
            false,
        ),
    };
    if !needed {
        return Ok(None);
    }
    let helper_src = find_docker_socket_helper()?;
    verify_helper_signature(&helper_src, team_id.as_deref())?;
    let sum = sha256_file_hex(&helper_src)?;
    docker_socket_command_for(&ours, &helper_src, &sum, team_id.as_deref(), link_now).map(Some)
}

/// Piggyback migration command for other administrator prompts (such as
/// installing the USB helper): runs only when an existing
/// `/Library/LaunchDaemons/dev.kiri.docker-socket.plist` needs migrating, and
/// never claims `/var/run/docker.sock` if Kiri does not already have it.
pub(crate) fn docker_socket_migration_script() -> Option<String> {
    if dev() {
        return None;
    }
    let ours = crate::daemon::socket_path().ok()?;
    let team_id = resolved_exe().and_then(|e| exe_team_identifier(&e));
    if !docker_socket_needs_migration_in(
        Path::new(SOCKET_DAEMON),
        Path::new(SOCKET_HELPER),
        &ours,
        APP_ID.get(),
        team_id.as_deref(),
    ) {
        return None;
    }
    let link_now = docker_sock_at_ours(&ours) == Endpoint::Kiri;
    let helper_src = find_docker_socket_helper().ok()?;
    verify_helper_signature(&helper_src, team_id.as_deref()).ok()?;
    let sum = sha256_file_hex(&helper_src).ok()?;
    docker_socket_command_for(&ours, &helper_src, &sum, team_id.as_deref(), link_now).ok()
}

fn docker_socket_command_for(
    ours: &Path,
    helper_src: &Path,
    helper_sha256: &str,
    team_id: Option<&str>,
    link_now: bool,
) -> io::Result<String> {
    docker_socket_command_in(
        ours,
        helper_src,
        helper_sha256,
        team_id,
        link_now,
        Path::new(SOCKET_HELPER),
        Path::new(SOCKET_DAEMON),
        Path::new(DOCKER_SOCK),
        APP_ID.get(),
        true,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn docker_socket_command_in(
    ours: &Path,
    helper_src: &Path,
    helper_sha256: &str,
    team_id: Option<&str>,
    link_now: bool,
    helper_dst: &Path,
    plist_dst: &Path,
    sock_dst: &Path,
    app_id: &str,
    install_as_root: bool,
    boot_launchd: bool,
) -> io::Result<String> {
    let ours_s = validate_plist_path_arg(ours, "socket path")?;
    let Some(src_s) = helper_src.to_str() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "helper source path is not valid UTF-8"));
    };
    if src_s.is_empty() || !helper_src.is_absolute() || src_s.contains(['\0', '\n', '\r']) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "helper source path contains invalid characters"));
    }
    if helper_sha256.len() != 64 || !helper_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid helper SHA-256 digest"));
    }
    let sock_dst_s = validate_plist_path_arg(sock_dst, "docker socket destination")?;
    let plist_xml = docker_socket_plist_xml_for(ours, helper_dst, app_id)?;
    let req = helper_codesign_requirement(team_id)?;

    let helper_dir = helper_dst
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "helper destination has no parent"))?;
    let plist_dir = plist_dst
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "plist destination has no parent"))?;

    let quoted_lines = plist_xml
        .lines()
        .map(sh_quote)
        .collect::<Vec<_>>()
        .join(" ");

    let q_helper_dir = sh_quote(&helper_dir.to_string_lossy());
    let q_plist_dir = sh_quote(&plist_dir.to_string_lossy());
    let q_src = sh_quote(src_s);
    let q_helper_new = sh_quote(&format!("{}.new", helper_dst.display()));
    let q_helper_dst = sh_quote(&helper_dst.to_string_lossy());
    let q_plist_new = sh_quote(&format!("{}.new", plist_dst.display()));
    let q_plist_dst = sh_quote(&plist_dst.to_string_lossy());
    let q_sock_dst = sh_quote(sock_dst_s);
    let sum_lower = helper_sha256.to_ascii_lowercase();

    let install_cmd = if install_as_root {
        format!("/usr/bin/install -o root -g wheel -m 755 {q_src} {q_helper_new}")
    } else {
        format!("/usr/bin/install -m 755 {q_src} {q_helper_new}")
    };
    let codesign_cmd = match &req {
        Some(r) => format!("/usr/bin/codesign --verify --strict {} {q_helper_new}", sh_quote(&format!("-R={r}"))),
        None => format!("/usr/bin/codesign --verify --strict {q_helper_new}"),
    };
    let chown_plist = if install_as_root {
        format!("/usr/sbin/chown root:wheel {q_plist_new} && ")
    } else {
        String::new()
    };

    // Explicit `&&` chaining throughout (never relying on `set -e`, which POSIX
    // sh suppresses inside `( ... ) || true` subshells when piggybacked onto
    // `domains()` or `usb::helper::install()`), staging `.new` files directly in
    // the root-owned target directories rather than `/tmp` or `$TMPDIR`.
    let mut cmd = format!(
        "/bin/mkdir -p {q_helper_dir} {q_plist_dir} && \
         {install_cmd} && \
         if [ \"$(/usr/bin/shasum -a 256 {q_helper_new} | /usr/bin/awk '{{print $1}}')\" != '{sum_lower}' ] || ! {codesign_cmd} >/dev/null 2>&1; then \
           /bin/rm -f {q_helper_new}; \
           echo 'Docker socket helper verification failed' >&2; \
           false; \
         fi && \
         /bin/mv -f {q_helper_new} {q_helper_dst} && \
         printf '%s\\n' {quoted_lines} > {q_plist_new} && \
         {chown_plist}/bin/chmod 644 {q_plist_new} && \
         /bin/mv -f {q_plist_new} {q_plist_dst}"
    );
    if boot_launchd {
        cmd.push_str(&format!(
            " && (/bin/launchctl bootout system/{SOCKET_LABEL} 2>/dev/null || true) && (/bin/launchctl bootstrap system {q_plist_dst} 2>/dev/null || true)"
        ));
    }
    if link_now {
        // `[ ! -e ]` again as root: another engine may have started since, or
        // `/var/run/docker.sock` may already be Kiri's live socket during
        // migration (so `[ -e ]` being true must still exit 0). A link left
        // dangling by a removed engine is replaced.
        cmd.push_str(&format!(
            " && if [ ! -e {q_sock_dst} ]; then /bin/rm -f {q_sock_dst} && /bin/ln -s {} {q_sock_dst}; fi",
            sh_quote(ours_s)
        ));
    }
    Ok(cmd)
}

/// `kiri setup --docker-socket`: /var/run/docker.sock to Kiri, if free, or
/// migrates an earlier LaunchDaemon plist to Kiri's signed helper
/// (macOS asks for the password).
pub fn docker_socket() -> io::Result<()> {
    let Some(command) = docker_socket_script()? else { return Ok(()) };
    as_admin(&command, "Kiri wants to answer at /var/run/docker.sock, for tools that look for Docker there.")
}

/// Says where tools that ignore docker contexts find Kiri, and keeps
/// `~/.testcontainers.properties` for when /var/run/docker.sock is not
/// Kiri's but could be (a declined password, not yet asked).
fn docker_socket_fallback(ours: &Path) -> String {
    match docker_sock_at_ours(ours) {
        Endpoint::Kiri => {
            let _ = testcontainers(ours, false);
            format!("{DOCKER_SOCK} → Kiri (docker-py, Testcontainers and other tools that ignore docker contexts)")
        }
        Endpoint::Taken(t) => {
            let _ = testcontainers(ours, false);
            format!("{DOCKER_SOCK} is another engine's ({t}) and stays so; DOCKER_HOST=unix://{} points a tool at Kiri", ours.display())
        }
        Endpoint::Free => match testcontainers(ours, true) {
            Ok(true) => format!("{DOCKER_SOCK} is not Kiri's yet (`kiri setup --docker-socket` asks for the password); Testcontainers finds Kiri through ~/.testcontainers.properties"),
            _ => format!("{DOCKER_SOCK} is not Kiri's yet (`kiri setup --docker-socket` asks for the password); until then DOCKER_HOST=unix://{} points a tool at Kiri", ours.display()),
        },
    }
}

/// The first line of the `~/.testcontainers.properties` Kiri writes: only a
/// file that starts with it is Kiri's to change or remove.
const TESTCONTAINERS_MARK: &str = "# Written by Kiri while /var/run/docker.sock is not Kiri's (kiri setup --uninstall removes it)";

fn testcontainers_text(ours: &Path) -> String {
    format!("{TESTCONTAINERS_MARK}\ndocker.host=unix://{}\n", ours.display())
}

/// Writes (`on`) or removes Kiri's `~/.testcontainers.properties`. A file
/// the user (or Testcontainers itself) wrote is never touched. True when
/// Kiri's file is there afterwards.
fn testcontainers(ours: &Path, on: bool) -> io::Result<bool> {
    testcontainers_at(&home()?.join(".testcontainers.properties"), ours, on)
}

fn testcontainers_at(path: &Path, ours: &Path, on: bool) -> io::Result<bool> {
    let ours_text = testcontainers_text(ours);
    match std::fs::read_to_string(path) {
        // Only exactly what Kiri wrote: Testcontainers adds keys of its own.
        Ok(text) if text.starts_with(TESTCONTAINERS_MARK) && text.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).all(|l| l.starts_with("docker.host=")) => {
            if on {
                if text != ours_text {
                    std::fs::write(path, ours_text)?;
                }
                Ok(true)
            } else {
                std::fs::remove_file(path)?;
                Ok(false)
            }
        }
        Ok(_) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if on {
                std::fs::write(path, ours_text)?;
            }
            Ok(on)
        }
        Err(e) => Err(e),
    }
}

/// For the window, after the password prompt: how /var/run/docker.sock
/// went, if it is not Kiri's.
pub fn docker_socket_note() -> Option<String> {
    let ours = crate::daemon::socket_path().ok()?;
    match docker_sock_at_ours(&ours) {
        Endpoint::Free if !dev() => Some(docker_socket_fallback(&ours)),
        _ => None,
    }
}

/// Takes /var/run/docker.sock back, if it is still Kiri's, and removes both
/// the LaunchDaemon plist and the root-owned helper in
/// `/Library/PrivilegedHelperTools`.
fn remove_docker_socket() -> io::Result<()> {
    let ours = crate::daemon::socket_path()?;
    let _ = testcontainers(&ours, false);
    let linked = docker_sock_at_ours(&ours) == Endpoint::Kiri;
    if !linked && !Path::new(SOCKET_DAEMON).exists() && !Path::new(SOCKET_HELPER).exists() {
        return Ok(());
    }
    let command = remove_docker_socket_command(&ours, linked);
    as_admin(&command, "Kiri wants to remove its /var/run/docker.sock.")?;
    println!("removed {DOCKER_SOCK}");
    Ok(())
}

fn remove_docker_socket_command(ours: &Path, linked: bool) -> String {
    remove_docker_socket_command_in(
        ours,
        linked,
        Path::new(SOCKET_DAEMON),
        Path::new(SOCKET_HELPER),
        Path::new(DOCKER_SOCK),
        true,
    )
}

fn remove_docker_socket_command_in(
    ours: &Path,
    linked: bool,
    plist_dst: &Path,
    helper_dst: &Path,
    sock_dst: &Path,
    boot_launchd: bool,
) -> String {
    let mut command = String::new();
    if boot_launchd {
        command.push_str(&format!("/bin/launchctl bootout system/{SOCKET_LABEL} 2>/dev/null || true; "));
    }
    command.push_str(&format!(
        "/bin/rm -f {} {}",
        sh_quote(&plist_dst.to_string_lossy()),
        sh_quote(&helper_dst.to_string_lossy()),
    ));
    if linked {
        let q_sock = sh_quote(&sock_dst.to_string_lossy());
        command.push_str(&format!(
            "; [ \"$(/usr/bin/readlink {q_sock})\" = {} ] && /bin/rm -f {q_sock}; true",
            sh_quote(&ours.to_string_lossy()),
        ));
    }
    command
}

/// Takes `*.kiri.local` back; containers stay on `*.kiri.localhost`.
pub fn remove_domains() -> io::Result<()> {
    let resolver = crate::daemon::dns::RESOLVER;
    if !Path::new(resolver).exists() {
        return Ok(());
    }
    as_admin(&format!("/bin/rm -f {}", sh_quote(resolver)), "Kiri wants to remove its *.kiri.local names.")?;
    println!("removed *.kiri.local");
    Ok(())
}

/// Runs a shell command as root through macOS's own password prompt. The
/// script runs in this process, not through `osascript`, so the prompt says
/// "Kiri wants to make changes". AppleScript belongs on the main thread: the
/// window's workers hand it there, and the CLI is already on it.
pub(crate) fn as_admin(command: &str, why: &str) -> io::Result<()> {
    let script = apple_script_source(command, why)?;
    // SAFETY: pthread_main_np only reads the calling thread's state.
    if unsafe { libc::pthread_main_np() } == 1 {
        return apple_script(&script);
    }
    let mut result = None;
    dispatch2::DispatchQueue::main().exec_sync(|| result = Some(apple_script(&script)));
    result.unwrap_or_else(|| Err(io::Error::other("the password prompt did not run")))
}

fn apple_script_source(command: &str, why: &str) -> io::Result<String> {
    if command.contains(['\0', '\r', '\n']) || why.contains(['\0', '\r', '\n']) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "AppleScript command or prompt contains control line breaks or NUL"));
    }
    // Escape `\` BEFORE `"` so a trailing backslash before a quote (`\"`)
    // becomes `\\\"` instead of `\\"`, which would close the AppleScript string.
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!("do shell script \"{}\" with prompt \"{}\" with administrator privileges", esc(command), esc(why)))
}

fn apple_script(source: &str) -> io::Result<()> {
    use objc2::AllocAnyThread;
    use objc2_foundation::{NSAppleScript, NSString};
    let script = NSAppleScript::initWithSource(NSAppleScript::alloc(), &NSString::from_str(source)).ok_or_else(|| io::Error::other("bad AppleScript"))?;
    let mut error: Option<objc2::rc::Retained<objc2_foundation::NSDictionary<NSString, objc2::runtime::AnyObject>>> = None;
    // Called directly: the generated binding panics on the nil it returns
    // when the script fails.
    // SAFETY: the selector takes an NSDictionary** out-parameter, and the
    // result is an optional NSAppleEventDescriptor.
    let _: Option<objc2::rc::Retained<objc2::runtime::AnyObject>> = unsafe { objc2::msg_send![&*script, executeAndReturnError: Some(&mut error)] };
    let Some(info) = error else { return Ok(()) };
    // "message (number)"; the number is -128 when the prompt is cancelled.
    let field = |key: &str| {
        info.objectForKey(&NSString::from_str(key)).map(|v| {
            // SAFETY: every object answers -description with an NSString.
            let d: objc2::rc::Retained<NSString> = unsafe { objc2::msg_send![&*v, description] };
            d.to_string()
        })
    };
    Err(io::Error::other(format!("{} ({})", field("NSAppleScriptErrorMessage").unwrap_or_default(), field("NSAppleScriptErrorNumber").unwrap_or_default())))
}

/// Kiri Lite, once its tools are downloaded: the CLI links and the build
/// builder that `kiri setup` could not make without them.
pub fn after_tools() -> io::Result<()> {
    if let Some(contents) = bundle_contents() {
        bundled_cli(&contents)?;
    }
    builder().map(drop)
}

/// After Settings → Storage moved the data folder from `old`: Kiri Lite's
/// docker link (`~/.kiri/bin/docker`) and its `~/.docker/cli-plugins` links,
/// which point into the data folder, point into the new one.
pub fn relink_cli(old: &Path) -> io::Result<()> {
    let new = kiri_image::Store::default_root()?;
    let link = bin_dir()?.join("docker");
    if let Some(to) = std::fs::read_link(&link).ok().and_then(|t| moved(&t, old, &new)) {
        std::fs::remove_file(&link)?;
        std::os::unix::fs::symlink(to, &link)?;
    }
    relink_cli_plugins_in(&docker_dir()?, old, &new)
}

/// `path` under `new` instead of `old`, if it was under `old`.
fn moved(path: &Path, old: &Path, new: &Path) -> Option<PathBuf> {
    path.strip_prefix(old).ok().map(|rest| new.join(rest))
}

/// Repoints any symlinks in `docker_dir/cli-plugins` under `old` to `new`, and
/// drops any legacy Kiri `cliPluginsExtraDirs` entry left in `config.json`.
fn relink_cli_plugins_in(docker_dir: &Path, old: &Path, new: &Path) -> io::Result<()> {
    let user_plugins_dir = docker_dir.join("cli-plugins");
    if let Ok(entries) = std::fs::read_dir(&user_plugins_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Ok(meta) = std::fs::symlink_metadata(&path)
                && meta.file_type().is_symlink()
                && let Ok(target) = std::fs::read_link(&path)
                && let Some(to) = moved(&resolve_link_target(&path, &target), old, new)
            {
                replace_symlink(&to, &path)?;
            }
        }
    }
    let old_plugins = old.join("cli/cli-plugins");
    let new_plugins = new.join("cli/cli-plugins");
    if new_plugins.is_dir() {
        let system_dirs: Vec<&Path> = SYSTEM_PLUGIN_DIRS.iter().map(Path::new).collect();
        let mut sink = io::sink();
        setup_cli_plugins_in(docker_dir, &new_plugins, &[old_plugins, new_plugins.clone()], &system_dirs, &mut sink)?;
    } else {
        let _ = clean_kiri_plugin_dirs_in_config(&docker_dir.join("config.json"), None, &[old_plugins, new_plugins])?;
    }
    Ok(())
}

/// The context, as `docker context create kiri --docker host=…` writes it.
fn context(socket: &Path) -> io::Result<()> {
    crate::dockerctx::write_context(&context_dir(CONTEXT.get())?, CONTEXT.get(), crate::flavor::APP.get(), &format!("unix://{}", socket.display()))
}

/// Makes `name` the context plain `docker` uses: Kiri's own (made first if
/// missing), "default", or another context that exists, to switch back to.
pub fn use_context(name: &str) -> io::Result<()> {
    let dir = docker_dir()?;
    let host = format!("unix://{}", crate::daemon::socket_path()?.display());
    crate::dockerctx::switch(&dir, &context_dir(name)?, name, CONTEXT.get(), crate::flavor::APP.get(), &host)
}

fn is_kiri_forge_target(target: &Path, state_dir: Option<&Path>) -> bool {
    let s = target.to_string_lossy();
    s.ends_with("/MacOS/kiri")
        || s.contains("Kiri.app")
        || s.contains("Kiri Dev.app")
        || state_dir.is_some_and(|st| target.starts_with(st))
}

const FORGE_CLI_NAMES: &[&str] = &["kiri-forge", "kfg"];
const CRED_HELPER_NAMES: &[&str] = &["docker-credential-osxkeychain"];

fn ensure_forge_cli_link_one(ours: &Path, name: &str, app_kiri: &Path, state_dir: Option<&Path>) {
    let forge_link = ours.join(name);
    if let Ok(meta) = std::fs::symlink_metadata(&forge_link) {
        if !meta.file_type().is_symlink() {
            return;
        }
        if let Ok(existing) = std::fs::read_link(&forge_link)
            && !is_kiri_forge_target(&existing, state_dir)
        {
            return;
        }
    }
    let tmp = ours.join(format!(".{name}.lnk-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    if std::os::unix::fs::symlink(app_kiri, &tmp).is_ok()
        && std::fs::rename(&tmp, &forge_link).is_err()
    {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn ensure_forge_cli_link(ours: &Path, app_kiri: &Path, state_dir: Option<&Path>) {
    for &name in FORGE_CLI_NAMES {
        ensure_forge_cli_link_one(ours, name, app_kiri, state_dir);
    }
}

fn ensure_cred_helper_link(ours: &Path, app_kiri: &Path, state_dir: Option<&Path>) {
    for &name in CRED_HELPER_NAMES {
        ensure_forge_cli_link_one(ours, name, app_kiri, state_dir);
    }
}

/// Links `kiri` and the app's `docker` into `~/.kiri/bin`, puts that
/// directory on PATH, links Kiri's Compose and buildx plugins into
/// `~/.docker/cli-plugins` only where no plugin of that name is already found,
/// and removes any earlier Kiri entry from `cliPluginsExtraDirs`. An existing
/// `docker` on PATH and existing plugins from other engines are left alone.
/// The docker CLI, Compose and buildx are bundled in Kiri.app, or in Kiri
/// Lite downloaded to tools::dir() (nothing yet if not downloaded); `kiri`
/// is linked either way.
fn bundled_cli(contents: &Path) -> io::Result<()> {
    let ours = bin_dir()?;
    std::fs::create_dir_all(&ours)?;
    // `kiri` itself, for `kiri k8s`, `kiri machine`, `kiri import`…
    let app_kiri = contents.join("MacOS/kiri");
    let kiri = ours.join("kiri");
    let _ = std::fs::remove_file(&kiri);
    std::os::unix::fs::symlink(&app_kiri, &kiri)?;
    let state = home().ok().map(|h| h.join(crate::flavor::STATE.get()));
    ensure_forge_cli_link(&ours, &app_kiri, state.as_deref());
    ensure_cred_helper_link(&ours, &app_kiri, state.as_deref());
    let brew_linked = !dev() && homebrew_links_this_app(&app_kiri);
    // Kiri Dev's commands are run by path: ~/.kiri-dev/bin/kiri.
    // When Homebrew's cask `binary` stanza already links `kiri` on PATH to
    // this app (#733), leave shell profiles and Homebrew's symlink untouched.
    if !dev() && !brew_linked {
        let h = home()?;
        shell_path_once(&h, &zdotdir(&h))?;
        system_link(&kiri, &app_kiri);
    }
    let mut bin = contents.join("Resources/bin");
    if !bin.join("docker").is_file() {
        match crate::tools::dir() {
            Ok(d) if crate::tools::installed() => bin = d,
            _ => return Ok(()),
        }
    }
    let link = ours.join("docker");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(bin.join("docker"), &link)?;
    // Kiri Dev's plugins stay its own: `docker --context kiri-dev`, or
    // ~/.kiri-dev/bin/docker.
    if dev() {
        println!("docker and kiri commands: {}", ours.display());
        return Ok(());
    }
    default_context()?;
    let plugins = bin.join("cli-plugins");
    let extra_kiri = extra_kiri_plugin_dirs();
    let system_dirs: Vec<&Path> = SYSTEM_PLUGIN_DIRS.iter().map(Path::new).collect();
    setup_cli_plugins_in(&docker_dir()?, &plugins, &extra_kiri, &system_dirs, &mut io::stdout())?;
    if brew_linked || home().is_ok_and(|h| no_profiles_file(&h).exists()) {
        println!("docker and kiri commands: {}", ours.display());
    } else {
        println!("docker and kiri commands: {} (on PATH in new terminal windows)", ours.display());
    }
    Ok(())
}

/// The Docker CLI plugins Kiri ships in `Resources/bin/cli-plugins` (or Kiri
/// Lite's `tools::dir()/cli-plugins`).
const CLI_PLUGINS: [&str; 2] = ["docker-compose", "docker-buildx"];

/// The standard system directories the Docker CLI searches for plugins on
/// Unix (`cli-plugins/manager/manager_unix.go` in docker/cli), after
/// `cliPluginsExtraDirs` and `~/.docker/cli-plugins` (#1054, #1309).
///
/// Non-default directories such as `/opt/homebrew/lib/docker/cli-plugins`
/// (or `$HOMEBREW_PREFIX/lib/docker/cli-plugins`) are intentionally omitted:
/// upstream `docker` does not search them unless the user lists them in
/// `cliPluginsExtraDirs`, which `setup_cli_plugins_in` already honours.
const SYSTEM_PLUGIN_DIRS: [&str; 4] = [
    "/usr/local/lib/docker/cli-plugins",
    "/usr/local/libexec/docker/cli-plugins",
    "/usr/lib/docker/cli-plugins",
    "/usr/libexec/docker/cli-plugins",
];

fn extra_kiri_plugin_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(root) = kiri_image::Store::default_root() {
        dirs.push(root.join("cli/cli-plugins"));
    }
    dirs
}

/// Lexically normalizes a path (collapsing `.` and `..`, dropping trailing
/// slashes) without touching the filesystem, so dangling symlinks resolve too.
fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolves a symlink target relative to `link`'s parent directory, lexically.
fn resolve_link_target(link: &Path, target: &Path) -> PathBuf {
    if target.is_relative() {
        normalize_path(&link.parent().map_or_else(|| target.to_path_buf(), |p| p.join(target)))
    } else {
        normalize_path(target)
    }
}

/// Whether `norm` (already lexically normalized) has the shape of a Kiri app
/// bundle's `cli-plugins` folder: `<bundle>.app/Contents/Resources/bin/cli-plugins`
/// where `<bundle>` is a Kiri app (its name contains `kiri`, case-insensitively,
/// or `<bundle>/Contents/MacOS/kiri` exists on disk).
fn is_kiri_app_plugins_dir(norm: &Path) -> bool {
    let Some(bin) = norm.parent().filter(|_| norm.file_name() == Some(std::ffi::OsStr::new("cli-plugins"))) else {
        return false;
    };
    let Some(resources) = bin.parent().filter(|_| bin.file_name() == Some(std::ffi::OsStr::new("bin"))) else {
        return false;
    };
    let Some(contents) = resources.parent().filter(|_| resources.file_name() == Some(std::ffi::OsStr::new("Resources"))) else {
        return false;
    };
    let Some(bundle) = contents.parent().filter(|_| contents.file_name() == Some(std::ffi::OsStr::new("Contents"))) else {
        return false;
    };
    let Some(name) = bundle.file_name().and_then(std::ffi::OsStr::to_str) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".app") && (lower.contains("kiri") || contents.join("MacOS/kiri").is_file())
}

/// Whether `dir` is a Kiri `cli-plugins` folder: the current `our_plugins`,
/// any `extra_kiri_dirs` (such as a moved Kiri Lite data folder), any Kiri
/// `.app` bundle's `Contents/Resources/bin/cli-plugins`, or Kiri Lite's
/// default `Library/Application Support/Kiri/cli/cli-plugins`.
fn is_kiri_plugin_dir(dir: &Path, our_plugins: Option<&Path>, extra_kiri_dirs: &[PathBuf]) -> bool {
    let norm = normalize_path(dir);
    if our_plugins.is_some_and(|p| normalize_path(p) == norm) {
        return true;
    }
    if extra_kiri_dirs.iter().any(|p| normalize_path(p) == norm) {
        return true;
    }
    is_kiri_app_plugins_dir(&norm)
        || norm.to_string_lossy().ends_with("/Library/Application Support/Kiri/cli/cli-plugins")
}

/// Whether a symlink at `link` pointing to `target` points into Kiri's
/// `cli-plugins` folder.
fn is_kiri_plugin_target(link: &Path, target: &Path, our_plugins: Option<&Path>, extra_kiri_dirs: &[PathBuf]) -> bool {
    let resolved = resolve_link_target(link, target);
    resolved.parent().is_some_and(|p| is_kiri_plugin_dir(p, our_plugins, extra_kiri_dirs))
}

/// Where an existing plugin at `path` comes from: its resolved symlink target
/// if `path` is a symlink, otherwise `path` itself.
fn plugin_origin(path: &Path) -> PathBuf {
    match std::fs::read_link(path) {
        Ok(target) => resolve_link_target(path, &target),
        Err(_) => path.to_path_buf(),
    }
}

/// Atomically installs or replaces symlink `dst` pointing to `src`.
fn replace_symlink(src: &Path, dst: &Path) -> io::Result<()> {
    let dir = dst.parent().unwrap_or(Path::new("."));
    let name = dst.file_name().and_then(|n| n.to_str()).unwrap_or("plugin");
    let tmp = dir.join(format!(".{name}.lnk-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(src, &tmp)?;
    if let Err(e) = std::fs::rename(&tmp, dst) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Removes Kiri's own entries from `cliPluginsExtraDirs` in `config_path`
/// (dropping the key when the list becomes empty), leaving every other entry
/// and every other key untouched. When nothing needs removing (or
/// `config.json` is missing), the file is never written so unknown keys and
/// formatting stay byte-for-byte identical. Returns the remaining non-Kiri
/// directories from `cliPluginsExtraDirs`.
fn clean_kiri_plugin_dirs_in_config(config_path: &Path, our_plugins: Option<&Path>, extra_kiri_dirs: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let bytes = match std::fs::read(config_path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let raw = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    let mut cfg: Value = serde_json::from_slice(raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", config_path.display())))?;
    let Some(obj) = cfg.as_object_mut() else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{}: not a JSON object", config_path.display())));
    };
    let mut changed = false;
    let mut remaining = Vec::new();
    let mut drop_key = false;
    if let Some(dirs) = obj.get_mut("cliPluginsExtraDirs").and_then(Value::as_array_mut) {
        let before = dirs.len();
        dirs.retain(|d| !d.as_str().is_some_and(|s| is_kiri_plugin_dir(Path::new(s), our_plugins, extra_kiri_dirs)));
        changed = dirs.len() != before;
        for d in dirs.iter() {
            if let Some(s) = d.as_str().filter(|s| !s.is_empty()) {
                remaining.push(PathBuf::from(s));
            }
        }
        if changed && dirs.is_empty() {
            drop_key = true;
        }
    }
    if drop_key {
        obj.remove("cliPluginsExtraDirs");
    }
    if changed {
        write_json(config_path, &cfg)?;
    }
    Ok(remaining)
}

/// True only when `path` is a symbolic link whose target is confirmed missing
/// (`NotFound`). Permission errors, symlink loops (`ELOOP`), regular files,
/// directories, and live symlinks all return false so Kiri never replaces an
/// ambiguous or live external plugin.
fn is_confirmed_dangling_symlink(path: &Path, meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink() && matches!(path.try_exists(), Ok(false))
}

/// Removes any Kiri entry left in `cliPluginsExtraDirs` by an earlier setup,
/// then links each plugin Kiri ships into `docker_dir/cli-plugins` only when
/// the Docker CLI would find no live plugin of that name. A confirmed dangling
/// symlink (e.g. left behind after uninstalling OrbStack or Docker Desktop) is
/// replaced or removed to yield to a live external plugin, while any live
/// external plugin, regular file, or ambiguous entry is left untouched and
/// reported in one plain line.
fn setup_cli_plugins_in(
    docker_dir: &Path,
    plugins_src: &Path,
    extra_kiri_dirs: &[PathBuf],
    system_dirs: &[&Path],
    out: &mut impl io::Write,
) -> io::Result<()> {
    let config_path = docker_dir.join("config.json");
    let extra_dirs = clean_kiri_plugin_dirs_in_config(&config_path, Some(plugins_src), extra_kiri_dirs)?;
    let user_plugins_dir = docker_dir.join("cli-plugins");

    for name in CLI_PLUGINS {
        let src = plugins_src.join(name);
        if !src.is_file() {
            continue;
        }
        let dst = user_plugins_dir.join(name);

        let (existing_kiri_target, existing_dangling) = match std::fs::symlink_metadata(&dst) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    && let Ok(target) = std::fs::read_link(&dst)
                    && is_kiri_plugin_target(&dst, &target, Some(plugins_src), extra_kiri_dirs)
                {
                    (Some(target), false)
                } else if is_confirmed_dangling_symlink(&dst, &meta) {
                    (None, true)
                } else {
                    let origin = plugin_origin(&dst);
                    writeln!(out, "{name}: keeping existing plugin ({})", origin.display())?;
                    continue;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (None, false),
            Err(e) => return Err(e),
        };

        let found_elsewhere = extra_dirs
            .iter()
            .map(PathBuf::as_path)
            .chain(system_dirs.iter().copied())
            .map(|dir| dir.join(name))
            .find(|cand| {
                if !cand.is_file() {
                    return false;
                }
                if let Ok(target) = std::fs::read_link(cand)
                    && is_kiri_plugin_target(cand, &target, Some(plugins_src), extra_kiri_dirs)
                {
                    return false;
                }
                true
            });
        if let Some(existing) = found_elsewhere {
            if existing_kiri_target.is_some() || existing_dangling {
                std::fs::remove_file(&dst)?;
            }
            let origin = plugin_origin(&existing);
            writeln!(out, "{name}: keeping existing plugin ({})", origin.display())?;
            continue;
        }

        if existing_kiri_target.as_deref() == Some(src.as_path()) {
            continue;
        }
        std::fs::create_dir_all(&user_plugins_dir)?;
        replace_symlink(&src, &dst)?;
    }
    Ok(())
}

/// Removes Kiri's symlinks in `docker_dir/cli-plugins` (and only those) and
/// removes Kiri's entries from `cliPluginsExtraDirs` in `docker_dir/config.json`.
fn uninstall_cli_plugins_in(docker_dir: &Path, our_plugins: Option<&Path>, extra_kiri_dirs: &[PathBuf]) -> io::Result<()> {
    let user_plugins_dir = docker_dir.join("cli-plugins");
    if let Ok(entries) = std::fs::read_dir(&user_plugins_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Ok(meta) = std::fs::symlink_metadata(&path)
                && meta.file_type().is_symlink()
                && let Ok(target) = std::fs::read_link(&path)
                && is_kiri_plugin_target(&path, &target, our_plugins, extra_kiri_dirs)
            {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    let _ = clean_kiri_plugin_dirs_in_config(&docker_dir.join("config.json"), our_plugins, extra_kiri_dirs)?;
    Ok(())
}

/// Candidate Homebrew `bin/kiri` symlink paths on Apple silicon, Intel Macs,
/// and custom `$HOMEBREW_PREFIX` installations (#733).
fn homebrew_kiri_candidates(homebrew_prefix: Option<&std::ffi::OsStr>) -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from("/opt/homebrew/bin/kiri"), PathBuf::from(SYSTEM_LINK)];
    if let Some(prefix) = homebrew_prefix.filter(|p| !p.is_empty()) {
        let cand = PathBuf::from(prefix).join("bin/kiri");
        if !out.contains(&cand) {
            out.push(cand);
        }
    }
    out
}

/// True when any candidate symlink points directly to `app_kiri` (rather than
/// going through `~/.kiri/bin/kiri`, which `system_link` makes on Intel Macs).
fn homebrew_links_app_in(candidates: &[PathBuf], app_kiri: &Path) -> bool {
    let Ok(ours) = std::fs::canonicalize(app_kiri) else { return false };
    let state_bin = format!("/{}/bin/", crate::flavor::STATE.get());
    candidates.iter().any(|cand| {
        let Ok(raw) = std::fs::read_link(cand) else { return false };
        let raw_str = raw.to_string_lossy();
        if raw_str.contains("/.kiri/bin/") || raw_str.contains(&state_bin) {
            return false;
        }
        std::fs::canonicalize(cand).is_ok_and(|real| real == ours)
    })
}

fn homebrew_links_this_app(app_kiri: &Path) -> bool {
    let mut cands = homebrew_kiri_candidates(std::env::var_os("HOMEBREW_PREFIX").as_deref());
    if let Some(layout) = crate::update::homebrew_formula_layout(app_kiri) {
        let cand = layout.prefix.join("bin/kiri");
        if !cands.contains(&cand) {
            cands.push(cand);
        }
    }
    homebrew_links_app_in(&cands, app_kiri)
}

/// `/usr/local/bin/kiri`, when the user can write there (Homebrew on Intel
/// Macs makes it theirs). That directory is on every shell's PATH already,
/// so `kiri` works even in a terminal opened before Kiri was. A `kiri`
/// there that isn't Kiri's (or that Homebrew's cask already linked directly to
/// this app) is left alone.
const SYSTEM_LINK: &str = "/usr/local/bin/kiri";

fn system_link(kiri: &Path, app_kiri: &Path) {
    system_link_at(Path::new(SYSTEM_LINK), kiri, app_kiri);
}

fn system_link_at(link: &Path, kiri: &Path, app_kiri: &Path) {
    // Missing, or a link an older Kiri left (to a Kiri.app or ~/.kiri/bin
    // that moved, or to nothing): made again to this one. If Homebrew's cask
    // already linked `/usr/local/bin/kiri` directly to `app_kiri`, keep
    // Homebrew's link so `brew uninstall` owns it (#733).
    if homebrew_links_app_in(&[link.to_path_buf()], app_kiri) {
        return;
    }
    let replace = match std::fs::read_link(link) {
        Ok(target) => target != kiri && (kiri_link(&target) || !link.exists()),
        Err(_) => link.symlink_metadata().is_err(),
    };
    if replace {
        let _ = std::fs::remove_file(link);
        let _ = std::os::unix::fs::symlink(kiri, link);
    }
}

/// A link target that is some Kiri's `kiri`: inside a Kiri app bundle, or a
/// Kiri bin directory (~/.kiri/bin, ~/.kiri-dev/bin).
fn kiri_link(target: &Path) -> bool {
    let t = target.to_string_lossy();
    t.ends_with("/kiri") && (t.contains(".app/Contents/MacOS/") || t.contains("/.kiri/bin/") || t.contains("/.kiri-dev/bin/"))
}

/// Whether `/usr/local/bin/kiri` is the link system_link() makes.
fn system_link_is_ours() -> bool {
    bin_dir().is_ok_and(|b| std::fs::read_link(SYSTEM_LINK).is_ok_and(|t| t == b.join("kiri")))
}

/// Every other process running this app's `kiri` binary, asked to quit,
/// then made to after a few seconds.
fn stop_others() {
    let Some(exe) = std::env::current_exe().ok().and_then(|e| std::fs::canonicalize(e).ok()) else { return };
    let me = std::process::id().to_string();
    let pattern = format!("^{}( |$)", regex_escape(&exe.to_string_lossy()));
    for (sig, wait) in [("-TERM", 3), ("-KILL", 0)] {
        let Ok(out) = Command::new("/usr/bin/pgrep").args(["-f", &pattern]).output() else { return };
        let pids: Vec<String> = String::from_utf8_lossy(&out.stdout).split_whitespace().filter(|p| *p != me).map(str::to_owned).collect();
        if pids.is_empty() {
            return;
        }
        let _ = Command::new("/bin/kill").arg(sig).args(&pids).status();
        std::thread::sleep(std::time::Duration::from_secs(wait));
    }
}

fn regex_escape(s: &str) -> String {
    s.chars().fold(String::new(), |mut out, c| {
        if "\\.^$|?*+()[]{}".contains(c) {
            out.push('\\');
        }
        out.push(c);
        out
    })
}

/// The marked lines Kiri adds to shell profiles, and removes on uninstall.
const PROFILE_MARK: &str = "# Added by Kiri: its docker and kiri commands (kiri setup --uninstall removes this)";

/// Adds `~/.kiri/bin` to the end of PATH once, however many of the
/// profiles a shell reads. Plain sh, for zsh and bash alike.
const SH_LINE: &str = r#"case ":$PATH:" in *":$HOME/.kiri/bin:"*) ;; *) export PATH="$PATH:$HOME/.kiri/bin" ;; esac"#;

/// The line Kiri 0.1.0 wrote, only to `~/.zprofile`; taken back on uninstall.
const OLD_SH_LINE: &str = "export PATH=\"$PATH:$HOME/.kiri/bin\"";

const FISH_LINE: &str = "fish_add_path --append $HOME/.kiri/bin";

/// The shell profiles Kiri puts `~/.kiri/bin` in, so `kiri` is found in
/// every terminal:
/// - zsh (the macOS default) reads `.zprofile` only in login shells, which
///   Terminal opens but VS Code, tmux and IDE terminals do not, and a
///   `.zshrc` that sets PATH runs after it: both files, in `$ZDOTDIR` if set
/// - bash reads the first of `.bash_profile`, `.bash_login` and `.profile`
///   in login shells (`.bash_profile` is made if there is none) and
///   `.bashrc` in others, when the user has one
/// - fish's `conf.d`, when the user has fish
fn profiles(home: &Path, zdotdir: &Path) -> Vec<(PathBuf, &'static str)> {
    let mut v = vec![(zdotdir.join(".zprofile"), SH_LINE), (zdotdir.join(".zshrc"), SH_LINE)];
    let login = [".bash_profile", ".bash_login", ".profile"].iter().map(|f| home.join(f)).find(|p| p.is_file());
    v.push((login.unwrap_or_else(|| home.join(".bash_profile")), SH_LINE));
    if home.join(".bashrc").is_file() {
        v.push((home.join(".bashrc"), SH_LINE));
    }
    if home.join(".config/fish").is_dir() {
        v.push((home.join(".config/fish/conf.d/kiri.fish"), FISH_LINE));
    }
    v
}

fn zdotdir(home: &Path) -> PathBuf {
    std::env::var_os("ZDOTDIR").filter(|d| !d.is_empty()).map_or_else(|| home.to_path_buf(), PathBuf::from)
}

/// Recorded in `~/.kiri` once Kiri has edited shell profiles on initial setup,
/// so subsequent app launches leave removed lines removed (#556).
const PROFILES_CONFIGURED: &str = "profiles-configured";

/// Recorded in `~/.kiri` by `kiri setup --no-profiles` so Kiri never edits
/// shell profiles (#556).
const NO_PROFILES: &str = "no-profiles";

fn profiles_configured_file(home: &Path) -> PathBuf {
    home.join(crate::flavor::STATE.get()).join(PROFILES_CONFIGURED)
}

fn no_profiles_file(home: &Path) -> PathBuf {
    home.join(crate::flavor::STATE.get()).join(NO_PROFILES)
}

fn mark_profiles_configured(home: &Path) {
    let path = profiles_configured_file(home);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(path, "");
}

/// Puts ~/.kiri/bin on the shell's PATH in each profile, unless the user has
/// opted out with `kiri setup --no-profiles` or a profile already references
/// `.kiri/bin` (#556). A profile that can't be written is passed over (and
/// logged), not the end of setup: a link to a dotfiles folder that moved made
/// the app's first launch quit with only "No such file or directory" (#250).
fn shell_path(home: &Path, zdotdir: &Path) -> io::Result<()> {
    if no_profiles_file(home).exists() {
        return Ok(());
    }
    for (file, line) in profiles(home, zdotdir) {
        // A link to nothing (or to a place Kiri can't reach): writing
        // through it fails when the target's folder is gone (#250), or makes
        // a file where it points. It stays as the user left it.
        if file.symlink_metadata().is_ok() && !file.try_exists().unwrap_or(false) {
            crate::diag::warn!("shell profile skipped: a link to nothing", file = file.display());
            continue;
        }
        // Only a profile Kiri could read, or one that isn't there, is
        // written: a read error (not UTF-8, no read permission) must never
        // turn into a profile holding only Kiri's lines.
        let text = match std::fs::read_to_string(&file) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                crate::diag::warn!("shell profile skipped", file = file.display(), error = e);
                continue;
            }
        };
        if text.contains(PROFILE_MARK) || text.contains(".kiri/bin") {
            continue;
        }
        let sep = if text.is_empty() || text.ends_with('\n') { "" } else { "\n" };
        let written = file.parent().map_or(Ok(()), std::fs::create_dir_all).and_then(|()| std::fs::write(&file, format!("{text}{sep}\n{PROFILE_MARK}\n{line}\n")));
        if let Err(e) = written {
            crate::diag::warn!("shell profile skipped", file = file.display(), error = e);
        }
    }
    mark_profiles_configured(home);
    Ok(())
}

/// Edits shell profiles only on the initial setup: once `profiles-configured`
/// or `no-profiles` is recorded in `~/.kiri`, subsequent app launches leave
/// the user's profiles untouched (#556).
fn shell_path_once(home: &Path, zdotdir: &Path) -> io::Result<()> {
    if profiles_configured_file(home).exists() || no_profiles_file(home).exists() {
        return Ok(());
    }
    shell_path(home, zdotdir)
}

/// `kiri setup --no-profiles`: removes any profile lines Kiri added and
/// records `no-profiles` in `~/.kiri` so future launches and `kiri setup`
/// runs leave shell profiles alone (#556).
fn opt_out_shell_path(home: &Path, zdotdir: &Path) -> io::Result<()> {
    remove_shell_path(home, zdotdir)?;
    let path = no_profiles_file(home);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, "")
}

/// Whether `~/.kiri/bin` is currently managed in the user's shell profiles
/// (Settings → Appearance → Command-line tools in shell, #556).
pub(crate) fn shell_path_enabled() -> bool {
    let Ok(h) = home() else { return false };
    shell_path_enabled_in(&h, &zdotdir(&h))
}

fn shell_path_enabled_in(home: &Path, zdotdir: &Path) -> bool {
    if no_profiles_file(home).exists() {
        return false;
    }
    if profiles_configured_file(home).exists() {
        return true;
    }
    profiles(home, zdotdir).into_iter().any(|(file, _)| {
        std::fs::read_to_string(&file).is_ok_and(|t| t.contains(PROFILE_MARK) || t.contains(".kiri/bin"))
    })
}

/// Turns shell profile management on (`shell_path`) or off (`opt_out_shell_path`,
/// equivalent to `kiri setup --no-profiles`) from Settings → Appearance (#556).
pub(crate) fn set_shell_path(enabled: bool) -> io::Result<()> {
    let h = home()?;
    let z = zdotdir(&h);
    set_shell_path_in(&h, &z, enabled)
}

fn set_shell_path_in(home: &Path, zdotdir: &Path, enabled: bool) -> io::Result<()> {
    if enabled {
        let _ = std::fs::remove_file(no_profiles_file(home));
        shell_path(home, zdotdir)
    } else {
        opt_out_shell_path(home, zdotdir)
    }
}

fn remove_shell_path(home: &Path, zdotdir: &Path) -> io::Result<()> {
    for (file, line) in profiles(home, zdotdir) {
        let Ok(text) = std::fs::read_to_string(&file) else { continue };
        if !text.contains(PROFILE_MARK) {
            continue;
        }
        let mut kept = text;
        for line in [line, OLD_SH_LINE] {
            kept = kept.replace(&format!("\n{PROFILE_MARK}\n{line}\n"), "\n").replace(&format!("{PROFILE_MARK}\n{line}\n"), "");
        }
        if kept.trim().is_empty() && file.extension().is_some_and(|e| e == "fish") {
            std::fs::remove_file(&file)?;
        } else {
            std::fs::write(&file, kept)?;
        }
    }
    let _ = std::fs::remove_file(profiles_configured_file(home));
    let _ = std::fs::remove_file(no_profiles_file(home));
    Ok(())
}

/// On a Mac with no other Docker engine, plain `docker` uses Kiri. With
/// OrbStack or Docker Desktop around, the user's choice stays as it is.
fn default_context() -> io::Result<()> {
    let h = home()?;
    // Kiri's own /var/run/docker.sock is not another engine.
    let ours = crate::daemon::socket_path()?;
    let system = !matches!(docker_sock_at_ours(&ours), Endpoint::Kiri) && Path::new(DOCKER_SOCK).exists();
    let other = system
        || [h.join(".orbstack/run/docker.sock"), h.join(".docker/run/docker.sock")].iter().any(|p| p.exists())
        || Path::new("/Applications/OrbStack.app").exists()
        || Path::new("/Applications/Docker.app").exists();
    let path = docker_dir()?.join("config.json");
    let mut cfg = read_json(&path)?;
    if !cfg.is_object() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{}: not a JSON object", path.display())));
    }
    if other || cfg["currentContext"].as_str().is_some_and(|c| !c.is_empty() && c != "default") {
        return Ok(());
    }
    cfg["currentContext"] = CONTEXT.get().into();
    write_json(&path, &cfg)?;
    println!("docker uses Kiri by default (no other Docker engine on this Mac)");
    Ok(())
}

const HOMEBREW_AGENT: &str = "homebrew.mxcl.kiri";

fn agent_plist() -> io::Result<PathBuf> {
    Ok(home()?.join("Library/LaunchAgents").join(format!("{AGENT}.plist")))
}

fn homebrew_agent_plist_in(home: &Path) -> PathBuf {
    home.join("Library/LaunchAgents").join(format!("{HOMEBREW_AGENT}.plist"))
}

fn homebrew_agent_plist() -> io::Result<PathBuf> {
    Ok(homebrew_agent_plist_in(&home()?))
}

fn running_from_homebrew_formula() -> bool {
    !dev() && resolved_exe().is_some_and(|e| crate::update::is_homebrew_formula_bundle(&e))
}

fn launchctl_job_loaded(job: &str) -> bool {
    Command::new("/bin/launchctl")
        .args(["print", job])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn homebrew_service_managed_in(home: &Path, is_job_loaded: impl FnOnce(&str) -> bool) -> bool {
    if homebrew_agent_plist_in(home).is_file() {
        return true;
    }
    is_job_loaded(&format!("gui/{}/{HOMEBREW_AGENT}", uid()))
}

/// Whether Kiri runs from a Homebrew formula bundle and `brew services` manages
/// `homebrew.mxcl.kiri` (via `~/Library/LaunchAgents/homebrew.mxcl.kiri.plist`
/// or a loaded `gui/<uid>/homebrew.mxcl.kiri` job).
pub(crate) fn is_homebrew_service_active() -> bool {
    running_from_homebrew_formula()
        && home().is_ok_and(|h| homebrew_service_managed_in(&h, launchctl_job_loaded))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AgentSelection {
    Homebrew(PathBuf),
    Kiri(PathBuf),
}

/// Chooses which LaunchAgent owns `kiri daemon` for `exe`: `homebrew.mxcl.kiri`
/// whenever `exe` comes from a Homebrew formula bundle and `brew services` has
/// registered `homebrew.mxcl.kiri`, else Kiri's own `dev.kiri.daemon.plist`.
fn select_login_agent(home: &Path, exe: &Path, dev_mode: bool, brew_job_loaded: impl FnOnce(&str) -> bool) -> AgentSelection {
    if !dev_mode
        && crate::update::is_homebrew_formula_bundle(exe)
        && homebrew_service_managed_in(home, brew_job_loaded)
    {
        AgentSelection::Homebrew(homebrew_agent_plist_in(home))
    } else {
        AgentSelection::Kiri(home.join("Library/LaunchAgents").join(format!("{AGENT}.plist")))
    }
}

fn uid() -> u32 {
    // SAFETY: getuid cannot fail.
    unsafe { libc::getuid() }
}

/// KeepAlive for a LaunchAgent that starts at sign-in: restarted after a crash,
/// never after a clean exit. launchd.plist(5): `SuccessfulExit` implies
/// RunAtLoad true, so this must not be used while RunAtLoad is false.
const KEEP_ALIVE_ON: &str = "<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>";
/// KeepAlive for a LaunchAgent that must not start at sign-in (Off): restarted
/// after a crash only, and RunAtLoad false is honoured.
const KEEP_ALIVE_OFF: &str = "<key>KeepAlive</key><dict><key>Crashed</key><true/></dict>";

/// A LaunchAgent for `kiri daemon`: started at login when `run_at_load` is
/// true, restarted if it crashes, never restarted after a clean exit. When
/// `run_at_load` is false the job is not started at load (KeepAlive then only
/// covers crashes, as `SuccessfulExit` would force RunAtLoad on).
pub(crate) fn agent_plist_xml(exe: &Path, log: &Path, run_at_load: bool) -> String {
    let esc = |p: &Path| p.to_string_lossy().replace('&', "&amp;").replace('<', "&lt;");
    let run = if run_at_load { "true" } else { "false" };
    let keep = if run_at_load { KEEP_ALIVE_ON } else { KEEP_ALIVE_OFF };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{AGENT}</string>
  <key>AssociatedBundleIdentifiers</key><array><string>{APP_ID}</string></array>
  <key>ProgramArguments</key><array><string>{}</string><string>daemon</string></array>
  <key>RunAtLoad</key><{run}/>
  {keep}
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardOutPath</key><string>{}</string>
  <key>StandardErrorPath</key><string>{}</string>
</dict>
</plist>
"#,
        esc(exe),
        esc(log),
        esc(log)
    )
}

/// The LaunchAgent plist to write for `exe`: it keeps `RunAtLoad` from the
/// plist already on disk (`existing`), so setting the login step up again does
/// not undo a person's choice, and uses `default_run_at_load` when there is no
/// readable plist yet (`false` on first launch so closing before the welcome
/// choice never enables sign-in startup, `true` for explicit `kiri setup`).
pub(crate) fn agent_plist_for(exe: &Path, log: &Path, existing: Option<&str>, default_run_at_load: bool) -> String {
    let run_at_load = existing.and_then(plist_run_at_load).unwrap_or(default_run_at_load);
    agent_plist_xml(exe, log, run_at_load)
}

/// Reads `<key>RunAtLoad</key>` from a LaunchAgent plist.
pub(crate) fn plist_run_at_load(xml: &str) -> Option<bool> {
    let rest = xml.split_once("<key>RunAtLoad</key>")?.1.trim_start();
    if rest.starts_with("<true/>") {
        Some(true)
    } else if rest.starts_with("<false/>") {
        Some(false)
    } else {
        None
    }
}

/// Flips RunAtLoad in Kiri's own LaunchAgent plist and rewrites its KeepAlive
/// dict to match (`SuccessfulExit false` when on, `Crashed true` when off), so
/// an Off is honoured at load, including for plists older versions wrote with
/// `SuccessfulExit false` beside RunAtLoad false. A KeepAlive that is neither
/// of those dicts is left alone.
pub(crate) fn set_agent_plist_run_at_load(xml: &str, on: bool) -> Option<String> {
    let flipped = set_plist_run_at_load(xml, on)?;
    let key = "<key>KeepAlive</key>";
    let Some(k) = flipped.find(key) else { return Some(flipped) };
    let start = k + key.len();
    let rest = &flipped[start..];
    let dict_at = start + (rest.len() - rest.trim_start().len());
    if !flipped[dict_at..].starts_with("<dict>") {
        return Some(flipped);
    }
    let Some(len) = flipped[dict_at..].find("</dict>") else { return Some(flipped) };
    let end = dict_at + len + "</dict>".len();
    let body = &flipped[dict_at..end];
    if !body.contains("<key>SuccessfulExit</key>") && !body.contains("<key>Crashed</key>") {
        return Some(flipped);
    }
    let keep = if on { KEEP_ALIVE_ON } else { KEEP_ALIVE_OFF };
    Some(format!("{}{}{}", &flipped[..k], keep, &flipped[end..]))
}

/// Flips `<key>RunAtLoad</key>` in a LaunchAgent plist between `<true/>` and `<false/>`.
pub(crate) fn set_plist_run_at_load(xml: &str, on: bool) -> Option<String> {
    let key = "<key>RunAtLoad</key>";
    let at = xml.find(key)? + key.len();
    let after = &xml[at..];
    let ws = after.len() - after.trim_start().len();
    let tag_at = at + ws;
    let old_tag = if xml[tag_at..].starts_with("<true/>") {
        "<true/>"
    } else if xml[tag_at..].starts_with("<false/>") {
        "<false/>"
    } else {
        return None;
    };
    let new_tag = if on { "<true/>" } else { "<false/>" };
    let mut out = String::with_capacity(xml.len() + 1);
    out.push_str(&xml[..tag_at]);
    out.push_str(new_tag);
    out.push_str(&xml[tag_at + old_tag.len()..]);
    Some(out)
}

/// Flips `<key>RunAtLoad</key>` in a LaunchAgent plist between `<true/>` and
/// `<false/>`, or inserts `<key>RunAtLoad</key>` before the outer `</dict>`
/// when a `homebrew.mxcl.kiri.plist` omits that key (#1134).
pub(crate) fn set_or_insert_plist_run_at_load(xml: &str, on: bool) -> Option<String> {
    if let Some(updated) = set_plist_run_at_load(xml, on) {
        return Some(updated);
    }
    if xml.contains("<key>RunAtLoad</key>") {
        return None;
    }
    let close_at = xml.rfind("</dict>")?;
    let tag = if on { "<true/>" } else { "<false/>" };
    let mut out = String::with_capacity(xml.len() + 36);
    if let Some(nl) = xml[..close_at].rfind('\n')
        && xml[nl + 1..close_at].chars().all(|c| c == ' ' || c == '\t')
    {
        out.push_str(&xml[..nl + 1]);
        out.push_str("  <key>RunAtLoad</key>");
        out.push_str(tag);
        out.push('\n');
        out.push_str(&xml[nl + 1..]);
    } else {
        out.push_str(&xml[..close_at]);
        out.push_str("<key>RunAtLoad</key>");
        out.push_str(tag);
        out.push_str(&xml[close_at..]);
    }
    Some(out)
}

/// Updates `RunAtLoad` for an active `brew services` (`homebrew.mxcl.kiri`)
/// installation without ever falling back to writing a duplicate
/// `dev.kiri.daemon.plist`, and cleans up any stale `dev.kiri.daemon.plist` (#1134).
pub(crate) fn set_homebrew_start_at_login_at(
    brew_plist: &Path,
    dup_agent_plist: &Path,
    bootout_dup: impl FnOnce(),
    on: bool,
) -> io::Result<()> {
    if dup_agent_plist.exists() {
        bootout_dup();
        let _ = std::fs::remove_file(dup_agent_plist);
    }
    match std::fs::read_to_string(brew_plist) {
        Ok(xml) => {
            if let Some(updated) = set_or_insert_plist_run_at_load(&xml, on) {
                std::fs::write(brew_plist, updated)?;
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Whether the LaunchAgent is set to start Kiri at sign-in (`RunAtLoad`).
pub fn start_at_login() -> bool {
    if is_homebrew_service_active() {
        return homebrew_agent_plist()
            .ok()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|xml| plist_run_at_load(&xml).unwrap_or(true))
            .unwrap_or(false);
    }
    agent_plist()
        .ok()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|xml| plist_run_at_load(&xml))
        .unwrap_or(true)
}

/// Updates `RunAtLoad` in `path` (or writes a valid LaunchAgent plist when missing).
pub(crate) fn set_start_at_login_at(path: &Path, exe: &Path, log: &Path, on: bool) -> io::Result<()> {
    if let Ok(xml) = std::fs::read_to_string(path)
        && let Some(updated) = set_agent_plist_run_at_load(&xml, on)
    {
        return std::fs::write(path, updated);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if let Some(dir) = log.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, agent_plist_xml(exe, log, on))
}

/// Settings → Appearance → Start Kiri at sign-in: updates `RunAtLoad` in the
/// LaunchAgent plist while keeping the plist valid for on-demand launchd.
pub fn set_start_at_login(on: bool) -> io::Result<()> {
    if is_homebrew_service_active() {
        let brew_plist = homebrew_agent_plist()?;
        let dup = agent_plist()?;
        return set_homebrew_start_at_login_at(
            &brew_plist,
            &dup,
            || {
                let _ = Command::new("/bin/launchctl")
                    .args(["bootout", &format!("gui/{}/{AGENT}", uid())])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            },
            on,
        );
    }
    let path = agent_plist()?;
    let exe = persisted_exe()?;
    let log = home()?.join(crate::flavor::STATE.get()).join("daemon.log");
    set_start_at_login_at(&path, &exe, &log, on)
}

/// Unloads the LaunchAgent from launchd, stopping `kiri daemon` if launchd runs it.
pub fn bootout_agent() {
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &format!("gui/{}/{AGENT}", uid())])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if running_from_homebrew_formula() {
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &format!("gui/{}/{HOMEBREW_AGENT}", uid())])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

fn kickstart_or_bootstrap(job: &str, plist_path: &Path) -> io::Result<bool> {
    let kicked = Command::new("/bin/launchctl")
        .args(["kickstart", job])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?
        .success();
    if kicked {
        return Ok(true);
    }
    if !plist_path.is_file() {
        return Ok(false);
    }
    // Not loaded: bootstrap it, then kickstart it. Bootstrap starts the job
    // when RunAtLoad is true; with RunAtLoad false (and a KeepAlive that does
    // not imply it, see KEEP_ALIVE_OFF) it only loads it, so the kickstart is
    // what starts it.
    let loaded = Command::new("/bin/launchctl")
        .args(["bootstrap", &format!("gui/{}", uid())])
        .arg(plist_path)
        .stderr(std::process::Stdio::null())
        .status()?
        .success();
    if !loaded {
        crate::diag::info!("the LaunchAgent would not load; starting the engine directly");
        return Ok(false);
    }
    let _ = Command::new("/bin/launchctl")
        .args(["kickstart", job])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    Ok(true)
}

/// A LaunchAgent for `kiri daemon`: started at login, restarted if it
/// crashes, never restarted after a clean exit.
fn agent_plist_from_disk(exe: &Path, log: &Path, path: &Path, default_run_at_load: bool) -> String {
    agent_plist_for(exe, log, std::fs::read_to_string(path).ok().as_deref(), default_run_at_load)
}

fn agent() -> io::Result<PathBuf> {
    agent_with_default(true)
}

fn agent_with_default(default_run_at_load: bool) -> io::Result<PathBuf> {
    let h = home()?;
    let exe = persisted_exe()?;
    if let AgentSelection::Homebrew(brew_plist) = select_login_agent(&h, &exe, dev(), launchctl_job_loaded) {
        // `brew services` manages `homebrew.mxcl.kiri`: do not write or load a
        // duplicate `dev.kiri.daemon.plist`, and remove any stale duplicate.
        let dup = agent_plist()?;
        if dup.exists() {
            let _ = Command::new("/bin/launchctl")
                .args(["bootout", &format!("gui/{}/{AGENT}", uid())])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            let _ = std::fs::remove_file(&dup);
        }
        let _ = kickstart_or_bootstrap(&format!("gui/{}/{HOMEBREW_AGENT}", uid()), &brew_plist);
        return Ok(brew_plist);
    }
    let log = h.join(crate::flavor::STATE.get()).join("daemon.log");
    let path = agent_plist()?;
    // Keep a person's choice: an existing plist's RunAtLoad survives this rewrite.
    let plist = agent_plist_from_disk(&exe, &log, &path, default_run_at_load);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if let Some(dir) = log.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&path, plist)?;
    // Reload, so a new path to the binary takes effect.
    let _ = Command::new("/bin/launchctl").args(["bootout", &format!("gui/{}/{AGENT}", uid())]).stderr(std::process::Stdio::null()).status();
    // bootout returns before launchd has let the old job go, and a
    // bootstrap in that moment fails (error 5): try again for a few seconds.
    let mut ok = false;
    for _ in 0..20 {
        ok = Command::new("/bin/launchctl").args(["bootstrap", &format!("gui/{}", uid())]).arg(&path).stderr(std::process::Stdio::null()).status()?.success();
        if ok {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    if !ok {
        return Err(io::Error::other(format!("launchctl could not load {}", path.display())));
    }
    // With RunAtLoad false (Off) bootstrap only loads the job, so start it:
    // a running engine stopped by the bootout above must come back. Without
    // -k, kickstart leaves a job that RunAtLoad already started alone.
    kickstart_agent("/bin/launchctl", &format!("gui/{}/{AGENT}", uid()))?;
    Ok(path)
}

fn kickstart_agent(launchctl: &str, job: &str) -> io::Result<()> {
    let status = Command::new(launchctl)
        .args(["kickstart", job])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!("launchctl could not start {job}: {status}")));
    }
    Ok(())
}

/// Starts the engine through the LaunchAgent, loading it first if launchd
/// doesn't have it (Login Items turned off and on, or a plist written but
/// never loaded). Ok(false) when there is no agent for this copy of Kiri,
/// and the caller starts the engine itself.
pub fn start_agent() -> io::Result<bool> {
    if is_homebrew_service_active() {
        let brew_plist = homebrew_agent_plist()?;
        return kickstart_or_bootstrap(&format!("gui/{}/{HOMEBREW_AGENT}", uid()), &brew_plist);
    }
    if !agent_plist()?.is_file() || !agent_runs_this()? {
        return Ok(false);
    }
    kickstart_or_bootstrap(&format!("gui/{}/{AGENT}", uid()), &agent_plist()?)
}

fn plist_daemon_program(xml: &str) -> Option<PathBuf> {
    let after = xml.split_once("<key>ProgramArguments</key>")?.1;
    let arr = after.split_once("<array>")?.1.split_once("</array>")?.0;
    let first = arr.split_once("<string>")?.1.split_once("</string>")?;
    let second = first.1.split_once("<string>")?.1.split_once("</string>")?.0.trim();
    if second != "daemon" {
        return None;
    }
    let unescaped = first
        .0
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    Some(PathBuf::from(unescaped))
}

fn plist_runs_exe(xml: &str, exe: &Path) -> bool {
    let Some(prog) = plist_daemon_program(xml) else {
        return false;
    };
    let norm_exe = crate::update::normalize_homebrew_cellar_path(exe);
    if prog == exe || prog == norm_exe {
        return true;
    }
    match (std::fs::canonicalize(&prog), std::fs::canonicalize(exe)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Whether the LaunchAgent starts this copy of Kiri. One left by another
/// copy (an older download, a build elsewhere) is replaced when this one opens.
fn agent_runs_this() -> io::Result<bool> {
    let exe = std::env::current_exe().map(|e| e.canonicalize().unwrap_or(e))?;
    let xml = std::fs::read_to_string(agent_plist()?)?;
    Ok(plist_runs_exe(&xml, &exe))
}

/// An Off plist an older Kiri wrote has RunAtLoad false beside KeepAlive
/// `SuccessfulExit false`, which launchd reads as RunAtLoad true. Returns the
/// plist with the KeepAlive that honours the Off, or None when there is
/// nothing to change (On, no readable RunAtLoad, or already converted).
pub(crate) fn converted_old_off_plist(xml: &str) -> Option<String> {
    if plist_run_at_load(xml) != Some(false) {
        return None;
    }
    set_agent_plist_run_at_load(xml, false).filter(|new| new != xml)
}

/// Rewrites an old-style Off plist on disk (see `converted_old_off_plist`).
/// launchd reads it at the next sign-in, so the running daemon is left alone.
fn convert_old_off_agent() -> io::Result<()> {
    let path = agent_plist()?;
    let xml = match std::fs::read_to_string(&path) {
        Ok(x) => x,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    match converted_old_off_plist(&xml) {
        Some(new) => std::fs::write(&path, new),
        None => Ok(()),
    }
}

/// Adds the app's name to a LaunchAgent written by an older Kiri. launchd
/// reads it at the next login, so the running daemon is left alone.
fn name_agent() -> io::Result<()> {
    let path = agent_plist()?;
    let text = std::fs::read_to_string(&path)?;
    if text.contains("AssociatedBundleIdentifiers") {
        return Ok(());
    }
    let named = text.replacen("  <key>ProgramArguments</key>", &format!("  <key>AssociatedBundleIdentifiers</key><array><string>{APP_ID}</string></array>\n  <key>ProgramArguments</key>"), 1);
    std::fs::write(&path, named)
}

/// The docker CLI to drive buildx with: on PATH, else the app's.
pub fn docker_cli() -> Option<PathBuf> {
    crate::client::docker_cli()
}

fn uninstall() -> io::Result<()> {
    bootout_agent();
    // Uninstalling stops everything this Kiri runs: the engine (the agent,
    // just booted out, which stops the VM and its containers) and any window
    // or kiri command still open from this app (`kiri share`, a second
    // daemon). Not this process: it's the one uninstalling.
    stop_others();
    match std::fs::remove_file(agent_plist()?) {
        Ok(()) => println!("removed the LaunchAgent"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if running_from_homebrew_formula()
        && let Ok(brew_plist) = homebrew_agent_plist()
    {
        match std::fs::remove_file(&brew_plist) {
            Ok(()) => println!("removed {HOMEBREW_AGENT} LaunchAgent"),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    // Only a context that still points at Kiri's socket is ours to remove.
    let dir = context_dir(CONTEXT.get())?;
    let meta = read_json(&dir.join("meta.json"))?;
    if meta["Endpoints"]["docker"]["Host"].as_str().is_some_and(|h| h.ends_with(&format!("{}/run/docker.sock", crate::flavor::STATE))) {
        std::fs::remove_dir_all(&dir)?;
        println!("removed docker context `{CONTEXT}`");
    }
    let docker = docker_dir()?;
    let path = docker.join("config.json");
    if path.exists() {
        let mut cfg = read_json(&path)?;
        if let Some(o) = cfg.as_object_mut()
            && o.get("currentContext").and_then(Value::as_str) == Some(CONTEXT.get())
        {
            o.remove("currentContext");
            write_json(&path, &cfg)?;
        }
    }
    if !dev() {
        let bundle_plugins = bundle_contents().map(|c| c.join("Resources/bin/cli-plugins"));
        uninstall_cli_plugins_in(&docker, bundle_plugins.as_deref(), &extra_kiri_plugin_dirs())?;
    }
    // Docker's builder back as it was, before Kiri's goes.
    if let Err(e) = crate::buildwith::places().and_then(|p| p.uninstall()) {
        println!("could not give docker build back its own builder ({e})");
    }
    if let Some(docker) = docker_cli() {
        let _ = Command::new(docker).args(["buildx", "rm", BUILDER.get()]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    }
    if !dev() && system_link_is_ours() {
        let _ = std::fs::remove_file(SYSTEM_LINK);
    }
    let _ = std::fs::remove_file(bin_dir()?.join("docker"));
    let _ = std::fs::remove_file(bin_dir()?.join("kiri"));
    let state = home().ok().map(|h| h.join(crate::flavor::STATE.get()));
    for &name in FORGE_CLI_NAMES.iter().chain(CRED_HELPER_NAMES.iter()) {
        let forge_link = bin_dir()?.join(name);
        if let Ok(meta) = std::fs::symlink_metadata(&forge_link)
            && meta.file_type().is_symlink()
            && let Ok(target) = std::fs::read_link(&forge_link)
            && is_kiri_forge_target(&target, state.as_deref())
        {
            let _ = std::fs::remove_file(&forge_link);
        }
    }
    // The cluster's kubectl context (`kiri k8s`); the cluster stays in Kiri's data.
    crate::k8s::forget();
    // Every flavor has a helper of its own.
    if let Err(e) = crate::usb::helper::remove() {
        println!("could not remove the USB helper ({e})");
    }
    if dev() {
        println!("{0}'s data stays in ~/Library/Application Support/{0}; delete it to remove images and volumes too", crate::flavor::APP);
        return Ok(());
    }
    match home().and_then(|h| remove_shell_path(&h, &zdotdir(&h))) {
        Ok(()) => println!("removed ~/.kiri/bin from shell profiles"),
        Err(e) => println!("could not tidy the shell profiles ({e})"),
    }
    if let Err(e) = remove_domains() {
        println!("could not remove {} ({e})", crate::daemon::dns::RESOLVER);
    }
    if let Err(e) = remove_docker_socket() {
        println!("could not remove {DOCKER_SOCK} ({e})");
    }
    println!("Kiri's data stays in ~/Library/Application Support/Kiri; delete it to remove images and volumes too");
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn runs_apple_script() {
        super::apple_script("do shell script \"true\"").unwrap();
        let e = super::apple_script("error number -128").unwrap_err();
        assert!(e.to_string().contains("-128"), "{e}");
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("kiri-setup-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Settings → Storage moved the data folder: Kiri Lite's plugin links in
    /// `~/.docker/cli-plugins` follow it, other engines' links stay, and any
    /// legacy Kiri `cliPluginsExtraDirs` entry is cleaned up.
    #[test]
    fn plugin_folders_follow_the_data_folder() {
        use std::path::Path;
        let h = scratch("relink-plugins");
        let docker_dir = h.join(".docker");
        let cli_plugins = docker_dir.join("cli-plugins");
        std::fs::create_dir_all(&cli_plugins).unwrap();
        let old = h.join("Library/Application Support/Kiri");
        let new = h.join("Volumes/External/kiri");
        std::os::unix::fs::symlink(old.join("cli/cli-plugins/docker-compose"), cli_plugins.join("docker-compose")).unwrap();
        let orb_buildx = std::path::PathBuf::from("/Applications/OrbStack.app/Contents/MacOS/xbin/docker-buildx");
        std::os::unix::fs::symlink(&orb_buildx, cli_plugins.join("docker-buildx")).unwrap();

        let cfg_path = docker_dir.join("config.json");
        crate::dockerctx::write_json(
            &cfg_path,
            &serde_json::json!({"cliPluginsExtraDirs": ["/opt/homebrew/lib/docker/cli-plugins", old.join("cli/cli-plugins").to_string_lossy()]}),
        )
        .unwrap();

        super::relink_cli_plugins_in(&docker_dir, &old, &new).unwrap();
        assert_eq!(std::fs::read_link(cli_plugins.join("docker-compose")).unwrap(), new.join("cli/cli-plugins/docker-compose"));
        assert_eq!(std::fs::read_link(cli_plugins.join("docker-buildx")).unwrap(), orb_buildx);
        assert_eq!(
            crate::dockerctx::read_json(&cfg_path).unwrap()["cliPluginsExtraDirs"],
            serde_json::json!(["/opt/homebrew/lib/docker/cli-plugins"])
        );
        assert_eq!(super::moved(Path::new("/elsewhere/docker"), &old, &new), None);
        let _ = std::fs::remove_dir_all(&h);
    }

    #[test]
    fn docker_sock_owner() {
        use crate::dockerctx::Endpoint::*;
        let d = scratch("sock");
        let ours = d.join("kiri/run/docker.sock");
        let link = d.join("docker.sock");
        let at = |engines: &[std::path::PathBuf]| crate::dockerctx::sock_at(&link, &ours, engines);
        assert_eq!(at(&[]), Free);
        std::os::unix::fs::symlink(&ours, &link).unwrap();
        assert_eq!(at(&[]), Kiri, "Kiri's link, even with the daemon stopped");
        // OrbStack's link with OrbStack not running: still OrbStack's.
        std::fs::remove_file(&link).unwrap();
        let orb = d.join(".orbstack/run/docker.sock");
        std::os::unix::fs::symlink(&orb, &link).unwrap();
        assert_eq!(at(&[d.join(".orbstack")]), Taken(orb.display().to_string()));
        // ... and free once OrbStack is gone.
        assert_eq!(at(&[]), Free);
        // Another engine's own socket.
        std::fs::remove_file(&link).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&link).unwrap();
        assert!(matches!(at(&[]), Taken(_)));
        drop(listener);
        std::fs::remove_file(&link).unwrap();
        std::fs::write(&link, "").unwrap();
        assert!(matches!(at(&[]), Taken(_)), "a plain file is left alone");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn testcontainers_file_is_kiris_only_when_marked() {
        let d = scratch("tc");
        let path = d.join(".testcontainers.properties");
        let ours = std::path::Path::new("/Users/me/.kiri/run/docker.sock");
        assert!(super::testcontainers_at(&path, ours, true).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), super::testcontainers_text(ours));
        assert!(std::fs::read_to_string(&path).unwrap().contains("docker.host=unix:///Users/me/.kiri/run/docker.sock\n"));
        assert!(!super::testcontainers_at(&path, ours, false).unwrap());
        assert!(!path.exists());
        // The user's own file, or one Testcontainers has added to, stays.
        for text in ["docker.host=tcp://remote:2375\n", &format!("{}testcontainers.reuse.enable=true\n", super::testcontainers_text(ours))] {
            std::fs::write(&path, text).unwrap();
            assert!(!super::testcontainers_at(&path, ours, true).unwrap());
            assert!(!super::testcontainers_at(&path, ours, false).unwrap());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn quotes_for_sh() {
        assert_eq!(super::sh_quote("/Users/o'neil/.kiri"), r"'/Users/o'\''neil/.kiri'");
    }

    // #250: a profile that is a link to nowhere (a dotfiles folder that
    // moved) is passed over, not the end of the app's first launch.
    #[test]
    fn a_dangling_profile_link_does_not_stop_setup() {
        let h = scratch("dangling");
        std::os::unix::fs::symlink(h.join("dotfiles-gone/zshrc"), h.join(".zshrc")).unwrap();
        super::shell_path(&h, &h).unwrap();
        assert!(std::fs::read_link(h.join(".zshrc")).is_ok(), "the user's link stays a link");
        assert!(!h.join("dotfiles-gone").exists(), "nothing made where it points");
        assert!(std::fs::read_to_string(h.join(".zprofile")).unwrap().contains(super::PROFILE_MARK), "the other profiles still get the line");
        super::remove_shell_path(&h, &h).unwrap();
        let _ = std::fs::remove_dir_all(&h);
    }

    // #250, as Nix home-manager sets a Mac up: a profile Kiri can read but
    // not write (a link into a read-only store) is passed over, whether or
    // not Kiri's line is in it already, and the other profiles get the line.
    #[test]
    fn a_read_only_profile_does_not_stop_setup() {
        use std::os::unix::fs::PermissionsExt;
        let with_line = format!("# managed elsewhere\n\n{}\n{}\n", super::PROFILE_MARK, super::SH_LINE);
        for (round, text) in ["# managed elsewhere\n", with_line.as_str()].into_iter().enumerate() {
            let h = scratch(&format!("readonly{round}"));
            let managed = h.join("store/zshrc");
            std::fs::create_dir_all(h.join("store")).unwrap();
            std::fs::write(&managed, text).unwrap();
            std::fs::set_permissions(&managed, std::fs::Permissions::from_mode(0o444)).unwrap();
            // root writes through the mode: nothing read-only to try then.
            if std::fs::OpenOptions::new().append(true).open(&managed).is_ok() {
                let _ = std::fs::remove_dir_all(&h);
                return;
            }
            std::os::unix::fs::symlink(&managed, h.join(".zshrc")).unwrap();
            super::shell_path(&h, &h).unwrap();
            assert_eq!(std::fs::read_to_string(&managed).unwrap(), text, "the read-only profile is as it was");
            assert!(std::fs::read_link(h.join(".zshrc")).is_ok(), "the user's link stays a link");
            assert!(std::fs::read_to_string(h.join(".zprofile")).unwrap().contains(super::PROFILE_MARK), "the other profiles still get the line");
            let _ = std::fs::remove_dir_all(&h);
        }
    }

    // A profile Kiri can't read as text is left exactly as it was, never
    // replaced by Kiri's lines alone.
    #[test]
    fn an_unreadable_profile_is_left_alone() {
        let h = scratch("unreadable");
        let latin1: &[u8] = b"# caf\xe9 settings\nexport EDITOR=vim\n";
        std::fs::write(h.join(".zshrc"), latin1).unwrap();
        super::shell_path(&h, &h).unwrap();
        assert_eq!(std::fs::read(h.join(".zshrc")).unwrap(), latin1);
        assert!(std::fs::read_to_string(h.join(".zprofile")).unwrap().contains(super::PROFILE_MARK));
        let _ = std::fs::remove_dir_all(&h);
    }

    #[test]
    fn shell_profiles_put_kiri_on_path_once_and_take_it_back() {
        let h = scratch("profiles");
        std::fs::write(h.join(".zprofile"), "export A=1").unwrap();
        // An install by Kiri 0.1.0: the old line, in .zprofile only.
        std::fs::write(h.join(".profile"), format!("export B=2\n\n{}\n{}\n", super::PROFILE_MARK, super::OLD_SH_LINE)).unwrap();
        std::fs::write(h.join(".bashrc"), "").unwrap();
        super::shell_path(&h, &h).unwrap();
        super::shell_path(&h, &h).unwrap();
        let read = |f: &str| std::fs::read_to_string(h.join(f)).unwrap();
        for f in [".zprofile", ".zshrc", ".bashrc"] {
            assert_eq!(read(f).matches(super::SH_LINE).count(), 1, "{f}: {}", read(f));
        }
        assert!(read(".zprofile").starts_with("export A=1\n\n"));
        // bash's login file is .profile here: no .bash_profile to shadow it.
        assert!(!h.join(".bash_profile").exists());
        assert!(!read(".profile").contains(super::SH_LINE));
        super::remove_shell_path(&h, &h).unwrap();
        assert_eq!(read(".zprofile").trim_end(), "export A=1");
        assert_eq!(read(".profile").trim_end(), "export B=2");
        assert_eq!(read(".zshrc").trim(), "");
        assert!(!read(".bashrc").contains("kiri"));
        assert!(!super::profiles_configured_file(&h).exists());
        assert!(!super::no_profiles_file(&h).exists());
        let _ = std::fs::remove_dir_all(&h);
    }

    // #556: initial setup records `profiles-configured` in `~/.kiri` so
    // subsequent app launches (`shell_path_once`) do not re-append Kiri's
    // block after the user or a dotfiles manager removes it, until
    // `kiri setup --uninstall` resets state.
    #[test]
    fn first_launch_edits_shell_profiles_only_once() {
        let h = scratch("once");
        std::fs::write(h.join(".zprofile"), "export A=1\n").unwrap();
        std::fs::write(h.join(".zshrc"), "export B=2\n").unwrap();

        super::shell_path_once(&h, &h).unwrap();
        assert!(super::profiles_configured_file(&h).is_file());
        assert!(std::fs::read_to_string(h.join(".zprofile")).unwrap().contains(super::PROFILE_MARK));
        assert!(std::fs::read_to_string(h.join(".zshrc")).unwrap().contains(super::PROFILE_MARK));

        // The user or a dotfiles manager restores the profiles without Kiri's block.
        std::fs::write(h.join(".zprofile"), "export A=1\n").unwrap();
        std::fs::write(h.join(".zshrc"), "export B=2\n").unwrap();

        // Subsequent app launches leave the cleaned-up profiles untouched.
        super::shell_path_once(&h, &h).unwrap();
        assert_eq!(std::fs::read_to_string(h.join(".zprofile")).unwrap(), "export A=1\n");
        assert_eq!(std::fs::read_to_string(h.join(".zshrc")).unwrap(), "export B=2\n");

        // Explicit `kiri setup` from the CLI still adds the lines when asked.
        super::shell_path(&h, &h).unwrap();
        assert!(std::fs::read_to_string(h.join(".zprofile")).unwrap().contains(super::PROFILE_MARK));
        assert!(std::fs::read_to_string(h.join(".zshrc")).unwrap().contains(super::PROFILE_MARK));

        // Uninstall removes the lines and clears the marker so a fresh install sets up again.
        super::remove_shell_path(&h, &h).unwrap();
        assert!(!super::profiles_configured_file(&h).exists());
        std::fs::write(h.join(".zprofile"), "export A=1\n").unwrap();
        std::fs::write(h.join(".zshrc"), "export B=2\n").unwrap();
        super::shell_path_once(&h, &h).unwrap();
        assert!(std::fs::read_to_string(h.join(".zprofile")).unwrap().contains(super::PROFILE_MARK));
        assert!(std::fs::read_to_string(h.join(".zshrc")).unwrap().contains(super::PROFILE_MARK));

        let _ = std::fs::remove_dir_all(&h);
    }

    // #556: a profile that already puts `~/.kiri/bin` on PATH without Kiri's
    // marker comment (such as a dotfiles-managed profile) is not given a
    // duplicate block even on the first setup, and uninstall leaves the user's
    // line alone.
    #[test]
    fn profile_already_referencing_kiri_bin_is_not_duplicated() {
        let h = scratch("dotfiles-path");
        let custom_zsh = "export PATH=\"$HOME/.kiri/bin:$PATH\"\n";
        let custom_bash = "path_prepend ~/.kiri/bin\n";
        let custom_fish = "fish_add_path ~/.kiri/bin\n";
        std::fs::write(h.join(".zshrc"), custom_zsh).unwrap();
        std::fs::write(h.join(".bashrc"), custom_bash).unwrap();
        std::fs::create_dir_all(h.join(".config/fish/conf.d")).unwrap();
        std::fs::write(h.join(".config/fish/conf.d/kiri.fish"), custom_fish).unwrap();

        super::shell_path_once(&h, &h).unwrap();

        // Profiles that already reference `.kiri/bin` are untouched.
        assert_eq!(std::fs::read_to_string(h.join(".zshrc")).unwrap(), custom_zsh);
        assert_eq!(std::fs::read_to_string(h.join(".bashrc")).unwrap(), custom_bash);
        assert_eq!(std::fs::read_to_string(h.join(".config/fish/conf.d/kiri.fish")).unwrap(), custom_fish);
        // Profiles without `.kiri/bin` still get the block on initial setup.
        assert!(std::fs::read_to_string(h.join(".zprofile")).unwrap().contains(super::PROFILE_MARK));

        // Uninstall removes only Kiri's marked block and preserves the user's own `.kiri/bin` lines.
        super::remove_shell_path(&h, &h).unwrap();
        assert_eq!(std::fs::read_to_string(h.join(".zshrc")).unwrap(), custom_zsh);
        assert_eq!(std::fs::read_to_string(h.join(".bashrc")).unwrap(), custom_bash);
        assert_eq!(std::fs::read_to_string(h.join(".config/fish/conf.d/kiri.fish")).unwrap(), custom_fish);
        assert_eq!(std::fs::read_to_string(h.join(".zprofile")).unwrap().trim(), "");

        let _ = std::fs::remove_dir_all(&h);
    }

    // #556: `kiri setup --no-profiles` removes any existing Kiri block, records
    // `no-profiles` in `~/.kiri` so neither subsequent launches nor `kiri setup`
    // touch shell profiles, and `kiri setup --uninstall` clears the opt-out.
    #[test]
    fn no_profiles_opt_out_removes_existing_lines_and_persists_until_uninstall() {
        let h = scratch("no-profiles");
        std::fs::write(h.join(".zprofile"), "export A=1\n").unwrap();
        std::fs::write(h.join(".zshrc"), "export B=2\n").unwrap();

        // Initial setup adds Kiri's lines.
        super::shell_path_once(&h, &h).unwrap();
        assert!(std::fs::read_to_string(h.join(".zprofile")).unwrap().contains(super::PROFILE_MARK));
        assert!(std::fs::read_to_string(h.join(".zshrc")).unwrap().contains(super::PROFILE_MARK));

        // Opting out with `kiri setup --no-profiles` removes Kiri's lines and persists `no-profiles`.
        super::opt_out_shell_path(&h, &h).unwrap();
        assert!(!super::shell_path_enabled_in(&h, &h));
        assert!(super::no_profiles_file(&h).is_file());
        assert!(!super::profiles_configured_file(&h).exists());
        assert_eq!(std::fs::read_to_string(h.join(".zprofile")).unwrap().trim_end(), "export A=1");
        assert_eq!(std::fs::read_to_string(h.join(".zshrc")).unwrap().trim_end(), "export B=2");

        // Neither subsequent app launches nor explicit `kiri setup` edit profiles while opted out.
        super::shell_path_once(&h, &h).unwrap();
        super::shell_path(&h, &h).unwrap();
        assert_eq!(std::fs::read_to_string(h.join(".zprofile")).unwrap().trim_end(), "export A=1");
        assert_eq!(std::fs::read_to_string(h.join(".zshrc")).unwrap().trim_end(), "export B=2");

        // Settings → Appearance toggling On re-enables profiles and clears `no-profiles`; Off opts out again.
        super::set_shell_path_in(&h, &h, true).unwrap();
        assert!(super::shell_path_enabled_in(&h, &h));
        assert!(!super::no_profiles_file(&h).exists());
        assert!(std::fs::read_to_string(h.join(".zprofile")).unwrap().contains(super::PROFILE_MARK));
        super::set_shell_path_in(&h, &h, false).unwrap();
        assert!(!super::shell_path_enabled_in(&h, &h));
        assert!(super::no_profiles_file(&h).is_file());

        // Uninstall clears `no-profiles` so a fresh install after uninstall sets up profiles again.
        super::remove_shell_path(&h, &h).unwrap();
        assert!(!super::no_profiles_file(&h).exists());
        super::shell_path_once(&h, &h).unwrap();
        assert!(std::fs::read_to_string(h.join(".zprofile")).unwrap().contains(super::PROFILE_MARK));
        assert!(std::fs::read_to_string(h.join(".zshrc")).unwrap().contains(super::PROFILE_MARK));

        let _ = std::fs::remove_dir_all(&h);
    }

    #[test]
    fn path_line_works_in_sh_and_adds_once() {
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("{0}\n{0}\nprintf %s \"$PATH\"", super::SH_LINE))
            .env("HOME", "/h")
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "/usr/bin:/bin:/h/.kiri/bin");
    }

    #[test]
    fn kickstart_reports_failure_after_bootstrap() {
        let job = "gui/501/dev.kiri.daemon";
        super::kickstart_agent("/usr/bin/true", job).unwrap();
        assert!(super::kickstart_agent("/usr/bin/false", job).unwrap_err().to_string().contains(job));
        assert_eq!(super::kickstart_agent("/does/not/exist", job).unwrap_err().kind(), std::io::ErrorKind::NotFound);
    }

    /// #1055: setting the login step up again (Try again, `kiri setup`, a moved
    /// app) rewrote the plist with RunAtLoad true, undoing a person's Off.
    #[test]
    fn rewriting_the_launch_agent_keeps_run_at_load_off() {
        let exe = std::path::Path::new("/Applications/Kiri.app/Contents/MacOS/kiri");
        let log = std::path::Path::new("/tmp/kiri-daemon.log");
        let off = super::agent_plist_xml(exe, log, false);
        let moved = std::path::Path::new("/Users/x/Kiri.app/Contents/MacOS/kiri");
        let again = super::agent_plist_for(moved, log, Some(&off), true);
        assert_eq!(super::plist_run_at_load(&again), Some(false), "{again}");
        assert!(again.contains("/Users/x/Kiri.app/Contents/MacOS/kiri"), "the new path is written: {again}");
        let on = super::agent_plist_xml(exe, log, true);
        assert_eq!(super::plist_run_at_load(&super::agent_plist_for(exe, log, Some(&on), false)), Some(true));
        // First launch (default_run_at_load = false) leaves sign-in Off until chosen.
        assert_eq!(super::plist_run_at_load(&super::agent_plist_for(exe, log, None, false)), Some(false));
        assert_eq!(super::plist_run_at_load(&super::agent_plist_for(exe, log, Some("garbage"), false)), Some(false));
        // Explicit `kiri setup` (default_run_at_load = true) starts at sign-in when no plist exists.
        assert_eq!(super::plist_run_at_load(&super::agent_plist_for(exe, log, None, true)), Some(true));
        assert_eq!(super::plist_run_at_load(&super::agent_plist_for(exe, log, Some("garbage"), true)), Some(true));
    }

    /// #1055: launchd.plist(5) says KeepAlive `SuccessfulExit` implies RunAtLoad
    /// true, so an Off plist must not carry it or it still starts at sign-in.
    fn keep_alive(xml: &str) -> String {
        let at = xml.find("<key>KeepAlive</key>").expect("KeepAlive");
        let rest = &xml[at..];
        rest[..rest.find("</dict>").expect("dict end") + 7].to_string()
    }

    const OLD_OFF_PLIST: &str = "<plist><dict>\n  <key>RunAtLoad</key><false/>\n  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n  <key>ProcessType</key><string>Interactive</string>\n</dict></plist>\n";

    #[test]
    fn off_launch_agent_plist_has_no_successful_exit_keep_alive() {
        let exe = std::path::Path::new("/Applications/Kiri.app/Contents/MacOS/kiri");
        let log = std::path::Path::new("/tmp/kiri-daemon.log");
        let off = super::agent_plist_xml(exe, log, false);
        assert_eq!(super::plist_run_at_load(&off), Some(false));
        assert!(!off.contains("SuccessfulExit"), "{off}");
        assert_eq!(keep_alive(&off), "<key>KeepAlive</key><dict><key>Crashed</key><true/></dict>");
        let on = super::agent_plist_xml(exe, log, true);
        assert_eq!(keep_alive(&on), "<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>");
        assert!(!on.contains("Crashed"), "{on}");
        assert_eq!(super::plist_run_at_load(&on), Some(true));
    }

    #[test]
    fn flipping_an_old_style_launch_agent_plist_to_off_converts_keep_alive() {
        let off = super::set_agent_plist_run_at_load(OLD_OFF_PLIST, false).unwrap();
        assert_eq!(super::plist_run_at_load(&off), Some(false), "{off}");
        assert!(!off.contains("SuccessfulExit"), "{off}");
        assert_eq!(keep_alive(&off), "<key>KeepAlive</key><dict><key>Crashed</key><true/></dict>");
        assert!(off.contains("<key>ProcessType</key><string>Interactive</string>"), "{off}");
        // On again, and a second Off, are stable.
        let on = super::set_agent_plist_run_at_load(&off, true).unwrap();
        assert_eq!(super::plist_run_at_load(&on), Some(true), "{on}");
        assert_eq!(keep_alive(&on), "<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>");
        assert_eq!(super::set_agent_plist_run_at_load(&off, false).unwrap(), off);
    }

    #[test]
    fn launch_agent_plist_on_off_on_round_trips() {
        let exe = std::path::Path::new("/Applications/Kiri.app/Contents/MacOS/kiri");
        let log = std::path::Path::new("/tmp/kiri-daemon.log");
        let on = super::agent_plist_xml(exe, log, true);
        let off = super::set_agent_plist_run_at_load(&on, false).unwrap();
        assert_eq!(off, super::agent_plist_xml(exe, log, false));
        assert_eq!(super::set_agent_plist_run_at_load(&off, true).unwrap(), on);
    }

    #[test]
    fn rewriting_the_launch_agent_converts_an_old_off_plist() {
        let exe = std::path::Path::new("/Applications/Kiri.app/Contents/MacOS/kiri");
        let log = std::path::Path::new("/tmp/kiri-daemon.log");
        let again = super::agent_plist_for(exe, log, Some(OLD_OFF_PLIST), true);
        assert_eq!(super::plist_run_at_load(&again), Some(false), "{again}");
        assert!(!again.contains("SuccessfulExit"), "{again}");
        assert!(again.contains("<key>Crashed</key><true/>"), "{again}");
        let off = super::agent_plist_xml(exe, log, false);
        let kept = super::agent_plist_for(exe, log, Some(&off), true);
        assert_eq!(kept, off);
    }

    #[test]
    fn set_start_at_login_at_keeps_keep_alive_in_step_on_disk() {
        let d = scratch("plist-keepalive");
        let exe = std::path::Path::new("/Applications/Kiri.app/Contents/MacOS/kiri");
        let log = d.join(".kiri/daemon.log");
        let off_ka = "<key>KeepAlive</key><dict><key>Crashed</key><true/></dict>";
        let on_ka = "<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>";
        for (name, old) in [("fresh", None), ("old-style", Some(OLD_OFF_PLIST))] {
            let path = d.join(name).join("dev.kiri.daemon.plist");
            if let Some(x) = old {
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, x).unwrap();
            }
            for (on, ka) in [(false, off_ka), (true, on_ka), (false, off_ka)] {
                super::set_start_at_login_at(&path, exe, &log, on).unwrap();
                let saved = std::fs::read_to_string(&path).unwrap();
                assert_eq!(super::plist_run_at_load(&saved), Some(on), "{name}: {saved}");
                assert_eq!(keep_alive(&saved), ka, "{name} on={on}: {saved}");
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn first_launch_converts_only_an_old_style_off_plist() {
        let exe = std::path::Path::new("/Applications/Kiri.app/Contents/MacOS/kiri");
        let log = std::path::Path::new("/tmp/kiri-daemon.log");
        let new = super::converted_old_off_plist(OLD_OFF_PLIST).expect("converted");
        assert_eq!(super::plist_run_at_load(&new), Some(false), "{new}");
        assert_eq!(keep_alive(&new), "<key>KeepAlive</key><dict><key>Crashed</key><true/></dict>");
        assert!(!new.contains("SuccessfulExit"), "{new}");
        let on = super::agent_plist_xml(exe, log, true);
        assert_eq!(super::converted_old_off_plist(&on), None);
        let off = super::agent_plist_xml(exe, log, false);
        assert_eq!(super::converted_old_off_plist(&off), None);
        assert_eq!(super::converted_old_off_plist(&new), None);
        assert_eq!(super::converted_old_off_plist("garbage"), None);
    }

    #[test]
    fn agent_builds_its_plist_from_the_one_on_disk() {
        let d = scratch("agent-plist-disk");
        let exe = std::path::Path::new("/Applications/Kiri.app/Contents/MacOS/kiri");
        let log = std::path::Path::new("/tmp/kiri-daemon.log");
        let path = d.join("dev.kiri.daemon.plist");
        // No file on first launch: Off until chosen in welcome.
        let fresh_first = super::agent_plist_from_disk(exe, log, &path, false);
        assert_eq!(super::plist_run_at_load(&fresh_first), Some(false));
        // No file under explicit `kiri setup`: On.
        let fresh_cli = super::agent_plist_from_disk(exe, log, &path, true);
        assert_eq!(super::plist_run_at_load(&fresh_cli), Some(true));
        // Old-style Off on disk: stays Off, with the KeepAlive that honours it.
        std::fs::write(&path, OLD_OFF_PLIST).unwrap();
        let kept = super::agent_plist_from_disk(exe, log, &path, true);
        assert_eq!(kept, super::agent_plist_xml(exe, log, false));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn launch_agent_plist_run_at_load_generates_parses_and_toggles() {
        let d = scratch("plist");
        let exe = std::path::Path::new("/Applications/Kiri.app/Contents/MacOS/kiri");
        let log = d.join(".kiri/daemon.log");
        let plist_path = d.join("Library/LaunchAgents/dev.kiri.daemon.plist");

        let xml_on = super::agent_plist_xml(exe, &log, true);
        assert_eq!(super::plist_run_at_load(&xml_on), Some(true));
        assert!(xml_on.contains("<key>RunAtLoad</key><true/>"));

        let xml_off = super::agent_plist_xml(exe, &log, false);
        assert_eq!(super::plist_run_at_load(&xml_off), Some(false));
        assert!(xml_off.contains("<key>RunAtLoad</key><false/>"));

        let flipped_off = super::set_agent_plist_run_at_load(&xml_on, false).unwrap();
        assert_eq!(flipped_off, xml_off);
        assert_eq!(super::plist_run_at_load(&flipped_off), Some(false));

        let flipped_on = super::set_agent_plist_run_at_load(&flipped_off, true).unwrap();
        assert_eq!(flipped_on, xml_on);
        assert_eq!(super::plist_run_at_load(&flipped_on), Some(true));

        // File creation and in-place toggling keep the rest of the plist valid.
        super::set_start_at_login_at(&plist_path, exe, &log, true).unwrap();
        assert_eq!(super::plist_run_at_load(&std::fs::read_to_string(&plist_path).unwrap()), Some(true));
        super::set_start_at_login_at(&plist_path, exe, &log, false).unwrap();
        let saved = std::fs::read_to_string(&plist_path).unwrap();
        assert_eq!(super::plist_run_at_load(&saved), Some(false));
        assert!(saved.contains("<string>/Applications/Kiri.app/Contents/MacOS/kiri</string><string>daemon</string>"));
        super::set_start_at_login_at(&plist_path, exe, &log, true).unwrap();
        assert_eq!(super::plist_run_at_load(&std::fs::read_to_string(&plist_path).unwrap()), Some(true));

        let _ = std::fs::remove_dir_all(&d);
    }

    // #733: when Homebrew's cask `binary` stanza links `$(brew --prefix)/bin/kiri`
    // directly to `Kiri.app/Contents/MacOS/kiri`, setup recognizes it, skips
    // shell profile edits, and preserves Homebrew's `/usr/local/bin/kiri` link,
    // while Kiri's own `~/.kiri/bin/kiri` indirect link is not mistaken for Homebrew's.
    #[test]
    fn homebrew_cask_binary_link_is_detected_and_preserved() {
        let d = scratch("homebrew-link");
        let app_kiri = d.join("Applications/Kiri.app/Contents/MacOS/kiri");
        let other_app = d.join("Downloads/Kiri.app/Contents/MacOS/kiri");
        let our_bin_kiri = d.join(".kiri/bin/kiri");
        let opt_brew_kiri = d.join("opt/homebrew/bin/kiri");
        let usr_local_kiri = d.join("usr/local/bin/kiri");
        for p in [&app_kiri, &other_app, &our_bin_kiri, &opt_brew_kiri, &usr_local_kiri] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        }
        std::fs::write(&app_kiri, "#!/bin/sh\n").unwrap();
        std::fs::write(&other_app, "#!/bin/sh\n").unwrap();
        std::os::unix::fs::symlink(&app_kiri, &our_bin_kiri).unwrap();

        // No Homebrew link yet.
        assert!(!super::homebrew_links_app_in(&[opt_brew_kiri.clone(), usr_local_kiri.clone()], &app_kiri));

        // Kiri's own `system_link` (`/usr/local/bin/kiri -> ~/.kiri/bin/kiri`) is NOT a Homebrew cask link.
        super::system_link_at(&usr_local_kiri, &our_bin_kiri, &app_kiri);
        assert_eq!(std::fs::read_link(&usr_local_kiri).unwrap(), our_bin_kiri);
        assert!(!super::homebrew_links_app_in(&[opt_brew_kiri.clone(), usr_local_kiri.clone()], &app_kiri));

        // Homebrew cask link on Apple silicon (`/opt/homebrew/bin/kiri -> .../Kiri.app/Contents/MacOS/kiri`).
        std::os::unix::fs::symlink(&app_kiri, &opt_brew_kiri).unwrap();
        assert!(super::homebrew_links_app_in(&[opt_brew_kiri.clone()], &app_kiri));
        assert!(!super::homebrew_links_app_in(&[opt_brew_kiri.clone()], &other_app));

        // Homebrew cask link on Intel (`/usr/local/bin/kiri -> .../Kiri.app/Contents/MacOS/kiri`) is preserved by `system_link_at`.
        std::fs::remove_file(&usr_local_kiri).unwrap();
        std::os::unix::fs::symlink(&app_kiri, &usr_local_kiri).unwrap();
        assert!(super::homebrew_links_app_in(&[usr_local_kiri.clone()], &app_kiri));
        super::system_link_at(&usr_local_kiri, &our_bin_kiri, &app_kiri);
        assert_eq!(std::fs::read_link(&usr_local_kiri).unwrap(), app_kiri, "Homebrew's direct cask link stays untouched");

        // Custom `$HOMEBREW_PREFIX` adds `<prefix>/bin/kiri` without duplicating standard prefixes.
        let cands = super::homebrew_kiri_candidates(Some(std::ffi::OsStr::new("/custom/brew")));
        assert!(cands.contains(&std::path::PathBuf::from("/custom/brew/bin/kiri")));
        assert_eq!(super::homebrew_kiri_candidates(Some(std::ffi::OsStr::new("/opt/homebrew"))).len(), 2);

        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn admin_applescript_escapes_backslashes_before_quotes_and_avoids_tmpdir() {
        let src = super::apple_script_source(r#"printf '%s\n' "hi""#, r#"Prompt \"here\""#).unwrap();
        assert_eq!(
            src,
            r#"do shell script "printf '%s\\n' \"hi\"" with prompt "Prompt \\\"here\\\"" with administrator privileges"#,
        );
        // `\"` in input must NOT become `\\"` (unescaped quote after escaped backslash).
        let tricky = super::apple_script_source(r#"echo \"safe"#, "why").unwrap();
        assert!(tricky.contains(r#"echo \\\"safe"#), "{tricky}");
        assert!(super::apple_script_source("echo\nboom", "why").is_err());
        assert!(super::apple_script_source("echo\0boom", "why").is_err());

        let dummy_sum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let helper_src = std::path::Path::new("/Applications/Kiri.app/Contents/Resources/bin/kiri-docker-socket");
        let sock_cmd = super::docker_socket_command_for(
            std::path::Path::new("/Users/ada/.kiri/run/docker.sock"),
            helper_src,
            dummy_sum,
            Some("Z44N5GDT9Q"),
            true,
        )
        .unwrap();
        assert!(!sock_cmd.contains("TMPDIR") && !sock_cmd.contains("/tmp/") && !sock_cmd.contains("/var/folders/"), "{sock_cmd}");
        assert!(!sock_cmd.contains("<string>/bin/sh</string>") && !sock_cmd.contains("'/bin/sh'") && !sock_cmd.contains(" /bin/sh "), "{sock_cmd}");
        assert!(sock_cmd.contains("'/Library/PrivilegedHelperTools/dev.kiri.docker-socket.new'"), "{sock_cmd}");
        assert!(sock_cmd.contains("'/Library/LaunchDaemons/dev.kiri.docker-socket.plist.new'"), "{sock_cmd}");
        assert!(sock_cmd.contains("/usr/bin/install -o root -g wheel -m 755"), "{sock_cmd}");
        assert!(sock_cmd.contains("/usr/sbin/chown root:wheel") && sock_cmd.contains("/bin/chmod 644") && sock_cmd.contains("/bin/mv -f"), "{sock_cmd}");
        assert!(super::apple_script_source(&sock_cmd, "prompt").is_ok());

        for bad in ["/Users/ada/bad\nsock", "/Users/ada/bad'sock", "/Users/ada/bad\"sock", "relative/docker.sock", ""] {
            assert!(
                super::docker_socket_command_for(std::path::Path::new(bad), helper_src, dummy_sum, None, true).is_err(),
                "{bad:?}"
            );
        }
        assert!(super::docker_socket_command_for(std::path::Path::new("/Users/ada/.kiri/run/docker.sock"), helper_src, "not-a-sha256", None, true).is_err());
        assert!(super::docker_socket_command_for(std::path::Path::new("/Users/ada/.kiri/run/docker.sock"), helper_src, dummy_sum, Some("BADTEAM"), true).is_err());

        let res_cmd = super::resolver_install_command(19353, "/etc/resolver/kiri.local", Some(&sock_cmd));
        assert!(!res_cmd.contains("/tmp/") && !res_cmd.contains("kiri-resolver-"), "{res_cmd}");
        assert!(res_cmd.contains("'/etc/resolver/kiri.local.new'") && res_cmd.contains("/bin/mv -f '/etc/resolver/kiri.local.new' '/etc/resolver/kiri.local'"), "{res_cmd}");
        assert!(super::apple_script_source(&res_cmd, "prompt").is_ok());
    }

    #[test]
    fn ensure_forge_cli_link_installs_multicall_and_preserves_external() {
        let d = scratch("forge-cli-link");
        let ours = d.join("bin");
        let state = d.join(".kiri");
        let app_kiri = d.join("Applications/Kiri.app/Contents/MacOS/kiri");
        std::fs::create_dir_all(&ours).unwrap();
        std::fs::create_dir_all(app_kiri.parent().unwrap()).unwrap();
        std::fs::write(&app_kiri, "").unwrap();

        super::ensure_forge_cli_link(&ours, &app_kiri, Some(&state));
        assert_eq!(std::fs::read_link(ours.join("kiri-forge")).unwrap(), app_kiri);
        assert_eq!(std::fs::read_link(ours.join("kfg")).unwrap(), app_kiri);

        // Older ~/.kiri/forge/bin/kiri-forge symlink is refreshed to multicall app_kiri.
        let link = ours.join("kiri-forge");
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(state.join("forge/bin/kiri-forge"), &link).unwrap();
        super::ensure_forge_cli_link(&ours, &app_kiri, Some(&state));
        assert_eq!(std::fs::read_link(&link).unwrap(), app_kiri);

        // External standalone binary symlink (e.g. Homebrew) is preserved.
        let ext = std::path::PathBuf::from("/opt/homebrew/bin/kiri-forge");
        let ext_kfg = std::path::PathBuf::from("/opt/homebrew/bin/kfg");
        let kfg_link = ours.join("kfg");
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_file(&kfg_link).unwrap();
        std::os::unix::fs::symlink(&ext, &link).unwrap();
        std::os::unix::fs::symlink(&ext_kfg, &kfg_link).unwrap();
        super::ensure_forge_cli_link(&ours, &app_kiri, Some(&state));
        assert_eq!(std::fs::read_link(&link).unwrap(), ext);
        assert_eq!(std::fs::read_link(&kfg_link).unwrap(), ext_kfg);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn ensure_cred_helper_link_installs_multicall_and_preserves_external() {
        let d = scratch("cred-helper-link");
        let ours = d.join("bin");
        let state = d.join(".kiri");
        let app_kiri = d.join("Applications/Kiri.app/Contents/MacOS/kiri");
        std::fs::create_dir_all(&ours).unwrap();
        std::fs::create_dir_all(app_kiri.parent().unwrap()).unwrap();
        std::fs::write(&app_kiri, "").unwrap();

        super::ensure_cred_helper_link(&ours, &app_kiri, Some(&state));
        let link = ours.join("docker-credential-osxkeychain");
        assert_eq!(std::fs::read_link(&link).unwrap(), app_kiri);

        // External standalone credential helper symlink (e.g. Homebrew) is preserved.
        let ext = std::path::PathBuf::from("/opt/homebrew/bin/docker-credential-osxkeychain");
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&ext, &link).unwrap();
        super::ensure_cred_helper_link(&ours, &app_kiri, Some(&state));
        assert_eq!(std::fs::read_link(&link).unwrap(), ext);
        let _ = std::fs::remove_dir_all(&d);
    }

    fn make_fake_plugins(dir: &std::path::Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dir).unwrap();
        for name in ["docker-compose", "docker-buildx"] {
            let p = dir.join(name);
            std::fs::write(&p, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    // #1042: another engine's plugins already linked in ~/.docker/cli-plugins
    // (or in a system plugin folder) are left untouched, config.json does not
    // gain cliPluginsExtraDirs, and one plain line per kept plugin names it
    // and where it comes from.
    #[test]
    fn issue_1042_preserves_other_engines_linked_plugins() {
        let h = scratch("1042-other-engine");
        let docker_dir = h.join(".docker");
        let cli_plugins = docker_dir.join("cli-plugins");
        let kiri_plugins = h.join("Applications/Kiri.app/Contents/Resources/bin/cli-plugins");
        let orb_plugins = h.join("Applications/OrbStack.app/Contents/MacOS/xbin");
        make_fake_plugins(&kiri_plugins);
        make_fake_plugins(&orb_plugins);
        std::fs::create_dir_all(&cli_plugins).unwrap();
        std::os::unix::fs::symlink(orb_plugins.join("docker-compose"), cli_plugins.join("docker-compose")).unwrap();
        std::os::unix::fs::symlink(orb_plugins.join("docker-buildx"), cli_plugins.join("docker-buildx")).unwrap();

        let raw_cfg = "{\n  \"currentContext\": \"orbstack\",\n  \"auths\": {}\n}\n";
        let cfg_path = docker_dir.join("config.json");
        std::fs::write(&cfg_path, raw_cfg).unwrap();

        let mut out = Vec::new();
        super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[], &mut out).unwrap();

        assert_eq!(std::fs::read(&cfg_path).unwrap(), raw_cfg.as_bytes(), "config.json must stay untouched");
        assert_eq!(std::fs::read_link(cli_plugins.join("docker-compose")).unwrap(), orb_plugins.join("docker-compose"));
        assert_eq!(std::fs::read_link(cli_plugins.join("docker-buildx")).unwrap(), orb_plugins.join("docker-buildx"));
        let printed = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = printed.lines().collect();
        assert_eq!(lines.len(), 2, "one line per kept plugin: {printed:?}");
        assert!(lines[0].contains("docker-compose") && lines[0].contains(&orb_plugins.join("docker-compose").display().to_string()), "{lines:?}");
        assert!(lines[1].contains("docker-buildx") && lines[1].contains(&orb_plugins.join("docker-buildx").display().to_string()), "{lines:?}");

        // System plugin folder (e.g. /usr/local/lib/docker/cli-plugins): a plugin
        // already found there is left alone (not shadowed in ~/.docker/cli-plugins),
        // while a missing plugin is linked to Kiri's.
        let h2 = scratch("1042-system-dir");
        let docker2 = h2.join(".docker");
        let sys_dir = h2.join("usr/local/lib/docker/cli-plugins");
        let desktop_compose = h2.join("Applications/Docker.app/Contents/Resources/cli-plugins/docker-compose");
        std::fs::create_dir_all(desktop_compose.parent().unwrap()).unwrap();
        std::fs::write(&desktop_compose, "#!/bin/sh\n").unwrap();
        std::fs::create_dir_all(&sys_dir).unwrap();
        std::os::unix::fs::symlink(&desktop_compose, sys_dir.join("docker-compose")).unwrap();

        let mut out2 = Vec::new();
        super::setup_cli_plugins_in(&docker2, &kiri_plugins, &[], &[sys_dir.as_path()], &mut out2).unwrap();
        assert!(docker2.join("cli-plugins/docker-compose").symlink_metadata().is_err(), "must not shadow system docker-compose");
        assert_eq!(std::fs::read_link(docker2.join("cli-plugins/docker-buildx")).unwrap(), kiri_plugins.join("docker-buildx"));
        let printed2 = String::from_utf8(out2).unwrap();
        let lines2: Vec<&str> = printed2.lines().collect();
        assert_eq!(lines2.len(), 1, "{printed2:?}");
        assert!(lines2[0].contains("docker-compose") && lines2[0].contains(&desktop_compose.display().to_string()), "{lines2:?}");

        let _ = std::fs::remove_dir_all(&h);
        let _ = std::fs::remove_dir_all(&h2);
    }

    // #1042: on a fresh machine with no ~/.docker and no system plugins, setup
    // links Kiri's plugins into ~/.docker/cli-plugins without creating config.json.
    #[test]
    fn fresh_machine_links_kiris_plugins_without_cli_plugins_extra_dirs() {
        let h = scratch("1042-fresh");
        let docker_dir = h.join(".docker");
        let kiri_plugins = h.join("Applications/Kiri.app/Contents/Resources/bin/cli-plugins");
        make_fake_plugins(&kiri_plugins);

        let mut out = Vec::new();
        super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[], &mut out).unwrap();

        assert!(!docker_dir.join("config.json").exists(), "plugin setup must not create config.json");
        assert_eq!(std::fs::read_link(docker_dir.join("cli-plugins/docker-compose")).unwrap(), kiri_plugins.join("docker-compose"));
        assert_eq!(std::fs::read_link(docker_dir.join("cli-plugins/docker-buildx")).unwrap(), kiri_plugins.join("docker-buildx"));
        assert!(out.is_empty(), "no kept-plugin lines on fresh machine: {}", String::from_utf8_lossy(&out));

        // Second run is idempotent and prints nothing.
        let mut out2 = Vec::new();
        super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[], &mut out2).unwrap();
        assert!(out2.is_empty(), "idempotent rerun prints nothing: {}", String::from_utf8_lossy(&out2));
        assert!(!docker_dir.join("config.json").exists());

        let _ = std::fs::remove_dir_all(&h);
    }

    // #1042: removes Kiri's own cliPluginsExtraDirs entry left by an earlier
    // setup, dropping the key when empty while keeping other entries and keys.
    #[test]
    fn removes_earlier_kiri_cli_plugins_extra_dirs_entry() {
        let h = scratch("1042-earlier-entry");
        let docker_dir = h.join(".docker");
        let kiri_plugins = h.join("Applications/Kiri.app/Contents/Resources/bin/cli-plugins");
        make_fake_plugins(&kiri_plugins);
        std::fs::create_dir_all(&docker_dir).unwrap();
        let cfg_path = docker_dir.join("config.json");

        // Only Kiri's entry -> key is dropped completely, other keys kept.
        let before = serde_json::json!({
            "auths": {"ghcr.io": {"auth": "dG9rZW4="}},
            "cliPluginsExtraDirs": ["/Applications/Kiri.app/Contents/Resources/bin/cli-plugins"],
            "experimental": "enabled",
            "custom": {"nested": [1, 2]}
        });
        crate::dockerctx::write_json(&cfg_path, &before).unwrap();
        let mut out = Vec::new();
        super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[], &mut out).unwrap();

        let after = crate::dockerctx::read_json(&cfg_path).unwrap();
        assert!(after.get("cliPluginsExtraDirs").is_none(), "empty cliPluginsExtraDirs key must be dropped: {after}");
        assert_eq!(after["auths"], before["auths"]);
        assert_eq!(after["experimental"], before["experimental"]);
        assert_eq!(after["custom"], before["custom"]);

        // Kiri's entry (both Kiri.app and Kiri Lite) alongside Homebrew's -> only Kiri's removed.
        let brew_plugins = h.join("opt/homebrew/lib/docker/cli-plugins");
        std::fs::create_dir_all(&brew_plugins).unwrap();
        std::fs::write(brew_plugins.join("docker-compose"), "#!/bin/sh\n").unwrap();
        let _ = std::fs::remove_dir_all(docker_dir.join("cli-plugins"));
        let before2 = serde_json::json!({
            "auths": {"docker.io": {}},
            "cliPluginsExtraDirs": [
                brew_plugins.to_string_lossy(),
                "/Applications/Kiri.app/Contents/Resources/bin/cli-plugins",
                "/Users/u/Library/Application Support/Kiri/cli/cli-plugins"
            ]
        });
        crate::dockerctx::write_json(&cfg_path, &before2).unwrap();
        let mut out2 = Vec::new();
        super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[], &mut out2).unwrap();

        let after2 = crate::dockerctx::read_json(&cfg_path).unwrap();
        assert_eq!(after2["cliPluginsExtraDirs"], serde_json::json!([brew_plugins.to_string_lossy()]));
        assert_eq!(after2["auths"], before2["auths"]);
        assert!(docker_dir.join("cli-plugins/docker-compose").symlink_metadata().is_err(), "must not shadow remaining cliPluginsExtraDirs entry");
        assert_eq!(std::fs::read_link(docker_dir.join("cli-plugins/docker-buildx")).unwrap(), kiri_plugins.join("docker-buildx"));
        let printed2 = String::from_utf8(out2).unwrap();
        assert!(printed2.contains("docker-compose") && printed2.contains(&brew_plugins.display().to_string()), "{printed2:?}");

        let _ = std::fs::remove_dir_all(&h);
    }

    // #1042: a config.json with unknown keys and odd formatting is kept
    // byte-for-byte when untouched (no Kiri entry in cliPluginsExtraDirs).
    #[test]
    fn untouched_config_with_unknown_keys_and_odd_formatting_kept_byte_for_byte() {
        let h = scratch("1042-byte-for-byte");
        let docker_dir = h.join(".docker");
        let kiri_plugins = h.join("Applications/Kiri.app/Contents/Resources/bin/cli-plugins");
        make_fake_plugins(&kiri_plugins);
        std::fs::create_dir_all(&docker_dir).unwrap();
        let cfg_path = docker_dir.join("config.json");

        for raw in [
            "{\r\n\t\"z_unknown\" :  [ 1,  2 , 3 ] ,\r\n  \"auths\":{}\r\n}",
            "{\"weird\":true,   \"cliPluginsExtraDirs\":[\"/opt/homebrew/lib/docker/cli-plugins\"],\"a\":1}",
        ] {
            std::fs::write(&cfg_path, raw).unwrap();
            let mut out = Vec::new();
            super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[], &mut out).unwrap();
            assert_eq!(std::fs::read(&cfg_path).unwrap(), raw.as_bytes(), "untouched config.json must be byte-for-byte identical");
        }

        let _ = std::fs::remove_dir_all(&h);
    }

    // #1042: a broken config.json is left untouched with an error, and a
    // missing config.json succeeds without creating one.
    #[test]
    fn broken_or_missing_config_json_is_handled_safely() {
        let h = scratch("1042-broken-config");
        let docker_dir = h.join(".docker");
        let kiri_plugins = h.join("Applications/Kiri.app/Contents/Resources/bin/cli-plugins");
        make_fake_plugins(&kiri_plugins);
        std::fs::create_dir_all(&docker_dir).unwrap();
        let cfg_path = docker_dir.join("config.json");

        // Missing config.json -> succeeds and does not create it.
        let mut out = Vec::new();
        super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[], &mut out).unwrap();
        assert!(!cfg_path.exists());

        // Broken / non-object config.json -> Err(InvalidData), file kept byte-for-byte.
        for bad in ["{not valid json\n", "[1, 2, 3]", "\"a string\"", "null"] {
            std::fs::write(&cfg_path, bad).unwrap();
            let mut out = Vec::new();
            let err = super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[], &mut out).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{bad:?}: {err}");
            assert_eq!(std::fs::read(&cfg_path).unwrap(), bad.as_bytes(), "broken config.json must stay untouched");
        }

        let _ = std::fs::remove_dir_all(&h);
    }

    // #1042, #1475: confirmed dangling plugin symlinks (whether Kiri's or left
    // behind by a removed engine like OrbStack) are replaced with Kiri's link
    // (or removed to yield to a live external plugin), while live external
    // links, regular files, and symlink loops are never replaced.
    #[test]
    fn replaces_dangling_plugin_links_but_preserves_live_files_and_loops() {
        let h = scratch("1475-dangling");
        let docker_dir = h.join(".docker");
        let cli_plugins = docker_dir.join("cli-plugins");
        let kiri_plugins = h.join("Applications/Kiri.app/Contents/Resources/bin/cli-plugins");
        make_fake_plugins(&kiri_plugins);
        std::fs::create_dir_all(&cli_plugins).unwrap();

        // (a) Dangling Kiri.app and Kiri Lite links -> both replaced with current Kiri.
        std::os::unix::fs::symlink(h.join("Gone/Kiri.app/Contents/Resources/bin/cli-plugins/docker-compose"), cli_plugins.join("docker-compose")).unwrap();
        std::os::unix::fs::symlink(h.join("Library/Application Support/Kiri/cli/cli-plugins/docker-buildx"), cli_plugins.join("docker-buildx")).unwrap();
        let mut out = Vec::new();
        super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[], &mut out).unwrap();
        assert_eq!(std::fs::read_link(cli_plugins.join("docker-compose")).unwrap(), kiri_plugins.join("docker-compose"));
        assert_eq!(std::fs::read_link(cli_plugins.join("docker-buildx")).unwrap(), kiri_plugins.join("docker-buildx"));
        assert!(out.is_empty(), "{:?}", String::from_utf8_lossy(&out));

        // (b) Foreign dangling symlinks (absolute OrbStack target + relative dangling
        //     target) -> both replaced with Kiri's links when no live external exists.
        std::fs::remove_file(cli_plugins.join("docker-compose")).unwrap();
        std::fs::remove_file(cli_plugins.join("docker-buildx")).unwrap();
        let orb_missing = h.join("Applications/OrbStack.app/Contents/MacOS/xbin/docker-compose");
        std::os::unix::fs::symlink(&orb_missing, cli_plugins.join("docker-compose")).unwrap();
        std::os::unix::fs::symlink("../missing-engine/docker-buildx", cli_plugins.join("docker-buildx")).unwrap();
        let mut out_dangling = Vec::new();
        super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[], &mut out_dangling).unwrap();
        assert_eq!(std::fs::read_link(cli_plugins.join("docker-compose")).unwrap(), kiri_plugins.join("docker-compose"));
        assert_eq!(std::fs::read_link(cli_plugins.join("docker-buildx")).unwrap(), kiri_plugins.join("docker-buildx"));
        assert!(out_dangling.is_empty(), "{:?}", String::from_utf8_lossy(&out_dangling));
        // Repeat setup is idempotent.
        let mut out_repeat = Vec::new();
        super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[], &mut out_repeat).unwrap();
        assert!(out_repeat.is_empty());

        // (c) Dangling foreign link yields to a live system plugin (removes the broken
        //     user link instead of shadowing the live system plugin).
        let sys_dir = h.join("opt/homebrew/lib/docker/cli-plugins");
        std::fs::create_dir_all(&sys_dir).unwrap();
        std::fs::write(sys_dir.join("docker-compose"), b"brew-compose").unwrap();
        std::fs::remove_file(cli_plugins.join("docker-compose")).unwrap();
        std::os::unix::fs::symlink(&orb_missing, cli_plugins.join("docker-compose")).unwrap();
        let mut out_sys = Vec::new();
        super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[sys_dir.as_path()], &mut out_sys).unwrap();
        assert!(std::fs::symlink_metadata(cli_plugins.join("docker-compose")).is_err(), "dangling link must be removed when live system plugin exists");
        assert!(String::from_utf8(out_sys).unwrap().contains("docker-compose"));

        // (d) Live foreign link, regular file, and symlink loop -> never replaced.
        let live_foreign = h.join("other/docker-compose");
        std::fs::create_dir_all(live_foreign.parent().unwrap()).unwrap();
        std::fs::write(&live_foreign, b"live-foreign-compose").unwrap();
        std::os::unix::fs::symlink(&live_foreign, cli_plugins.join("docker-compose")).unwrap();
        std::fs::remove_file(cli_plugins.join("docker-buildx")).unwrap();
        std::fs::write(cli_plugins.join("docker-buildx"), b"custom-buildx").unwrap();

        let mut out2 = Vec::new();
        super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[], &mut out2).unwrap();
        assert_eq!(std::fs::read_link(cli_plugins.join("docker-compose")).unwrap(), live_foreign);
        assert_eq!(std::fs::read(cli_plugins.join("docker-buildx")).unwrap(), b"custom-buildx");
        let printed2 = String::from_utf8(out2).unwrap();
        assert_eq!(printed2.lines().count(), 2, "{printed2:?}");
        assert!(printed2.contains("docker-compose"), "{printed2:?}");
        assert!(printed2.contains("docker-buildx"), "{printed2:?}");

        // Symlink loop (try_exists -> Err(ELOOP)) must be preserved, not treated as NotFound.
        let loop_b = h.join("loop-b");
        std::fs::remove_file(cli_plugins.join("docker-compose")).unwrap();
        std::os::unix::fs::symlink(&loop_b, cli_plugins.join("docker-compose")).unwrap();
        std::os::unix::fs::symlink(cli_plugins.join("docker-compose"), &loop_b).unwrap();
        let mut out_loop = Vec::new();
        super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[], &mut out_loop).unwrap();
        assert_eq!(std::fs::read_link(cli_plugins.join("docker-compose")).unwrap(), loop_b);
        assert!(String::from_utf8(out_loop).unwrap().contains("docker-compose"));

        let _ = std::fs::remove_dir_all(&h);
    }

    // #1042: uninstall removes Kiri's plugin links and Kiri's cliPluginsExtraDirs
    // entry (dropping the key when empty), leaving other engines' links/files
    // and entries untouched.
    #[test]
    fn uninstall_removes_only_kiri_plugin_links_and_extra_dirs() {
        let h = scratch("1042-uninstall");
        let docker_dir = h.join(".docker");
        let cli_plugins = docker_dir.join("cli-plugins");
        let kiri_plugins = h.join("Applications/Kiri.app/Contents/Resources/bin/cli-plugins");
        let orb_plugins = h.join("Applications/OrbStack.app/Contents/MacOS/xbin");
        make_fake_plugins(&kiri_plugins);
        make_fake_plugins(&orb_plugins);
        std::fs::create_dir_all(&cli_plugins).unwrap();

        std::os::unix::fs::symlink(kiri_plugins.join("docker-compose"), cli_plugins.join("docker-compose")).unwrap();
        std::os::unix::fs::symlink(orb_plugins.join("docker-buildx"), cli_plugins.join("docker-buildx")).unwrap();
        std::fs::write(cli_plugins.join("docker-custom"), b"user-plugin").unwrap();

        let cfg_path = docker_dir.join("config.json");
        crate::dockerctx::write_json(
            &cfg_path,
            &serde_json::json!({
                "auths": {"ghcr.io": {}},
                "cliPluginsExtraDirs": ["/Applications/Kiri.app/Contents/Resources/bin/cli-plugins"]
            }),
        )
        .unwrap();

        super::uninstall_cli_plugins_in(&docker_dir, None, &[]).unwrap();

        assert!(cli_plugins.join("docker-compose").symlink_metadata().is_err(), "Kiri's link must be removed");
        assert_eq!(std::fs::read_link(cli_plugins.join("docker-buildx")).unwrap(), orb_plugins.join("docker-buildx"), "OrbStack's link must stay");
        assert_eq!(std::fs::read(cli_plugins.join("docker-custom")).unwrap(), b"user-plugin", "user file must stay");
        let after = crate::dockerctx::read_json(&cfg_path).unwrap();
        assert!(after.get("cliPluginsExtraDirs").is_none(), "empty cliPluginsExtraDirs key must be dropped: {after}");
        assert_eq!(after["auths"], serde_json::json!({"ghcr.io": {}}));

        let _ = std::fs::remove_dir_all(&h);
    }

    // #1042: uninstall removes links and cliPluginsExtraDirs entries created
    // from a renamed or moved .app bundle (both via the current bundle's
    // plugin folder and by Kiri app bundle shape), while leaving other apps'
    // plugins untouched.
    #[test]
    fn uninstall_removes_renamed_and_moved_kiri_bundle_plugins() {
        let h = scratch("1042-uninstall-renamed");
        let docker_dir = h.join(".docker");
        let cli_plugins = docker_dir.join("cli-plugins");
        let renamed_plugins = h.join("Applications/CustomName.app/Contents/Resources/bin/cli-plugins");
        let moved_kiri_plugins = h.join("Downloads/Kiri 2.app/Contents/Resources/bin/cli-plugins");
        let on_disk_renamed = h.join("Applications/MyContainer.app/Contents");
        let on_disk_renamed_plugins = on_disk_renamed.join("Resources/bin/cli-plugins");
        let other_app_plugins = h.join("Applications/OtherEngine.app/Contents/Resources/bin/cli-plugins");
        make_fake_plugins(&renamed_plugins);
        make_fake_plugins(&other_app_plugins);
        std::fs::create_dir_all(on_disk_renamed.join("MacOS")).unwrap();
        std::fs::write(on_disk_renamed.join("MacOS/kiri"), b"").unwrap();
        std::fs::create_dir_all(&cli_plugins).unwrap();

        // Links from: (1) current renamed bundle, (2) moved/dangling Kiri 2.app,
        // (3) on-disk renamed bundle with Contents/MacOS/kiri, (4) unrelated app.
        std::os::unix::fs::symlink(renamed_plugins.join("docker-compose"), cli_plugins.join("docker-compose")).unwrap();
        std::os::unix::fs::symlink(moved_kiri_plugins.join("docker-buildx"), cli_plugins.join("docker-buildx")).unwrap();
        std::os::unix::fs::symlink(on_disk_renamed_plugins.join("docker-kiri-extra"), cli_plugins.join("docker-kiri-extra")).unwrap();
        std::os::unix::fs::symlink(other_app_plugins.join("docker-other"), cli_plugins.join("docker-other")).unwrap();

        let cfg_path = docker_dir.join("config.json");
        crate::dockerctx::write_json(
            &cfg_path,
            &serde_json::json!({
                "cliPluginsExtraDirs": [
                    renamed_plugins.to_string_lossy(),
                    moved_kiri_plugins.to_string_lossy(),
                    on_disk_renamed_plugins.to_string_lossy(),
                    other_app_plugins.to_string_lossy()
                ]
            }),
        )
        .unwrap();

        super::uninstall_cli_plugins_in(&docker_dir, Some(&renamed_plugins), &[]).unwrap();

        assert!(cli_plugins.join("docker-compose").symlink_metadata().is_err(), "current renamed bundle link must be removed");
        assert!(cli_plugins.join("docker-buildx").symlink_metadata().is_err(), "moved Kiri 2.app link must be removed by shape");
        assert!(cli_plugins.join("docker-kiri-extra").symlink_metadata().is_err(), "renamed Kiri bundle with MacOS/kiri must be removed by shape");
        assert_eq!(std::fs::read_link(cli_plugins.join("docker-other")).unwrap(), other_app_plugins.join("docker-other"), "non-Kiri app link must stay");
        let after = crate::dockerctx::read_json(&cfg_path).unwrap();
        assert_eq!(after["cliPluginsExtraDirs"], serde_json::json!([other_app_plugins.to_string_lossy()]));

        let _ = std::fs::remove_dir_all(&h);
    }

    // #1042: when a non-Kiri plugin later appears in remaining
    // cliPluginsExtraDirs or a system folder, setup removes Kiri's existing
    // link in ~/.docker/cli-plugins so it no longer hides the new plugin, and
    // prints the same kept-plugin line.
    #[test]
    fn removes_existing_kiri_link_when_plugin_appears_in_extra_or_system_dir() {
        let h = scratch("1042-unshadow");
        let docker_dir = h.join(".docker");
        let cli_plugins = docker_dir.join("cli-plugins");
        let kiri_plugins = h.join("Applications/Kiri.app/Contents/Resources/bin/cli-plugins");
        let sys_dir = h.join("usr/local/lib/docker/cli-plugins");
        let brew_dir = h.join("opt/homebrew/lib/docker/cli-plugins");
        make_fake_plugins(&kiri_plugins);

        // Fresh setup links both plugins to Kiri.
        let mut out = Vec::new();
        super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[sys_dir.as_path()], &mut out).unwrap();
        assert_eq!(std::fs::read_link(cli_plugins.join("docker-compose")).unwrap(), kiri_plugins.join("docker-compose"));
        assert_eq!(std::fs::read_link(cli_plugins.join("docker-buildx")).unwrap(), kiri_plugins.join("docker-buildx"));
        assert!(out.is_empty());

        // Later, Docker Desktop installs docker-compose into a system folder.
        let desktop_compose = h.join("Applications/Docker.app/Contents/Resources/cli-plugins/docker-compose");
        std::fs::create_dir_all(desktop_compose.parent().unwrap()).unwrap();
        std::fs::write(&desktop_compose, "#!/bin/sh\n").unwrap();
        std::fs::create_dir_all(&sys_dir).unwrap();
        std::os::unix::fs::symlink(&desktop_compose, sys_dir.join("docker-compose")).unwrap();

        let mut out2 = Vec::new();
        super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[sys_dir.as_path()], &mut out2).unwrap();
        assert!(cli_plugins.join("docker-compose").symlink_metadata().is_err(), "Kiri link must be removed so system docker-compose is not hidden");
        assert_eq!(std::fs::read_link(cli_plugins.join("docker-buildx")).unwrap(), kiri_plugins.join("docker-buildx"), "unshadowed Kiri link must stay");
        let printed2 = String::from_utf8(out2).unwrap();
        let lines2: Vec<&str> = printed2.lines().collect();
        assert_eq!(lines2.len(), 1, "{printed2:?}");
        assert!(lines2[0].contains("docker-compose") && lines2[0].contains(&desktop_compose.display().to_string()), "{lines2:?}");

        // Later still, docker-buildx appears in a remaining cliPluginsExtraDirs entry.
        std::fs::create_dir_all(&brew_dir).unwrap();
        let brew_buildx = brew_dir.join("docker-buildx");
        std::fs::write(&brew_buildx, "#!/bin/sh\n").unwrap();
        crate::dockerctx::write_json(
            &docker_dir.join("config.json"),
            &serde_json::json!({"cliPluginsExtraDirs": [brew_dir.to_string_lossy()]}),
        )
        .unwrap();

        let mut out3 = Vec::new();
        super::setup_cli_plugins_in(&docker_dir, &kiri_plugins, &[], &[sys_dir.as_path()], &mut out3).unwrap();
        assert!(cli_plugins.join("docker-buildx").symlink_metadata().is_err(), "Kiri link must be removed when plugin appears in cliPluginsExtraDirs");
        let printed3 = String::from_utf8(out3).unwrap();
        let lines3: Vec<&str> = printed3.lines().collect();
        assert_eq!(lines3.len(), 2, "{printed3:?}");
        assert!(lines3[0].contains("docker-compose") && lines3[0].contains(&desktop_compose.display().to_string()), "{lines3:?}");
        assert!(lines3[1].contains("docker-buildx") && lines3[1].contains(&brew_buildx.display().to_string()), "{lines3:?}");

        let _ = std::fs::remove_dir_all(&h);
    }

    #[test]
    fn homebrew_formula_bundle_normalizes_to_opt_across_upgrades_and_coexists_with_brew_services() {
        let d = scratch("brew-formula-upgrade").canonicalize().unwrap();
        let home = d.join("home");
        let brew = d.join("homebrew");
        let v030 = brew.join("Cellar/kiri/0.3.0");
        let v031 = brew.join("Cellar/kiri/0.3.1");

        let make_formula_version = |cellar_ver: &std::path::Path| {
            let contents = cellar_ver.join("libexec/Kiri.app/Contents");
            std::fs::create_dir_all(contents.join("MacOS")).unwrap();
            std::fs::create_dir_all(contents.join("Resources/bin")).unwrap();
            make_fake_plugins(&contents.join("Resources/bin/cli-plugins"));
            std::fs::write(contents.join("Info.plist"), "<plist><dict></dict></plist>\n").unwrap();
            std::fs::write(contents.join("MacOS/kiri"), "#!/bin/sh\n").unwrap();
            std::fs::write(contents.join("Resources/bin/docker"), "#!/bin/sh\n").unwrap();
            std::fs::create_dir_all(cellar_ver.join("bin")).unwrap();
            std::os::unix::fs::symlink(
                "../libexec/Kiri.app/Contents/MacOS/kiri",
                cellar_ver.join("bin/kiri"),
            )
            .unwrap();
        };

        make_formula_version(&v030);
        std::fs::create_dir_all(brew.join("opt")).unwrap();
        std::fs::create_dir_all(brew.join("bin")).unwrap();
        std::os::unix::fs::symlink(&v030, brew.join("opt/kiri")).unwrap();
        std::os::unix::fs::symlink("../Cellar/kiri/0.3.0/bin/kiri", brew.join("bin/kiri")).unwrap();

        // 1. Invoking via `<prefix>/bin/kiri` resolves symlinks through Cellar, then
        //    normalizes `bundle_contents_for` to `<prefix>/opt/kiri/libexec/Kiri.app/Contents`.
        let bin_kiri = brew.join("bin/kiri");
        let opt_contents = brew.join("opt/kiri/libexec/Kiri.app/Contents");
        assert_eq!(super::bundle_contents_for(&bin_kiri).unwrap(), opt_contents);

        // 2. CLI plugin symlinks written from normalized `bundle_contents` point at
        //    `opt/kiri` (zero `Cellar/kiri/0.3.0` paths), and survive an upgrade to 0.3.1
        //    when `Cellar/kiri/0.3.0` is deleted!
        let docker_dir = home.join(".docker");
        let mut out = Vec::new();
        super::setup_cli_plugins_in(
            &docker_dir,
            &opt_contents.join("Resources/bin/cli-plugins"),
            &[],
            &[],
            &mut out,
        )
        .unwrap();
        let compose_link = std::fs::read_link(docker_dir.join("cli-plugins/docker-compose")).unwrap();
        assert_eq!(compose_link, opt_contents.join("Resources/bin/cli-plugins/docker-compose"));
        assert!(!compose_link.to_string_lossy().contains("Cellar"), "{compose_link:?}");

        // Simulate `brew upgrade kiri` from 0.3.0 -> 0.3.1 and cleanup of 0.3.0.
        make_formula_version(&v031);
        std::fs::remove_file(brew.join("opt/kiri")).unwrap();
        std::os::unix::fs::symlink(&v031, brew.join("opt/kiri")).unwrap();
        std::fs::remove_file(&bin_kiri).unwrap();
        std::os::unix::fs::symlink("../Cellar/kiri/0.3.1/bin/kiri", &bin_kiri).unwrap();
        std::fs::remove_dir_all(&v030).unwrap();

        // Existing `~/.docker/cli-plugins` and `dev.kiri.daemon.plist` keep resolving cleanly to 0.3.1!
        assert!(docker_dir.join("cli-plugins/docker-compose").is_file(), "opt/kiri plugin symlink survives 0.3.0 removal");
        let log = home.join(".kiri/daemon.log");
        let xml = super::agent_plist_xml(&opt_contents.join("MacOS/kiri"), &log, true);
        assert!(
            super::plist_runs_exe(&xml, &v031.join("libexec/Kiri.app/Contents/MacOS/kiri")),
            "opt/kiri LaunchAgent matches upgraded 0.3.1 Cellar binary",
        );

        // 3. LaunchAgent selection: without `homebrew.mxcl.kiri`, Kiri uses `dev.kiri.daemon.plist`;
        //    once `homebrew.mxcl.kiri.plist` exists (or launchd has `homebrew.mxcl.kiri`),
        //    `select_login_agent` selects `homebrew.mxcl.kiri.plist` so no duplicate agent is created.
        let exe_031 = v031.join("libexec/Kiri.app/Contents/MacOS/kiri");
        assert_eq!(
            super::select_login_agent(&home, &exe_031, false, |_| false),
            super::AgentSelection::Kiri(home.join("Library/LaunchAgents/dev.kiri.daemon.plist")),
        );
        assert_eq!(
            super::select_login_agent(&home, &exe_031, false, |_| true),
            super::AgentSelection::Homebrew(home.join("Library/LaunchAgents/homebrew.mxcl.kiri.plist")),
        );
        let brew_plist = home.join("Library/LaunchAgents/homebrew.mxcl.kiri.plist");
        std::fs::create_dir_all(brew_plist.parent().unwrap()).unwrap();
        std::fs::write(&brew_plist, "<plist><dict><key>RunAtLoad</key><true/></dict></plist>\n").unwrap();
        assert_eq!(
            super::select_login_agent(&home, &exe_031, false, |_| false),
            super::AgentSelection::Homebrew(brew_plist),
        );
        // Non-formula `/Applications/Kiri.app` never hijacks `homebrew.mxcl.kiri.plist`.
        assert_eq!(
            super::select_login_agent(&home, std::path::Path::new("/Applications/Kiri.app/Contents/MacOS/kiri"), false, |_| true),
            super::AgentSelection::Kiri(home.join("Library/LaunchAgents/dev.kiri.daemon.plist")),
        );

        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn brew_services_login_toggle_never_create_duplicate_plist() {
        let d = scratch("brew-login-1134");

        // Active `brew services run kiri` (`homebrew.mxcl.kiri.plist` absent on disk, stale `dev.kiri.daemon.plist` present):
        // toggling start-at-login removes the stale duplicate and returns `Ok(())` without writing `dev.kiri.daemon.plist`.
        let launch_agents = d.join("Library/LaunchAgents");
        std::fs::create_dir_all(&launch_agents).unwrap();
        let brew_plist = launch_agents.join("homebrew.mxcl.kiri.plist");
        let dup_plist = launch_agents.join("dev.kiri.daemon.plist");
        std::fs::write(&dup_plist, "<plist><dict><key>Label</key><string>dev.kiri.daemon</string></dict></plist>\n").unwrap();
        let mut booted_out = false;
        super::set_homebrew_start_at_login_at(&brew_plist, &dup_plist, || booted_out = true, false).unwrap();
        assert!(booted_out, "stale dev.kiri.daemon job must be booted out");
        assert!(!dup_plist.exists(), "stale dev.kiri.daemon.plist must be removed");
        assert!(!brew_plist.exists(), "absent homebrew.mxcl.kiri.plist must not be fabricated");

        // `homebrew.mxcl.kiri.plist` present without `<key>RunAtLoad</key>`: inserts `<key>RunAtLoad</key>` cleanly
        // and flips it back and forth without ever creating `dev.kiri.daemon.plist`.
        let minimal_brew = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n  <key>Label</key><string>homebrew.mxcl.kiri</string>\n</dict>\n</plist>\n";
        std::fs::write(&brew_plist, minimal_brew).unwrap();
        super::set_homebrew_start_at_login_at(&brew_plist, &dup_plist, || {}, false).unwrap();
        let after_off = std::fs::read_to_string(&brew_plist).unwrap();
        assert_eq!(super::plist_run_at_load(&after_off), Some(false), "{after_off}");
        assert!(!dup_plist.exists());

        super::set_homebrew_start_at_login_at(&brew_plist, &dup_plist, || {}, true).unwrap();
        let after_on = std::fs::read_to_string(&brew_plist).unwrap();
        assert_eq!(super::plist_run_at_load(&after_on), Some(true), "{after_on}");
        assert!(!dup_plist.exists());

        let _ = std::fs::remove_dir_all(&d);
    }

    // #1309: upstream docker/cli does not search Homebrew or NixOS plugin
    // paths unless listed in cliPluginsExtraDirs. Treating them as system
    // plugin dirs skipped linking Kiri's plugins into ~/.docker/cli-plugins
    // while removing Kiri's cliPluginsExtraDirs entry, breaking `docker compose`.
    #[test]
    fn unconfigured_homebrew_plugin_dir_does_not_suppress_kiri_plugin_link() {
        use std::path::Path;

        assert_eq!(
            super::SYSTEM_PLUGIN_DIRS,
            [
                "/usr/local/lib/docker/cli-plugins",
                "/usr/local/libexec/docker/cli-plugins",
                "/usr/lib/docker/cli-plugins",
                "/usr/libexec/docker/cli-plugins",
            ]
        );
        assert!(!super::SYSTEM_PLUGIN_DIRS.contains(&"/opt/homebrew/lib/docker/cli-plugins"));
        assert!(!super::SYSTEM_PLUGIN_DIRS.contains(&"/run/current-system/sw/libexec/docker/cli-plugins"));

        let d = scratch("unconfigured-brew-1309");
        let kiri_plugins = d.join("Applications/Kiri.app/Contents/Resources/bin/cli-plugins");
        make_fake_plugins(&kiri_plugins);
        let brew_plugins = d.join("opt/homebrew/lib/docker/cli-plugins");
        std::fs::create_dir_all(&brew_plugins).unwrap();
        std::fs::write(brew_plugins.join("docker-compose"), "#!/bin/sh\n").unwrap();

        // 1. Upgrading from 0.3.0 with an unconfigured Homebrew docker-compose on disk:
        //    removing Kiri's cliPluginsExtraDirs entry still symlinks both Kiri plugins.
        let docker_1 = d.join("upgrade/.docker");
        std::fs::create_dir_all(&docker_1).unwrap();
        let cfg_1 = docker_1.join("config.json");
        crate::dockerctx::write_json(
            &cfg_1,
            &serde_json::json!({
                "cliPluginsExtraDirs": [kiri_plugins.to_string_lossy()],
            }),
        )
        .unwrap();
        let sys_dirs: Vec<&Path> = super::SYSTEM_PLUGIN_DIRS.iter().map(Path::new).collect();
        let mut out_1 = Vec::new();
        super::setup_cli_plugins_in(&docker_1, &kiri_plugins, &[], &sys_dirs, &mut out_1).unwrap();
        assert!(crate::dockerctx::read_json(&cfg_1).unwrap().get("cliPluginsExtraDirs").is_none());
        assert_eq!(
            std::fs::read_link(docker_1.join("cli-plugins/docker-compose")).unwrap(),
            kiri_plugins.join("docker-compose")
        );
        assert_eq!(
            std::fs::read_link(docker_1.join("cli-plugins/docker-buildx")).unwrap(),
            kiri_plugins.join("docker-buildx")
        );

        // 2. When the user configured the Homebrew dir in cliPluginsExtraDirs, keep
        //    that entry and do not shadow docker-compose in ~/.docker/cli-plugins (#1042).
        let docker_2 = d.join("configured/.docker");
        std::fs::create_dir_all(&docker_2).unwrap();
        let cfg_2 = docker_2.join("config.json");
        crate::dockerctx::write_json(
            &cfg_2,
            &serde_json::json!({
                "cliPluginsExtraDirs": [
                    brew_plugins.to_string_lossy(),
                    kiri_plugins.to_string_lossy(),
                ],
            }),
        )
        .unwrap();
        let mut out_2 = Vec::new();
        super::setup_cli_plugins_in(&docker_2, &kiri_plugins, &[], &sys_dirs, &mut out_2).unwrap();
        assert_eq!(
            crate::dockerctx::read_json(&cfg_2).unwrap()["cliPluginsExtraDirs"],
            serde_json::json!([brew_plugins.to_string_lossy()])
        );
        assert!(docker_2.join("cli-plugins/docker-compose").symlink_metadata().is_err());
        assert_eq!(
            std::fs::read_link(docker_2.join("cli-plugins/docker-buildx")).unwrap(),
            kiri_plugins.join("docker-buildx")
        );

        // 3. Kiri Lite storage move from a legacy cliPluginsExtraDirs-only config:
        //    relink_cli_plugins_in drops the old Kiri dir and links both plugins from new.
        let docker_3 = d.join("relink-lite/.docker");
        std::fs::create_dir_all(&docker_3).unwrap();
        let old = d.join("old-store");
        let new = d.join("new-store");
        let new_plugins = new.join("cli/cli-plugins");
        make_fake_plugins(&new_plugins);
        let cfg_3 = docker_3.join("config.json");
        crate::dockerctx::write_json(
            &cfg_3,
            &serde_json::json!({
                "cliPluginsExtraDirs": [old.join("cli/cli-plugins").to_string_lossy()],
            }),
        )
        .unwrap();
        super::relink_cli_plugins_in(&docker_3, &old, &new).unwrap();
        assert!(crate::dockerctx::read_json(&cfg_3).unwrap().get("cliPluginsExtraDirs").is_none());
        assert_eq!(
            std::fs::read_link(docker_3.join("cli-plugins/docker-compose")).unwrap(),
            new_plugins.join("docker-compose")
        );
        assert_eq!(
            std::fs::read_link(docker_3.join("cli-plugins/docker-buildx")).unwrap(),
            new_plugins.join("docker-buildx")
        );

        let _ = std::fs::remove_dir_all(&d);
    }

    // #1168: `/Library/LaunchDaemons/dev.kiri.docker-socket.plist` must set
    // `AssociatedBundleIdentifiers` = `["dev.kiri.app"]` and invoke a verified
    // root-owned helper in `/Library/PrivilegedHelperTools/dev.kiri.docker-socket`
    // instead of `/bin/sh` ("Unknown Developer"), migrate legacy `/bin/sh` plists
    // even when `/var/run/docker.sock` already points to Kiri (without replacing
    // another engine's socket), and remove both the helper and plist on uninstall.
    #[test]
    fn docker_socket_plist_helper_migration_and_uninstall_preserve_security_and_attribution() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        use std::path::PathBuf;
        use std::process::Command;

        // Short `/tmp` root so `UnixListener::bind(&ours)` stays well below macOS's 104-byte `SUN_LEN`
        // even when `$TMPDIR` is a long `/var/folders/...` path.
        let d = PathBuf::from(format!("/tmp/kiri-1168-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let ours = d.join("u/.kiri/run/docker.sock");
        std::fs::create_dir_all(ours.parent().unwrap()).unwrap();

        // 1. Plist XML attributes the daemon to `dev.kiri.app`, never references
        //    `/bin/sh` or user-writable `Kiri.app`, stays one-shot, and escapes XML.
        let xml = super::docker_socket_plist_xml(&ours).unwrap();
        assert!(xml.contains("<key>Label</key><string>dev.kiri.docker-socket</string>"), "{xml}");
        assert!(xml.contains("<key>AssociatedBundleIdentifiers</key><array><string>dev.kiri.app</string></array>"), "{xml}");
        assert!(xml.contains("<key>Program</key><string>/Library/PrivilegedHelperTools/dev.kiri.docker-socket</string>"), "{xml}");
        assert!(
            xml.contains(&format!(
                "<key>ProgramArguments</key><array><string>/Library/PrivilegedHelperTools/dev.kiri.docker-socket</string><string>{}</string></array>",
                ours.display()
            )),
            "{xml}"
        );
        assert!(xml.contains("<key>RunAtLoad</key><true/>"), "{xml}");
        assert!(xml.contains("<key>KeepAlive</key><false/>"), "{xml}");
        assert!(!xml.contains("/bin/sh") && !xml.contains("Kiri.app"), "{xml}");

        let special_ours = std::path::Path::new("/Users/a&b<c>/run/docker.sock");
        let special_xml = super::docker_socket_plist_xml(special_ours).unwrap();
        assert!(special_xml.contains("/Users/a&amp;b&lt;c&gt;/run/docker.sock"), "{special_xml}");
        let xml_check_file = d.join("lint.plist");
        std::fs::write(&xml_check_file, &special_xml).unwrap();
        assert!(
            Command::new("/usr/bin/plutil").args(["-lint", "-s"]).arg(&xml_check_file).status().unwrap().success(),
            "generated plist must pass plutil -lint: {special_xml}"
        );

        // 2. TeamIdentifier parsing and helper discovery (`Contents/Resources/bin` preferred over sibling).
        assert_eq!(super::parse_codesign_team_id("Identifier=dev.kiri.app\nTeamIdentifier=Z44N5GDT9Q\n"), Some("Z44N5GDT9Q".to_owned()));
        assert_eq!(super::parse_codesign_team_id("Identifier=foo\nTeamIdentifier=not set\n"), None);
        assert_eq!(super::parse_codesign_team_id("TeamIdentifier=bad-team\n"), None);

        let bundle_contents = d.join("Kiri.app/Contents");
        let bundled_helper = bundle_contents.join("Resources/bin/kiri-docker-socket");
        let sibling_dir = d.join("standalone");
        let sibling_exe = sibling_dir.join("kiri");
        let sibling_helper = sibling_dir.join("kiri-docker-socket");
        std::fs::create_dir_all(bundled_helper.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&sibling_dir).unwrap();
        // Stage a real ad-hoc signed Mach-O binary so `/usr/bin/codesign` exercises real verification.
        std::fs::copy("/bin/echo", &bundled_helper).unwrap();
        assert!(
            Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-", "--identifier", "dev.kiri.docker-socket"])
                .arg(&bundled_helper)
                .status()
                .unwrap()
                .success()
        );
        std::fs::copy(&bundled_helper, &sibling_helper).unwrap();
        std::fs::write(&sibling_exe, "").unwrap();
        assert_eq!(super::find_docker_socket_helper_in(Some(&bundle_contents), Some(&sibling_exe)), Some(bundled_helper.clone()));
        assert_eq!(super::find_docker_socket_helper_in(None, Some(&sibling_exe)), Some(sibling_helper.clone()));
        super::verify_helper_signature(&bundled_helper, None).unwrap();
        assert!(
            super::verify_helper_signature(&bundled_helper, Some("Z44N5GDT9Q")).is_err(),
            "ad-hoc helper must fail Developer ID TeamIdentifier requirement"
        );

        // 3. Install command execution + tamper rejection + migration detection.
        let helper_dst = d.join("PrivilegedHelperTools/dev.kiri.docker-socket");
        let plist_dst = d.join("LaunchDaemons/dev.kiri.docker-socket.plist");
        let sock_dst = d.join("var/run/docker.sock");
        std::fs::create_dir_all(sock_dst.parent().unwrap()).unwrap();

        // Absent plist -> no migration needed.
        assert!(!super::docker_socket_needs_migration_in(&plist_dst, &helper_dst, &ours, "dev.kiri.app", None));

        // Legacy 0.3.0 `/bin/sh` plist with `/var/run/docker.sock` already linked to Kiri -> needs migration!
        std::fs::create_dir_all(plist_dst.parent().unwrap()).unwrap();
        let legacy_plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n  <key>Label</key><string>dev.kiri.docker-socket</string>\n  <key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>[ -e /var/run/docker.sock ] || ln -s \"$1\" /var/run/docker.sock</string><string>kiri-docker-socket</string><string>{}</string></array>\n  <key>RunAtLoad</key><true/>\n</dict>\n</plist>\n",
            ours.display()
        );
        std::fs::write(&plist_dst, &legacy_plist).unwrap();
        let live_listener = UnixListener::bind(&ours).unwrap();
        std::os::unix::fs::symlink(&ours, &sock_dst).unwrap();
        assert!(super::docker_socket_needs_migration_in(&plist_dst, &helper_dst, &ours, "dev.kiri.app", None));

        // Execute migration while Kiri's socket is live (`[ -e sock_dst ]` is true!): must succeed (exit 0),
        // install helper + plist atomically, and keep `sock_dst -> ours`.
        let sum = super::sha256_file_hex(&bundled_helper).unwrap();
        let mig_cmd = super::docker_socket_command_in(
            &ours,
            &bundled_helper,
            &sum,
            None,
            true,
            &helper_dst,
            &plist_dst,
            &sock_dst,
            "dev.kiri.app",
            false,
            false,
        )
        .unwrap();
        assert!(Command::new("/bin/sh").args(["-c", &mig_cmd]).status().unwrap().success());
        assert_eq!(std::fs::metadata(&helper_dst).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(std::fs::metadata(&plist_dst).unwrap().permissions().mode() & 0o777, 0o644);
        assert!(!PathBuf::from(format!("{}.new", helper_dst.display())).exists());
        assert!(!PathBuf::from(format!("{}.new", plist_dst.display())).exists());
        assert!(Command::new("/usr/bin/plutil").args(["-lint", "-s"]).arg(&plist_dst).status().unwrap().success());
        assert_eq!(std::fs::read_link(&sock_dst).unwrap(), ours);

        // Once migrated, `docker_socket_needs_migration_in` is false (no-op on subsequent calls),
        // UNLESS the running Kiri now carries a Developer ID TeamIdentifier that the ad-hoc helper lacks,
        // or the helper is replaced with a symlink.
        assert!(!super::docker_socket_needs_migration_in(&plist_dst, &helper_dst, &ours, "dev.kiri.app", None));
        assert!(super::docker_socket_needs_migration_in(&plist_dst, &helper_dst, &ours, "dev.kiri.app", Some("Z44N5GDT9Q")));
        drop(live_listener);

        // Tampering with the helper source after SHA-256 computation is rejected even inside `(...) || true`,
        // leaving the installed helper untouched and cleaning up `.new`.
        let tampered_src = d.join("tampered-helper");
        std::fs::write(&tampered_src, b"#!/bin/sh\necho pwned\n").unwrap();
        let tampered_cmd = super::docker_socket_command_in(
            &ours,
            &tampered_src,
            &sum,
            None,
            true,
            &helper_dst,
            &plist_dst,
            &sock_dst,
            "dev.kiri.app",
            false,
            false,
        )
        .unwrap();
        assert!(!Command::new("/bin/sh").args(["-c", &tampered_cmd]).status().unwrap().success());
        let piggybacked = format!("({tampered_cmd}) || true");
        assert!(Command::new("/bin/sh").args(["-c", &piggybacked]).status().unwrap().success());
        assert_eq!(super::sha256_file_hex(&helper_dst).unwrap(), sum, "installed helper must not be overwritten on SHA-256 mismatch");
        assert!(!PathBuf::from(format!("{}.new", helper_dst.display())).exists());

        // When another engine (e.g. stopped OrbStack with a dangling symlink) owns `/var/run/docker.sock`,
        // migrating the legacy plist (`link_now = false`) updates plist + helper without touching `sock_dst`.
        std::fs::remove_file(&sock_dst).unwrap();
        let orb_sock = d.join("Users/ada/.orbstack/run/docker.sock");
        std::os::unix::fs::symlink(&orb_sock, &sock_dst).unwrap();
        std::fs::write(&plist_dst, &legacy_plist).unwrap();
        let taken_mig_cmd = super::docker_socket_command_in(
            &ours,
            &bundled_helper,
            &sum,
            None,
            false,
            &helper_dst,
            &plist_dst,
            &sock_dst,
            "dev.kiri.app",
            false,
            false,
        )
        .unwrap();
        assert!(Command::new("/bin/sh").args(["-c", &taken_mig_cmd]).status().unwrap().success());
        assert_eq!(std::fs::read_link(&sock_dst).unwrap(), orb_sock, "OrbStack's symlink must stay untouched");
        assert!(!super::docker_socket_needs_migration_in(&plist_dst, &helper_dst, &ours, "dev.kiri.app", None));

        // 4. Uninstall removes helper + plist, preserves another engine's `/var/run/docker.sock`,
        //    and removes `/var/run/docker.sock` when it points to Kiri.
        let uninst_taken = super::remove_docker_socket_command_in(&ours, true, &plist_dst, &helper_dst, &sock_dst, false);
        assert!(Command::new("/bin/sh").args(["-c", &uninst_taken]).status().unwrap().success());
        assert!(!plist_dst.exists() && !helper_dst.exists());
        assert_eq!(std::fs::read_link(&sock_dst).unwrap(), orb_sock, "uninstall must not remove another engine's symlink");

        std::fs::remove_file(&sock_dst).unwrap();
        std::os::unix::fs::symlink(&ours, &sock_dst).unwrap();
        std::fs::write(&plist_dst, "plist").unwrap();
        std::fs::write(&helper_dst, "helper").unwrap();
        let prod_uninst = super::remove_docker_socket_command(&ours, true);
        assert!(prod_uninst.contains("/bin/launchctl bootout system/dev.kiri.docker-socket"), "{prod_uninst}");
        assert!(prod_uninst.contains("'/Library/LaunchDaemons/dev.kiri.docker-socket.plist'"), "{prod_uninst}");
        assert!(prod_uninst.contains("'/Library/PrivilegedHelperTools/dev.kiri.docker-socket'"), "{prod_uninst}");
        let uninst_ours = super::remove_docker_socket_command_in(&ours, true, &plist_dst, &helper_dst, &sock_dst, false);
        assert!(Command::new("/bin/sh").args(["-c", &uninst_ours]).status().unwrap().success());
        assert!(!plist_dst.exists() && !helper_dst.exists() && std::fs::symlink_metadata(&sock_dst).is_err());

        let _ = std::fs::remove_dir_all(&d);
    }
}
