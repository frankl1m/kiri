//! `kiri host-access <user>`: everything the window's onboarding on a Linux
//! host needs root for, in one go, so the system asks for a password once.
//! The window runs it through pkexec (the polkit action dev.kiri.host-access,
//! packaging/linux/dev.kiri.host-access.policy); `sudo kiri host-access $USER`
//! does the same from a terminal.
//!
//! 1. The `kiri` group, if the package's install didn't make it.
//! 2. `user` in it.
//! 3. The engine: started (and started at boot) if it isn't running,
//!    restarted if it is but doesn't answer.
//! 4. The socket's access list, with `user` on it (crate::daemon::access), so
//!    the change applies now, without signing in again.
//!
//! `--restart` restarts a running engine as well (the window's Restart
//! engine, after the package was upgraded), and waits for it to answer.
//!
//! Exit status: 0 done; 10 done, but this system keeps no access lists, so
//! `user` must log out and back in once before Kiri lets them in.

use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const GROUP: &str = "kiri";
const SOCKET: &str = crate::client::SERVICE_SOCKET;
/// The exit status that says: done, but sign in again before it applies.
pub const SIGN_IN_AGAIN: u8 = 10;

/// Trusted locations for system administration binaries invoked as root.
const SYSTEM_DIRS: &[&str] = &["/usr/sbin", "/sbin", "/usr/bin", "/bin", "/run/current-system/sw/bin"];
const SAFE_PATH: &str = "/usr/sbin:/sbin:/usr/bin:/bin:/run/current-system/sw/bin";

fn find_in(dirs: &[&Path], name: &str) -> Option<PathBuf> {
    dirs.iter().map(|d| d.join(name)).find(|p| p.is_file())
}

pub(crate) fn find_tool(name: &str) -> Option<PathBuf> {
    let dirs: Vec<&Path> = SYSTEM_DIRS.iter().map(Path::new).collect();
    find_in(&dirs, name)
}

pub(crate) fn tool_cmd(program: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear().env("PATH", SAFE_PATH).env("LC_ALL", "C");
    cmd
}

fn format_failure(what: &str, status: ExitStatus, stderr: &[u8]) -> String {
    let detail = String::from_utf8_lossy(stderr).trim().to_owned();
    if detail.is_empty() { format!("{what} failed ({status})") } else { format!("{what} failed ({status}): {detail}") }
}

fn add_member_with(user: &str, group: &str, usermod: Option<&Path>, gpasswd: Option<&Path>) -> io::Result<()> {
    let mut usermod_err = None;
    // usermod everywhere we package for; gpasswd where it isn't (and for
    // directory accounts not in /etc/passwd, which usermod refuses).
    if let Some(prog) = usermod {
        match tool_cmd(prog).args(["-aG", group, "--", user]).stdin(Stdio::null()).output() {
            Ok(out) if out.status.success() => return Ok(()),
            Ok(out) => usermod_err = Some(format_failure("usermod", out.status, &out.stderr)),
            Err(e) => usermod_err = Some(format!("usermod: {e}")),
        }
    }
    if let Some(prog) = gpasswd {
        match tool_cmd(prog).args(["-a", user, group]).stdin(Stdio::null()).output() {
            Ok(out) if out.status.success() => return Ok(()),
            Ok(out) => {
                let err = format_failure("gpasswd", out.status, &out.stderr);
                return Err(io::Error::other(match usermod_err {
                    Some(u) => format!("{err} (after {u})"),
                    None => err,
                }));
            }
            Err(e) => {
                let err = format!("gpasswd: {e}");
                return Err(io::Error::other(match usermod_err {
                    Some(u) => format!("{err} (after {u})"),
                    None => err,
                }));
            }
        }
    }
    Err(io::Error::other(usermod_err.unwrap_or_else(|| "neither usermod nor gpasswd found in system directories".into())))
}

#[allow(clippy::too_many_arguments)]
fn run_with(
    user: &str,
    group: &str,
    resolve_account: impl Fn(&str) -> io::Result<Option<String>>,
    list_members: impl Fn(&str) -> io::Result<Vec<String>>,
    create_group: impl Fn(&str) -> io::Result<()>,
    add_member: impl Fn(&str, &str) -> io::Result<()>,
    start_engine: impl Fn() -> io::Result<()>,
    grant_acl: impl Fn(&str) -> io::Result<usize>,
    mut emit: impl FnMut(&str),
) -> io::Result<u8> {
    let Some(account) = resolve_account(user)? else {
        return Err(io::Error::other(format!("no account named {user}")));
    };
    match list_members(group) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => create_group(group)?,
        Err(e) => return Err(e),
    }
    if !list_members(group)?.iter().any(|m| m == &account) {
        add_member(&account, group)?;
        emit(&format!("{user} is in the {group} group"));
    }
    start_engine()?;
    match grant_acl(group) {
        Ok(_) => {
            emit(&format!("{user} can use Kiri now"));
            Ok(0)
        }
        Err(e) if crate::daemon::access::unsupported(&e) => {
            emit(&format!("{user} can use Kiri after logging out and back in (this system keeps no access lists)"));
            Ok(SIGN_IN_AGAIN)
        }
        Err(e) if crate::daemon::access::acl_too_large(&e) => {
            emit(&format!("{user} can use Kiri after logging out and back in (the {group} group has too many members for the socket access list)"));
            Ok(SIGN_IN_AGAIN)
        }
        Err(e) => Err(io::Error::other(format!("couldn't give {user} the socket: {e}"))),
    }
}

const USAGE: &str = "usage: kiri host-access [--restart] USER";

pub fn run(args: &[String]) -> io::Result<u8> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
        || matches!(args.first().map(String::as_str), Some("help"))
    {
        println!("{USAGE}");
        return Ok(0);
    }
    let (restart, args) = match args {
        [flag, rest @ ..] if flag == "--restart" => (true, rest),
        _ => (false, args),
    };
    let [user] = args else { return Err(io::Error::other(USAGE)) };
    if user.starts_with('-') {
        return Err(io::Error::other(USAGE));
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::other(format!("needs root: sudo kiri host-access {}{user}", if restart { "--restart " } else { "" })));
    }
    run_with(
        user,
        GROUP,
        crate::daemon::access::account_name,
        crate::daemon::access::members,
        |group| {
            let groupadd = find_tool("groupadd").ok_or_else(|| io::Error::other("groupadd not found in system directories"))?;
            must_output(tool_cmd(&groupadd).args(["--system", group]), "groupadd")
        },
        |member, group| add_member_with(member, group, find_tool("usermod").as_deref(), find_tool("gpasswd").as_deref()),
        || install_from_appimage().and_then(|()| engine(restart)),
        |group| crate::daemon::access::grant(Path::new(SOCKET), group),
        |line| println!("{line}"),
    )
}

/// Returns `APPDIR` only when `current_exe` itself resides under it (so child
/// processes inherited from another AppImage are not misdetected).
pub fn appdir() -> Option<PathBuf> {
    appdir_from(std::env::var_os("APPDIR").as_deref(), std::env::current_exe().ok().as_deref())
}

fn appdir_from(raw_appdir: Option<&std::ffi::OsStr>, current_exe: Option<&Path>) -> Option<PathBuf> {
    let raw = raw_appdir?;
    if raw.is_empty() {
        return None;
    }
    let raw_path = PathBuf::from(raw);
    if !raw_path.is_absolute() {
        return None;
    }
    let dir = std::fs::canonicalize(&raw_path).unwrap_or(raw_path);
    if dir.parent().is_none() {
        return None;
    }
    let exe_raw = current_exe?;
    let exe = std::fs::canonicalize(exe_raw).unwrap_or_else(|_| exe_raw.to_path_buf());
    (exe != dir && exe.starts_with(&dir)).then_some(dir)
}

fn install_from_appimage() -> io::Result<()> {
    let Some(appdir) = appdir() else { return Ok(()) };
    if !install_from_appimage_at(&appdir, Path::new("/"))? {
        return Ok(());
    }
    println!("Kiri's engine is installed in /usr/local/bin");
    let systemctl = find_tool("systemctl").ok_or_else(|| io::Error::other("systemctl not found in system directories"))?;
    must(tool_cmd(&systemctl).arg("daemon-reload"), "systemctl daemon-reload")
}

fn write_atomic(dst: &Path, mode: u32, write: impl FnOnce(&mut std::fs::File) -> io::Result<()>) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = dst.file_name().and_then(|n| n.to_str()).unwrap_or("kiri");
    let part = dst.with_file_name(format!(".{file_name}.part.{}", std::process::id()));
    let _ = std::fs::remove_file(&part);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&part)?;
    let res = write(&mut f)
        .and_then(|()| f.set_permissions(std::fs::Permissions::from_mode(mode)))
        .and_then(|()| std::fs::rename(&part, dst));
    if res.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    res.map_err(|e| io::Error::other(format!("{}: {e}", dst.display())))
}

fn install_file(src: &Path, dst: &Path, mode: u32) -> io::Result<()> {
    write_atomic(dst, mode, |out| {
        let mut input = std::fs::File::open(src)?;
        io::copy(&mut input, out).map(drop)
    })
}

fn install_bytes(bytes: &[u8], dst: &Path, mode: u32) -> io::Result<()> {
    use std::io::Write;
    write_atomic(dst, mode, |out| out.write_all(bytes))
}

fn ensure_symlink(link: &Path, target: &Path, managed_prefix: Option<&Path>) -> io::Result<()> {
    if let Some(parent) = link.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::symlink_metadata(link) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Ok(meta) => {
            if !meta.file_type().is_symlink() {
                return Ok(());
            }
            let Ok(existing) = std::fs::read_link(link) else {
                return Ok(());
            };
            let matches_prefix = managed_prefix.is_some_and(|p| existing == target || existing.starts_with(p));
            if !matches_prefix {
                return Ok(());
            }
            if existing == target {
                return Ok(());
            }
        }
        Err(e) => return Err(e),
    }
    let file_name = link.file_name().and_then(|n| n.to_str()).unwrap_or("kiri");
    let part = link.with_file_name(format!(".{file_name}.part.{}", std::process::id()));
    let _ = std::fs::remove_file(&part);
    std::os::unix::fs::symlink(target, &part)?;
    let res = std::fs::rename(&part, link);
    if res.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    res.map_err(|e| io::Error::other(format!("{}: {e}", link.display())))
}

/// True when `unit_path` is an AppImage-managed `kiri.service` (as written by
/// `install_from_appimage_at`), rather than a custom or WSL unit.
fn is_appimage_service(unit_path: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(unit_path) else {
        return false;
    };
    text.lines().any(|l| l == "ExecStart=/usr/local/bin/kiri daemon")
        && text.lines().any(|l| l == "Environment=KIRI_SOCKET_GROUP=kiri")
}

/// Copies the AppImage's engine, bundled CLI/plugins, systemd unit, and
/// NetworkManager configuration under `root`, unless a distro package already
/// owns `kiri.service` without an active AppImage unit overriding it in `/etc`.
/// Returns `Ok(true)` when installed or updated.
fn install_from_appimage_at(appdir: &Path, root: &Path) -> io::Result<bool> {
    let distro_unit = ["lib/systemd/system/kiri.service", "usr/lib/systemd/system/kiri.service"]
        .iter()
        .any(|p| root.join(p).exists());
    let appimage_unit = is_appimage_service(&root.join("etc/systemd/system/kiri.service"));
    if distro_unit && !appimage_unit {
        return Ok(false);
    }
    let bin = root.join("usr/local/bin");
    for name in ["kiri", "kiri-init"] {
        install_file(&appdir.join("usr/bin").join(name), &bin.join(name), 0o755)?;
    }
    let forge_src = appdir.join("usr/bin/kiri-forge");
    if std::fs::symlink_metadata(&forge_src).is_ok_and(|m| m.file_type().is_file()) {
        install_file(&forge_src, &bin.join("kiri-forge"), 0o755)?;
    } else {
        ensure_symlink(&bin.join("kiri-forge"), Path::new("kiri"), Some(Path::new("kiri")))?;
    }
    ensure_symlink(&bin.join("kfg"), Path::new("kiri-forge"), Some(Path::new("kiri-forge")))?;

    let docker_src = appdir.join("usr/libexec/kiri/bin/docker");
    if docker_src.is_file() {
        let cli_root = root.join("usr/local/lib/kiri/cli");
        install_file(&docker_src, &cli_root.join("bin/docker"), 0o755)?;
        let wrapper = include_str!("../../../packaging/linux/docker-wrapper")
            .replace("/usr/libexec/kiri/bin/docker", "/usr/local/lib/kiri/cli/bin/docker");
        install_bytes(wrapper.as_bytes(), &cli_root.join("docker"), 0o755)?;

        for plugin in ["docker-compose", "docker-buildx"] {
            let psrc = appdir.join("usr/libexec/kiri/cli-plugins").join(plugin);
            if !psrc.is_file() {
                continue;
            }
            install_file(&psrc, &cli_root.join("cli-plugins").join(plugin), 0o755)?;
            let distro_has = ["usr/lib/docker/cli-plugins", "usr/libexec/docker/cli-plugins"]
                .iter()
                .any(|d| std::fs::symlink_metadata(root.join(d).join(plugin)).is_ok());
            if !distro_has {
                let target = format!("/usr/local/lib/kiri/cli/cli-plugins/{plugin}");
                ensure_symlink(
                    &root.join("usr/local/lib/docker/cli-plugins").join(plugin),
                    Path::new(&target),
                    Some(Path::new("/usr/local/lib/kiri/cli/")),
                )?;
            }
        }
        if std::fs::symlink_metadata(root.join("usr/bin/docker")).is_err() {
            ensure_symlink(
                &bin.join("docker"),
                Path::new("/usr/local/lib/kiri/cli/docker"),
                Some(Path::new("/usr/local/lib/kiri/cli/")),
            )?;
        }
    }

    let unit = include_str!("../../../packaging/linux/kiri.service").replace("/usr/bin/kiri", "/usr/local/bin/kiri");
    install_bytes(unit.as_bytes(), &root.join("etc/systemd/system/kiri.service"), 0o644)?;

    if root.join("etc/NetworkManager").is_dir() && !root.join("usr/lib/NetworkManager/conf.d/kiri.conf").exists() {
        install_bytes(
            include_bytes!("../../../packaging/linux/kiri-nm.conf"),
            &root.join("etc/NetworkManager/conf.d/kiri.conf"),
            0o644,
        )?;
    }
    Ok(true)
}

/// The engine running and answering on its socket; with `restart`, a
/// running one restarted (on the binary the package installed).
fn engine(restart: bool) -> io::Result<()> {
    if answers() && !restart {
        return Ok(());
    }
    let systemctl = find_tool("systemctl").ok_or_else(|| io::Error::other("systemctl not found in system directories"))?;
    let active = tool_cmd(&systemctl).args(["is-active", "--quiet", "kiri"]).stdin(Stdio::null()).status().is_ok_and(|s| s.success());
    if active {
        must(tool_cmd(&systemctl).args(["restart", "kiri"]), "systemctl restart kiri")?;
    } else {
        must(tool_cmd(&systemctl).args(["enable", "--now", "kiri"]), "systemctl enable --now kiri")?;
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if answers() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(io::Error::other("Kiri's engine didn't start: journalctl -u kiri says why"))
}

fn answers() -> bool {
    UnixStream::connect(SOCKET).is_ok()
}

pub(crate) fn must(cmd: &mut Command, what: &str) -> io::Result<()> {
    let status = cmd.status().map_err(|e| io::Error::other(format!("{what}: {e}")))?;
    if status.success() { Ok(()) } else { Err(io::Error::other(format!("{what} failed ({status})"))) }
}

fn must_output(cmd: &mut Command, what: &str) -> io::Result<()> {
    let out = cmd.stdin(Stdio::null()).output().map_err(|e| io::Error::other(format!("{what}: {e}")))?;
    if out.status.success() { Ok(()) } else { Err(io::Error::other(format_failure(what, out.status, &out.stderr))) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn make_temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("kiri-hostaccess-{tag}-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn hostaccess_resolves_tools_from_trusted_dirs_only() {
        let dir = make_temp_dir("find");
        let untrusted = dir.join("untrusted");
        let trusted1 = dir.join("trusted1");
        let trusted2 = dir.join("trusted2");
        std::fs::create_dir_all(&untrusted).unwrap();
        std::fs::create_dir_all(&trusted1).unwrap();
        std::fs::create_dir_all(&trusted2).unwrap();
        write_script(&untrusted, "usermod", "#!/bin/sh\nexit 0\n");
        let expected = write_script(&trusted2, "usermod", "#!/bin/sh\nexit 0\n");

        assert_eq!(find_in(&[trusted1.as_path(), trusted2.as_path()], "usermod"), Some(expected));
        assert_eq!(find_in(&[trusted1.as_path()], "usermod"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostaccess_usermod_uses_clean_env_option_terminator_and_surfaces_stderr() {
        let dir = make_temp_dir("usermod");
        let env_dump = dir.join("env");
        let args_dump = dir.join("args");
        let usermod_ok = write_script(
            &dir,
            "usermod-ok",
            &format!(
                "#!/bin/sh\n\
                 export -p > \"{}\"\n\
                 printf '%s\\n' \"$@\" > \"{}\"\n\
                 exit 0\n",
                env_dump.display(),
                args_dump.display(),
            ),
        );
        add_member_with("alice", "kiri", Some(&usermod_ok), None).unwrap();
        assert_eq!(std::fs::read_to_string(&args_dump).unwrap(), "-aG\nkiri\n--\nalice\n");
        let env_text = std::fs::read_to_string(&env_dump).unwrap();
        let mut saw_path = false;
        let mut saw_lc_all = false;
        for line in env_text.lines() {
            let rest = line.strip_prefix("export ").unwrap_or(line);
            let (k, v) = rest.split_once('=').unwrap_or((rest, ""));
            match k {
                "PATH" => {
                    assert!(v.contains("/usr/sbin:/sbin:/usr/bin:/bin"), "unexpected PATH: {line}");
                    saw_path = true;
                }
                "LC_ALL" => {
                    assert!(v == "'C'" || v == "C" || v == "\"C\"", "unexpected LC_ALL: {line}");
                    saw_lc_all = true;
                }
                "PWD" | "OLDPWD" | "SHLVL" | "_" => {}
                _ => panic!("unexpected inherited env var in usermod: {line}"),
            }
        }
        assert!(saw_path && saw_lc_all, "missing PATH or LC_ALL in {env_text}");

        let usermod_locked = write_script(&dir, "usermod-locked", "#!/bin/sh\necho 'cannot lock /etc/group' >&2\nexit 10\n");
        let gpasswd_ok = write_script(&dir, "gpasswd-ok", "#!/bin/sh\n[ \"$1\" = '-a' ] && [ \"$2\" = 'alice' ] && [ \"$3\" = 'kiri' ]\n");
        let gpasswd_fail = write_script(&dir, "gpasswd-fail", "#!/bin/sh\necho 'read-only /etc/group' >&2\nexit 1\n");

        // On hosts without gpasswd, usermod stderr is surfaced in the error.
        let err = add_member_with("alice", "kiri", Some(&usermod_locked), None).unwrap_err().to_string();
        assert!(err.contains("cannot lock /etc/group"), "missing usermod stderr: {err}");

        // When gpasswd succeeds (e.g. directory account), add succeeds cleanly.
        add_member_with("alice", "kiri", Some(&usermod_locked), Some(&gpasswd_ok)).unwrap();

        // When both fail, both diagnostics are surfaced.
        let err = add_member_with("alice", "kiri", Some(&usermod_locked), Some(&gpasswd_fail)).unwrap_err().to_string();
        assert!(err.contains("read-only /etc/group") && err.contains("cannot lock /etc/group"), "missing diagnostics: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostaccess_prints_requested_user_while_adding_canonical_name() {
        use std::sync::Mutex;

        let added = Mutex::new(Vec::<(String, String)>::new());
        let mut lines = Vec::<String>::new();
        let status = run_with(
            "KCanon349",
            "kiri",
            |_| Ok(Some("kcanon349@corp.example".into())),
            |_| Ok(vec![]),
            |_| Ok(()),
            |member, group| {
                added.lock().unwrap().push((member.to_owned(), group.to_owned()));
                Ok(())
            },
            || Ok(()),
            |_| Ok(1),
            |line| lines.push(line.to_owned()),
        )
        .unwrap();
        assert_eq!(status, 0);
        assert_eq!(*added.lock().unwrap(), vec![("kcanon349@corp.example".into(), "kiri".into())]);
        assert_eq!(lines, vec!["KCanon349 is in the kiri group", "KCanon349 can use Kiri now"]);

        for (err_no, expected_substr) in [(libc::EOPNOTSUPP, "keeps no access lists"), (libc::ENOSPC, "too many members")] {
            let mut out = Vec::<String>::new();
            let code = run_with(
                "KCanon349",
                "kiri",
                |_| Ok(Some("kcanon349@corp.example".into())),
                |_| Ok(vec!["kcanon349@corp.example".into()]),
                |_| Ok(()),
                |_, _| panic!("already a member"),
                || Ok(()),
                |_| Err(io::Error::from_raw_os_error(err_no)),
                |line| out.push(line.to_owned()),
            )
            .unwrap();
            assert_eq!(code, SIGN_IN_AGAIN);
            assert_eq!(out.len(), 1);
            assert!(out[0].starts_with("KCanon349 can use Kiri after logging out"), "got: {}", out[0]);
            assert!(out[0].contains(expected_substr), "got: {}", out[0]);
            assert!(!out[0].contains("kcanon349@corp.example"), "must not print resolved record: {}", out[0]);
        }

        let err = run_with(
            "KCanon349",
            "kiri",
            |_| Ok(Some("kcanon349@corp.example".into())),
            |_| Ok(vec!["kcanon349@corp.example".into()]),
            |_| Ok(()),
            |_, _| Ok(()),
            || Ok(()),
            |_| Err(io::Error::other("boom")),
            |_| {},
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("KCanon349") && !err.contains("kcanon349@corp.example"), "got: {err}");
    }

    #[test]
    fn appdir_requires_executable_inside_appdir() {
        use std::ffi::OsStr;

        let dir = make_temp_dir("appdir");
        let appdir = dir.join("mount");
        let other = dir.join("other");
        std::fs::create_dir_all(appdir.join("usr/bin")).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let exe_in = write_script(&appdir.join("usr/bin"), "kiri", "#!/bin/sh\n");
        let exe_out = write_script(&other, "kiri", "#!/bin/sh\n");

        assert_eq!(appdir_from(Some(appdir.as_os_str()), Some(&exe_in)), Some(std::fs::canonicalize(&appdir).unwrap()));
        assert_eq!(appdir_from(Some(appdir.as_os_str()), Some(&exe_out)), None);
        assert_eq!(appdir_from(Some(OsStr::new("")), Some(&exe_in)), None);
        assert_eq!(appdir_from(Some(OsStr::new("/")), Some(&exe_in)), None);
        assert_eq!(appdir_from(Some(OsStr::new("relative/appdir")), Some(&exe_in)), None);
        assert_eq!(appdir_from(Some(exe_in.as_os_str()), Some(&exe_in)), None);
        assert_eq!(appdir_from(None, Some(&exe_in)), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_from_appimage_installs_engine_cli_and_skips_distro_package() {
        let dir = make_temp_dir("install");
        let appdir = dir.join("appdir");
        let root = dir.join("root");
        std::fs::create_dir_all(appdir.join("usr/bin")).unwrap();
        std::fs::create_dir_all(appdir.join("usr/libexec/kiri/bin")).unwrap();
        std::fs::create_dir_all(appdir.join("usr/libexec/kiri/cli-plugins")).unwrap();
        std::fs::create_dir_all(root.join("etc/NetworkManager")).unwrap();

        std::fs::write(appdir.join("usr/bin/kiri"), b"kiri-bin").unwrap();
        std::fs::write(appdir.join("usr/bin/kiri-init"), b"init-bin").unwrap();
        std::fs::write(appdir.join("usr/bin/kiri-forge"), b"forge-bin").unwrap();
        std::fs::write(appdir.join("usr/libexec/kiri/bin/docker"), b"docker-bin").unwrap();
        std::fs::write(appdir.join("usr/libexec/kiri/cli-plugins/docker-compose"), b"compose-bin").unwrap();
        std::fs::write(appdir.join("usr/libexec/kiri/cli-plugins/docker-buildx"), b"buildx-bin").unwrap();

        assert!(install_from_appimage_at(&appdir, &root).unwrap());
        assert_eq!(std::fs::read(root.join("usr/local/bin/kiri")).unwrap(), b"kiri-bin");
        assert_eq!(std::fs::read(root.join("usr/local/bin/kiri-init")).unwrap(), b"init-bin");
        assert_eq!(std::fs::read(root.join("usr/local/bin/kiri-forge")).unwrap(), b"forge-bin");
        assert_eq!(std::fs::read_link(root.join("usr/local/bin/kfg")).unwrap(), PathBuf::from("kiri-forge"));
        assert_eq!(std::fs::read(root.join("usr/local/lib/kiri/cli/bin/docker")).unwrap(), b"docker-bin");
        let wrapper = std::fs::read_to_string(root.join("usr/local/lib/kiri/cli/docker")).unwrap();
        assert!(wrapper.contains("exec /usr/local/lib/kiri/cli/bin/docker"), "{wrapper}");
        assert_eq!(
            std::fs::read_link(root.join("usr/local/bin/docker")).unwrap(),
            PathBuf::from("/usr/local/lib/kiri/cli/docker")
        );
        assert_eq!(
            std::fs::read_link(root.join("usr/local/lib/docker/cli-plugins/docker-compose")).unwrap(),
            PathBuf::from("/usr/local/lib/kiri/cli/cli-plugins/docker-compose")
        );
        assert_eq!(
            std::fs::read_link(root.join("usr/local/lib/docker/cli-plugins/docker-buildx")).unwrap(),
            PathBuf::from("/usr/local/lib/kiri/cli/cli-plugins/docker-buildx")
        );
        let unit = std::fs::read_to_string(root.join("etc/systemd/system/kiri.service")).unwrap();
        assert!(unit.contains("ExecStart=/usr/local/bin/kiri daemon"), "{unit}");
        assert!(root.join("etc/NetworkManager/conf.d/kiri.conf").is_file());

        // Never shadow an existing system docker or plugin, and skip when a distro package owns kiri.service.
        let root_pkg = dir.join("root-pkg");
        std::fs::create_dir_all(root_pkg.join("usr/lib/systemd/system")).unwrap();
        std::fs::write(root_pkg.join("usr/lib/systemd/system/kiri.service"), b"pkg-unit").unwrap();
        assert!(!install_from_appimage_at(&appdir, &root_pkg).unwrap());
        assert!(!root_pkg.join("usr/local/bin/kiri").exists());

        let root_docker = dir.join("root-docker");
        std::fs::create_dir_all(root_docker.join("usr/bin")).unwrap();
        std::fs::create_dir_all(root_docker.join("usr/libexec/docker/cli-plugins")).unwrap();
        std::fs::write(root_docker.join("usr/bin/docker"), b"real-docker").unwrap();
        std::fs::write(root_docker.join("usr/libexec/docker/cli-plugins/docker-compose"), b"real-compose").unwrap();
        assert!(install_from_appimage_at(&appdir, &root_docker).unwrap());
        assert!(!root_docker.join("usr/local/bin/docker").exists());
        assert!(!root_docker.join("usr/local/lib/docker/cli-plugins/docker-compose").exists());
        assert!(root_docker.join("usr/local/lib/docker/cli-plugins/docker-buildx").is_symlink());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_from_appimage_updates_existing_appimage_unit_even_with_distro_unit_present() {
        let dir = make_temp_dir("mixed-appimage-distro");
        let appdir = dir.join("appdir");
        let root = dir.join("root");
        std::fs::create_dir_all(appdir.join("usr/bin")).unwrap();
        std::fs::create_dir_all(root.join("lib/systemd/system")).unwrap();
        std::fs::create_dir_all(root.join("etc/systemd/system")).unwrap();
        std::fs::create_dir_all(root.join("usr/local/bin")).unwrap();

        std::fs::write(appdir.join("usr/bin/kiri"), b"new-kiri").unwrap();
        std::fs::write(appdir.join("usr/bin/kiri-init"), b"new-init").unwrap();
        std::fs::write(root.join("lib/systemd/system/kiri.service"), b"ExecStart=/usr/bin/kiri daemon\n").unwrap();
        std::fs::write(root.join("usr/local/bin/kiri"), b"old-kiri").unwrap();

        // A hand-written /etc unit (not AppImage-managed) must not be overwritten when a distro unit exists.
        std::fs::write(root.join("etc/systemd/system/kiri.service"), b"[Service]\nExecStart=/opt/custom/kiri daemon\n").unwrap();
        assert!(!install_from_appimage_at(&appdir, &root).unwrap());
        assert_eq!(std::fs::read(root.join("usr/local/bin/kiri")).unwrap(), b"old-kiri");

        // An existing AppImage-managed /etc/systemd/system/kiri.service IS already active in systemd,
        // so updating from a newer AppImage must refresh /usr/local/bin/kiri instead of restarting the old binary.
        std::fs::write(
            root.join("etc/systemd/system/kiri.service"),
            b"[Service]\nExecStart=/usr/local/bin/kiri daemon\nEnvironment=KIRI_SOCKET_GROUP=kiri\n",
        )
        .unwrap();
        assert!(install_from_appimage_at(&appdir, &root).unwrap());
        assert_eq!(std::fs::read(root.join("usr/local/bin/kiri")).unwrap(), b"new-kiri");
        assert_eq!(std::fs::read(root.join("usr/local/bin/kiri-init")).unwrap(), b"new-init");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
