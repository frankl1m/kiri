//! The `kiri-k8s` node as every system makes it: `kiri k8s` on the Mac and
//! Linux (k8s.rs) and the Windows app (crates/kiri-win, by `#[path]`), whose
//! own parts are where the settings are kept, what of the host the node sees,
//! how it starts and the kubeconfig.

use std::io;
use std::time::Duration;

use serde_json::json;

use crate::client;

pub(crate) const IMAGE: (&str, &str) = ("rancher/k3s", "v1.37.1-k3s1");
/// Default k3s image reference (`rancher/k3s:v1.37.1-k3s1`).
pub(crate) const DEFAULT_IMAGE: &str = "rancher/k3s:v1.37.1-k3s1";
/// Multi-arch index digest pinned for [`DEFAULT_IMAGE`].
pub(crate) const PINNED_IMAGE: &str = "rancher/k3s@sha256:ca7f37d993d82ef0dcdcfecb2e0e2618ea541dbaffc620c8cedebe01a82acd0d";
/// Expected OCI image config digests (`Id` / container `Image`) for [`DEFAULT_IMAGE`]
/// (`linux/amd64` and `linux/arm64`).
pub(crate) const PINNED_CONFIGS: [&str; 2] = [
    "sha256:3a6621a59ca96f00a38c2455cd3f2635585e06c2891b4800b4b38fcfd657e5a0",
    "sha256:9ef91591ba2b1a07146f334abcfbb1fd6f77bb75bdfc375561e158cdf2ab97aa",
];
/// Default k3s image tag shown in Settings → Kubernetes.
pub(crate) const DEFAULT_VERSION: &str = IMAGE.1;
/// The node container; the window reads the cluster through it.
pub(crate) const NAME: &str = "kiri-k8s";
/// Its state.
pub(crate) const VOLUME: &str = "kiri-k8s";
/// Removes `kiri-k8s` along with the three anonymous volumes `rancher/k3s`
/// declares (`/var/lib/cni`, `/var/lib/kubelet`, `/var/log`), while leaving the
/// named `kiri-k8s` state volume intact (#1103).
pub(crate) const DELETE_NODE_PATH: &str = "/containers/kiri-k8s?force=1&v=1";
pub(crate) const DELETE_VOLUME_PATH: &str = "/volumes/kiri-k8s?force=1";
/// The API server's port in the node, and the port it is published on by default.
pub(crate) const API_PORT: u16 = 6443;
/// How many ports after the asked-for one a start tries before giving up.
pub(crate) const PORT_TRIES: u16 = 20;
/// Maximum byte length of a single custom `--k3s-arg` value.
pub(crate) const MAX_K3S_ARG_LEN: usize = 512;
/// Maximum number of custom `--k3s-arg` values.
pub(crate) const MAX_K3S_ARGS: usize = 64;
/// The label that keeps the port a node was made with, for while it's stopped.
pub(crate) const PORT_LABEL: &str = "dev.kiri.k8s.port";
/// The label that keeps the settings a node was made with.
pub(crate) const CONFIG_LABEL: &str = "dev.kiri.k8s.config";
/// Extra kubelet `root-dir` flag passed on Linux ZFS hosts (#607) so kubelet
/// (`nodefs`) lives inside the loopback-ext4 `/var/lib/rancher/k3s` volume
/// alongside containerd (`imagefs`) rather than on the ZFS container rootfs.
pub(crate) const ZFS_KUBELET_ROOT_ARG: &str = "--kubelet-arg=root-dir=/var/lib/rancher/k3s/kubelet";

/// The cluster's settings, in k8s.json in Kiri's folder: whether its API server
/// (and, through the daemon, its LoadBalancer services) answers on every
/// interface rather than 127.0.0.1, extra names for its certificate, its API
/// server port, an optional custom k3s image tag, and optional extra arguments
/// passed to `k3s server`. They are applied when the node container is
/// created, so a change recreates it; the cluster's state is in the
/// volume and stays.
#[derive(Clone, Default, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Config {
    #[serde(default)]
    pub lan: bool,
    #[serde(default)]
    pub tls_san: Vec<String>,
    /// The port asked for the API server (6443 when unset). When it is
    /// taken the node takes the next free one; `port` in its container says which.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Custom k3s image tag (`rancher/k3s:<version>`), or `None` for `IMAGE.1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Extra arguments appended to `k3s server`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub k3s_args: Vec<String>,
}

impl Config {
    pub(crate) fn api_port(&self) -> u16 {
        self.port.unwrap_or(API_PORT)
    }

    pub(crate) fn version_tag(&self) -> &str {
        self.version.as_deref().filter(|v| valid_version(v)).unwrap_or(IMAGE.1)
    }

    pub(crate) fn image(&self) -> String {
        format!("{}:{}", IMAGE.0, self.version_tag())
    }
}

pub(crate) fn load_config_from(path: &std::path::Path) -> Config {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// The settings a change starts from, to save back. Only a missing file is
/// the defaults: one that can't be read or parsed is an error, not replaced.
pub(crate) fn load_config_for_edit(path: &std::path::Path) -> io::Result<Config> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("cannot read {}: {e}", path.display()),
            ));
        }
    };
    serde_json::from_slice(&bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} is not valid Kubernetes settings ({e}); fix or remove it",
                path.display()
            ),
        )
    })
}

pub(crate) fn save_config_to(path: &std::path::Path, cfg: &Config) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, serde_json::to_vec(cfg).map_err(io::Error::other)?)
}

/// An extra certificate name: an IP address or a DNS name (`*.` allowed).
pub(crate) fn valid_san(name: &str) -> bool {
    name.parse::<std::net::IpAddr>().is_ok()
        || (!name.is_empty()
            && name.len() <= 253
            && name.trim_start_matches("*.").split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')))
}

/// A k3s image tag for `rancher/k3s:<tag>`: 1..=128 ASCII letters, digits,
/// `.`, `_` or `-`, starting with a letter or digit, with no `..`, spaces,
/// slashes, `@`, `:`, or control characters.
pub(crate) fn valid_version(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && !tag.eq_ignore_ascii_case("default")
        && !tag.contains("..")
        && tag.as_bytes()[0].is_ascii_alphanumeric()
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// An extra argument for `k3s server`: non-empty, bounded length, and free of
/// NUL or control characters.
pub(crate) fn valid_k3s_arg(arg: &str) -> bool {
    !arg.trim().is_empty()
        && arg.len() <= MAX_K3S_ARG_LEN
        && !arg.bytes().any(|b| b < 0x20 || b == 0x7f)
        && !arg.chars().any(char::is_control)
}

/// Whether custom `k3s_args` already specify kubelet's `root-dir`.
pub(crate) fn has_kubelet_root_dir(args: &[String]) -> bool {
    args.iter().filter(|a| valid_k3s_arg(a)).any(|a| {
        let s = a.trim();
        s.contains("root-dir=")
            || s == "root-dir"
            || s == "--root-dir"
            || s.ends_with("=root-dir")
            || s.ends_with("=--root-dir")
    })
}

/// Builds the `k3s server` command vector, adding `--kubelet-arg=root-dir=…`
/// on Linux ZFS hosts (#607) unless custom `k3s_args` already configure `root-dir`.
pub(crate) fn server_cmd_for(cfg: &Config, zfs: bool) -> Vec<String> {
    let mut cmd: Vec<String> = [
        "server",
        "--disable",
        "traefik",
        "--tls-san",
        "127.0.0.1",
        "--tls-san",
        "localhost",
        "--write-kubeconfig-mode",
        "644",
    ]
    .map(String::from)
    .to_vec();
    for name in cfg.tls_san.iter().filter(|n| valid_san(n)) {
        cmd.extend(["--tls-san".to_owned(), name.clone()]);
    }
    if zfs && !has_kubelet_root_dir(&cfg.k3s_args) {
        cmd.push(ZFS_KUBELET_ROOT_ARG.to_owned());
    }
    for arg in cfg.k3s_args.iter().filter(|a| valid_k3s_arg(a)) {
        cmd.push(arg.clone());
    }
    cmd
}

/// The port a node container publishes its API server on: its live
/// binding while it runs, else the one it was made with.
pub(crate) fn bound_port(info: &serde_json::Value) -> Option<u16> {
    let live = &info["NetworkSettings"]["Ports"][format!("{API_PORT}/tcp")][0]["HostPort"];
    let made = &info["Config"]["Labels"][PORT_LABEL];
    live.as_str().or(made.as_str()).and_then(|p| p.parse().ok())
}

/// k3s' own kubeconfig, from the node.
pub(crate) fn k3s_yaml() -> io::Result<String> {
    let (code, raw) = client::exec(NAME, &["cat", "/etc/rancher/k3s/k3s.yaml"])?;
    if code != 0 || !raw.contains("server:") {
        return Err(io::Error::other("could not read the cluster's kubeconfig"));
    }
    Ok(raw)
}

/// A port no program on this computer holds (another Kiri's cluster, Docker
/// Desktop's, a tunnel): nothing answers on it and it can be bound. WSL
/// relays the engine's published ports to Windows' localhost, so on Windows
/// a port held in WSL answers here too.
pub(crate) fn port_free(port: u16, lan: bool) -> bool {
    let local = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    if std::net::TcpStream::connect_timeout(&local, Duration::from_millis(300)).is_ok() {
        return false;
    }
    let ip = if lan { [0, 0, 0, 0] } else { [127, 0, 0, 1] };
    std::net::TcpListener::bind(std::net::SocketAddr::from((ip, port))).is_ok()
}

/// The asked-for port, or the first free one of the next few; the last one
/// tried when none is.
pub(crate) fn pick_port(want: u16, lan: bool) -> Result<u16, u16> {
    let last = want.saturating_add(PORT_TRIES);
    (want..=last).find(|&p| port_free(p, lan)).ok_or(last)
}

pub(crate) fn ok(r: io::Result<client::Response>) -> io::Result<client::Response> {
    let r = r?;
    if r.ok() { Ok(r) } else { Err(io::Error::other(r.error())) }
}

pub(crate) fn exists() -> io::Result<bool> {
    Ok(client::request("GET", &format!("/containers/{NAME}/json"), None)?.ok())
}

pub(crate) fn is_pinned_config(id: Option<&str>) -> bool {
    id.is_some_and(|d| PINNED_CONFIGS.contains(&d))
}

pub(crate) fn local_default_k3s_verified() -> io::Result<bool> {
    let r = client::request("GET", &format!("/images/{DEFAULT_IMAGE}/json"), None)?;
    if r.status == 404 {
        return Ok(false);
    }
    if !r.ok() {
        return Err(io::Error::other(r.error()));
    }
    Ok(is_pinned_config(r.json()["Id"].as_str()))
}

/// Has the engine pull the node's image unless it has it: the default one by
/// its pinned digest, and checked after. `say` gets the progress, and `pull`
/// does one `/images/create` and waits for the whole of it.
pub(crate) fn ensure_k3s_image(image: &str, say: &dyn Fn(&str), pull: &dyn Fn(&str) -> io::Result<()>) -> io::Result<()> {
    let (repo, tag) = image.rsplit_once(':').unwrap_or((image, IMAGE.1));
    if image == DEFAULT_IMAGE {
        if local_default_k3s_verified()? {
            return Ok(());
        }
        say(&format!("pulling {DEFAULT_IMAGE} (pinned digest)…"));
        pull(&format!("/images/create?fromImage={PINNED_IMAGE}"))?;
        ok(client::request("POST", &format!("/images/{PINNED_IMAGE}/tag?repo={repo}&tag={tag}"), None))?;
        if !local_default_k3s_verified()? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("pulled {DEFAULT_IMAGE} does not match pinned config digest"),
            ));
        }
        return Ok(());
    }
    say(&format!("pulling {image}…"));
    pull(&format!("/images/create?fromImage={repo}&tag={tag}"))
}

/// Creates the node's container, and refuses a default one whose image isn't
/// the pinned one. `made_with` is what its label keeps of the settings.
pub(crate) fn create_node(cfg: &Config, port: u16, cmd: &[String], binds: &[String], made_with: &str) -> io::Result<()> {
    let image = cfg.image();
    let body = json!({
        "Image": image,
        "Cmd": cmd,
        "Hostname": "kiri",
        "Labels": {"dev.kiri.k8s": "1", PORT_LABEL: port.to_string(), CONFIG_LABEL: made_with},
        "ExposedPorts": {"6443/tcp": {}},
        "HostConfig": {
            "Privileged": true,
            "Tmpfs": {"/run": "", "/var/run": ""},
            "Binds": binds,
            "PortBindings": {"6443/tcp": [{"HostIp": if cfg.lan { "0.0.0.0" } else { "127.0.0.1" }, "HostPort": port.to_string()}]},
            "RestartPolicy": {"Name": "unless-stopped"},
        },
    });
    ok(client::request("POST", &format!("/containers/create?name={NAME}"), Some(&body)))?;
    if image == DEFAULT_IMAGE {
        let created = client::get(&format!("/containers/{NAME}/json"))?;
        if !is_pinned_config(created["Image"].as_str()) {
            let _ = client::request("DELETE", DELETE_NODE_PATH, None);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("refusing to start privileged {NAME}: container image digest {:?} does not match pinned {DEFAULT_IMAGE}", created["Image"].as_str()),
            ));
        }
    }
    Ok(())
}

pub(crate) fn delete_engine_state_with(
    mut request: impl FnMut(&str, &str) -> io::Result<client::Response>,
) -> io::Result<()> {
    let _ = request("DELETE", DELETE_NODE_PATH)?;
    // An explicit delete: forced, so a damaged container list (which makes
    // the engine refuse removals it can't vouch for) doesn't keep it; any
    // other refusal is said, not reported as deleted.
    let r = request("DELETE", DELETE_VOLUME_PATH)?;
    if !r.ok() && r.status != 404 {
        return Err(io::Error::other(format!("Kubernetes' state (volume {VOLUME}) was not deleted: {}", r.error())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_port_comes_from_the_binding_then_the_label() {
        let running = serde_json::json!({"NetworkSettings": {"Ports": {"6443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "6444"}]}}, "Config": {"Labels": {"dev.kiri.k8s.port": "6450"}}});
        assert_eq!(super::bound_port(&running), Some(6444));
        let stopped = serde_json::json!({"NetworkSettings": {"Ports": {}}, "Config": {"Labels": {"dev.kiri.k8s.port": "6450"}}});
        assert_eq!(super::bound_port(&stopped), Some(6450));
        assert_eq!(super::bound_port(&serde_json::json!({})), None);
    }

    #[test]
    fn certificate_names_are_addresses_or_domains() {
        for ok in ["192.168.1.20", "::1", "my-mac.local", "*.example.com", "k8s"] {
            assert!(super::valid_san(ok), "{ok}");
        }
        for bad in ["", "a b", "-x.com", "a..b", "x/y", "--flag"] {
            assert!(!super::valid_san(bad), "{bad}");
        }
    }

    #[test]
    fn k3s_version_tags_are_strictly_validated() {
        for ok in ["v1.31.4-k3s1", "v1.21.14-k3s1", "v1.37.1-k3s1", "v1.31.4-rc1-k3s1", "1.31.4-k3s1", "v1.30.0_k3s1"] {
            assert!(super::valid_version(ok), "{ok}");
        }
        let too_long = format!("v{}", "1".repeat(128));
        for bad in [
            "",
            "default",
            "DEFAULT",
            "v1.31.4 k3s1",
            " v1.31.4-k3s1",
            "v1.31.4-k3s1 ",
            "v1.31.4/k3s1",
            "rancher/k3s:v1.31.4-k3s1",
            "v1.31.4:k3s1",
            "v1.31.4@sha256:1234",
            "v1.31.4?tag=evil",
            "v1.31.4&fromImage=evil",
            "v1.31.4#frag",
            "-v1.31.4-k3s1",
            ".v1.31.4-k3s1",
            "_v1.31.4-k3s1",
            "v1..31-k3s1",
            "v1.31.4\n",
            "v1.31.4\0",
            "v1.31.4\x1b[31m",
            too_long.as_str(),
        ] {
            assert!(!super::valid_version(bad), "{bad:?}");
        }
    }

    #[test]
    fn k3s_server_args_reject_empty_control_and_overlong_values() {
        for ok in [
            "--flannel-backend=none",
            "--disable=traefik",
            "--disable-network-policy",
            "--cluster-cidr=10.42.0.0/16",
            "--kube-apiserver-arg=enable-admission-plugins=NodeRestriction",
        ] {
            assert!(super::valid_k3s_arg(ok), "{ok}");
        }
        let max_ok = format!("--{}", "a".repeat(super::MAX_K3S_ARG_LEN - 2));
        assert!(super::valid_k3s_arg(&max_ok));
        let too_long = format!("--{}", "a".repeat(super::MAX_K3S_ARG_LEN - 1));
        for bad in ["", "   ", "\t", "--arg\0evil", "--arg\nevil", "--arg\revil", "--arg\tevil", "--arg\x7f", "--arg\x1b[31m", too_long.as_str()] {
            assert!(!super::valid_k3s_arg(bad), "{bad:?}");
        }
    }

    #[test]
    fn default_k3s_image_pinning_checks_config_digests() {
        assert_eq!(super::Config::default().image(), super::DEFAULT_IMAGE);
        assert!(super::PINNED_IMAGE.starts_with("rancher/k3s@sha256:"));
        for d in super::PINNED_CONFIGS {
            assert!(super::is_pinned_config(Some(d)), "{d}");
        }
        assert!(!super::is_pinned_config(None));
        assert!(!super::is_pinned_config(Some("")));
        assert!(!super::is_pinned_config(Some("sha256:0000000000000000000000000000000000000000000000000000000000000000")));
    }

    #[test]
    fn delete_cluster_removes_node_with_anonymous_volumes_then_named_volume() {
        assert_eq!(super::DELETE_NODE_PATH, format!("/containers/{}?force=1&v=1", super::NAME));
        assert_eq!(super::DELETE_VOLUME_PATH, format!("/volumes/{}?force=1", super::VOLUME));

        let mut calls = Vec::new();
        super::delete_engine_state_with(|method, path| {
            calls.push((method.to_owned(), path.to_owned()));
            Ok(crate::client::Response { status: 204, body: Vec::new() })
        })
        .unwrap();
        assert_eq!(
            calls,
            vec![
                ("DELETE".into(), "/containers/kiri-k8s?force=1&v=1".into()),
                ("DELETE".into(), "/volumes/kiri-k8s?force=1".into()),
            ]
        );

        // Missing volume (404) is accepted on idempotent delete.
        super::delete_engine_state_with(|_, path| {
            let status = if path.starts_with("/volumes/") { 404 } else { 204 };
            Ok(crate::client::Response { status, body: Vec::new() })
        })
        .unwrap();

        // Refused volume removal (409) surfaces an error instead of claiming state was deleted.
        let err = super::delete_engine_state_with(|_, path| {
            if path.starts_with("/volumes/") {
                Ok(crate::client::Response { status: 409, body: br#"{"message":"volume is in use"}"#.to_vec() })
            } else {
                Ok(crate::client::Response { status: 204, body: Vec::new() })
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("volume is in use"), "{err}");
    }

    #[test]
    fn a_busy_port_moves_the_api_to_the_next_free_one() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = held.local_addr().unwrap().port();
        assert!(!super::port_free(port, false));
        let got = super::pick_port(port, false).unwrap();
        assert!(got > port && got <= port + super::PORT_TRIES, "{got}");
    }
}
