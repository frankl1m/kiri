//! A Linux host's own firewall, which must let Kiri's containers through.
//!
//! Every base chain on the forward hook sees each forwarded packet, and an
//! accept in one is not final: any other that drops it wins. Kiri's own
//! table accepting its containers' traffic is not enough when the host has
//! another forward chain that drops what it does not know:
//!
//! - iptables' FORWARD with policy drop (or an unconditional trailing
//!   `DROP`/`REJECT` rule): set by Docker when it turns ip_forward on, by
//!   ufw (its default), or by hand. Kiri adds three rules (`kiri_rules`),
//!   using the host's own iptables when installed or directly via `nf_tables`
//!   netlink when there is no iptables binary (such as Kiri Linux in WSL 2
//!   sharing `init_net` with Docker Desktop), into Docker's DOCKER-USER chain
//!   when it is there, else at the top of FORWARD, and allows gateway DNS on
//!   INPUT when INPUT's policy is drop (ufw).
//! - firewalld: Kiri's bridges go into a runtime `kiri` zone with target
//!   ACCEPT plus a `kiri-forwarding` policy (`ANY -> kiri`, target ACCEPT) so
//!   both outbound multi-NIC/VPN traffic and inbound published-port DNAT work;
//!   Kiri's own forward chain keeps containers off other programs' bridges.
//! - any other nftables chain on the forward hook with policy drop (an
//!   /etc/nftables.conf of the administrator's own): Kiri does not change
//!   another program's nftables chain. It says once in its log, and in
//!   `docker info`, which rules let its containers through, and while
//!   forwarding is blocked falls back to user-space relays for published ports.
//!
//! Only what Kiri's containers need passes: new connections out through the
//! uplink Kiri masquerades on, replies, and traffic into Kiri's bridges,
//! which Kiri's own forward chain judges (replies, published ports, the same
//! network). No new connection into another program's bridge (Docker's,
//! libvirt's) is accepted by these rules.
//!
//! Checked when the engine starts, when it brings up a bridge, and after
//! every nf_tables change (`changed`), so a firewall started, reloaded or
//! flushed after the engine is covered: the rules are added again, and
//! Kiri's own table too when a flush took it. A check is one netlink dump of
//! the chains; a program runs only when something must change. On a host
//! with none of these firewalls nothing runs. Taken out when the engine
//! stops; rules an engine that crashed left behind are reused, not doubled.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::netlink::{self, Chain};

/// Why the firewall is looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    Start,
    Bridge,
    /// An nf_tables change. iptables-legacy's tables make no such event, so
    /// they are looked at only on the others.
    Event,
    Stop,
}

/// Kiri's rules in iptables' filter table FORWARD/DOCKER-USER chains, as
/// iptables arguments after the chain: containers out to any non-Kiri
/// interface (primary NIC, VPNs, secondary NICs — while Kiri's own forward
/// chain blocks other programs' bridges), their replies wherever they go,
/// and anything into Kiri's bridges, which Kiri's own forward chain judges.
pub fn kiri_rules() -> [Vec<&'static str>; 3] {
    [
        vec!["-i", "kiri+", "!", "-o", "kiri+", "-m", "comment", "--comment", "kiri", "-j", "ACCEPT"],
        vec!["-i", "kiri+", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-m", "comment", "--comment", "kiri", "-j", "ACCEPT"],
        vec!["-o", "kiri+", "-m", "comment", "--comment", "kiri", "-j", "ACCEPT"],
    ]
}

/// Kiri's rules in iptables' `INPUT` chain when the host's `INPUT` chain drops
/// incoming traffic (e.g. ufw or a trailing `-j REJECT`): allow DNS (UDP/TCP
/// port 53) from `kiri+` so containers reach the gateway's embedded DNS without
/// opening host services.
pub fn dns_input_rules() -> [Vec<&'static str>; 2] {
    [
        vec!["-i", "kiri+", "-p", "udp", "-m", "udp", "--dport", "53", "-m", "comment", "--comment", "kiri", "-j", "ACCEPT"],
        vec!["-i", "kiri+", "-p", "tcp", "-m", "tcp", "--dport", "53", "-m", "comment", "--comment", "kiri", "-j", "ACCEPT"],
    ]
}

/// Default TCP port of Kiri's build image mirror (`daemon/mirror.rs`).
pub const DEFAULT_MIRROR_PORT: u16 = 47_391;
/// File in `KIRI_AGENT_DIR` recording the daemon's bound build-mirror TCP port.
pub const MIRROR_PORT_FILE: &str = "mirror-port";

/// What `INPUT` rules Kiri installs in `filter` when `INPUT` drops incoming
/// traffic from `kiri+` (#1069).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum InputAllow {
    #[default]
    None,
    /// IPv6: embedded DNS (UDP/TCP port 53) on `kiri+`.
    DnsOnly,
    /// IPv4: embedded DNS (UDP/TCP port 53) and Kiri's build image mirror (`port`) on `kiri+`.
    DnsAndMirror(u16),
}

impl InputAllow {
    pub fn expected_count(self) -> usize {
        match self {
            InputAllow::None => 0,
            InputAllow::DnsOnly => 2,
            InputAllow::DnsAndMirror(_) => 3,
        }
    }

    pub fn is_some(self) -> bool {
        !matches!(self, InputAllow::None)
    }

    pub fn mirror_port(self) -> Option<u16> {
        match self {
            InputAllow::DnsAndMirror(p) => Some(p),
            InputAllow::None | InputAllow::DnsOnly => None,
        }
    }
}

/// `INPUT` rules for `allow`, as iptables arguments after `-A INPUT` / `-I INPUT`.
pub fn input_rules_for(allow: InputAllow) -> Vec<Vec<String>> {
    match allow {
        InputAllow::None => Vec::new(),
        InputAllow::DnsOnly => dns_input_rules().into_iter().map(|r| r.into_iter().map(str::to_owned).collect()).collect(),
        InputAllow::DnsAndMirror(port) => {
            let mut rules: Vec<Vec<String>> = dns_input_rules().into_iter().map(|r| r.into_iter().map(str::to_owned).collect()).collect();
            rules.push(vec![
                "-i".into(),
                "kiri+".into(),
                "-p".into(),
                "tcp".into(),
                "-m".into(),
                "tcp".into(),
                "--dport".into(),
                port.to_string(),
                "-m".into(),
                "comment".into(),
                "--comment".into(),
                "kiri".into(),
                "-j".into(),
                "ACCEPT".into(),
            ]);
            rules
        }
    }
}

#[cfg(test)]
static TEST_HOST_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Reads the daemon's build-mirror TCP port from `dir/mirror-port`, falling
/// back to [`DEFAULT_MIRROR_PORT`] when absent or invalid.
pub fn mirror_port_in(dir: Option<&Path>) -> u16 {
    dir.and_then(|d| std::fs::read_to_string(d.join(MIRROR_PORT_FILE)).ok())
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_MIRROR_PORT)
}

fn mirror_port() -> u16 {
    #[cfg(test)]
    if let Some(dir) = TEST_HOST_DIR.lock().unwrap_or_else(|e| e.into_inner()).as_deref() {
        return mirror_port_in(Some(dir));
    }
    mirror_port_in(super::transport::host_dir().map(PathBuf::as_path))
}

/// Docker's chain for other software's rules in iptables' `filter` table.
const DOCKER_USER: &str = "DOCKER-USER";
const FORWARD: &str = "FORWARD";
const INPUT: &str = "INPUT";
const POSTROUTING: &str = "POSTROUTING";

/// Where Kiri's rules go in iptables' filter table of one family: Docker's
/// DOCKER-USER when it is there (Docker jumps to it first and never empties
/// it, also when it restarts), else the top of FORWARD when its policy is
/// drop or it carries an unconditional trailing `DROP`/`REJECT` rule.
pub fn iptables_target(docker_user: bool, forward_drop: bool) -> Option<&'static str> {
    if docker_user {
        Some(DOCKER_USER)
    } else if forward_drop {
        Some(FORWARD)
    } else {
        None
    }
}

const NFPROTO_INET: u8 = 1;
const NFPROTO_IPV4: u8 = libc::NFPROTO_IPV4 as u8;
const NFPROTO_IPV6: u8 = libc::NFPROTO_IPV6 as u8;
const NF_INET_FORWARD: u32 = 2;
const NF_DROP: u32 = 0;

/// What the host's nf_tables chains say about its forward and input hooks.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Hook {
    /// Per family (IPv4, IPv6): where Kiri's rules go in iptables-nft's
    /// filter table.
    pub iptables: [Option<&'static str>; 2],
    /// Per family (IPv4, IPv6): whether iptables-nft's `INPUT` chain has
    /// policy `DROP` (e.g. ufw).
    pub input_drop: [bool; 2],
    /// firewalld runs (its `inet firewalld` table), by the handle of a chain
    /// of it: a new one after firewalld reloads or restarts, which drops the
    /// runtime zone Kiri's bridges were put in.
    pub firewalld: Option<u64>,
    /// Whether `inet firewalld` has a `filter_FORWARD_POLICIES` chain
    /// (firewalld >= 0.9), requiring an ingress forwarding policy for `kiri`.
    pub firewalld_policies: bool,
    /// Kiri's own forward chain, IPv4 and IPv6: gone after an `nft flush
    /// ruleset` (nftables.service starting or reloading).
    pub kiri: [bool; 2],
    /// Other base chains on the forward hook with policy drop, as (family,
    /// table, chain): an nftables.conf of the administrator's.
    pub foreign: Vec<(u8, String, String)>,
}

pub fn read_hook(chains: &[Chain]) -> Hook {
    let mut h = Hook::default();
    for (i, family) in [NFPROTO_IPV4, NFPROTO_IPV6].into_iter().enumerate() {
        let has = |table: &str, name: &str| chains.iter().find(|c| c.family == family && c.table == table && c.name == name);
        let forward_drop = has("filter", FORWARD).is_some_and(|c| c.policy == Some(NF_DROP));
        h.iptables[i] = iptables_target(has("filter", DOCKER_USER).is_some(), forward_drop);
        h.input_drop[i] = has("filter", INPUT).is_some_and(|c| c.policy == Some(NF_DROP));
        h.kiri[i] = has("kiri", "forward").is_some();
    }
    h.firewalld = chains.iter().filter(|c| c.family == NFPROTO_INET && c.table == "firewalld").map(|c| c.handle).min();
    h.firewalld_policies = chains.iter().any(|c| c.family == NFPROTO_INET && c.table == "firewalld" && c.name == "filter_FORWARD_POLICIES");
    for c in chains {
        let iptables = matches!(c.family, NFPROTO_IPV4 | NFPROTO_IPV6) && c.table == "filter" && c.name == FORWARD;
        let ours = c.table == "kiri" && c.family != NFPROTO_INET;
        let firewalld = c.family == NFPROTO_INET && c.table == "firewalld";
        if c.hook == Some(NF_INET_FORWARD) && c.policy == Some(NF_DROP) && matches!(c.family, NFPROTO_INET | NFPROTO_IPV4 | NFPROTO_IPV6) && !iptables && !ours && !firewalld {
            h.foreign.push((c.family, c.table.clone(), c.name.clone()));
        }
    }
    h
}

/// Kiri's rules in an `iptables -S` listing, as (chain, arguments after
/// it): the lines with the comment `kiri`, quotes taken off.
pub fn kiri_lines(listing: &str) -> Vec<(String, Vec<String>)> {
    listing
        .lines()
        .filter_map(|l| {
            let words: Vec<String> = l.split_whitespace().map(|w| w.trim_matches('"').to_owned()).collect();
            let ours = words.windows(2).any(|w| w[0] == "--comment" && w[1] == "kiri");
            (ours && words.len() > 2 && words[0] == "-A").then(|| (words[1].clone(), words[2..].to_vec()))
        })
        .collect()
}

/// Whether an `iptables -S` listing contains an unconditional `DROP` or
/// `REJECT` rule in `chain` (ignoring any rule commented with `kiri`).
fn listed_chain_unconditional_drop(listing: &str, chain: &str) -> bool {
    listing.lines().any(|l| {
        let words: Vec<&str> = l.split_whitespace().collect();
        if words.len() < 4 || words[0] != "-A" || words[1] != chain {
            return false;
        }
        if words.windows(2).any(|w| w[0] == "--comment" && w[1].trim_matches('"') == "kiri") {
            return false;
        }
        let mut i = 2;
        let mut drops = false;
        while i < words.len() {
            match words[i] {
                "-j" => match words.get(i + 1).copied() {
                    Some("DROP" | "REJECT") => {
                        drops = true;
                        i += 2;
                    }
                    _ => return false,
                },
                "--reject-with" => i += 2,
                "-m" => match words.get(i + 1).copied() {
                    Some("comment") => i += 2,
                    _ => return false,
                },
                "--comment" => i += 2,
                _ => return false,
            }
        }
        drops
    })
}

/// Whether an `iptables -S` listing has `INPUT` policy `DROP` or an
/// unconditional trailing `DROP`/`REJECT` rule in `INPUT`.
pub fn listed_input_drop(listing: &str) -> bool {
    listing.lines().any(|l| l.trim_end() == format!("-P {INPUT} DROP")) || listed_chain_unconditional_drop(listing, INPUT)
}

/// Where Kiri's rules go, from an `iptables -S` listing of the filter
/// table (iptables-legacy, which only the program reads).
pub fn listed_target(listing: &str) -> Option<&'static str> {
    let docker_user = listing.lines().any(|l| l.trim_end() == format!("-N {DOCKER_USER}"));
    let forward_drop = listing.lines().any(|l| l.trim_end() == format!("-P {FORWARD} DROP")) || listed_chain_unconditional_drop(listing, FORWARD);
    iptables_target(docker_user, forward_drop)
}

/// The changes that bring Kiri's rules in `listing` in line: `kiri_rules()` in
/// `target` (None: nowhere, the engine stopping) and `input_rules_for(input)`
/// in `INPUT`, as iptables arguments (`-D chain …`, then `-I chain …`). Rules
/// an engine that crashed left behind are kept where they belong, and taken out
/// of a chain they no longer belong in. Inserted last rule first, so each chain
/// keeps its rules in order at the top.
pub fn iptables_changes(listing: &str, target: Option<&str>, input: InputAllow) -> Vec<Vec<String>> {
    let have = kiri_lines(listing);
    let mut want: Vec<(String, Vec<String>)> = target
        .map_or_else(Vec::new, |t| kiri_rules().iter().map(|r| (t.to_owned(), r.iter().map(|w| (*w).to_owned()).collect())).collect());
    want.extend(input_rules_for(input).into_iter().map(|r| (INPUT.to_owned(), r)));
    let mut out = Vec::new();
    for (chain, args) in &have {
        if !want.contains(&(chain.clone(), args.clone())) {
            out.push([vec!["-D".to_owned(), chain.clone()], args.clone()].concat());
        }
    }
    for (chain, args) in want.iter().rev() {
        if !have.contains(&(chain.clone(), args.clone())) {
            out.push([vec!["-I".to_owned(), chain.clone()], args.clone()].concat());
        }
    }
    out
}

/// What the administrator's own forward chain needs to let Kiri's
/// containers through, as `nft` commands.
pub fn foreign_advice(family: u8, table: &str, chain: &str) -> String {
    let fam = match family {
        NFPROTO_INET => "inet",
        NFPROTO_IPV6 => "ip6",
        _ => "ip",
    };
    let rules = [
        "iifname \"kiri*\" oifname != \"kiri*\" accept",
        "iifname \"kiri*\" ct state established,related accept",
        "oifname \"kiri*\" accept",
    ];
    let cmds: Vec<String> = rules.iter().map(|r| format!("nft insert rule {fam} {table} {chain} {r}")).collect();
    format!(
        "the firewall's nftables chain '{fam} {table} {chain}' (policy drop) drops the traffic of Kiri's containers, so they have no internet; Kiri does not change another program's chain. To let them through, run: {} (and add the same rules to that chain in /etc/nftables.conf to keep them)",
        cmds.join("; ")
    )
}

/// What Kiri did in one place: nothing yet, its rules are in (the chain
/// or zone), or adding them there failed (said once, and not tried again on
/// every change while that is still where they go).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Rules {
    #[default]
    None,
    In(&'static str),
    Failed(&'static str),
}

impl Rules {
    fn failed(self) -> bool {
        matches!(self, Rules::Failed(_))
    }
}

#[derive(Default)]
struct State {
    /// iptables-nft and iptables-legacy, each for IPv4 and IPv6.
    iptables: [[Rules; 2]; 2],
    /// What `INPUT` rules Kiri installed (nft/legacy x v4/v6).
    input_rules: [[InputAllow; 2]; 2],
    /// Whether Kiri touched `nf_tables`'s `filter` table (IPv4, IPv6) during
    /// this run, so `Why::Stop` removes any remaining Kiri rules by handle.
    nft_touched: [bool; 2],
    firewalld: Rules,
    /// The firewalld (by `Hook::firewalld`) that `firewalld` is about.
    firewalld_seen: Option<u64>,
    /// Whether firewalld blocks ingress forwarding into Kiri bridges (e.g.
    /// `filter_FORWARD_POLICIES` present without an `ANY -> kiri` policy).
    firewalld_blocked: bool,
    /// Whether host kernel forwarding into Kiri bridges is blocked (by an
    /// unmanaged foreign nftables forward drop chain, failed iptables, or
    /// firewalld without an ingress policy), triggering user-space relay fallback.
    forwarding_blocked: bool,
    /// Foreign chains already told about in the log.
    told: Vec<String>,
    /// What `docker info` shows, as last written.
    warnings: String,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

/// Whether the host firewall blocks kernel `FORWARD` into Kiri's bridges,
/// in which case published ports must be relayed in user space (`INPUT`)
/// rather than DNATed in `prerouting`.
pub fn forwarding_blocked() -> bool {
    STATE.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|st| st.forwarding_blocked)
}

/// Checks whether forwarding is blocked given active firewall state and
/// unmanaged foreign nftables chains.
fn compute_forwarding_blocked(iptables_v4_failed: bool, firewalld_blocked: bool, unmanaged_foreign_v4: bool) -> bool {
    iptables_v4_failed || firewalld_blocked || unmanaged_foreign_v4
}

/// Brings the host's firewall in line with Kiri's needs (see the module
/// documentation), or takes Kiri's part out of it (`Why::Stop`). `rebuild`
/// builds Kiri's own tables (IPv4, IPv6) again as last built, when a flush
/// took them or their forwarding policy changed; it does nothing for a
/// table Kiri has not built.
pub fn sync(why: Why, rebuild: impl Fn([bool; 2])) {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let st = guard.get_or_insert_with(State::default);
    if why == Why::Stop {
        stop(st);
        return;
    }
    let chains = match netlink::chains() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("kiri-init: cannot list the firewall's nftables chains: {e}");
            Vec::new()
        }
    };
    let hook = read_hook(&chains);
    let mut warnings = Vec::new();
    let mirror_p = mirror_port();
    let families = [(NFPROTO_IPV4, "iptables", "/proc/net/ip_tables_names"), (NFPROTO_IPV6, "ip6tables", "/proc/net/ip6_tables_names")];
    for (i, (family, tool, legacy_names)) in families.into_iter().enumerate() {
        // Detect unconditional trailing DROP/REJECT in FORWARD and INPUT even when policy is ACCEPT (#649, #1069).
        let nft_target = hook.iptables[i].or_else(|| netlink::has_unconditional_forward_drop(family).ok().filter(|&d| d).map(|_| FORWARD));
        let nft_input_drop = hook.input_drop[i] || netlink::has_unconditional_input_drop(family).unwrap_or(false);
        let want_input = match (nft_input_drop, family) {
            (false, _) => InputAllow::None,
            (true, NFPROTO_IPV4) => InputAllow::DnsAndMirror(mirror_p),
            (true, _) => InputAllow::DnsOnly,
        };
        // iptables-nft: its filter table is in nf_tables, read above.
        let rules = &mut st.iptables[0][i];
        let had_nft_fwd = matches!(*rules, Rules::In(_));
        let had_nft_input = st.input_rules[0][i];
        if let Rules::In(chain) = *rules {
            // Gone with a flush, `iptables -F`, a restore of saved rules, or Docker appearing (FORWARD -> DOCKER-USER).
            if nft_target != Some(chain) || netlink::rules_with(family, "filter", chain, b"kiri\0").unwrap_or(0) < 3 {
                *rules = Rules::None;
            }
        }
        if st.input_rules[0][i].is_some()
            && (st.input_rules[0][i] != want_input
                || netlink::rules_with(family, "filter", INPUT, b"kiri\0").unwrap_or(0) < want_input.expected_count())
        {
            st.input_rules[0][i] = InputAllow::None;
        }
        // Tried again when the engine starts or makes a bridge, or when
        // the place changed (the chain it failed in went, Docker came).
        if let Rules::Failed(t) = *rules
            && (why != Why::Event || nft_target != Some(t))
        {
            *rules = Rules::None;
        }
        let stale_nft = (had_nft_fwd && nft_target.is_none()) || (had_nft_input.is_some() && !want_input.is_some());
        let need_nft = (matches!(*rules, Rules::None) && nft_target.is_some()) || (want_input != st.input_rules[0][i]) || stale_nft;
        if need_nft {
            let mut synced = false;
            if let Some(path) = sbin(&format!("{tool}-nft")).or_else(|| sbin(tool)) {
                let (r, in_ok) = iptables_sync(&path, None, nft_target, want_input);
                let fwd_in_nft = nft_target.is_none_or(|t| netlink::rules_with(family, "filter", t, b"kiri\0").unwrap_or(0) >= 3);
                let input_in_nft = netlink::rules_with(family, "filter", INPUT, b"kiri\0").unwrap_or(0) >= want_input.expected_count();
                if !r.failed() && (!want_input.is_some() || in_ok) && fwd_in_nft && input_in_nft {
                    if nft_target.is_some() || had_nft_fwd {
                        *rules = r;
                    }
                    st.input_rules[0][i] = if in_ok { want_input } else { InputAllow::None };
                    st.nft_touched[i] |= nft_target.is_some() || want_input.is_some();
                    synced = true;
                }
            }
            if !synced {
                let (r, ok) = nft_filter_sync(family, tool, nft_target, want_input);
                if nft_target.is_some() || had_nft_fwd {
                    *rules = r;
                }
                st.input_rules[0][i] = if ok { want_input } else { InputAllow::None };
                st.nft_touched[i] |= !r.failed() && (nft_target.is_some() || want_input.is_some());
            }
        }
        if rules.failed() {
            warnings.push(format!("{tool}: Kiri could not add its rules to the filter table, whose FORWARD chain drops the traffic of Kiri's containers; see the engine log"));
        }
        // iptables-legacy: in x_tables, which only the program reads, and
        // which makes no nf_tables event.
        let rules = &mut st.iptables[1][i];
        if why != Why::Event
            && std::fs::read_to_string(legacy_names).is_ok_and(|t| t.lines().any(|l| l == "filter"))
            && let Some(path) = sbin(&format!("{tool}-legacy")).or_else(|| sbin(tool))
            && let Some(listing) = run(&path, &["-S"])
        {
            // Where they go, or where they are when nothing drops any more.
            let keep = match (*rules, listed_target(&listing)) {
                (Rules::In(c), None) => Some(c),
                (_, target) => target,
            };
            let legacy_input = match (listed_input_drop(&listing), family) {
                (false, _) => InputAllow::None,
                (true, NFPROTO_IPV4) => InputAllow::DnsAndMirror(mirror_p),
                (true, _) => InputAllow::DnsOnly,
            };
            if keep.is_some() || legacy_input != st.input_rules[1][i] || st.input_rules[1][i].is_some() {
                let (r, in_ok) = iptables_sync(&path, Some(&listing), keep, legacy_input);
                if keep.is_some() || matches!(*rules, Rules::In(_)) {
                    *rules = r;
                }
                st.input_rules[1][i] = if in_ok { legacy_input } else { InputAllow::None };
            }
        }
        if rules.failed() {
            warnings.push(format!("{tool}-legacy: Kiri could not add its rules to the filter table, whose FORWARD chain drops the traffic of Kiri's containers; see the engine log"));
        }
    }
    firewalld(st, hook.firewalld, hook.firewalld_policies, why, &mut warnings);
    let mut unmanaged_foreign_v4 = false;
    for (family, table, chain) in &hook.foreign {
        // Already let through (a rule naming Kiri's bridges).
        if netlink::rules_with(*family, table, chain, b"kiri").unwrap_or(0) > 0 {
            continue;
        }
        if matches!(*family, NFPROTO_INET | NFPROTO_IPV4) {
            unmanaged_foreign_v4 = true;
        }
        let advice = foreign_advice(*family, table, chain);
        let key = format!("{family} {table} {chain}");
        if !st.told.contains(&key) {
            eprintln!("kiri-init: {advice}");
            st.told.push(key);
        }
        warnings.push(format!("Linux host: {advice}"));
    }
    let new_blocked = compute_forwarding_blocked(st.iptables[0][0].failed() || st.iptables[1][0].failed(), st.firewalld_blocked, unmanaged_foreign_v4);
    let blocked_changed = st.forwarding_blocked != new_blocked;
    st.forwarding_blocked = new_blocked;
    // A flush of the whole ruleset (nftables.service starting or
    // reloading) took Kiri's own tables. The IPv6 one is there only with an
    // IPv6 network, which `rebuild` knows.
    let gone = [why == Why::Event && !hook.kiri[0], why == Why::Event && !hook.kiri[1]];
    if gone[0] {
        eprintln!("kiri-init: Kiri's nftables table was removed (a flush of the whole ruleset?); building it again");
    }
    write_warnings(st, warnings.join("\n"));
    drop(guard);
    if blocked_changed || gone[0] || gone[1] {
        rebuild([blocked_changed || gone[0], gone[1]]);
    }
}

/// Brings Kiri's rules in iptables' filter table (`listing`, or listed
/// now) in line with `target` and `input`; see `iptables_changes`.
/// Returns `(forward_rules, all_succeeded)`.
fn iptables_sync(tool: &Path, listing: Option<&str>, target: Option<&'static str>, input: InputAllow) -> (Rules, bool) {
    let listed;
    let listing = match listing {
        Some(l) => l,
        None => match run(tool, &["-S"]) {
            Some(l) => {
                listed = l;
                &listed
            }
            None => {
                eprintln!("kiri-init: {} cannot list the filter table, so Kiri's containers may not pass the host's firewall", tool.display());
                return (target.map_or(Rules::None, Rules::Failed), false);
            }
        },
    };
    let mut ok = true;
    for change in iptables_changes(listing, target, input) {
        let args: Vec<&str> = change.iter().map(String::as_str).collect();
        ok &= run(tool, &args).is_some();
    }
    let r = match (target, ok) {
        (Some(t), true) => {
            eprintln!("kiri-init: the host's firewall drops forwarded traffic: Kiri's containers pass it by rules in iptables' {t} chain ({})", tool.display());
            Rules::In(t)
        }
        (Some(t), false) => {
            eprintln!("kiri-init: {} rules for Kiri's containers could not be added to {t}", tool.display());
            Rules::Failed(t)
        }
        (None, ok) => {
            if !ok {
                eprintln!("kiri-init: {} rules for Kiri's containers could not all be removed", tool.display());
            }
            Rules::None
        }
    };
    (r, ok)
}

/// Brings Kiri's rules in `iptables-nft`'s `filter` table of `family` in line
/// directly over `NETLINK_NETFILTER` when no `iptables` binary is installed
/// (such as Kiri Linux on WSL 2) or when `iptables` cannot update `nf_tables`.
fn nft_filter_sync(family: u8, tool: &str, target: Option<&'static str>, input: InputAllow) -> (Rules, bool) {
    match netlink::sync_filter_rules(family, target, input.is_some(), input.mirror_port()) {
        Ok(()) => {
            let r = match target {
                Some(t) => {
                    eprintln!("kiri-init: the host's firewall drops forwarded traffic: Kiri's containers pass it by rules in {tool}' {t} chain (nf_tables)");
                    Rules::In(t)
                }
                None => Rules::None,
            };
            (r, true)
        }
        Err(e) => {
            if let Some(t) = target {
                eprintln!("kiri-init: rules for Kiri's containers could not be added to {tool}' {t} chain via nf_tables: {e}");
            } else if input.is_some() {
                eprintln!("kiri-init: INPUT rules for Kiri's containers could not be added to {tool}' INPUT chain via nf_tables: {e}");
            }
            (target.map_or(Rules::None, Rules::Failed), false)
        }
    }
}

const ZONE_KIRI: &str = "kiri";
const ZONE_TRUSTED: &str = "trusted";
const POLICY_FORWARDING: &str = "kiri-forwarding";

fn firewall_cmd_out(cmd: &Path, args: &[&str]) -> Result<String, String> {
    match std::process::Command::new(cmd).args(args).stdin(std::process::Stdio::null()).output() {
        Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_owned()),
        Err(e) => Err(e.to_string()),
    }
}

/// Ensures `kiri` zone (`target=ACCEPT`) and `kiri-forwarding` policy (`ANY -> kiri`,
/// `target=ACCEPT`) exist in firewalld runtime, falling back gracefully on older
/// firewalld without policies or if `kiri` zone creation is rejected.
/// Returns `(rules_state, forwarding_blocked)`.
fn configure_firewalld(cmd: &Path, policies_hook: bool) -> (Rules, bool) {
    let rt_zones = firewall_cmd_out(cmd, &["--get-zones"]).unwrap_or_default();
    let has_kiri_rt = rt_zones.split_whitespace().any(|z| z == ZONE_KIRI);
    let rt_policies = firewall_cmd_out(cmd, &["--get-policies"]);
    let policies_supported = rt_policies.is_ok();
    let has_policy_rt = rt_policies.as_deref().is_ok_and(|p| p.split_whitespace().any(|n| n == POLICY_FORWARDING));

    let mut need_reload = false;
    let mut zone_ready = has_kiri_rt;
    if !has_kiri_rt {
        let perm_zones = firewall_cmd_out(cmd, &["--permanent", "--get-zones"]).unwrap_or_default();
        let mut perm_ok = perm_zones.split_whitespace().any(|z| z == ZONE_KIRI);
        if !perm_ok {
            perm_ok = firewall_cmd_out(cmd, &["--permanent", "--new-zone=kiri"]).is_ok()
                && firewall_cmd_out(cmd, &["--permanent", "--zone=kiri", "--set-target=ACCEPT"]).is_ok();
        }
        if perm_ok {
            need_reload = true;
            zone_ready = true;
        }
    }

    let mut policy_ready = has_policy_rt;
    if zone_ready && policies_supported && !has_policy_rt {
        let perm_policies = firewall_cmd_out(cmd, &["--permanent", "--get-policies"]).unwrap_or_default();
        let mut perm_ok = perm_policies.split_whitespace().any(|p| p == POLICY_FORWARDING);
        if !perm_ok {
            perm_ok = firewall_cmd_out(cmd, &["--permanent", "--new-policy=kiri-forwarding"]).is_ok()
                && firewall_cmd_out(cmd, &["--permanent", "--policy=kiri-forwarding", "--add-ingress-zone=ANY"]).is_ok()
                && firewall_cmd_out(cmd, &["--permanent", "--policy=kiri-forwarding", "--add-egress-zone=kiri"]).is_ok()
                && firewall_cmd_out(cmd, &["--permanent", "--policy=kiri-forwarding", "--set-target=ACCEPT"]).is_ok();
        }
        if perm_ok {
            need_reload = true;
            policy_ready = true;
        }
    }

    if need_reload && firewall_cmd_out(cmd, &["--reload"]).is_err() {
        zone_ready = has_kiri_rt;
        policy_ready = has_policy_rt;
    }

    let target_zone = if zone_ready { ZONE_KIRI } else { ZONE_TRUSTED };
    let add_arg = format!("--zone={target_zone}");
    match firewall_cmd_out(cmd, &[&add_arg, "--add-interface=kiri+"]) {
        Ok(_) => {
            let blocked = policies_hook && (!zone_ready || !policy_ready);
            eprintln!("kiri-init: firewalld runs: Kiri's bridges (kiri+) are in its {target_zone} zone until the engine stops");
            (Rules::In(target_zone), blocked)
        }
        Err(why) if why.contains("ZONE_CONFLICT") => {
            eprintln!("kiri-init: firewalld runs, and Kiri's bridges (kiri+) are in a zone of the administrator's already, which decides what Kiri's containers may reach");
            let blocked = policies_hook && netlink::rules_with(NFPROTO_INET, "firewalld", "filter_FORWARD_POLICIES", b"kiri").unwrap_or(0) == 0;
            (Rules::None, blocked)
        }
        Err(why) => {
            eprintln!("kiri-init: firewalld runs, but Kiri's bridges could not be put in its {target_zone} zone: {why}");
            (Rules::Failed(target_zone), true)
        }
    }
}

/// Puts Kiri's bridges into firewalld's `kiri` zone (plus `kiri-forwarding`
/// policy when supported, falling back to `trusted` on older installations),
/// runtime interface attachment only, once per firewalld run.
fn firewalld(st: &mut State, seen: Option<u64>, policies_hook: bool, why: Why, warnings: &mut Vec<String>) {
    if seen.is_none() {
        st.firewalld = Rules::None;
        st.firewalld_seen = None;
        st.firewalld_blocked = false;
        return;
    }
    if st.firewalld_seen != seen || (st.firewalld.failed() && why != Why::Event) {
        st.firewalld_seen = seen;
        match sbin("firewall-cmd") {
            None => {
                eprintln!("kiri-init: firewalld runs, but there is no firewall-cmd to put Kiri's bridges in a Kiri zone");
                st.firewalld = Rules::Failed(ZONE_KIRI);
                st.firewalld_blocked = true;
            }
            Some(cmd) => {
                let (rules, blocked) = configure_firewalld(&cmd, policies_hook);
                st.firewalld = rules;
                st.firewalld_blocked = blocked;
            }
        }
    }
    if st.firewalld.failed() {
        warnings.push("firewalld: Kiri could not put its bridges (kiri+) in a firewalld zone, so firewalld may reject its containers' traffic; see the engine log".into());
    } else if st.firewalld_blocked {
        warnings.push("firewalld: Kiri could not install an ingress forwarding policy for kiri+, so published ports will be relayed in user space".into());
    }
}

/// The engine stopping: Kiri's rules out of iptables (where it put them)
/// and its bridges out of firewalld's zone, unless the administrator put
/// them there for good (the permanent configuration).
fn stop(st: &mut State) {
    for (i, (family, tool)) in [(NFPROTO_IPV4, "iptables"), (NFPROTO_IPV6, "ip6tables")].into_iter().enumerate() {
        if matches!(st.iptables[0][i], Rules::In(_)) || st.input_rules[0][i].is_some() || st.nft_touched[i] {
            if let Some(path) = sbin(&format!("{tool}-nft")).or_else(|| sbin(tool)) {
                iptables_sync(&path, None, None, InputAllow::None);
            }
            if let Err(e) = netlink::sync_filter_rules(family, None, false, None) {
                eprintln!("kiri-init: {tool} rules for Kiri's containers could not all be removed via nf_tables: {e}");
            }
        }
        st.iptables[0][i] = Rules::None;
        st.input_rules[0][i] = InputAllow::None;
        st.nft_touched[i] = false;
        if (matches!(st.iptables[1][i], Rules::In(_)) || st.input_rules[1][i].is_some())
            && let Some(path) = sbin(&format!("{tool}-legacy")).or_else(|| sbin(tool))
        {
            iptables_sync(&path, None, None, InputAllow::None);
        }
        st.iptables[1][i] = Rules::None;
        st.input_rules[1][i] = InputAllow::None;
    }
    if let Rules::In(zone) = st.firewalld
        && let Some(cmd) = sbin("firewall-cmd")
    {
        let kept = run(&cmd, &["--permanent", &format!("--zone={zone}"), "--query-interface=kiri+"]).is_some_and(|o| o.trim() == "yes");
        if !kept && run(&cmd, &[&format!("--zone={zone}"), "--remove-interface=kiri+"]).is_none() {
            eprintln!("kiri-init: Kiri's bridges could not be taken out of firewalld's {zone} zone");
        }
    }
    st.firewalld = Rules::None;
    st.firewalld_seen = None;
    st.firewalld_blocked = false;
    st.forwarding_blocked = false;
    *netlink::FOREIGN_BRIDGES.lock().unwrap_or_else(|e| e.into_inner()) = Vec::new();
    write_warnings(st, String::new());
}

/// Runs an administrator's program; its output when it succeeded.
fn run(tool: &Path, args: &[&str]) -> Option<String> {
    let mut cmd = std::process::Command::new(tool);
    if tool.file_name().is_some_and(|n| n.to_string_lossy().contains("tables")) {
        // Waits for another program holding the xtables lock (ufw, Docker).
        cmd.args(["-w", "5"]);
    }
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Where the warnings go for `docker info`: a file in the agent's folder,
/// which the engine reads.
pub const WARNINGS_FILE: &str = "firewall-warnings";

fn write_warnings(st: &mut State, text: String) {
    if st.warnings == text {
        return;
    }
    if let Some(dir) = super::transport::host_dir() {
        let path = dir.join(WARNINGS_FILE);
        let _ = if text.is_empty() { std::fs::remove_file(path) } else { std::fs::write(path, &text) };
    }
    st.warnings = text;
}

#[cfg(test)]
static FORCE_NO_IPTABLES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Best-effort `modprobe -q <module>`, returning `true` when it exited 0.
pub fn try_modprobe(module: &str) -> bool {
    let Some(tool) = sbin("modprobe") else { return false };
    std::process::Command::new(tool)
        .args(["-q", module])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Fallback `iptables -t nat` `POSTROUTING` masquerade rules when the kernel
/// lacks `nft_masq` (#1155), matching `netlink::masq4_rule` and
/// `netlink::hairpin_masq4_rule` (#1352) per bridge subnet.
pub fn nat_masq_rules_for(subnets: &[([u8; 4], u8)]) -> Vec<Vec<String>> {
    let mut out = Vec::with_capacity(subnets.len() * 2);
    for &(s, p) in subnets {
        let cidr = format!("{}.{}.{}.{}/{p}", s[0], s[1], s[2], s[3]);
        out.push(vec![
            "-s".into(),
            cidr.clone(),
            "!".into(),
            "-o".into(),
            "kiri+".into(),
            "-m".into(),
            "comment".into(),
            "--comment".into(),
            "kiri".into(),
            "-j".into(),
            "MASQUERADE".into(),
        ]);
        out.push(vec![
            "-s".into(),
            cidr,
            "-o".into(),
            "kiri+".into(),
            "-m".into(),
            "conntrack".into(),
            "--ctstate".into(),
            "DNAT".into(),
            "-m".into(),
            "comment".into(),
            "--comment".into(),
            "kiri".into(),
            "-j".into(),
            "MASQUERADE".into(),
        ]);
    }
    out
}

/// Idempotent diff bringing Kiri's `--comment kiri` rules in `POSTROUTING` of
/// `iptables -t nat -S POSTROUTING` in line with `subnets`.
pub fn nat_masq_changes(listing: &str, subnets: &[([u8; 4], u8)]) -> Vec<Vec<String>> {
    let have: Vec<Vec<String>> = kiri_lines(listing)
        .into_iter()
        .filter_map(|(chain, args)| (chain == POSTROUTING).then_some(args))
        .collect();
    let want = nat_masq_rules_for(subnets);
    let mut out = Vec::new();
    for args in &have {
        if !want.contains(args) {
            out.push([vec!["-D".to_owned(), POSTROUTING.to_owned()], args.clone()].concat());
        }
    }
    for args in &want {
        if !have.contains(args) {
            out.push([vec!["-A".to_owned(), POSTROUTING.to_owned()], args.clone()].concat());
        }
    }
    out
}

/// Syncs fallback `iptables -t nat` `POSTROUTING` masquerade rules when
/// `nft_masq` is unavailable (#1155). Returns `true` if `iptables` listed and
/// applied all requested rules cleanly.
pub fn sync_nat_masquerade(subnets: &[([u8; 4], u8)]) -> bool {
    let Some(tool) = sbin("iptables").or_else(|| sbin("iptables-legacy")) else {
        return false;
    };
    let Some(listing) = run(&tool, &["-t", "nat", "-S", POSTROUTING]) else {
        return false;
    };
    let mut ok = true;
    for change in nat_masq_changes(&listing, subnets) {
        let mut args = Vec::with_capacity(2 + change.len());
        args.extend(["-t", "nat"]);
        args.extend(change.iter().map(String::as_str));
        ok &= run(&tool, &args).is_some();
    }
    ok
}

/// An administrator's program (iptables) by name, wherever the host keeps
/// it: the agent's PATH may lack the sbin folders.
fn sbin(name: &str) -> Option<PathBuf> {
    #[cfg(test)]
    if FORCE_NO_IPTABLES.load(std::sync::atomic::Ordering::Relaxed) && name.contains("tables") {
        return None;
    }
    let path = std::env::var("PATH").unwrap_or_default();
    path.split(':')
        .chain(["/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/bin", "/bin", "/run/current-system/sw/bin"])
        .filter(|d| !d.is_empty())
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(family: u8, table: &str, name: &str, hook: Option<u32>, policy: Option<u32>) -> Chain {
        Chain { family, table: table.into(), name: name.into(), handle: 1, hook, policy }
    }

    #[test]
    fn kiri_rules_accept_only_kiris_own_traffic() {
        let [out, replies, into] = kiri_rules();
        // New connections out of Kiri's bridges to any non-Kiri interface (VPNs, secondary NICs, WAN), replies anywhere.
        assert_eq!(out.join(" "), "-i kiri+ ! -o kiri+ -m comment --comment kiri -j ACCEPT");
        assert_eq!(replies.join(" "), "-i kiri+ -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment kiri -j ACCEPT");
        // Into Kiri's bridges, where Kiri's forward chain judges.
        assert_eq!(into.join(" "), "-o kiri+ -m comment --comment kiri -j ACCEPT");
    }

    #[test]
    fn a_host_without_a_firewall_needs_nothing() {
        let chains = [chain(2, "kiri", "forward", Some(2), Some(1)), chain(2, "kiri", "postrouting", Some(4), Some(1)), chain(10, "kiri", "forward", Some(2), Some(1))];
        assert_eq!(read_hook(&chains), Hook { kiri: [true, true], ..Hook::default() });
    }

    #[test]
    fn a_forward_policy_of_drop_gets_rules_at_the_top_of_forward() {
        // ufw (iptables-nft), or `iptables -P FORWARD DROP` by hand: no DOCKER-USER.
        let mut chains = vec![chain(2, "filter", "FORWARD", Some(2), Some(0)), chain(2, "filter", "ufw-before-forward", None, None), chain(10, "filter", "FORWARD", Some(2), Some(0))];
        assert_eq!(read_hook(&chains).iptables, [Some("FORWARD"), Some("FORWARD")]);
        assert!(read_hook(&chains).foreign.is_empty(), "iptables' own chain is not a foreign one");
        // IPv4 only, by hand.
        chains[2].policy = Some(1);
        assert_eq!(read_hook(&chains).iptables, [Some("FORWARD"), None]);
        // Policy accept: nothing.
        chains[0].policy = Some(1);
        assert_eq!(read_hook(&chains).iptables, [None, None]);
    }

    #[test]
    fn with_docker_the_rules_stay_in_docker_user() {
        let chains = [chain(2, "filter", "FORWARD", Some(2), Some(0)), chain(2, "filter", "DOCKER-USER", None, None)];
        assert_eq!(read_hook(&chains).iptables, [Some("DOCKER-USER"), None]);
        // Docker's chain is used even while FORWARD accepts (Docker started after Kiri turned forwarding on).
        let chains = [chain(2, "filter", "FORWARD", Some(2), Some(1)), chain(2, "filter", "DOCKER-USER", None, None)];
        assert_eq!(read_hook(&chains).iptables, [Some("DOCKER-USER"), None]);
    }

    #[test]
    fn firewalld_and_an_nftables_conf_of_ones_own_are_told_apart() {
        let mut fwd = chain(1, "firewalld", "filter_FORWARD", Some(2), Some(1));
        fwd.handle = 7;
        let mut zones = chain(1, "firewalld", "filter_FORWARD_POLICIES", None, None);
        zones.handle = 9;
        let own = chain(1, "filter", "forward", Some(2), Some(0));
        let own_input = chain(1, "filter", "input", Some(1), Some(0));
        let own_accepting = chain(2, "mine", "fwd", Some(2), Some(1));
        let h = read_hook(&[fwd, zones, own, own_input, own_accepting]);
        assert_eq!(h.firewalld, Some(7));
        assert!(h.firewalld_policies);
        assert_eq!(h.foreign, vec![(1, "filter".to_owned(), "forward".to_owned())]);
        assert_eq!(h.iptables, [None, None]);
    }

    #[test]
    fn kiris_lines_and_trailing_drops_and_input_drop_are_found_in_a_listing() {
        let listing = "-P INPUT DROP\n-P FORWARD DROP\n-N ufw-before-forward\n-A FORWARD -o kiri+ -m comment --comment kiri -j ACCEPT\n-A FORWARD -j ufw-before-forward\n-A ufw-before-forward -i kiri+ -j ACCEPT\n-A DOCKER-USER -i kiri+ ! -o kiri+ -m comment --comment \"kiri\" -j ACCEPT\n";
        assert_eq!(
            kiri_lines(listing),
            vec![
                ("FORWARD".to_owned(), "-o kiri+ -m comment --comment kiri -j ACCEPT".split(' ').map(String::from).collect()),
                ("DOCKER-USER".to_owned(), "-i kiri+ ! -o kiri+ -m comment --comment kiri -j ACCEPT".split(' ').map(String::from).collect()),
            ]
        );
        assert_eq!(listed_target(listing), Some("FORWARD"));
        assert!(listed_input_drop(listing));
        assert!(!listed_input_drop("-P INPUT ACCEPT\n"));
        assert!(listed_input_drop("-P INPUT ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n"));
        assert!(listed_input_drop("-P INPUT ACCEPT\n-A INPUT -j DROP\n"));
        assert!(!listed_input_drop("-P INPUT ACCEPT\n-A INPUT -s 10.0.0.1 -j DROP\n"));
        assert_eq!(listed_target("-P FORWARD DROP\n-N DOCKER-USER\n"), Some("DOCKER-USER"));
        assert_eq!(listed_target("-P FORWARD ACCEPT\n"), None);
        assert_eq!(listed_target("-P FORWARD ACCEPT\n-A FORWARD -j REJECT --reject-with icmp-host-prohibited\n"), Some("FORWARD"));
        assert_eq!(listed_target("-P FORWARD ACCEPT\n-A FORWARD -j DROP\n"), Some("FORWARD"));
        assert_eq!(listed_target("-P FORWARD ACCEPT\n-A FORWARD -s 10.0.0.1 -j DROP\n"), None);
    }

    #[test]
    fn rules_left_by_a_crashed_engine_are_reused_not_doubled() {
        let all = |chain: &str| kiri_rules().iter().map(|r| format!("-A {chain} {}\n", r.join(" "))).collect::<String>();
        let listing = format!("-P FORWARD DROP\n{}", all("FORWARD"));
        assert!(iptables_changes(&listing, Some("FORWARD"), InputAllow::None).is_empty());
        // One missing: only it is added.
        let partial: String = listing.lines().filter(|l| !l.contains("RELATED")).map(|l| format!("{l}\n")).collect();
        let changes = iptables_changes(&partial, Some("FORWARD"), InputAllow::None);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0][..3], ["-I", "FORWARD", "-i"]);
        assert!(changes[0].contains(&"RELATED,ESTABLISHED".to_owned()));
        // Stopping: all three out.
        let out = iptables_changes(&listing, None, InputAllow::None);
        assert_eq!(out.len(), 3);
        assert!(out.iter().all(|c| c[0] == "-D" && c[1] == "FORWARD"));
    }

    #[test]
    fn rules_in_the_wrong_chain_move_and_input_dns_tracks_drop_policy() {
        let all = |chain: &str| kiri_rules().iter().map(|r| format!("-A {chain} {}\n", r.join(" "))).collect::<String>();
        // Left in FORWARD; Docker came since: move to DOCKER-USER.
        let changes = iptables_changes(&all("FORWARD"), Some("DOCKER-USER"), InputAllow::None);
        assert_eq!(changes.iter().filter(|c| c[0] == "-D" && c[1] == "FORWARD").count(), 3);
        assert_eq!(changes.iter().filter(|c| c[0] == "-I" && c[1] == "DOCKER-USER").count(), 3);
        // Inserted last first, so they end up in order at the top.
        let changes = iptables_changes("-P FORWARD DROP\n", Some("FORWARD"), InputAllow::None);
        assert_eq!(changes.iter().map(|c| c[2].as_str()).collect::<Vec<_>>(), ["-o", "-i", "-i"]);
        // Old single-uplink rule left behind is replaced by `-i kiri+ ! -o kiri+`.
        let old = "-P FORWARD DROP\n-A FORWARD -i kiri+ -o eth0 -m comment --comment kiri -j ACCEPT\n";
        let changes = iptables_changes(old, Some("FORWARD"), InputAllow::None);
        assert!(changes.iter().any(|c| c[0] == "-D" && c.contains(&"eth0".to_owned())));
        assert!(changes.iter().any(|c| c[0] == "-I" && c.windows(3).any(|w| w == ["!", "-o", "kiri+"])));
        // Under ufw / INPUT DROP on IPv6 (`DnsOnly`), DNS port 53 UDP/TCP rules are added in INPUT and removed on stop.
        let dns_changes = iptables_changes("-P INPUT DROP\n-P FORWARD DROP\n", Some("FORWARD"), InputAllow::DnsOnly);
        assert_eq!(dns_changes.iter().filter(|c| c[0] == "-I" && c[1] == "INPUT").count(), 2);
        assert!(dns_changes.iter().any(|c| c[1] == "INPUT" && c.contains(&"udp".to_owned()) && c.contains(&"53".to_owned())));
        assert!(dns_changes.iter().any(|c| c[1] == "INPUT" && c.contains(&"tcp".to_owned()) && c.contains(&"53".to_owned())));
        // Once in place, no duplicate DNS or FORWARD rules are added.
        let existing = format!(
            "-P INPUT DROP\n-P FORWARD DROP\n{}{}",
            all("FORWARD"),
            dns_input_rules().iter().map(|r| format!("-A INPUT {}\n", r.join(" "))).collect::<String>()
        );
        assert!(iptables_changes(&existing, Some("FORWARD"), InputAllow::DnsOnly).is_empty());
        assert_eq!(iptables_changes(&existing, None, InputAllow::None).len(), 5);
    }

    /// Under `INPUT` `DROP` (e.g. UFW on CachyOS/Ubuntu, #1069), IPv4 `INPUT`
    /// allows Kiri's build image mirror (`tcp --dport <mirror_port>` from `kiri+`)
    /// alongside DNS (UDP/TCP 53) so BuildKit inside `kiri-build` receives fast
    /// `404` responses instead of hitting 30 s `net.Dialer` timeouts per request,
    /// rotates cleanly if `mirror-port` changes, and cleans up on stop.
    #[test]
    fn input_drop_allows_dns_and_ipv4_build_mirror_port_and_tracks_port_changes() {
        let dir = std::env::temp_dir().join(format!("kiri-fw-mirror-port-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(mirror_port_in(None), DEFAULT_MIRROR_PORT);
        assert_eq!(mirror_port_in(Some(&dir)), DEFAULT_MIRROR_PORT);
        std::fs::write(dir.join(MIRROR_PORT_FILE), "47392\n").unwrap();
        assert_eq!(mirror_port_in(Some(&dir)), 47_392);
        std::fs::write(dir.join(MIRROR_PORT_FILE), "0\n").unwrap();
        assert_eq!(mirror_port_in(Some(&dir)), DEFAULT_MIRROR_PORT);
        std::fs::write(dir.join(MIRROR_PORT_FILE), "garbage\n").unwrap();
        assert_eq!(mirror_port_in(Some(&dir)), DEFAULT_MIRROR_PORT);
        let _ = std::fs::remove_dir_all(&dir);

        let all_fwd = kiri_rules().iter().map(|r| format!("-A FORWARD {}\n", r.join(" "))).collect::<String>();
        let v4_changes = iptables_changes("-P INPUT DROP\n-P FORWARD DROP\n", Some("FORWARD"), InputAllow::DnsAndMirror(47_391));
        let input_inserts: Vec<&Vec<String>> = v4_changes.iter().filter(|c| c[0] == "-I" && c[1] == "INPUT").collect();
        assert_eq!(input_inserts.len(), 3);
        // Inserted in reverse order (`[tcp 47391, tcp 53, udp 53]`) so final order at head is `[udp 53, tcp 53, tcp 47391]`.
        assert!(input_inserts[0].windows(2).any(|w| w == ["--dport", "47391"]));
        assert!(input_inserts[1].windows(4).any(|w| w == ["-p", "tcp", "-m", "tcp"]) && input_inserts[1].windows(2).any(|w| w == ["--dport", "53"]));
        assert!(input_inserts[2].windows(4).any(|w| w == ["-p", "udp", "-m", "udp"]) && input_inserts[2].windows(2).any(|w| w == ["--dport", "53"]));
        for c in &input_inserts {
            assert!(c.windows(2).any(|w| w == ["-i", "kiri+"]), "every INPUT rule must scope to -i kiri+");
        }

        let with_47391 = format!(
            "-P INPUT DROP\n-P FORWARD DROP\n{}{}",
            all_fwd,
            input_rules_for(InputAllow::DnsAndMirror(47_391)).iter().map(|r| format!("-A INPUT {}\n", r.join(" "))).collect::<String>()
        );
        assert!(iptables_changes(&with_47391, Some("FORWARD"), InputAllow::DnsAndMirror(47_391)).is_empty());

        // Rotating mirror port from 47391 to 51234 deletes only 47391 and inserts 51234.
        let rotated = iptables_changes(&with_47391, Some("FORWARD"), InputAllow::DnsAndMirror(51_234));
        assert_eq!(rotated.len(), 2, "{rotated:?}");
        assert!(rotated[0][0] == "-D" && rotated[0][1] == "INPUT" && rotated[0].contains(&"47391".to_owned()));
        assert!(rotated[1][0] == "-I" && rotated[1][1] == "INPUT" && rotated[1].contains(&"51234".to_owned()));

        // Stop removes all 3 FORWARD + 3 INPUT rules.
        assert_eq!(iptables_changes(&with_47391, None, InputAllow::None).len(), 6);
    }

    #[test]
    fn advice_for_an_nftables_conf_uses_non_kiri_uplinks() {
        let a = foreign_advice(1, "filter", "forward");
        assert!(a.contains("nft insert rule inet filter forward iifname \"kiri*\" oifname != \"kiri*\" accept"));
        assert!(a.contains("nft insert rule inet filter forward iifname \"kiri*\" ct state established,related accept"));
        assert!(a.contains("nft insert rule inet filter forward oifname \"kiri*\" accept"));
        assert!(foreign_advice(10, "f", "fwd").contains("nft insert rule ip6 f fwd iifname \"kiri*\" oifname != \"kiri*\" accept"));
    }

    #[test]
    fn forwarding_blocked_reflects_foreign_iptables_or_firewalld_block() {
        assert!(!compute_forwarding_blocked(false, false, false));
        assert!(compute_forwarding_blocked(true, false, false));
        assert!(compute_forwarding_blocked(false, true, false));
        assert!(compute_forwarding_blocked(false, false, true));
    }

    #[test]
    fn nat_masq_changes_syncs_and_cleans_postrouting_idempotently() {
        let s1 = [([172, 17, 0, 0], 16)];
        let s2 = [([172, 17, 0, 0], 16), ([172, 18, 0, 0], 16)];
        let empty = "-P POSTROUTING ACCEPT\n-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE\n";
        let add = nat_masq_changes(empty, &s1);
        assert_eq!(
            add,
            vec![
                vec!["-A", "POSTROUTING", "-s", "172.17.0.0/16", "!", "-o", "kiri+", "-m", "comment", "--comment", "kiri", "-j", "MASQUERADE"],
                vec!["-A", "POSTROUTING", "-s", "172.17.0.0/16", "-o", "kiri+", "-m", "conntrack", "--ctstate", "DNAT", "-m", "comment", "--comment", "kiri", "-j", "MASQUERADE"],
            ]
        );

        let with_s1 = format!(
            "{empty}\
             -A POSTROUTING -s 172.17.0.0/16 ! -o kiri+ -m comment --comment \"kiri\" -j MASQUERADE\n\
             -A POSTROUTING -s 172.17.0.0/16 -o kiri+ -m conntrack --ctstate DNAT -m comment --comment \"kiri\" -j MASQUERADE\n"
        );
        assert!(nat_masq_changes(&with_s1, &s1).is_empty(), "already synced listing must produce zero mutations");

        let grow = nat_masq_changes(&with_s1, &s2);
        assert_eq!(grow.len(), 2);
        assert_eq!(grow[0][0], "-A");
        assert_eq!(grow[0][3], "172.18.0.0/16");
        assert_eq!(grow[1][0], "-A");
        assert_eq!(grow[1][3], "172.18.0.0/16");

        let stop = nat_masq_changes(&with_s1, &[]);
        assert_eq!(
            stop,
            vec![
                vec!["-D", "POSTROUTING", "-s", "172.17.0.0/16", "!", "-o", "kiri+", "-m", "comment", "--comment", "kiri", "-j", "MASQUERADE"],
                vec!["-D", "POSTROUTING", "-s", "172.17.0.0/16", "-o", "kiri+", "-m", "conntrack", "--ctstate", "DNAT", "-m", "comment", "--comment", "kiri", "-j", "MASQUERADE"],
            ]
        );
    }

    /// Real Linux network-namespace packet-forwarding test (#761, #1100, #1069):
    /// reproduces WSL 2 `kiri-linux` and UFW hosts (`FORWARD` policy `DROP`,
    /// `DOCKER-USER`, `INPUT` policy `DROP`, `bridge-nf-call-iptables = 1`) and
    /// `ip nat`, with no `/sbin/iptables` binary installed.
    #[test]
    fn wsl_nft_docker_user_and_input_drop_forwarding_without_iptables_binary() {
        use std::io::{Read, Write};
        use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
        use std::sync::atomic::Ordering;
        use std::time::{Duration, Instant};
        use super::super::{net, sys};

        if unsafe { libc::geteuid() } != 0 {
            return;
        }

        let spawn_netns_holder = || -> (libc::pid_t, std::fs::File) {
            let mut pipe = [0; 2];
            assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0);
            if pid == 0 {
                unsafe {
                    libc::close(pipe[0]);
                    if libc::unshare(libc::CLONE_NEWNET) != 0 {
                        libc::_exit(1);
                    }
                    let _ = libc::write(pipe[1], b"1".as_ptr().cast(), 1);
                    libc::close(pipe[1]);
                    loop {
                        libc::pause();
                    }
                }
            }
            unsafe { libc::close(pipe[1]) };
            let mut b = [0u8; 1];
            assert_eq!(unsafe { libc::read(pipe[0], b.as_mut_ptr().cast(), 1) }, 1);
            unsafe { libc::close(pipe[0]) };
            let ns = std::fs::File::open(format!("/proc/{pid}/ns/net")).expect("open child netns");
            (pid, ns)
        };

        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe {
                libc::alarm(25);
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    libc::_exit(2);
                }
            }
            netlink::reset_own_netns_cache();
            *STATE.lock().unwrap_or_else(|e| e.into_inner()) = None;
            FORCE_NO_IPTABLES.store(true, Ordering::SeqCst);
            let agent_dir = std::env::temp_dir().join(format!("kiri-netns-agent-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&agent_dir);
            std::fs::create_dir_all(&agent_dir).unwrap();
            *TEST_HOST_DIR.lock().unwrap_or_else(|e| e.into_inner()) = Some(agent_dir.clone());

            let _ = std::process::Command::new("modprobe").arg("br_netfilter").status();
            sys::write_file("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
            let bridge_nf_path = Path::new("/proc/sys/net/bridge/bridge-nf-call-iptables");
            let bridge_nf_active = bridge_nf_path.exists() && sys::write_file("/proc/sys/net/bridge/bridge-nf-call-iptables", "1").is_ok();

            let (up_pid, up_ns) = spawn_netns_holder();
            let (c1_pid, c1_ns) = spawn_netns_holder();
            let (c2_pid, c2_ns) = spawn_netns_holder();

            // Uplink veth pair: eth0 (192.0.2.1/24) in host netns <-> up0 (192.0.2.2/24) in up_ns.
            // Note up_ns has NO route back to 10.89.7.0/24, so egress TCP only succeeds when masqueraded!
            let mut nl = netlink::Netlink::open(libc::NETLINK_ROUTE).unwrap();
            netlink::set_up(&mut nl, 1).unwrap();
            netlink::create_veth_pair(&mut nl, "eth0", &up_ns, "up0").unwrap();
            let eth0 = netlink::index_of("eth0").unwrap();
            netlink::add_address(&mut nl, eth0, [192, 0, 2, 1], 24).unwrap();
            netlink::set_up(&mut nl, eth0).unwrap();
            netlink::add_default_route(&mut nl, eth0, [192, 0, 2, 2]).unwrap();
            netlink::in_netns(&up_ns, || {
                let mut unl = netlink::Netlink::open(libc::NETLINK_ROUTE)?;
                netlink::set_up(&mut unl, 1)?;
                let up0 = netlink::index_of("up0")?;
                netlink::add_address(&mut unl, up0, [192, 0, 2, 2], 24)?;
                netlink::set_up(&mut unl, up0)
            })
            .unwrap();

            // Attach two containers on kiri7 (10.89.7.1/24) and install Kiri's ip kiri NAT/forward table.
            let mut bridges = net::Bridges::default();
            net::attach_container(&mut bridges, "kiri7", "kv7a", c1_pid, None, [10, 89, 7, 2], 24, [10, 89, 7, 1], None, None, net::Plug::default()).unwrap();
            net::attach_container(&mut bridges, "kiri7", "kv7b", c2_pid, None, [10, 89, 7, 3], 24, [10, 89, 7, 1], None, None, net::Plug::default()).unwrap();
            netlink::install_nat_full(
                0,
                net::HOST_ADDR,
                net::HOST_RELAY_PORT,
                false,
                &[],
                [0; 4],
                &["kiri7".to_owned()],
                &[],
                None,
                0,
                &[],
                &[],
                None,
                &[([10, 89, 7, 0], 24)],
                true,
            )
            .unwrap();

            // Install Docker Desktop / UFW's `ip filter` (FORWARD DROP -> DOCKER-USER, INPUT DROP) + `ip nat`.
            netlink::install_test_docker_filter(true, true, true).unwrap();

            let up_listener = netlink::in_netns(&up_ns, || TcpListener::bind("192.0.2.2:18080")).unwrap();
            up_listener.set_nonblocking(true).unwrap();
            let c2_listener = netlink::in_netns(&c2_ns, || TcpListener::bind("10.89.7.3:16379")).unwrap();
            c2_listener.set_nonblocking(true).unwrap();
            let gw_dns_udp = UdpSocket::bind("10.89.7.1:53").unwrap();
            gw_dns_udp.set_read_timeout(Some(Duration::from_millis(150))).unwrap();
            let gw_dns_tcp = TcpListener::bind("10.89.7.1:53").unwrap();
            gw_dns_tcp.set_nonblocking(true).unwrap();
            let gw_mirror_tcp = TcpListener::bind(("10.89.7.1", DEFAULT_MIRROR_PORT)).unwrap();
            gw_mirror_tcp.set_nonblocking(true).unwrap();
            let gw_mirror_alt = TcpListener::bind("10.89.7.1:47399").unwrap();
            gw_mirror_alt.set_nonblocking(true).unwrap();
            let gw_other_udp = UdpSocket::bind("10.89.7.1:19999").unwrap();
            gw_other_udp.set_read_timeout(Some(Duration::from_millis(120))).unwrap();
            let gw_other_tcp = TcpListener::bind("10.89.7.1:19999").unwrap();
            gw_other_tcp.set_nonblocking(true).unwrap();

            let up_addr = SocketAddr::from(([192, 0, 2, 2], 18080));
            let c2_addr = SocketAddr::from(([10, 89, 7, 3], 16379));
            let gw_dns_addr = SocketAddr::from(([10, 89, 7, 1], 53));
            let gw_mirror_addr = SocketAddr::from(([10, 89, 7, 1], DEFAULT_MIRROR_PORT));
            let gw_mirror_alt_addr = SocketAddr::from(([10, 89, 7, 1], 47_399));
            let gw_other_addr = SocketAddr::from(([10, 89, 7, 1], 19_999));

            // Before `firewall::sync`: egress, gateway DNS, and Kiri's build mirror port are all dropped!
            assert!(
                netlink::in_netns(&c1_ns, || TcpStream::connect_timeout(&up_addr, Duration::from_millis(150))).is_err(),
                "egress must be dropped before firewall::sync"
            );
            assert!(
                netlink::in_netns(&c1_ns, || TcpStream::connect_timeout(&gw_mirror_addr, Duration::from_millis(150))).is_err(),
                "build mirror port 47391 must be dropped under INPUT DROP before firewall::sync"
            );
            if bridge_nf_active {
                assert!(
                    netlink::in_netns(&c1_ns, || TcpStream::connect_timeout(&c2_addr, Duration::from_millis(150))).is_err(),
                    "same-bridge traffic must be dropped before firewall::sync when bridge-nf-call-iptables=1"
                );
            }
            let c1_udp = netlink::in_netns(&c1_ns, || UdpSocket::bind("10.89.7.2:0")).unwrap();
            c1_udp.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
            c1_udp.send_to(b"pre", gw_dns_addr).unwrap();
            let mut dbuf = [0u8; 16];
            assert!(gw_dns_udp.recv_from(&mut dbuf).is_err(), "gateway UDP 53 must be dropped under INPUT DROP before sync");

            // Sync with no iptables binary: Kiri installs rules directly via NETLINK_NETFILTER.
            sync(Why::Start, |_| {});
            assert!(!forwarding_blocked(), "forwarding must not be marked blocked after netlink filter sync");
            assert_eq!(netlink::rules_with(NFPROTO_IPV4, "filter", DOCKER_USER, b"kiri\0").unwrap(), 3);
            assert_eq!(netlink::rules_with(NFPROTO_IPV4, "filter", INPUT, b"kiri\0").unwrap(), 3);

            // 1) Same-bridge Container A (10.89.7.2) -> Container B (10.89.7.3) TCP echo succeeds.
            let mut c1_to_c2 = netlink::in_netns(&c1_ns, || TcpStream::connect_timeout(&c2_addr, Duration::from_secs(2))).expect("container-to-container TCP");
            c1_to_c2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let (mut c2_peer, c2_from) = c2_listener.accept().expect("c2 accept");
            assert_eq!(c2_from.ip(), Ipv4Addr::new(10, 89, 7, 2));
            c2_peer.set_nonblocking(false).unwrap();
            c2_peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            c1_to_c2.write_all(b"ping-peer").unwrap();
            let mut buf9 = [0u8; 9];
            c2_peer.read_exact(&mut buf9).unwrap();
            assert_eq!(&buf9, b"ping-peer");
            c2_peer.write_all(b"pong-peer").unwrap();
            c1_to_c2.read_exact(&mut buf9).unwrap();
            assert_eq!(&buf9, b"pong-peer");

            // 2) Container A (10.89.7.2) -> Uplink peer (192.0.2.2) TCP echo via NAT masquerade succeeds.
            let mut c1_to_up = netlink::in_netns(&c1_ns, || TcpStream::connect_timeout(&up_addr, Duration::from_secs(2))).expect("container egress TCP");
            c1_to_up.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let (mut up_peer, up_from) = up_listener.accept().expect("uplink accept");
            assert_eq!(up_from.ip(), Ipv4Addr::new(192, 0, 2, 1), "egress source IP must be masqueraded to host uplink");
            up_peer.set_nonblocking(false).unwrap();
            up_peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            c1_to_up.write_all(b"ping-wan!").unwrap();
            up_peer.read_exact(&mut buf9).unwrap();
            assert_eq!(&buf9, b"ping-wan!");
            up_peer.write_all(b"pong-wan!").unwrap();
            c1_to_up.read_exact(&mut buf9).unwrap();
            assert_eq!(&buf9, b"pong-wan!");

            // 3) Container A -> Gateway DNS (UDP/TCP 53) and build mirror (TCP 47391) succeed immediately under INPUT DROP (#1069),
            // while arbitrary host ports (19999 UDP/TCP and 47399 TCP) remain blocked.
            gw_dns_udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            c1_udp.send_to(b"dns-q", gw_dns_addr).unwrap();
            let (n, dns_from) = gw_dns_udp.recv_from(&mut dbuf).expect("gateway UDP 53 recv");
            assert_eq!(&dbuf[..n], b"dns-q");
            gw_dns_udp.send_to(b"dns-a", dns_from).unwrap();
            let (n, _) = c1_udp.recv_from(&mut dbuf).expect("container UDP 53 reply");
            assert_eq!(&dbuf[..n], b"dns-a");

            let mut c1_dns_tcp = netlink::in_netns(&c1_ns, || TcpStream::connect_timeout(&gw_dns_addr, Duration::from_secs(2))).expect("gateway TCP 53");
            c1_dns_tcp.write_all(b"tcp53").unwrap();
            let (mut gw_tcp_peer, _) = gw_dns_tcp.accept().expect("gateway TCP 53 accept");
            gw_tcp_peer.set_nonblocking(false).unwrap();
            gw_tcp_peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut buf5 = [0u8; 5];
            gw_tcp_peer.read_exact(&mut buf5).unwrap();
            assert_eq!(&buf5, b"tcp53");

            let t_mirror = Instant::now();
            let mut c1_mirror = netlink::in_netns(&c1_ns, || TcpStream::connect_timeout(&gw_mirror_addr, Duration::from_secs(1))).expect("gateway TCP 47391 mirror");
            c1_mirror.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            c1_mirror.write_all(b"HEAD /v2/ HTTP/1.1\r\n\r\n").unwrap();
            let (mut gw_mirror_peer, _) = gw_mirror_tcp.accept().expect("gateway TCP 47391 accept");
            gw_mirror_peer.set_nonblocking(false).unwrap();
            gw_mirror_peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut req_buf = [0u8; 22];
            gw_mirror_peer.read_exact(&mut req_buf).unwrap();
            gw_mirror_peer.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").unwrap();
            drop(gw_mirror_peer);
            let mut mresp = String::new();
            c1_mirror.read_to_string(&mut mresp).unwrap();
            assert!(mresp.starts_with("HTTP/1.1 404 Not Found"), "{mresp}");
            assert!(t_mirror.elapsed() < Duration::from_millis(500), "mirror probe must finish sub-second, took {:?}", t_mirror.elapsed());

            c1_udp.send_to(b"nope", gw_other_addr).unwrap();
            assert!(gw_other_udp.recv_from(&mut dbuf).is_err(), "non-DNS UDP host ports must remain blocked under INPUT DROP");
            assert!(
                netlink::in_netns(&c1_ns, || TcpStream::connect_timeout(&gw_other_addr, Duration::from_millis(120))).is_err(),
                "non-mirror TCP host ports must remain blocked under INPUT DROP"
            );
            let _ = gw_other_tcp.accept();
            assert!(
                netlink::in_netns(&c1_ns, || TcpStream::connect_timeout(&gw_mirror_alt_addr, Duration::from_millis(120))).is_err(),
                "unconfigured port 47399 must be blocked before mirror-port rotation"
            );

            // 3b) Dynamic mirror-port rotation (`mirror-port` -> 47399): 47399 opens and 47391 closes again.
            std::fs::write(agent_dir.join(MIRROR_PORT_FILE), "47399\n").unwrap();
            sync(Why::Bridge, |_| {});
            assert_eq!(netlink::rules_with(NFPROTO_IPV4, "filter", INPUT, b"kiri\0").unwrap(), 3);
            assert!(
                netlink::in_netns(&c1_ns, || TcpStream::connect_timeout(&gw_mirror_alt_addr, Duration::from_secs(1))).is_ok(),
                "rotated mirror port 47399 must open after Why::Bridge"
            );
            let _ = gw_mirror_alt.accept();
            assert!(
                netlink::in_netns(&c1_ns, || TcpStream::connect_timeout(&gw_mirror_addr, Duration::from_millis(120))).is_err(),
                "old mirror port 47391 must close after mirror-port rotation"
            );

            // 4) Re-sync on Event and Bridge is idempotent (never doubles rules).
            sync(Why::Event, |_| {});
            sync(Why::Bridge, |_| {});
            assert_eq!(netlink::rules_with(NFPROTO_IPV4, "filter", DOCKER_USER, b"kiri\0").unwrap(), 3);
            assert_eq!(netlink::rules_with(NFPROTO_IPV4, "filter", INPUT, b"kiri\0").unwrap(), 3);

            // 5) `Why::Stop` removes every Kiri rule from DOCKER-USER and INPUT, and forwarding is dropped again.
            drop(c1_to_c2);
            drop(c2_peer);
            drop(c1_to_up);
            drop(up_peer);
            sync(Why::Stop, |_| {});
            assert_eq!(netlink::rules_with(NFPROTO_IPV4, "filter", DOCKER_USER, b"kiri").unwrap(), 0);
            assert_eq!(netlink::rules_with(NFPROTO_IPV4, "filter", FORWARD, b"kiri").unwrap(), 0);
            assert_eq!(netlink::rules_with(NFPROTO_IPV4, "filter", INPUT, b"kiri").unwrap(), 0);
            assert!(
                netlink::in_netns(&c1_ns, || TcpStream::connect_timeout(&up_addr, Duration::from_millis(150))).is_err(),
                "egress must be dropped again after Why::Stop"
            );

            // 6) Target migration: starts in `FORWARD` (no `DOCKER-USER`), then moves cleanly to `DOCKER-USER` when Docker appears.
            netlink::install_test_docker_filter(false, false, false).unwrap();
            sync(Why::Start, |_| {});
            assert_eq!(netlink::rules_with(NFPROTO_IPV4, "filter", FORWARD, b"kiri\0").unwrap(), 3);
            assert!(netlink::in_netns(&c1_ns, || TcpStream::connect_timeout(&up_addr, Duration::from_secs(2))).is_ok());

            netlink::install_test_docker_filter(true, false, false).unwrap();
            // Simulate a crashed engine having left rules in FORWARD while DOCKER-USER also exists.
            netlink::sync_filter_rules(NFPROTO_IPV4, Some(FORWARD), false, None).unwrap();
            assert_eq!(netlink::rules_with(NFPROTO_IPV4, "filter", FORWARD, b"kiri\0").unwrap(), 3);
            sync(Why::Start, |_| {});
            assert_eq!(netlink::rules_with(NFPROTO_IPV4, "filter", FORWARD, b"kiri").unwrap(), 0, "stale FORWARD rules removed when moving to DOCKER-USER");
            assert_eq!(netlink::rules_with(NFPROTO_IPV4, "filter", DOCKER_USER, b"kiri\0").unwrap(), 3);
            assert!(netlink::in_netns(&c1_ns, || TcpStream::connect_timeout(&up_addr, Duration::from_secs(2))).is_ok());

            sync(Why::Stop, |_| {});
            assert_eq!(netlink::rules_with(NFPROTO_IPV4, "filter", DOCKER_USER, b"kiri").unwrap(), 0);
            let _ = std::fs::remove_dir_all(&agent_dir);

            unsafe {
                libc::kill(up_pid, libc::SIGKILL);
                libc::kill(c1_pid, libc::SIGKILL);
                libc::kill(c2_pid, libc::SIGKILL);
                libc::_exit(0);
            }
        }

        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0, "netns firewall test child failed: {status:#x}");
    }
}
