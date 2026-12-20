//! Built-in `docker-credential-osxkeychain` multicall helper (#1450).
//!
//! When `kiri` is invoked via a symlink named `docker-credential-osxkeychain`,
//! it implements the Docker credential helper protocol (`store`, `get`,
//! `erase`, `list`, `version`) backed by the macOS login Keychain using the
//! same `kSecClassInternetPassword` / `"Docker Credentials"` item layout as
//! upstream `docker-credential-osxkeychain` and `ui/logins.rs`.

use std::collections::BTreeMap;
#[cfg(target_os = "macos")]
use std::io;
use std::io::{Read, Write};
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::ExitCode;

use serde::{Deserialize, Serialize};

/// Error text Docker CLI matches to distinguish "not logged in" from a real
/// keychain failure (`docker-credential-helpers/credentials/error.go`).
pub const ERR_NOT_FOUND: &str = "credentials not found in native keychain";

/// Keychain label shared with upstream `docker-credential-osxkeychain` and
/// `crates/kiri/src/ui/logins.rs`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const LABEL: &str = "Docker Credentials";

/// Cap stdin reads so malformed callers cannot force unbounded allocation.
const MAX_STDIN: u64 = 1024 * 1024;

const USAGE: &str = "Usage: docker-credential-osxkeychain <store|get|erase|list|version>";

/// Detects multicall invocation as `docker-credential-osxkeychain`.
pub fn multicall_name(argv0: Option<&str>) -> Option<&'static str> {
    let raw = argv0?;
    let name = Path::new(raw).file_name()?.to_str()?;
    if name == "docker-credential-osxkeychain" {
        Some("docker-credential-osxkeychain")
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    Http,
    Https,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ParsedServer {
    pub protocol: Protocol,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
}

impl ParsedServer {
    /// Formats a parsed server URL the way upstream `docker-credential-osxkeychain`
    /// formats keys in `list` output.
    pub fn to_url(&self) -> String {
        let scheme = match self.protocol {
            Protocol::Http => "http://",
            Protocol::Https => "https://",
        };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.port.filter(|&p| p != 0) {
            Some(p) => format!("{scheme}{host}:{p}{}", self.path),
            None => format!("{scheme}{host}{}", self.path),
        }
    }

    /// Legacy host string as earlier `ui/logins.rs` wrote into `kSecAttrServer`
    /// (with `:port` included in the server attribute and no `kSecAttrPort`).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn legacy_host_with_port(&self) -> Option<String> {
        let p = self.port.filter(|&p| p != 0)?;
        if self.host.contains(':') {
            Some(format!("[{}]:{p}", self.host))
        } else {
            Some(format!("{}:{p}", self.host))
        }
    }
}

/// Parses a Docker registry `ServerURL` into Keychain internet-password
/// components, matching upstream `docker-credential-osxkeychain`.
pub fn parse_server_url(raw: &str) -> Result<ParsedServer, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("no server URL".to_owned());
    }
    let (protocol, rest) = if let Some(r) = s.strip_prefix("http://") {
        (Protocol::Http, r)
    } else if let Some(r) = s.strip_prefix("https://") {
        (Protocol::Https, r)
    } else if s.contains("://") {
        return Err(format!("unsupported URL scheme in {s:?}"));
    } else {
        (Protocol::Https, s)
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    // Strip any accidental query or fragment on host-only URLs without a path.
    let authority = authority.split(['?', '#']).next().unwrap_or(authority);
    if authority.is_empty() {
        return Err(format!("missing host in {s:?}"));
    }
    let (host_raw, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close) = after_open.find(']') else {
            return Err(format!("unclosed IPv6 host in {s:?}"));
        };
        let host = &after_open[..close];
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            let parsed: u16 = p.parse().map_err(|_| format!("invalid port in {s:?}"))?;
            (parsed != 0).then_some(parsed)
        } else {
            return Err(format!("invalid host/port in {s:?}"));
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let parsed: u16 = p.parse().map_err(|_| format!("invalid port in {s:?}"))?;
        (h, (parsed != 0).then_some(parsed))
    } else {
        (authority, None)
    };
    let host = host_raw.trim().to_owned();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err(format!("invalid host in {s:?}"));
    }
    Ok(ParsedServer {
        protocol,
        host,
        port,
        path: path.to_owned(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    #[serde(rename = "ServerURL", default)]
    pub server_url: String,
    #[serde(rename = "Username", default)]
    pub username: String,
    #[serde(rename = "Secret", default)]
    pub secret: String,
}

/// Abstract credential store so protocol handling is tested deterministically
/// on every OS without touching the user's login Keychain.
pub trait Store {
    fn store(&mut self, server: &ParsedServer, username: &str, secret: &str) -> Result<(), String>;
    fn get(&mut self, server: &ParsedServer) -> Result<Option<(String, String)>, String>;
    fn erase(&mut self, server: &ParsedServer) -> Result<(), String>;
    fn list(&mut self) -> Result<BTreeMap<String, String>, String>;
}

fn read_limited(mut r: impl Read) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    r.by_ref()
        .take(MAX_STDIN + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading stdin: {e}"))?;
    if buf.len() as u64 > MAX_STDIN {
        return Err("input exceeds 1 MiB limit".to_owned());
    }
    Ok(buf)
}

/// Executes one Docker credential helper command (`store`, `get`, `erase`,
/// `list`, `version`). Per the Docker credential helper contract, both normal
/// JSON payloads and error messages are written to `stdout`.
pub fn dispatch<S: Store>(args: &[String], stdin: impl Read, mut stdout: impl Write, store: &mut S) -> bool {
    let Some(cmd) = args.first().map(String::as_str) else {
        let _ = writeln!(stdout, "{USAGE}");
        return false;
    };
    let res: Result<(), String> = match cmd {
        "version" => {
            let _ = writeln!(stdout, "docker-credential-osxkeychain (kiri {})", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "store" => (|| {
            let raw = read_limited(stdin)?;
            let creds: Credentials = serde_json::from_slice(&raw).map_err(|e| format!("invalid credentials JSON: {e}"))?;
            if creds.username.is_empty() {
                return Err("no username".to_owned());
            }
            let server = parse_server_url(&creds.server_url)?;
            store.store(&server, &creds.username, &creds.secret)
        })(),
        "get" => (|| {
            let raw = read_limited(stdin)?;
            let url = String::from_utf8(raw).map_err(|_| "server URL is not valid UTF-8".to_owned())?;
            let trimmed = url.trim();
            let server = parse_server_url(trimmed)?;
            let Some((username, secret)) = store.get(&server)? else {
                return Err(ERR_NOT_FOUND.to_owned());
            };
            let payload = Credentials {
                server_url: trimmed.to_owned(),
                username,
                secret,
            };
            serde_json::to_writer(&mut stdout, &payload).map_err(|e| format!("failed encoding response: {e}"))?;
            let _ = writeln!(stdout);
            Ok(())
        })(),
        "erase" => (|| {
            let raw = read_limited(stdin)?;
            let url = String::from_utf8(raw).map_err(|_| "server URL is not valid UTF-8".to_owned())?;
            let server = parse_server_url(url.trim())?;
            store.erase(&server)
        })(),
        "list" => (|| {
            let entries = store.list()?;
            serde_json::to_writer(&mut stdout, &entries).map_err(|e| format!("failed encoding response: {e}"))?;
            let _ = writeln!(stdout);
            Ok(())
        })(),
        _ => Err(USAGE.to_owned()),
    };
    match res {
        Ok(()) => true,
        Err(msg) => {
            let _ = writeln!(stdout, "{msg}");
            false
        }
    }
}

#[cfg(target_os = "macos")]
pub fn run_cli(args: &[String]) -> ExitCode {
    let mut store = mac::Keychain;
    let ok = dispatch(args, io::stdin().lock(), io::stdout().lock(), &mut store);
    if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// macOS login Keychain backend via `Security.framework`.
#[cfg(target_os = "macos")]
pub(crate) mod mac {
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::ptr::null;

    use super::{LABEL, ParsedServer, Protocol, Store, parse_server_url};

    pub(crate) type Ref = *const c_void;
    const UTF8: u32 = 0x0800_0100;
    const CF_NUMBER_SINT32: isize = 3;
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
    const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeDictionaryKeyCallBacks: u8;
        static kCFTypeDictionaryValueCallBacks: u8;
        static kCFBooleanTrue: Ref;
        fn CFDictionaryCreate(alloc: Ref, keys: *const Ref, values: *const Ref, n: isize, kcb: *const u8, vcb: *const u8) -> Ref;
        fn CFDictionaryGetValue(d: Ref, key: Ref) -> Ref;
        fn CFStringCreateWithBytes(alloc: Ref, bytes: *const u8, n: isize, encoding: u32, external: u8) -> Ref;
        fn CFStringGetLength(s: Ref) -> isize;
        fn CFStringGetCString(s: Ref, buf: *mut u8, size: isize, encoding: u32) -> u8;
        fn CFDataCreate(alloc: Ref, bytes: *const u8, n: isize) -> Ref;
        fn CFDataGetLength(d: Ref) -> isize;
        fn CFDataGetBytePtr(d: Ref) -> *const u8;
        fn CFNumberCreate(alloc: Ref, the_type: isize, value_ptr: *const c_void) -> Ref;
        fn CFNumberGetValue(number: Ref, the_type: isize, value_ptr: *mut c_void) -> u8;
        fn CFArrayGetCount(a: Ref) -> isize;
        fn CFArrayGetValueAtIndex(a: Ref, i: isize) -> Ref;
        fn CFEqual(a: Ref, b: Ref) -> u8;
        fn CFGetTypeID(r: Ref) -> usize;
        fn CFStringGetTypeID() -> usize;
        fn CFDataGetTypeID() -> usize;
        fn CFNumberGetTypeID() -> usize;
        fn CFArrayGetTypeID() -> usize;
        fn CFDictionaryGetTypeID() -> usize;
        fn CFRelease(r: Ref);
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecClass: Ref;
        static kSecClassInternetPassword: Ref;
        static kSecAttrServer: Ref;
        static kSecAttrPort: Ref;
        static kSecAttrPath: Ref;
        static kSecAttrProtocol: Ref;
        static kSecAttrProtocolHTTP: Ref;
        static kSecAttrProtocolHTTPS: Ref;
        static kSecAttrAccount: Ref;
        static kSecAttrLabel: Ref;
        static kSecValueData: Ref;
        static kSecReturnData: Ref;
        static kSecReturnAttributes: Ref;
        static kSecMatchLimit: Ref;
        static kSecMatchLimitOne: Ref;
        static kSecMatchLimitAll: Ref;
        fn SecItemAdd(attributes: Ref, result: *mut Ref) -> i32;
        fn SecItemCopyMatching(query: Ref, result: *mut Ref) -> i32;
        fn SecItemUpdate(query: Ref, attributes_to_update: Ref) -> i32;
        fn SecItemDelete(query: Ref) -> i32;
    }

    /// A Core Foundation object of ours, released when dropped.
    pub(crate) struct Cf(pub(crate) Ref);

    impl Drop for Cf {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: object owned by this wrapper.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    pub(crate) fn cf_str(s: &str) -> Cf {
        // SAFETY: valid UTF-8 byte slice and length.
        Cf(unsafe { CFStringCreateWithBytes(null(), s.as_ptr(), s.len() as isize, UTF8, 0) })
    }

    pub(crate) fn cf_data(b: &[u8]) -> Cf {
        // SAFETY: valid byte slice and length; CFData copies bytes.
        Cf(unsafe { CFDataCreate(null(), b.as_ptr(), b.len() as isize) })
    }

    fn cf_i32(v: i32) -> Cf {
        // SAFETY: `v` points to a valid 32-bit signed integer for the call.
        Cf(unsafe { CFNumberCreate(null(), CF_NUMBER_SINT32, (&raw const v).cast()) })
    }

    /// A dictionary of CF values; it retains them, so they may go after.
    pub(crate) fn cf_dict(pairs: &[(Ref, Ref)]) -> Cf {
        let keys: Vec<Ref> = pairs.iter().map(|p| p.0).collect();
        let values: Vec<Ref> = pairs.iter().map(|p| p.1).collect();
        // SAFETY: parallel arrays of `pairs.len()` CFTypeRefs with standard callbacks.
        Cf(unsafe {
            CFDictionaryCreate(
                null(),
                keys.as_ptr(),
                values.as_ptr(),
                pairs.len() as isize,
                &raw const kCFTypeDictionaryKeyCallBacks,
                &raw const kCFTypeDictionaryValueCallBacks,
            )
        })
    }

    pub(crate) fn read_str(r: Ref) -> Option<String> {
        // SAFETY: type-checked before reading as CFString.
        unsafe {
            if r.is_null() || CFGetTypeID(r) != CFStringGetTypeID() {
                return None;
            }
            let mut buf = vec![0u8; CFStringGetLength(r) as usize * 4 + 1];
            if CFStringGetCString(r, buf.as_mut_ptr(), buf.len() as isize, UTF8) == 0 {
                return None;
            }
            buf.truncate(buf.iter().position(|&b| b == 0).unwrap_or(buf.len()));
            String::from_utf8(buf).ok()
        }
    }

    pub(crate) fn read_bytes(r: Ref) -> Option<Vec<u8>> {
        // SAFETY: type-checked before reading as CFData.
        unsafe {
            if r.is_null() || CFGetTypeID(r) != CFDataGetTypeID() {
                return None;
            }
            let n = CFDataGetLength(r) as usize;
            Some(if n == 0 { Vec::new() } else { std::slice::from_raw_parts(CFDataGetBytePtr(r), n).to_vec() })
        }
    }

    fn read_port(r: Ref) -> Option<u16> {
        // SAFETY: type-checked before reading as CFNumber.
        unsafe {
            if r.is_null() || CFGetTypeID(r) != CFNumberGetTypeID() {
                return None;
            }
            let mut v: i32 = 0;
            if CFNumberGetValue(r, CF_NUMBER_SINT32, (&raw mut v).cast()) == 0 {
                return None;
            }
            u16::try_from(v).ok().filter(|&p| p != 0)
        }
    }

    fn proto_ref(p: Protocol) -> Ref {
        // SAFETY: reading Security.framework constant references.
        unsafe {
            match p {
                Protocol::Http => kSecAttrProtocolHTTP,
                Protocol::Https => kSecAttrProtocolHTTPS,
            }
        }
    }

    /// Queries a single matching item (`kSecMatchLimitOne`, since macOS refuses
    /// `kSecMatchLimitAll` together with `kSecReturnData` with `errSecParam`).
    /// Verifies the returned item's port and path match `want_port`/`want_path`.
    fn copy_one_matching(pairs: &[(Ref, Ref)], want_port: Option<u16>, want_path: &str) -> Result<Option<(String, String)>, String> {
        let mut q = pairs.to_vec();
        // SAFETY: reading framework constants.
        unsafe {
            q.push((kSecReturnAttributes, kCFBooleanTrue));
            q.push((kSecReturnData, kCFBooleanTrue));
            q.push((kSecMatchLimit, kSecMatchLimitOne));
        }
        let query = cf_dict(&q);
        let mut out: Ref = null();
        // SAFETY: valid query dictionary and out-pointer we release via `Cf`.
        let status = unsafe { SecItemCopyMatching(query.0, &mut out) };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        if status != 0 {
            return Err(format!("Keychain error {status}"));
        }
        let item = Cf(out);
        // SAFETY: type-checked dictionary returned by SecItemCopyMatching.
        unsafe {
            if item.0.is_null() || CFGetTypeID(item.0) != CFDictionaryGetTypeID() {
                return Ok(None);
            }
            let got_port = read_port(CFDictionaryGetValue(item.0, kSecAttrPort));
            let got_path = read_str(CFDictionaryGetValue(item.0, kSecAttrPath)).unwrap_or_default();
            if got_port != want_port || got_path != want_path {
                return Ok(None);
            }
            let Some(secret_bytes) = read_bytes(CFDictionaryGetValue(item.0, kSecValueData)) else {
                return Ok(None);
            };
            let secret = String::from_utf8(secret_bytes).map_err(|_| "Keychain secret is not valid UTF-8".to_owned())?;
            let username = read_str(CFDictionaryGetValue(item.0, kSecAttrAccount)).unwrap_or_default();
            Ok(Some((username, secret)))
        }
    }

    fn delete_matching(pairs: &[(Ref, Ref)]) -> Result<(), String> {
        let query = cf_dict(pairs);
        // SAFETY: valid query dictionary.
        let status = unsafe { SecItemDelete(query.0) };
        if status == 0 || status == ERR_SEC_ITEM_NOT_FOUND {
            Ok(())
        } else {
            Err(format!("Keychain error {status}"))
        }
    }

    pub struct Keychain;

    impl Store for Keychain {
        fn store(&mut self, server: &ParsedServer, username: &str, secret: &str) -> Result<(), String> {
            let label = cf_str(LABEL);
            let host = cf_str(&server.host);
            let port_cf = server.port.map(|p| cf_i32(i32::from(p)));
            let path_cf = (!server.path.is_empty()).then(|| cf_str(&server.path));
            let account = cf_str(username);
            let secret_data = cf_data(secret.as_bytes());
            let proto = proto_ref(server.protocol);

            // Update existing item in place first (using explicit port/path match
            // so sibling ports or paths on the same host are never overwritten,
            // and never reading secret data during store). If nothing matched,
            // fall through to `SecItemAdd` so a failed add never loses an existing login.
            let zero_port = cf_i32(i32::from(server.port.unwrap_or(0)));
            let exact_path = cf_str(&server.path);
            // SAFETY: reading framework constants.
            let upd_query = cf_dict(&unsafe {
                [
                    (kSecClass, kSecClassInternetPassword),
                    (kSecAttrLabel, label.0),
                    (kSecAttrServer, host.0),
                    (kSecAttrProtocol, proto),
                    (kSecAttrPort, zero_port.0),
                    (kSecAttrPath, exact_path.0),
                ]
            });
            // SAFETY: reading framework constants.
            let update = cf_dict(&unsafe { [(kSecAttrAccount, account.0), (kSecValueData, secret_data.0)] });
            // SAFETY: valid query and update dictionaries.
            let upd_status = unsafe { SecItemUpdate(upd_query.0, update.0) };
            if upd_status == 0 {
                return Ok(());
            }
            if upd_status != ERR_SEC_ITEM_NOT_FOUND {
                return Err(format!("Keychain error {upd_status}"));
            }

            // Build the new item omitting `kSecAttrPort` when `None` and
            // `kSecAttrPath` when empty to match upstream `docker-credential-osxkeychain`.
            // SAFETY: reading framework constants.
            let mut attrs = unsafe {
                vec![
                    (kSecClass, kSecClassInternetPassword),
                    (kSecAttrLabel, label.0),
                    (kSecAttrServer, host.0),
                    (kSecAttrProtocol, proto),
                    (kSecAttrAccount, account.0),
                    (kSecValueData, secret_data.0),
                ]
            };
            if let Some(ref p) = port_cf {
                // SAFETY: reading framework constant.
                attrs.push((unsafe { kSecAttrPort }, p.0));
            }
            if let Some(ref path) = path_cf {
                // SAFETY: reading framework constant.
                attrs.push((unsafe { kSecAttrPath }, path.0));
            }
            let attrs_dict = cf_dict(&attrs);
            // SAFETY: valid attributes dictionary; no result requested.
            let status = unsafe { SecItemAdd(attrs_dict.0, std::ptr::null_mut()) };
            if status == 0 {
                // Clean up any legacy `host:port` entry after the new item is safely stored.
                if let Some(legacy_str) = server.legacy_host_with_port() {
                    let legacy_host = cf_str(&legacy_str);
                    // SAFETY: reading framework constants.
                    let _ = delete_matching(&unsafe {
                        [
                            (kSecClass, kSecClassInternetPassword),
                            (kSecAttrLabel, label.0),
                            (kSecAttrServer, legacy_host.0),
                        ]
                    });
                }
                return Ok(());
            }
            if status == ERR_SEC_DUPLICATE_ITEM {
                // Existing item with same unique internet-password tuple: update in place.
                // SAFETY: reading framework constants.
                let dup_query = cf_dict(&unsafe {
                    [
                        (kSecClass, kSecClassInternetPassword),
                        (kSecAttrServer, host.0),
                        (kSecAttrPort, zero_port.0),
                        (kSecAttrPath, exact_path.0),
                        (kSecAttrProtocol, proto),
                        (kSecAttrAccount, account.0),
                    ]
                });
                // SAFETY: reading framework constants.
                let update = cf_dict(&unsafe { [(kSecAttrLabel, label.0), (kSecValueData, secret_data.0)] });
                // SAFETY: valid query and update dictionaries.
                let upd = unsafe { SecItemUpdate(dup_query.0, update.0) };
                if upd == 0 {
                    return Ok(());
                }
                return Err(format!("Keychain error {upd}"));
            }
            Err(format!("Keychain error {status}"))
        }

        fn get(&mut self, server: &ParsedServer) -> Result<Option<(String, String)>, String> {
            let label = cf_str(LABEL);
            let host = cf_str(&server.host);
            let port_cf = cf_i32(i32::from(server.port.unwrap_or(0)));
            let path_cf = cf_str(&server.path);
            let proto = proto_ref(server.protocol);

            // 1. Exact match on (label, host, port, path, protocol). On macOS,
            //    port 0 and empty path match items added with those attributes omitted.
            // SAFETY: reading framework constants.
            let exact = unsafe {
                [
                    (kSecClass, kSecClassInternetPassword),
                    (kSecAttrLabel, label.0),
                    (kSecAttrServer, host.0),
                    (kSecAttrPort, port_cf.0),
                    (kSecAttrPath, path_cf.0),
                    (kSecAttrProtocol, proto),
                ]
            };
            if let Some(found) = copy_one_matching(&exact, server.port, &server.path)? {
                return Ok(Some(found));
            }

            // 2. Scheme-less lookups default to HTTPS; fall back across HTTP/HTTPS
            //    so `get "localhost:5000"` finds an item stored as `http://localhost:5000`.
            // SAFETY: reading framework constants.
            let any_proto = unsafe {
                [
                    (kSecClass, kSecClassInternetPassword),
                    (kSecAttrLabel, label.0),
                    (kSecAttrServer, host.0),
                    (kSecAttrPort, port_cf.0),
                    (kSecAttrPath, path_cf.0),
                ]
            };
            if let Some(found) = copy_one_matching(&any_proto, server.port, &server.path)? {
                return Ok(Some(found));
            }

            // 3. Fallback omitting port/path when empty in case an older item was
            //    stored without explicit default attributes.
            if server.port.is_none() || server.path.is_empty() {
                // SAFETY: reading framework constants.
                let bare = unsafe {
                    [
                        (kSecClass, kSecClassInternetPassword),
                        (kSecAttrLabel, label.0),
                        (kSecAttrServer, host.0),
                    ]
                };
                if let Some(found) = copy_one_matching(&bare, server.port, &server.path)? {
                    return Ok(Some(found));
                }
            }

            // 4. Compatibility with earlier `ui/logins.rs` items that stored
            //    `"host:port"` inside `kSecAttrServer` with no `kSecAttrPort`.
            if let Some(legacy_str) = server.legacy_host_with_port() {
                let legacy_host = cf_str(&legacy_str);
                let zero = cf_i32(0);
                // SAFETY: reading framework constants.
                let legacy = unsafe {
                    [
                        (kSecClass, kSecClassInternetPassword),
                        (kSecAttrLabel, label.0),
                        (kSecAttrServer, legacy_host.0),
                        (kSecAttrPort, zero.0),
                        (kSecAttrPath, path_cf.0),
                    ]
                };
                if let Some(found) = copy_one_matching(&legacy, None, &server.path)? {
                    return Ok(Some(found));
                }
            }
            Ok(None)
        }

        fn erase(&mut self, server: &ParsedServer) -> Result<(), String> {
            let label = cf_str(LABEL);
            let host = cf_str(&server.host);
            let port_cf = cf_i32(i32::from(server.port.unwrap_or(0)));
            let path_cf = cf_str(&server.path);

            // Delete exact (port, path) match across HTTP/HTTPS. Specifying port 0
            // and empty path matches items stored with or without those default attributes
            // without accidentally deleting sibling ports or paths on the same host.
            // SAFETY: reading framework constants.
            let query = unsafe {
                [
                    (kSecClass, kSecClassInternetPassword),
                    (kSecAttrLabel, label.0),
                    (kSecAttrServer, host.0),
                    (kSecAttrPort, port_cf.0),
                    (kSecAttrPath, path_cf.0),
                ]
            };
            delete_matching(&query)?;

            if let Some(legacy_str) = server.legacy_host_with_port() {
                let legacy_host = cf_str(&legacy_str);
                let zero = cf_i32(0);
                // SAFETY: reading framework constants.
                let legacy = unsafe {
                    [
                        (kSecClass, kSecClassInternetPassword),
                        (kSecAttrLabel, label.0),
                        (kSecAttrServer, legacy_host.0),
                        (kSecAttrPort, zero.0),
                        (kSecAttrPath, path_cf.0),
                    ]
                };
                let _ = delete_matching(&legacy);
            }
            Ok(())
        }

        fn list(&mut self) -> Result<BTreeMap<String, String>, String> {
            let label = cf_str(LABEL);
            // SAFETY: reading framework constants.
            let query = cf_dict(&unsafe {
                [
                    (kSecClass, kSecClassInternetPassword),
                    (kSecAttrLabel, label.0),
                    (kSecReturnAttributes, kCFBooleanTrue),
                    (kSecMatchLimit, kSecMatchLimitAll),
                ]
            });
            let mut out: Ref = null();
            // SAFETY: valid query dictionary and out-pointer released via `Cf`.
            let status = unsafe { SecItemCopyMatching(query.0, &mut out) };
            if status == ERR_SEC_ITEM_NOT_FOUND {
                return Ok(BTreeMap::new());
            }
            if status != 0 {
                return Err(format!("Keychain error {status}"));
            }
            let items = Cf(out);
            let mut map = BTreeMap::new();
            // SAFETY: array of dictionaries returned by SecItemCopyMatching, type-checked.
            unsafe {
                if items.0.is_null() || CFGetTypeID(items.0) != CFArrayGetTypeID() {
                    return Ok(map);
                }
                for i in 0..CFArrayGetCount(items.0) {
                    let d = CFArrayGetValueAtIndex(items.0, i);
                    if d.is_null() || CFGetTypeID(d) != CFDictionaryGetTypeID() {
                        continue;
                    }
                    let Some(raw_host) = read_str(CFDictionaryGetValue(d, kSecAttrServer)) else {
                        continue;
                    };
                    let port = read_port(CFDictionaryGetValue(d, kSecAttrPort));
                    let path = read_str(CFDictionaryGetValue(d, kSecAttrPath)).unwrap_or_default();
                    let pref = CFDictionaryGetValue(d, kSecAttrProtocol);
                    let protocol = if !pref.is_null() && CFEqual(pref, kSecAttrProtocolHTTP) != 0 {
                        Protocol::Http
                    } else {
                        Protocol::Https
                    };
                    let account = read_str(CFDictionaryGetValue(d, kSecAttrAccount)).unwrap_or_default();
                    // Handle legacy `ui/logins.rs` entries where `"host:port"`
                    // lived in `kSecAttrServer` with no `kSecAttrPort`.
                    let url = if port.is_none() && raw_host.contains(':') {
                        if let Ok(mut parsed) = parse_server_url(&raw_host) {
                            parsed.protocol = protocol;
                            if !path.is_empty() {
                                parsed.path = path;
                            }
                            parsed.to_url()
                        } else {
                            ParsedServer { protocol, host: raw_host, port, path }.to_url()
                        }
                    } else {
                        ParsedServer { protocol, host: raw_host, port, path }.to_url()
                    };
                    map.insert(url, account);
                }
            }
            Ok(map)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MemStore {
        items: BTreeMap<ParsedServer, (String, String)>,
    }

    impl Store for MemStore {
        fn store(&mut self, server: &ParsedServer, username: &str, secret: &str) -> Result<(), String> {
            self.items.insert(server.clone(), (username.to_owned(), secret.to_owned()));
            Ok(())
        }

        fn get(&mut self, server: &ParsedServer) -> Result<Option<(String, String)>, String> {
            if let Some(v) = self.items.get(server) {
                return Ok(Some(v.clone()));
            }
            let alt = ParsedServer {
                protocol: match server.protocol {
                    Protocol::Http => Protocol::Https,
                    Protocol::Https => Protocol::Http,
                },
                ..server.clone()
            };
            Ok(self.items.get(&alt).cloned())
        }

        fn erase(&mut self, server: &ParsedServer) -> Result<(), String> {
            self.items.remove(server);
            Ok(())
        }

        fn list(&mut self) -> Result<BTreeMap<String, String>, String> {
            Ok(self.items.iter().map(|(k, (u, _))| (k.to_url(), u.clone())).collect())
        }
    }

    fn run(store: &mut MemStore, cmd: &str, stdin: &str) -> (bool, String) {
        let mut out = Vec::new();
        let ok = dispatch(&[cmd.to_owned()], stdin.as_bytes(), &mut out, store);
        (ok, String::from_utf8(out).unwrap())
    }

    #[test]
    fn multicall_detects_docker_credential_osxkeychain() {
        assert_eq!(multicall_name(Some("docker-credential-osxkeychain")), Some("docker-credential-osxkeychain"));
        assert_eq!(
            multicall_name(Some("/Users/alice/.kiri/bin/docker-credential-osxkeychain")),
            Some("docker-credential-osxkeychain")
        );
        assert_eq!(multicall_name(Some("kiri")), None);
        assert_eq!(multicall_name(Some("docker-credential-desktop")), None);
        assert_eq!(multicall_name(None), None);
    }

    #[test]
    fn parse_and_format_server_urls() {
        let hub = parse_server_url("https://index.docker.io/v1/").unwrap();
        assert_eq!(hub.protocol, Protocol::Https);
        assert_eq!(hub.host, "index.docker.io");
        assert_eq!(hub.port, None);
        assert_eq!(hub.path, "/v1/");
        assert_eq!(hub.to_url(), "https://index.docker.io/v1/");

        let ghcr = parse_server_url("GHCR.IO").unwrap();
        assert_eq!(ghcr.protocol, Protocol::Https);
        assert_eq!(ghcr.host, "GHCR.IO");
        assert_eq!(ghcr.port, None);
        assert_eq!(ghcr.path, "");
        assert_eq!(ghcr.to_url(), "https://GHCR.IO");

        let local = parse_server_url("http://localhost:5000").unwrap();
        assert_eq!(local.protocol, Protocol::Http);
        assert_eq!(local.host, "localhost");
        assert_eq!(local.port, Some(5000));
        assert_eq!(local.path, "");
        assert_eq!(local.to_url(), "http://localhost:5000");

        let ipv6 = parse_server_url("https://[::1]:5000/v2/").unwrap();
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, Some(5000));
        assert_eq!(ipv6.path, "/v2/");
        assert_eq!(ipv6.to_url(), "https://[::1]:5000/v2/");

        assert!(parse_server_url("").is_err());
        assert!(parse_server_url("ftp://example.com").is_err());
        assert!(parse_server_url("localhost:notaport").is_err());
    }

    #[test]
    fn osxkeychain_protocol_round_trip_store_get_list_erase() {
        let mut store = MemStore::default();

        // Missing credentials return exit failure with Docker's sentinel message on stdout.
        let (ok, out) = run(&mut store, "get", "https://index.docker.io/v1/\n");
        assert!(!ok);
        assert_eq!(out.trim(), ERR_NOT_FOUND);

        // Store Docker Hub and a custom HTTP port registry.
        let (ok, out) = run(
            &mut store,
            "store",
            r#"{"ServerURL":"https://index.docker.io/v1/","Username":"alice","Secret":"pat-123"}"#,
        );
        assert!(ok, "{out}");
        assert!(out.is_empty());

        let (ok, out) = run(
            &mut store,
            "store",
            r#"{"ServerURL":"http://localhost:5000","Username":"dev","Secret":"s3cr3t"}"#,
        );
        assert!(ok, "{out}");

        // Get echoes requested ServerURL and returns Username + Secret.
        let (ok, out) = run(&mut store, "get", "https://index.docker.io/v1/");
        assert!(ok, "{out}");
        let got: Credentials = serde_json::from_str(&out).unwrap();
        assert_eq!(got.server_url, "https://index.docker.io/v1/");
        assert_eq!(got.username, "alice");
        assert_eq!(got.secret, "pat-123");

        // Scheme-less lookup finds http://localhost:5000.
        let (ok, out) = run(&mut store, "get", "localhost:5000\n");
        assert!(ok, "{out}");
        let got: Credentials = serde_json::from_str(&out).unwrap();
        assert_eq!(got.server_url, "localhost:5000");
        assert_eq!(got.username, "dev");
        assert_eq!(got.secret, "s3cr3t");

        // List returns both registries without secrets.
        let (ok, out) = run(&mut store, "list", "");
        assert!(ok, "{out}");
        let listed: BTreeMap<String, String> = serde_json::from_str(&out).unwrap();
        assert_eq!(listed.get("https://index.docker.io/v1/").map(String::as_str), Some("alice"));
        assert_eq!(listed.get("http://localhost:5000").map(String::as_str), Some("dev"));
        assert!(!out.contains("pat-123") && !out.contains("s3cr3t"));

        // Erase removes Docker Hub and is idempotent.
        let (ok, _) = run(&mut store, "erase", "https://index.docker.io/v1/");
        assert!(ok);
        let (ok, _) = run(&mut store, "erase", "https://index.docker.io/v1/");
        assert!(ok);
        let (ok, out) = run(&mut store, "get", "https://index.docker.io/v1/");
        assert!(!ok);
        assert_eq!(out.trim(), ERR_NOT_FOUND);

        // Version and validation errors.
        let (ok, out) = run(&mut store, "version", "");
        assert!(ok);
        assert!(out.starts_with("docker-credential-osxkeychain (kiri "));
        let (ok, out) = run(&mut store, "store", r#"{"ServerURL":"ghcr.io","Username":"","Secret":"x"}"#);
        assert!(!ok && out.contains("no username"), "{out}");
    }
}
