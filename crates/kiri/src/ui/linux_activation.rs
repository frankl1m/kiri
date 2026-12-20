//! One Linux window per graphical session (#1323). Before the window, engine
//! thread or tray item exist, `kiri ui` asks the session bus for a well-known
//! name. The bus grants it to one process only; a later launch finds it taken
//! and hands its `--start`/`--view` to the owner over D-Bus, then exits, so the
//! desktop keeps one window and one tray icon. With no session bus the window
//! starts on its own as before.

use std::time::Duration;

use gtk::gio;
use gtk::glib;
use gtk::prelude::*;

const OBJECT_PATH: &str = "/dev/kiri/Window";
const IFACE: &str = "dev.kiri.Window";
const XML: &str = r#"<node><interface name="dev.kiri.Window"><method name="Launch"><arg type="b" name="autostart" direction="in"/><arg type="s" name="view" direction="in"/><arg type="a{sv}" name="platform_data" direction="in"/></method></interface></node>"#;
/// `RequestName` flag: fail rather than wait in the bus's queue.
const DO_NOT_QUEUE: u32 = 4;
const PRIMARY_OWNER: u32 = 1;
const ALREADY_OWNER: u32 = 4;
const CALL_TIMEOUT_MS: i32 = 5000;
/// Tries when the owner quits between our `RequestName` and our `Launch`.
const CLAIM_TRIES: u32 = 5;
const RETRY_DELAY: Duration = Duration::from_millis(100);
const MAX_VIEW_LEN: usize = 64;
const MAX_STARTUP_ID_LEN: usize = 512;

/// What a launch asked for: `kiri ui --start --view NAME`, plus any desktop
/// activation token (`XDG_ACTIVATION_TOKEN` / `DESKTOP_STARTUP_ID`) so Wayland
/// and X11 compositors raise the existing window instead of showing a passive
/// "is ready" notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Launch {
    pub autostart: bool,
    pub view: Option<String>,
    pub startup_id: Option<String>,
}

fn valid_startup_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_STARTUP_ID_LEN && !s.chars().any(char::is_control)
}

impl Launch {
    /// A view that isn't a plain name is dropped here, as the owner would refuse it.
    pub(super) fn new(autostart: bool, view: Option<String>) -> Self {
        Self { autostart, view: view.filter(|v| valid_view(v)), startup_id: None }
    }

    /// Captures the current launch's Wayland/X11 activation token from the
    /// process environment when present.
    pub(super) fn from_env(autostart: bool, view: Option<String>) -> Self {
        let startup_id = std::env::var("XDG_ACTIVATION_TOKEN")
            .ok()
            .filter(|s| valid_startup_id(s))
            .or_else(|| std::env::var("DESKTOP_STARTUP_ID").ok().filter(|s| valid_startup_id(s)));
        Self { autostart, view: view.filter(|v| valid_view(v)), startup_id }
    }

    fn to_variant(&self) -> glib::Variant {
        let mut platform: std::collections::HashMap<String, glib::Variant> = std::collections::HashMap::new();
        if let Some(id) = self.startup_id.as_deref().filter(|s| valid_startup_id(s)) {
            platform.insert("activation-token".to_owned(), id.to_variant());
        }
        (self.autostart, self.view.clone().unwrap_or_default(), platform).to_variant()
    }

    /// The parameters a `Launch` call carried, or `None` if they are not ours.
    fn from_variant(v: &glib::Variant) -> Option<Self> {
        let (autostart, view, platform) = v.get::<(bool, String, std::collections::HashMap<String, glib::Variant>)>()?;
        let view = match view.as_str() {
            "" => None,
            v if valid_view(v) => Some(view),
            _ => return None,
        };
        let startup_id = platform
            .get("activation-token")
            .or_else(|| platform.get("desktop-startup-id"))
            .and_then(glib::Variant::get::<String>)
            .filter(|s| valid_startup_id(s));
        Some(Self { autostart, view, startup_id })
    }
}

/// The section names `--view` takes: short, plain words.
fn valid_view(v: &str) -> bool {
    v.len() <= MAX_VIEW_LEN && !v.starts_with('-') && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The session's name for Kiri's window; dev builds get their own.
pub(super) fn bus_name() -> String {
    format!("{}.Window", crate::flavor::APP_ID.get())
}

/// This process holds the name: launches arrive through `on_launch`.
pub(super) struct Owner {
    conn: gio::DBusConnection,
    name: String,
    reg: Option<gio::RegistrationId>,
}

impl Owner {
    /// Lets go of the name now, so a replacement this process starts (the
    /// fontconfig recovery, #1078) becomes the window instead of handing its
    /// launch to this one, which is about to exit.
    pub(super) fn release(mut self) {
        let _ = self.conn.call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "ReleaseName",
            Some(&(self.name.as_str(),).to_variant()),
            None,
            gio::DBusCallFlags::NONE,
            CALL_TIMEOUT_MS,
            None::<&gio::Cancellable>,
        );
        if let Some(reg) = self.reg.take() {
            let _ = self.conn.unregister_object(reg);
        }
    }
}

pub(super) enum Claim {
    /// Go on and open the window.
    Primary(Owner),
    /// Another window took the launch: exit.
    Forwarded,
    /// A window holds the name but did not take the launch. Opening a second
    /// window would bring back #1323, so the caller reports this instead.
    Unanswered(glib::Error),
}

/// Claims the name on `conn` or forwards `launch` to its holder. Call on the
/// main thread before any window exists: `on_launch` runs there, from the
/// main loop. On a bus error, returns it; the caller opens the window alone.
/// It claims again only when the holder has left the bus.
pub(super) fn claim(conn: &gio::DBusConnection, name: &str, launch: &Launch, on_launch: fn(Launch)) -> Result<Claim, glib::Error> {
    let mut last = None;
    for _ in 0..CLAIM_TRIES {
        // The object goes up before the name, so a launch that finds the name
        // finds someone to answer it.
        let reg = export(conn, on_launch)?;
        match request_name(conn, name) {
            Ok(PRIMARY_OWNER | ALREADY_OWNER) => {
                return Ok(Claim::Primary(Owner { conn: conn.clone(), name: name.to_owned(), reg: Some(reg) }));
            }
            Ok(_) => {}
            Err(e) => {
                let _ = conn.unregister_object(reg);
                return Err(e);
            }
        }
        let _ = conn.unregister_object(reg);
        match forward(conn, name, launch) {
            Ok(()) => return Ok(Claim::Forwarded),
            // The holder went away meanwhile: try for the name again.
            Err(e) if matches!(has_owner(conn, name), Ok(false)) => last = Some(e),
            // Still there (or unknown): one window, even if this launch is lost.
            Err(e) => return Ok(Claim::Unanswered(e)),
        }
        std::thread::sleep(RETRY_DELAY);
    }
    Err(last.unwrap_or_else(|| glib::Error::new(gio::IOErrorEnum::Failed, "window name not claimed")))
}

fn export(conn: &gio::DBusConnection, on_launch: fn(Launch)) -> Result<gio::RegistrationId, glib::Error> {
    let node = gio::DBusNodeInfo::for_xml(XML)?;
    let info = node.lookup_interface(IFACE).ok_or_else(|| glib::Error::new(gio::IOErrorEnum::Failed, "missing window interface"))?;
    conn.register_object(
        OBJECT_PATH,
        &info,
        move |_conn, _sender, _path, _iface, method, params, invocation| match (method, Launch::from_variant(&params)) {
            ("Launch", Some(launch)) => {
                invocation.return_value(None);
                on_launch(launch);
            }
            ("Launch", None) => invocation.return_dbus_error("org.freedesktop.DBus.Error.InvalidArgs", "bad launch options"),
            _ => invocation.return_dbus_error("org.freedesktop.DBus.Error.UnknownMethod", "Unknown method"),
        },
        |_conn, _sender, _path, _iface, _prop| glib::Variant::from(()),
        |_conn, _sender, _path, _iface, _prop, _val| false,
    )
}

fn request_name(conn: &gio::DBusConnection, name: &str) -> Result<u32, glib::Error> {
    let reply = conn.call_sync(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "RequestName",
        Some(&(name, DO_NOT_QUEUE).to_variant()),
        Some(glib::VariantTy::new("(u)").expect("valid type")),
        gio::DBusCallFlags::NONE,
        CALL_TIMEOUT_MS,
        None::<&gio::Cancellable>,
    )?;
    Ok(reply.get::<(u32,)>().map_or(0, |(r,)| r))
}

fn has_owner(conn: &gio::DBusConnection, name: &str) -> Result<bool, glib::Error> {
    let reply = conn.call_sync(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "NameHasOwner",
        Some(&(name,).to_variant()),
        Some(glib::VariantTy::new("(b)").expect("valid type")),
        gio::DBusCallFlags::NONE,
        CALL_TIMEOUT_MS,
        None::<&gio::Cancellable>,
    )?;
    Ok(reply.get::<(bool,)>().is_some_and(|(b,)| b))
}

fn forward(conn: &gio::DBusConnection, name: &str, launch: &Launch) -> Result<(), glib::Error> {
    conn.call_sync(
        Some(name),
        OBJECT_PATH,
        IFACE,
        "Launch",
        Some(&launch.to_variant()),
        None,
        // Don't start a service for it: the holder is a running window.
        gio::DBusCallFlags::NO_AUTO_START,
        CALL_TIMEOUT_MS,
        None::<&gio::Cancellable>,
    )
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::process::{Child, Command, Stdio};
    use std::sync::Mutex;
    use std::time::Instant;

    static GOT: Mutex<Vec<Launch>> = Mutex::new(Vec::new());

    fn record(l: Launch) {
        GOT.lock().unwrap().push(l);
    }

    struct PrivateBus(Child, String);

    impl PrivateBus {
        fn spawn() -> Self {
            let mut child = Command::new("dbus-daemon")
                .args(["--session", "--nofork", "--print-address=1"])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("dbus-daemon must be available");
            let mut line = String::new();
            std::io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
            Self(child, line.trim().to_owned())
        }

        fn connect(&self) -> gio::DBusConnection {
            gio::DBusConnection::for_address_sync(
                &self.1,
                gio::DBusConnectionFlags::AUTHENTICATION_CLIENT | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
                None,
                None::<&gio::Cancellable>,
            )
            .unwrap()
        }
    }

    impl Drop for PrivateBus {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Runs `claim` on another thread (its own connection) while this one
    /// serves the owner's main context, as two `kiri ui` processes would.
    fn launch_from_other(bus: &PrivateBus, ctx: &glib::MainContext, launch: Launch) -> bool {
        let conn = bus.connect();
        let name = bus_name();
        let t = std::thread::spawn(move || {
            let other = glib::MainContext::new();
            other.with_thread_default(|| matches!(claim(&conn, &name, &launch, record), Ok(Claim::Forwarded))).unwrap()
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while !t.is_finished() && Instant::now() < deadline {
            while ctx.iteration(false) {}
            std::thread::sleep(Duration::from_millis(5));
        }
        while ctx.iteration(false) {}
        t.join().unwrap()
    }

    #[test]
    fn second_launch_forwards_options_to_the_one_window_and_release_hands_over() {
        let bus = PrivateBus::spawn();
        let ctx = glib::MainContext::default();
        let _guard = ctx.acquire().unwrap();
        let first = bus.connect();
        let none = Launch { autostart: false, view: None, startup_id: None };
        let Ok(Claim::Primary(owner)) = claim(&first, &bus_name(), &none, record) else { panic!("first launch must own the window") };

        let images = Launch { autostart: true, view: Some("images".into()), startup_id: Some("tok-123".into()) };
        assert!(launch_from_other(&bus, &ctx, images.clone()), "second launch must forward, not open a window");
        assert!(launch_from_other(&bus, &ctx, none.clone()));
        assert_eq!(*GOT.lock().unwrap(), vec![images, none.clone()]);

        // Options that aren't a view name are refused, not passed to the page.
        let empty_platform: std::collections::HashMap<String, glib::Variant> = std::collections::HashMap::new();
        assert_eq!(Launch::from_variant(&(false, "x\"}", empty_platform).to_variant()), None);

        // Fontconfig recovery: once released, the replacement owns the window.
        owner.release();
        let next = bus.connect();
        assert!(matches!(claim(&next, &bus_name(), &none, record), Ok(Claim::Primary(_))));
        assert_eq!(GOT.lock().unwrap().len(), 2);
    }

    #[test]
    fn live_owner_that_refuses_a_launch_keeps_the_one_window() {
        let bus = PrivateBus::spawn();
        let owner = bus.connect();
        let name = bus_name();
        // Holds the name with no Launch object: every call fails at once.
        assert_eq!(request_name(&owner, &name).unwrap(), PRIMARY_OWNER);
        let other = bus.connect();
        let started = Instant::now();
        let got = claim(&other, &name, &Launch { autostart: true, view: None, startup_id: None }, record);
        assert!(matches!(got, Ok(Claim::Unanswered(_))), "must not claim a second window");
        assert!(started.elapsed() < Duration::from_secs(2), "no retries against a live owner");
        assert_eq!(request_name(&bus.connect(), &name).unwrap(), 3, "the first process still holds the name");
    }

    #[test]
    fn views_are_plain_names() {
        assert!(valid_view("images"));
        assert!(valid_view("compose_1"));
        assert!(!valid_view("--start"));
        assert!(!valid_view("a b"));
        assert!(!valid_view(&"a".repeat(MAX_VIEW_LEN + 1)));
    }
}
