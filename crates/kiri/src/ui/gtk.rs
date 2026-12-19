//! The Linux window: GTK 3 and the system's WebKitGTK (4.1), the same
//! WebKit the Mac uses. The page is unchanged: it posts to
//! `webkit.messageHandlers.kiri`, which WebKitGTK has too, and gets events
//! through `kiri.on(...)`.
//!
//! The window keeps the desktop's own title bar, as on Windows. While a
//! `StatusNotifierWatcher` is on the session bus (`sni.rs`), closing the
//! window hides it behind the tray icon (or, with Settings → Appearance →
//! Closing the window → Close, lets go of its WebKit view too so WebKit's
//! helper processes end). With no tray host on the desktop, closing the
//! window quits `kiri ui` as before. Either way the engine is a system
//! service and keeps running.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::io;
use std::sync::mpsc;

use gtk::gdk_pixbuf::{Pixbuf, PixbufLoader};
use gtk::glib;
use gtk::prelude::*;
use javascriptcore::ValueExt;
use webkit2gtk::{
    NavigationPolicyDecision, NavigationPolicyDecisionExt, PolicyDecisionExt, PolicyDecisionType, SettingsExt, URIRequestExt, UserContentInjectedFrames, UserContentManager, UserContentManagerExt, UserScript,
    UserScriptInjectionTime, WebProcessTerminationReason, WebView, WebViewExt,
};

use super::linux_activation::{self, Claim, Launch, Owner};
use super::{Cmd, PAGE, engine, prefs};

thread_local! {
    /// The page and its window. Only ever touched on GTK's main thread.
    static WEBVIEW: RefCell<Option<WebView>> = const { RefCell::new(None) };
    static WINDOW: RefCell<Option<gtk::Window>> = const { RefCell::new(None) };
    /// The host just started loading the page: the one navigation let through.
    static HOST_LOAD: Cell<bool> = const { Cell::new(false) };
    /// Where a page made again (after the window let go of its own) sends
    /// its messages.
    static PAGE_TX: RefCell<Option<mpsc::Sender<Cmd>>> = const { RefCell::new(None) };
    /// Scripts for a page made again, kept until it says `ready`: the tray
    /// menu's container items show the window and send at once.
    static QUEUED: RefCell<Option<VecDeque<String>>> = const { RefCell::new(None) };
    /// Rate-limits automatic reloads after `web-process-terminated`.
    static RELOAD_GUARD: RefCell<super::ReloadGuard> = const { RefCell::new(super::ReloadGuard::new()) };
    /// Set if the crash-loop guard paused reload so reopening the window tries again.
    static NEEDS_RELOAD: Cell<bool> = const { Cell::new(false) };
    /// Set once the local HTML view finishes loading or posts its first bridge
    /// message; left false when `WebKitWebProcess` stalls in fontconfig (#1078).
    static INITIAL_LOAD_DONE: Cell<bool> = const { Cell::new(false) };
    /// This process holds the session's window name (#1323).
    static OWNER: RefCell<Option<Owner>> = const { RefCell::new(None) };
    /// The current page has said `ready`, so a launch's view lands at once.
    static PAGE_READY: Cell<bool> = const { Cell::new(false) };
    /// A later launch's options, kept for the page's next `ready`.
    static PENDING: RefCell<Option<Launch>> = const { RefCell::new(None) };
}

/// Before the page's own scripts: which system this is.
const SHIM: &str = r#"window.KIRI_OS = "linux";"#;

pub(super) const ICON_PNG: &[u8] = include_bytes!("../../../../brand/icon/png/kiri-app-icon-512.png");

/// `autostart` starts the engine as soon as the page has loaded; `view` picks
/// the sidebar section to open on.
pub fn run(autostart: bool, view: Option<String>) -> io::Result<()> {
    sync_appimage_desktop_entry();
    // The desktop file's name, before GTK starts: on Wayland it's the window's
    // app id, which is how the dock finds Kiri's launcher and icon.
    glib::set_prgname(Some("kiri"));
    glib::set_application_name(crate::flavor::APP.get());
    // One window per session: a later launch hands its options (and Wayland/X11
    // activation token) to the first and exits, before making a second window
    // or tray icon (#1323).
    if matches!(claim_window(&Launch::from_env(autostart, view.clone()))?, ClaimOutcome::Forwarded) {
        return Ok(());
    }
    gtk::init().map_err(|e| io::Error::other(format!("no display to open the window on ({e})")))?;
    let (tx, rx) = mpsc::channel();
    let engine_tx = tx.clone();
    let engine = std::thread::Builder::new().name("kiri-engine".into()).spawn(move || engine(rx, engine_tx))?;
    PAGE_TX.with(|t| *t.borrow_mut() = Some(tx.clone()));
    super::sni::start(tx.clone(), ICON_PNG);

    let window = gtk::Window::new(gtk::WindowType::Toplevel);
    window.set_title(crate::flavor::APP.get());
    if let Some(icon) = icon() {
        gtk::Window::set_default_icon(&icon);
        window.set_icon(Some(&icon));
    }
    // 1280x800, never more than nine tenths of the screen, as on the Mac and Windows.
    let (mut w, mut h) = (1280, 800);
    if let Some(area) = gtk::gdk::Display::default().and_then(|d| d.primary_monitor().or_else(|| d.monitor(0))).map(|m| m.workarea()) {
        w = w.min(area.width() * 9 / 10);
        h = h.min(area.height() * 9 / 10);
    }
    window.set_default_size(w, h);
    window.set_size_request(760, 480);
    window.set_position(gtk::WindowPosition::Center);

    let webview = make_webview(tx.clone(), autostart, view);
    window.add(&webview);
    // Before set_appearance, which gives it its background.
    WEBVIEW.with(|v| *v.borrow_mut() = Some(webview));

    set_appearance(prefs()["theme"].as_str().unwrap_or("system"));
    let quit_tx = tx;
    window.connect_delete_event(move |window, _| {
        if super::sni::tray_available() {
            window.hide();
            release_page(window);
            return glib::Propagation::Stop;
        }
        let _ = quit_tx.send(Cmd::Quit);
        gtk::main_quit();
        glib::Propagation::Proceed
    });
    window.show_all();
    WINDOW.with(|v| *v.borrow_mut() = Some(window));
    if let Some(scan) = crate::fontconfig::watchdog_target_env() {
        glib::timeout_add_seconds_local_once(5, move || {
            if !INITIAL_LOAD_DONE.with(std::cell::Cell::get) {
                recover_from_fontconfig_stall(&scan);
            }
        });
    }
    gtk::main();
    let _ = engine.join();
    Ok(())
}

enum ClaimOutcome {
    Primary,
    NoBus,
    Forwarded,
}

/// Claims the session window name or forwards this launch to an existing owner.
/// Returns `NoBus` when the session bus is unavailable so callers can keep a
/// standalone window open instead of exiting without a replacement.
fn claim_window(launch: &Launch) -> io::Result<ClaimOutcome> {
    let conn = match gtk::gio::bus_get_sync(gtk::gio::BusType::Session, None::<&gtk::gio::Cancellable>) {
        Ok(c) => c,
        Err(e) => {
            crate::diag::warn!("session bus not reached; window not kept to one", error = e.to_string());
            return Ok(ClaimOutcome::NoBus);
        }
    };
    match linux_activation::claim(&conn, &linux_activation::bus_name(), launch, on_launch) {
        Ok(Claim::Primary(owner)) => {
            OWNER.with(|o| *o.borrow_mut() = Some(owner));
            Ok(ClaimOutcome::Primary)
        }
        Ok(Claim::Forwarded) => Ok(ClaimOutcome::Forwarded),
        Ok(Claim::Unanswered(e)) => Err(io::Error::other(format!("the open Kiri window did not answer ({e})"))),
        Err(e) => {
            crate::diag::warn!("window name not claimed; opening alone", error = e.to_string());
            Ok(ClaimOutcome::NoBus)
        }
    }
}

/// Another launch, on GTK's main thread: show this window and do as it asked.
fn on_launch(launch: Launch) {
    show_with_startup_id(launch.startup_id.clone());
    if PAGE_READY.with(Cell::get) {
        apply_launch(launch);
    } else {
        PENDING.with(|p| {
            let mut p = p.borrow_mut();
            let (prev_autostart, prev_view, prev_startup_id) = match p.take() {
                Some(l) => (l.autostart, l.view, l.startup_id),
                None => (false, None, None),
            };
            let autostart = launch.autostart || prev_autostart;
            let view = launch.view.or(prev_view);
            let startup_id = launch.startup_id.or(prev_startup_id);
            *p = Some(Launch { autostart, view, startup_id });
        });
    }
}

/// A launch to a page already loaded: as `ready` would for the first.
fn apply_launch(launch: Launch) {
    if let Some(v) = launch.view {
        let mut ev = String::from(r#"{"type":"view","view":"#);
        super::json_str(&mut ev, &v);
        ev.push('}');
        super::emit(ev);
    }
    // The engine checks talk to its socket: off GTK's thread, so the window
    // and later launches' D-Bus calls are answered meanwhile.
    if launch.autostart
        && let Some(tx) = PAGE_TX.with(|t| t.borrow().clone())
    {
        let _ = std::thread::Builder::new().name("kiri-launch".into()).spawn(move || super::connect_if_allowed(&tx, true));
    }
}

/// A pending launch as `kiri ui` flags, after the original ones: the parser
/// keeps `--start` and takes the last `--view`.
fn replay_args(launch: &Launch) -> Vec<std::ffi::OsString> {
    let mut args = Vec::new();
    if launch.autostart {
        args.push("--start".into());
    }
    if let Some(v) = &launch.view {
        args.push("--view".into());
        args.push(v.into());
    }
    args
}

/// Self-heals when `WebKitWebProcess` stalls before loading the local window
/// page due to a stale or corrupt user fontconfig cache (#1078): records a
/// bypass stamp, spawns a clean `kiri-window` with `XDG_CACHE_HOME` isolated to
/// `~/.kiri/cache/ui`, and tears down this stalled window cleanly.
fn recover_from_fontconfig_stall(scan: &crate::fontconfig::CacheScan) {
    // The replacement must own the window name, not hand its launch to this
    // exiting process: let go of it first.
    let held_name = OWNER.with(|o| o.borrow_mut().take()).map(|owner| owner.release()).is_some();
    // Launches this process acknowledged go along to the replacement; kept
    // here until it starts.
    let pending = PENDING.with(|p| p.borrow().clone());
    let replay = pending.as_ref().map(replay_args).unwrap_or_default();
    if let Err(e) = crate::fontconfig::record_bypass_and_spawn(scan, &replay) {
        crate::diag::warn!("failed to restart window with isolated fontconfig cache", error = e);
        // Stay open if we reclaimed the name OR if the session bus became
        // unavailable (no replacement started, so closing would leave no window).
        // Only close when another window took the name and accepted our launch.
        let _ = held_name;
        match claim_window(&pending.unwrap_or_else(|| Launch::new(false, None))) {
            Ok(ClaimOutcome::Primary | ClaimOutcome::NoBus) => return,
            Ok(ClaimOutcome::Forwarded) => {}
            Err(e) => crate::diag::warn!("pending launch not handed to the new window", error = e.to_string()),
        }
    }
    WINDOW.with(|v| {
        if let Some(window) = v.borrow().as_ref() {
            if let Some(webview) = WEBVIEW.with(|w| w.borrow_mut().take()) {
                window.remove(&webview);
                // SAFETY: `webview` was just removed from `window` and taken
                // out of `WEBVIEW`, so nothing touches it after destroy.
                unsafe { webview.destroy() };
                drop(webview);
            }
            window.hide();
        }
    });
    PAGE_TX.with(|t| {
        if let Some(tx) = t.borrow().as_ref() {
            let _ = tx.send(Cmd::Quit);
        }
    });
    gtk::main_quit();
}

/// The page, in a new WebKitGTK view.
fn make_webview(tx: mpsc::Sender<Cmd>, autostart: bool, view: Option<String>) -> WebView {
    let content = UserContentManager::new();
    content.add_script(&UserScript::new(SHIM, UserContentInjectedFrames::TopFrame, UserScriptInjectionTime::Start, &[], &[]));
    content.register_script_message_handler("kiri");
    let initial_view = RefCell::new(view);
    content.connect_script_message_received(Some("kiri"), move |_, message| {
        INITIAL_LOAD_DONE.with(|d| d.set(true));
        if let Some(text) = message.js_value().map(|v| v.to_str()) {
            let text = text.to_string();
            // A page made again has loaded: what was sent meanwhile goes in now.
            let (view, autostart) = if serde_json::from_str::<serde_json::Value>(&text).is_ok_and(|m| m["cmd"] == "ready") {
                for js in QUEUED.with(|q| q.borrow_mut().take()).unwrap_or_default() {
                    eval(js);
                }
                PAGE_READY.with(|r| r.set(true));
                // A launch that came while the page loaded wins over the first.
                let pending = PENDING.with(|p| p.borrow_mut().take());
                let first = initial_view.borrow_mut().take();
                match pending {
                    Some(l) => (l.view.or(first), autostart || l.autostart),
                    None => (first, autostart),
                }
            } else {
                (None, autostart)
            };
            super::handle(&text, &tx, autostart, view.as_deref());
        }
    });
    let webview = WebView::with_user_content_manager(&content);
    if let Some(settings) = WebViewExt::settings(&webview) {
        settings.set_enable_developer_extras(cfg!(debug_assertions));
        // Drawn on the CPU, not through OpenGL: a page of lists needs no GPU,
        // and WebKit's GL compositing redraws the whole window for every
        // animation, which cost 26% of a core idle where there is no GPU
        // (a VM; software GL), against under 1.5% without it.
        settings.set_hardware_acceleration_policy(webkit2gtk::HardwareAccelerationPolicy::Never);
        whole_frames(&settings);
        settings.set_enable_write_console_messages_to_stdout(cfg!(debug_assertions));
    }
    let dark = match prefs()["theme"].as_str().unwrap_or("system") {
        "dark" => true,
        "light" => false,
        _ => desktop_dark(),
    };
    webview.set_background_color(&page_background(dark));
    // Only the page itself loads; a link, a dropped file or a script sending
    // the window elsewhere is ignored, and nothing opens a new window, as on
    // the Mac and Windows. Responses keep WebKit's own handling.
    webview.connect_decide_policy(|_, decision, kind| {
        let allow = match kind {
            PolicyDecisionType::NavigationAction => {
                let url = decision.downcast_ref::<NavigationPolicyDecision>().and_then(|d| d.navigation_action()).and_then(|a| a.request()).and_then(|r| r.uri()).map(|u| u.to_string()).unwrap_or_default();
                super::may_navigate(HOST_LOAD.with(|h| h.replace(false)), true, &url)
            }
            PolicyDecisionType::NewWindowAction => false,
            _ => return false,
        };
        if allow { decision.use_() } else { decision.ignore() }
        true
    });
    webview.connect_load_changed(|_, event| {
        if matches!(event, webkit2gtk::LoadEvent::Finished) {
            INITIAL_LOAD_DONE.with(|d| d.set(true));
        }
    });
    webview.connect_web_process_terminated(|webview, reason| {
        recover_terminated_webview(webview, reason);
    });
    RELOAD_GUARD.with(|g| g.borrow_mut().reset());
    load_page(&webview);
    webview
}

/// Loads (or reloads) Kiri's assembled local HTML page into `webview`.
fn load_page(webview: &WebView) {
    NEEDS_RELOAD.with(|n| n.set(false));
    PAGE_READY.with(|r| r.set(false));
    HOST_LOAD.with(|h| h.set(true));
    webview.load_html(&super::assemble::page(PAGE, super::prefs()["lang"].as_str()), None);
}

fn should_reload_termination_reason(reason: WebProcessTerminationReason) -> bool {
    !matches!(reason, WebProcessTerminationReason::TerminatedByApi)
}

fn termination_reason_name(reason: WebProcessTerminationReason) -> &'static str {
    match reason {
        WebProcessTerminationReason::Crashed => "crashed",
        WebProcessTerminationReason::ExceededMemoryLimit => "exceeded_memory_limit",
        WebProcessTerminationReason::TerminatedByApi => "terminated_by_api",
        _ => "unknown",
    }
}

/// Recovers when WebKitGTK's `WebKitWebProcess` crashes or exceeds memory
/// limits, guarded against crash loops.
fn recover_terminated_webview(webview: &WebView, reason: WebProcessTerminationReason) {
    // Ignore callbacks for a WebView already detached by `release_page` or
    // `recover_from_fontconfig_stall`.
    if !WEBVIEW.with(|w| w.borrow().as_ref().is_some_and(|cur| cur == webview)) {
        return;
    }
    let why = termination_reason_name(reason);
    if !should_reload_termination_reason(reason) {
        crate::diag::warn!("web content process terminated by API; skipping reload", reason = why);
        return;
    }
    let reload = RELOAD_GUARD.with(|g| {
        QUEUED.with(|q| NEEDS_RELOAD.with(|n| super::prepare_terminated_reload(g, q, n)))
    });
    if reload {
        crate::diag::warn!("web content process terminated; reloading window", reason = why);
        load_page(webview);
    } else {
        crate::diag::warn!("web content process terminated repeatedly; pausing reload", reason = why);
    }
}

/// The window closed with Settings → Closing the window → Close while the tray
/// is up: it lets go of its WebKitGTK view, freeing `WebKitWebProcess` and
/// `WebKitNetworkProcess`. The tray and the engine thread stay; [`show`] makes
/// the page again.
fn release_page(window: &gtk::Window) {
    if prefs()["closeButton"] != "close" {
        return;
    }
    let Some(webview) = WEBVIEW.with(|v| v.borrow_mut().take()) else { return };
    QUEUED.with(|q| *q.borrow_mut() = None);
    NEEDS_RELOAD.with(|n| n.set(false));
    PAGE_READY.with(|r| r.set(false));
    RELOAD_GUARD.with(|g| g.borrow_mut().reset());
    window.remove(&webview);
    // SAFETY: `webview` was just removed from `window` and taken out of
    // `WEBVIEW`, so nothing queries it after `gtk_widget_destroy`.
    unsafe { webview.destroy() };
    drop(webview);
    super::page_gone();
}

/// Turns off WebKit's `PropagateDamagingInformation`. With it on and no GPU
/// compositing (see `run`), WebKitGTK 2.52 and 2.54 hand GTK only each frame's
/// repainted rectangles, and GTK 3 clears the rest of the view to the
/// window's own background: hover a row and the main pane goes blank,
/// leaving only the strip and the status bar. An opaque view background
/// (`page_background`) did not stop it. With propagation off WebKit marks the
/// whole view as changed in every frame, which costs next to nothing here
/// since the CPU is already drawing the frame.
///
/// The feature API is WebKitGTK 2.42 and the bindings stop at 2.40, so it is
/// looked up at run time: on an older WebKit, or one without the feature,
/// this does nothing.
fn whole_frames(settings: &webkit2gtk::Settings) {
    let (Some(all), Some(len), Some(get), Some(id), Some(set), Some(unref)) = (
        sym(c"webkit_settings_get_all_features"),
        sym(c"webkit_feature_list_get_length"),
        sym(c"webkit_feature_list_get"),
        sym(c"webkit_feature_get_identifier"),
        sym(c"webkit_settings_set_feature_enabled"),
        sym(c"webkit_feature_list_unref"),
    ) else {
        return;
    };
    // SAFETY: the symbols have the signatures WebKitGTK 2.42 documents; the
    // list is ours until unref, and its features live as long as it does.
    unsafe {
        let api = FeatureApi {
            all: std::mem::transmute::<*mut c_void, AllFeatures>(all),
            len: std::mem::transmute::<*mut c_void, ListLen>(len),
            get: std::mem::transmute::<*mut c_void, ListGet>(get),
            id: std::mem::transmute::<*mut c_void, Identifier>(id),
            set: std::mem::transmute::<*mut c_void, SetEnabled>(set),
            unref: std::mem::transmute::<*mut c_void, Unref>(unref),
        };
        api.disable_damage_propagation(settings.as_ptr().cast());
    }
}

type AllFeatures = unsafe extern "C" fn() -> *mut c_void;
type ListLen = unsafe extern "C" fn(*mut c_void) -> usize;
type ListGet = unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void;
type Identifier = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type SetEnabled = unsafe extern "C" fn(*mut c_void, *mut c_void, c_int);
type Unref = unsafe extern "C" fn(*mut c_void);

struct FeatureApi {
    all: AllFeatures,
    len: ListLen,
    get: ListGet,
    id: Identifier,
    set: SetEnabled,
    unref: Unref,
}

impl FeatureApi {
    /// # Safety
    /// `self` must hold functions matching WebKitGTK 2.42's `WebKitFeatureList`
    /// C ABI, and `settings` must be a valid `WebKitSettings *` for `self.set`.
    unsafe fn disable_damage_propagation(&self, settings: *mut c_void) {
        // SAFETY: caller guarantees the function pointers and settings pointer.
        unsafe {
            let list = (self.all)();
            if list.is_null() {
                return;
            }
            for i in 0..(self.len)(list) {
                let feature = (self.get)(list, i);
                if !feature.is_null() {
                    let name = (self.id)(feature);
                    if !name.is_null() && CStr::from_ptr(name) == c"PropagateDamagingInformation" {
                        (self.set)(settings, feature, 0);
                    }
                }
            }
            (self.unref)(list);
        }
    }
}

fn sym(name: &CStr) -> Option<*mut c_void> {
    // SAFETY: a lookup by name in the already-loaded process symbols.
    let p = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
    (!p.is_null()).then_some(p)
}

fn icon() -> Option<Pixbuf> {
    let loader = PixbufLoader::new();
    loader.write(ICON_PNG).ok()?;
    loader.close().ok()?;
    loader.pixbuf()
}

/// When running from an AppImage, installs Kiri's hicolor icons and a user
/// `kiri.desktop` entry so Wayland docks, Alt-Tab, and app menus resolve the
/// logo without a distro `kiri-ui` package.
fn sync_appimage_desktop_entry() {
    let Some(appdir) = crate::hostaccess::appdir() else { return };
    let Some(appimage) = std::env::var_os("APPIMAGE").filter(|v| !v.is_empty()).map(std::path::PathBuf::from) else {
        return;
    };
    let xdg = std::env::var_os("XDG_DATA_HOME").map(std::path::PathBuf::from);
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let Some(data_dir) = super::xdg_data_dir(xdg.as_deref(), home.as_deref()) else { return };
    let sys = [
        std::path::Path::new("/usr/share/applications"),
        std::path::Path::new("/usr/local/share/applications"),
    ];
    if let Err(e) = super::sync_appimage_desktop_at(&appdir, &appimage, &data_dir, &sys, ICON_PNG) {
        crate::diag::warn!("appimage desktop entry sync failed", error = e.to_string());
    }
}

/// Runs JavaScript in the page. Callable from any thread.
/// The language setting changed: the page redraws its own words, and the
/// GTK window draws none of its own.
pub(super) fn relang() {}

pub(super) fn eval(js: String) {
    glib::MainContext::default().invoke(move || {
        let Some(js) = QUEUED.with(|q| super::queue_or_pass(&mut q.borrow_mut(), js)) else { return };
        WEBVIEW.with(|v| {
            if let Some(webview) = v.borrow().as_ref() {
                webview.evaluate_javascript(&js, None, None, None::<&gtk::gio::Cancellable>, |_| {});
            }
        });
    });
}

/// Shows the window again (from the tray's click or Open Kiri), making the
/// page again if closing the window let go of it.
pub(super) fn show() {
    show_with_startup_id(None);
}

fn show_with_startup_id(startup_id: Option<String>) {
    glib::MainContext::default().invoke(move || {
        WINDOW.with(|v| {
            if let Some(window) = v.borrow().as_ref() {
                if WEBVIEW.with(|w| w.borrow().is_none())
                    && let Some(tx) = PAGE_TX.with(|t| t.borrow().clone())
                {
                    let webview = make_webview(tx, false, None);
                    QUEUED.with(|q| *q.borrow_mut() = Some(VecDeque::new()));
                    window.add(&webview);
                    webview.show();
                    WEBVIEW.with(|w| *w.borrow_mut() = Some(webview));
                } else if NEEDS_RELOAD.with(Cell::get)
                    && let Some(webview) = WEBVIEW.with(|w| w.borrow().clone())
                    && RELOAD_GUARD.with(|g| g.borrow_mut().allow())
                {
                    crate::diag::warn!("reloading web content view on window reopen");
                    QUEUED.with(|q| {
                        q.borrow_mut().get_or_insert_with(VecDeque::new);
                    });
                    load_page(&webview);
                }
                if let Some(id) = startup_id.as_deref() {
                    window.set_startup_id(id);
                }
                window.show();
                window.present();
            }
        });
    });
}

/// The tray host left the session bus or refused the item: a window closed
/// to the tray (hidden, or without its page) comes back, so there is never
/// neither a window nor a tray icon.
pub(super) fn tray_gone() {
    glib::MainContext::default().invoke(|| {
        let hidden = WINDOW.with(|v| v.borrow().as_ref().is_some_and(|w| !w.is_visible()));
        if hidden || WEBVIEW.with(|w| w.borrow().is_none()) {
            show();
        }
    });
}

/// Quits the window and its engine thread, from any thread.
pub(super) fn quit() {
    glib::MainContext::default().invoke(|| {
        PAGE_TX.with(|t| {
            if let Some(tx) = t.borrow().as_ref() {
                let _ = tx.send(Cmd::Quit);
            }
        });
        gtk::main_quit();
    });
}

/// The desktop's own title bar moves the window; the page's strip is not a handle here.
pub(super) fn drag() {}

/// A double-click on the page's strip: maximise, or back.
pub(super) fn zoom() {
    glib::MainContext::default().invoke(|| {
        WINDOW.with(|v| {
            if let Some(window) = v.borrow().as_ref() {
                if window.is_maximized() { window.unmaximize() } else { window.maximize() }
            }
        });
    });
}

/// Settings → Appearance → Theme: GTK's dark variant for the title bar; the
/// page follows through `prefers-color-scheme`. "system" follows the desktop.
pub(super) fn set_appearance(theme: &str) {
    let theme = theme.to_owned();
    glib::MainContext::default().invoke(move || {
        let dark = match theme.as_str() {
            "dark" => true,
            "light" => false,
            _ => desktop_dark(),
        };
        if let Some(settings) = gtk::Settings::default() {
            settings.set_gtk_application_prefer_dark_theme(dark);
        }
        WEBVIEW.with(|v| {
            if let Some(webview) = v.borrow().as_ref() {
                webview.set_background_color(&page_background(dark));
            }
        });
    });
}

/// The view's background under the page: index.html's `--bg` for the scheme,
/// so there is no white flash before the page paints. Opaque on purpose: with
/// a transparent view and no GPU compositing (see `run`), WebKitGTK 2.54 keeps
/// only the regions repainted in each frame, and the rest of the window
/// flickers through to whatever is behind it.
fn page_background(dark: bool) -> gtk::gdk::RGBA {
    let (r, g, b) = if dark { (0x0F, 0x14, 0x19) } else { (0xF5, 0xF7, 0xFA) };
    gtk::gdk::RGBA::new(f64::from(r) / 255.0, f64::from(g) / 255.0, f64::from(b) / 255.0, 1.0)
}

/// GNOME's (and most desktops') dark preference, through the settings portal's key.
fn desktop_dark() -> bool {
    std::process::Command::new("gsettings")
        .args(["get", "org.gnome.desktop.interface", "color-scheme"])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("dark"))
}

/// The page can't write the clipboard itself.
pub(super) fn copy(text: &str) {
    let text = text.to_owned();
    glib::MainContext::default().invoke(move || {
        let clipboard = gtk::Clipboard::get(&gtk::gdk::SELECTION_CLIPBOARD);
        clipboard.set_text(&text);
        // Kept after the window quits, where the desktop has a clipboard manager.
        clipboard.store();
    });
}

/// The clipboard's text, handed to `done` once GTK has it.
pub(super) fn paste(done: impl FnOnce(String) + Send + 'static) {
    glib::MainContext::default().invoke(move || {
        gtk::Clipboard::get(&gtk::gdk::SELECTION_CLIPBOARD).request_text(move |_, text| done(text.map(|t| t.to_string()).unwrap_or_default()));
    });
}

/// Open a compose file…: GTK's own file chooser (the desktop's portal when
/// there is one), on GTK's main thread. Compose's file names first, any
/// YAML file second. `done` gets the path, or None when cancelled.
pub(super) fn pick_compose_file(title: &str, filters: &[String; 2], done: impl FnOnce(Option<std::path::PathBuf>) + Send + 'static) {
    let (title, filters) = (title.to_owned(), filters.clone());
    glib::MainContext::default().invoke(move || {
        let parent = WINDOW.with(|v| v.borrow().clone());
        let dialog = gtk::FileChooserNative::new(Some(&title), parent.as_ref(), gtk::FileChooserAction::Open, None, None);
        let names = gtk::FileFilter::new();
        names.set_name(Some(&filters[0]));
        for p in super::compose::FILE_NAMES {
            names.add_pattern(p);
        }
        let yaml = gtk::FileFilter::new();
        yaml.set_name(Some(&filters[1]));
        yaml.add_pattern("*.yaml");
        yaml.add_pattern("*.yml");
        dialog.add_filter(names);
        dialog.add_filter(yaml);
        let picked = if dialog.run() == gtk::ResponseType::Accept { dialog.filename() } else { None };
        dialog.destroy();
        done(picked);
    });
}

/// Settings → Storage → Change…: GTK's folder chooser (the desktop's portal
/// when there is one), on GTK's main thread. `done` gets the path, or None.
pub(super) fn pick_folder(title: &str, done: impl FnOnce(Option<std::path::PathBuf>) + Send + 'static) {
    let title = title.to_owned();
    glib::MainContext::default().invoke(move || {
        let parent = WINDOW.with(|v| v.borrow().clone());
        let dialog = gtk::FileChooserNative::new(Some(&title), parent.as_ref(), gtk::FileChooserAction::SelectFolder, None, None);
        let picked = if dialog.run() == gtk::ResponseType::Accept { dialog.filename() } else { None };
        dialog.destroy();
        done(picked);
    });
}

/// The installed font families, sorted; `mono` keeps the fixed-pitch ones.
pub(super) fn font_families(mono: bool) -> Vec<String> {
    let spacing = if mono { ":spacing=mono" } else { ":" };
    let Ok(out) = std::process::Command::new("fc-list").args([spacing, "family"]).output() else { return Vec::new() };
    let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        // "DejaVu Sans,DejaVu Sans Condensed": the first name is the family.
        .filter_map(|l| l.split(',').next().map(str::trim).filter(|n| !n.is_empty() && !n.starts_with('.')).map(str::to_owned))
        .collect();
    names.sort_by_key(|n| n.to_lowercase());
    names.dedup();
    names
}

#[cfg(test)]
mod tests {
    use std::ffi::{c_char, c_int, c_void};
    use std::ptr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{FeatureApi, Launch, replay_args, sym};

    #[test]
    fn sym_finds_loaded_symbols_and_rejects_missing_ones() {
        assert!(sym(c"dlsym").is_some());
        assert!(sym(c"webkit_no_such_symbol_in_kiri").is_none());
    }

    #[test]
    fn disable_damage_propagation_toggles_only_matching_feature_and_unrefs_list() {
        static UNREFS: AtomicUsize = AtomicUsize::new(0);
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        static LAST_SETTINGS: AtomicUsize = AtomicUsize::new(0);
        static LAST_FEATURE: AtomicUsize = AtomicUsize::new(0);
        static LAST_ENABLED: AtomicUsize = AtomicUsize::new(99);

        unsafe extern "C" fn all() -> *mut c_void {
            0x1000 as *mut c_void
        }
        unsafe extern "C" fn len(list: *mut c_void) -> usize {
            assert_eq!(list, 0x1000 as *mut c_void);
            4
        }
        unsafe extern "C" fn get(list: *mut c_void, idx: usize) -> *mut c_void {
            assert_eq!(list, 0x1000 as *mut c_void);
            match idx {
                0 => ptr::null_mut(),
                1 => 0x2001 as *mut c_void,
                2 => 0x2002 as *mut c_void,
                3 => 0x2003 as *mut c_void,
                _ => unreachable!(),
            }
        }
        unsafe extern "C" fn id(feature: *mut c_void) -> *const c_char {
            match feature as usize {
                0x2001 => ptr::null(),
                0x2002 => c"AcceleratedCompositing".as_ptr(),
                0x2003 => c"PropagateDamagingInformation".as_ptr(),
                _ => unreachable!(),
            }
        }
        unsafe extern "C" fn set(settings: *mut c_void, feature: *mut c_void, enabled: c_int) {
            CALLS.fetch_add(1, Ordering::SeqCst);
            LAST_SETTINGS.store(settings as usize, Ordering::SeqCst);
            LAST_FEATURE.store(feature as usize, Ordering::SeqCst);
            LAST_ENABLED.store(enabled as usize, Ordering::SeqCst);
        }
        unsafe extern "C" fn unref(list: *mut c_void) {
            assert_eq!(list, 0x1000 as *mut c_void);
            UNREFS.fetch_add(1, Ordering::SeqCst);
        }

        let api = FeatureApi {
            all,
            len,
            get,
            id,
            set,
            unref,
        };
        // SAFETY: the test callbacks above expect these sentinel pointers.
        unsafe { api.disable_damage_propagation(0x9000 as *mut c_void) };
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(LAST_SETTINGS.load(Ordering::SeqCst), 0x9000);
        assert_eq!(LAST_FEATURE.load(Ordering::SeqCst), 0x2003);
        assert_eq!(LAST_ENABLED.load(Ordering::SeqCst), 0);
        assert_eq!(UNREFS.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn disable_damage_propagation_ignores_null_feature_list() {
        static UNREFS: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn all() -> *mut c_void {
            ptr::null_mut()
        }
        unsafe extern "C" fn len(_: *mut c_void) -> usize {
            unreachable!()
        }
        unsafe extern "C" fn get(_: *mut c_void, _: usize) -> *mut c_void {
            unreachable!()
        }
        unsafe extern "C" fn id(_: *mut c_void) -> *const c_char {
            unreachable!()
        }
        unsafe extern "C" fn set(_: *mut c_void, _: *mut c_void, _: c_int) {
            unreachable!()
        }
        unsafe extern "C" fn unref(_: *mut c_void) {
            UNREFS.fetch_add(1, Ordering::SeqCst);
        }

        let api = FeatureApi {
            all,
            len,
            get,
            id,
            set,
            unref,
        };
        // SAFETY: `all` returns null so no pointer is dereferenced.
        unsafe { api.disable_damage_propagation(ptr::null_mut()) };
        assert_eq!(UNREFS.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn termination_reasons_reload_crashes_and_oom_but_not_explicit_api_stop() {
        use webkit2gtk::WebProcessTerminationReason;

        assert!(super::should_reload_termination_reason(WebProcessTerminationReason::Crashed));
        assert!(super::should_reload_termination_reason(WebProcessTerminationReason::ExceededMemoryLimit));
        assert!(!super::should_reload_termination_reason(WebProcessTerminationReason::TerminatedByApi));
        assert_eq!(super::termination_reason_name(WebProcessTerminationReason::Crashed), "crashed");
        assert_eq!(super::termination_reason_name(WebProcessTerminationReason::ExceededMemoryLimit), "exceeded_memory_limit");
        assert_eq!(super::termination_reason_name(WebProcessTerminationReason::TerminatedByApi), "terminated_by_api");
    }

    #[test]
    fn fontconfig_replacement_replays_acknowledged_launch_flags() {
        assert!(replay_args(&Launch::new(false, None)).is_empty());
        assert_eq!(replay_args(&Launch::new(true, Some("images".into()))), ["--start", "--view", "images"]);
        assert_eq!(replay_args(&Launch::new(false, Some("x y".into()))), Vec::<std::ffi::OsString>::new());
    }
}
