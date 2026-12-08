//! System-tray wiring (issue #38).
//!
//! Four responsibilities:
//!   - `build_tray` constructs the tray icon, its right-click menu,
//!     and the left-click toggle. Called once from `lib.rs::run`
//!     setup. Initial build uses French labels to match the
//!     codebase default; the renderer follows up with
//!     `set_tray_locale` once `prefs.bootstrap()` has read the user
//!     locale from `localStorage`.
//!   - `handle_window_event` interprets `WindowEvent::CloseRequested`
//!     against the user's `close_to_tray` preference, and
//!     `WindowEvent::Resized` against `minimize_to_tray`. Every hide
//!     path, tray click included, goes through `hide_main_window`,
//!     which flushes the geometry to disk and keeps the size intact
//!     across the hide/show on Wayland.
//!   - `set_close_to_tray` / `set_minimize_to_tray` are the IPCs
//!     the renderer calls every time the matching preference
//!     changes (and on bootstrap, to hydrate the Rust mirror).
//!   - `set_tray_locale` rebuilds the menu strings without
//!     recreating the tray, so changing the language in Préférences
//!     swaps the labels live.

use parking_lot::Mutex;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow, WindowEvent};
use tauri_plugin_window_state::{AppHandleExt, StateFlags};

use crate::state::AppState;
use crate::tray_status::{self, TrayState, TrayView};
use clavix_core::error::Result;

const TRAY_ID: &str = "clavix-tray";
const ITEM_OPEN: &str = "tray.open";
const ITEM_LOCK: &str = "tray.lock";
const ITEM_QUIT: &str = "tray.quit";
const ITEM_STATUS: &str = "tray.status";
const ITEM_NOTICE: &str = "tray.notice";

/// Asks the front end to open the SSH settings (now, or once the vault is
/// unlocked): from the tray's notice line, and from a click on the
/// desktop notification (`relay_notice`).
pub(crate) const EVENT_OPEN_SSH_SETTINGS: &str = "clavix:open-ssh-settings";

/// What the tray is drawn with, kept to redraw it when the vault's state
/// changes (`tray_status`): the style and language the renderer set.
static STYLE: Mutex<TrayIconStyle> = Mutex::new(TrayIconStyle::Color);
static LOCALE: Mutex<String> = Mutex::new(String::new());
/// Renderer-side listener (see `+page.svelte`) flips the auth phase
/// to `unlock` and clears the vault when this fires, so the UI
/// catches up with the session that the tray menu just dropped on
/// the Rust side. Payload-less; the event itself is the signal.
pub(crate) const EVENT_SESSION_LOCKED: &str = "clavix:session-locked";
// Tauri 2 assigns label "main" to a window declared in tauri.conf.json
// without an explicit `label` field — see tauri-utils
// `default_window_label`. The capability in
// `capabilities/default.json` is scoped to `["main"]` for the same
// reason. Keep this in sync if a label is ever added to the config.
const MAIN_WINDOW: &str = "main";
/// What `tauri-plugin-window-state` saves and restores. `VISIBLE` is
/// left out on purpose: with it the plugin shows and focuses the window
/// as soon as it is created, which would defeat `"visible": false` and
/// the `--tray` login launch. Visibility stays with `lib.rs` setup and
/// `raise_main_window`.
pub(crate) const WINDOW_STATE_FLAGS: StateFlags = StateFlags::SIZE
    .union(StateFlags::POSITION)
    .union(StateFlags::MAXIMIZED);

/// Native tray menu labels per locale. Native menus don't go through
/// Paraglide, so the renderer hands the locale code over IPC and we
/// pick the matching strings here. Anything we don't recognise falls
/// back to French — same default the rest of the app uses.
struct TrayStrings {
    lock: &'static str,
    quit: &'static str,
}

fn tray_strings(locale: &str) -> TrayStrings {
    match locale {
        "en" => TrayStrings {
            lock: "Lock now",
            quit: "Quit",
        },
        // "fr" and any unknown locale share the French default.
        _ => TrayStrings {
            lock: "Verrouiller maintenant",
            quit: "Quitter",
        },
    }
}

/// Renderer-driven flag that decides what the X button does.
/// Mirrors `prefs.closeToTray` in `src/lib/prefs.svelte.ts`. The
/// renderer calls this on bootstrap (to hydrate the Rust mirror)
/// and again every time the user toggles the preference.
#[tauri::command]
pub fn set_close_to_tray(state: State<'_, AppState>, value: bool) -> Result<()> {
    state
        .close_to_tray
        .store(value, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

/// Sibling of `set_close_to_tray` for the `_` minimise button.
/// Decides whether minimising hides into the tray (true, default)
/// or sends the window to the taskbar (false). Same hydration
/// pattern from the renderer.
#[tauri::command]
pub fn set_minimize_to_tray(state: State<'_, AppState>, value: bool) -> Result<()> {
    state
        .minimize_to_tray
        .store(value, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

/// Renderer-driven flag for the "also drop the dock entry when
/// hidden into the tray" preference. When true, the hide path adds
/// `set_skip_taskbar(true)` so the dock loses the icon and only the
/// tray remains; `raise_main_window` clears it again on restore.
/// Off by default — users who don't have a working tray would
/// otherwise lose all visible affordances. Same hydration pattern
/// as the other tray toggles.
#[tauri::command]
pub fn set_hide_dock_on_tray(state: State<'_, AppState>, value: bool) -> Result<()> {
    state
        .hide_dock_on_tray
        .store(value, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

/// Where the tray writes its icon file when running as a Flatpak.
///
/// On Linux the StatusNotifier protocol hands the desktop a *path* to the
/// icon, which the tray writes under `$XDG_RUNTIME_DIR/tray-icon` by
/// default. Inside the sandbox that directory is private, so the host's
/// tray reads nothing and draws an empty slot. `$XDG_RUNTIME_DIR/app/<id>`
/// is the one runtime directory Flatpak mounts at the same path on both
/// sides. `None` outside Flatpak keeps the default.
#[cfg(target_os = "linux")]
fn flatpak_tray_temp_dir() -> Option<std::path::PathBuf> {
    let app_id = std::env::var_os("FLATPAK_ID")?;
    let mut dir = dirs::runtime_dir()?;
    dir.push("app");
    dir.push(app_id);
    dir.push("tray-icon");
    Some(dir)
}

/// Wire the tray icon onto an `AppHandle`. Failure is non-fatal: a
/// CI runner or a Linux desktop without a system tray (xvfb, plain
/// Sway without `waybar` etc.) just gets a working app without the
/// tray entry. Logs the reason so it's traceable in the dev console.
pub fn build_tray(app: &AppHandle) -> bool {
    // Don't reuse `default_window_icon()`: on Linux it picks an entry
    // from `bundle.icon` and feeds it to `TrayIconBuilder` as raw RGBA.
    // Our `icons/32x32.png` ships as 16-bit RGBA — Tauri keeps the
    // declared 32×32 dimensions but the buffer is 8 bytes/pixel, so
    // `TrayIconBuilder::build` rejects it with
    // `wrong data size, expected 4096 got 8192` and the tray is never
    // registered with the StatusNotifierWatcher (error lands in
    // `journalctl --user` since clavix launches from gnome-shell).
    // Decode the PNG ourselves into 8-bit RGBA — `image` is already
    // transitively in our build via arboard, so this is free.
    let icon = match decode_tray_icon() {
        Ok(image) => image,
        Err(e) => {
            eprintln!("[clavix] tray icon setup skipped: {e}");
            return false;
        }
    };

    let view = tray_status::view(app);
    let result = (|| -> tauri::Result<()> {
        let menu = build_menu(app, "fr", view)?;

        let builder = TrayIconBuilder::with_id(TRAY_ID);
        #[cfg(target_os = "linux")]
        let builder = match flatpak_tray_temp_dir() {
            Some(dir) => builder.temp_dir_path(dir),
            None => builder,
        };
        builder
            .icon(icon)
            .tooltip(tooltip(view, "fr"))
            .menu(&menu)
            .on_menu_event(|app, event| match event.id.as_ref() {
                ITEM_OPEN => show_main_window(app),
                ITEM_LOCK => lock_session(app),
                ITEM_NOTICE => open_ssh_settings(app),
                ITEM_QUIT => app.exit(0),
                _ => {}
            })
            .on_tray_icon_event(|tray, event| {
                // Left-click toggles. Right-click opens the menu
                // (handled by the menu wiring above) so we ignore it
                // here. Match on `Up` so the toggle fires once per
                // click rather than twice (Down + Up).
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    toggle_main_window(tray.app_handle());
                }
            })
            .build(app)?;
        Ok(())
    })();

    if let Err(e) = result {
        eprintln!("[clavix] tray icon setup failed (non-fatal): {e}");
        return false;
    }
    tray_status::spawn_watcher(app, apply_state);
    true
}

/// Redraw the tray for `view`: icon marks, tooltip, menu.
fn apply_state(app: &AppHandle, view: TrayView) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let style = *STYLE.lock();
    let locale = LOCALE.lock().clone();
    match tray_icon(style, view) {
        Ok(icon) => {
            if let Err(e) = tray.set_icon(Some(icon)) {
                eprintln!("[clavix] tray set_icon failed (non-fatal): {e}");
            }
        }
        Err(e) => eprintln!("[clavix] tray icon decode failed (non-fatal): {e}"),
    }
    let _ = tray.set_tooltip(Some(tooltip(view, &locale)));
    match build_menu(app, &locale, view) {
        Ok(menu) => {
            if let Err(e) = tray.set_menu(Some(menu)) {
                eprintln!("[clavix] tray set_menu failed (non-fatal): {e}");
            }
        }
        Err(e) => eprintln!("[clavix] tray menu rebuild failed (non-fatal): {e}"),
    }
}

/// Redraw now with the current state (a style or language change).
fn redraw(app: &AppHandle) {
    tray_status::invalidate();
    apply_state(app, tray_status::view(app));
}

fn tooltip(view: TrayView, locale: &str) -> String {
    let mut text = String::from("Clavix");
    if let Some(status) = tray_status::status_label(view.state, locale) {
        text.push_str(" — ");
        text.push_str(status);
    }
    if let Some(notice) = view.notice {
        text.push_str(" — ");
        text.push_str(tray_status::notice_label(notice, locale));
    }
    text
}

/// The notice line was clicked: raise the window on the SSH settings,
/// where the reason is spelled out next to the pairing.
fn open_ssh_settings(app: &AppHandle) {
    raise_main_window(app);
    let _ = app.emit(EVENT_OPEN_SSH_SETTINGS, ());
}

/// Read the OS registration instead of keeping a second, possibly stale,
/// localStorage setting. Merely starting the app never enables autostart.
#[tauri::command]
pub async fn autostart_enabled(app: AppHandle) -> std::result::Result<bool, String> {
    #[cfg(target_os = "linux")]
    if crate::dbus::in_flatpak() {
        let dir = app.path().app_config_dir().map_err(|e| e.to_string())?;
        return Ok(crate::background_portal::is_enabled(&dir));
    }
    use tauri_plugin_autostart::ManagerExt;
    app.autolaunch().is_enabled().map_err(|e| e.to_string())
}

/// Ctrl+Q from the renderer. Same exit as the tray menu's Quit, so
/// `RunEvent::Exit` still saves the window state.
#[tauri::command]
pub fn quit_app(app: AppHandle) {
    app.exit(0);
}

#[tauri::command]
pub async fn set_autostart(app: AppHandle, enabled: bool) -> std::result::Result<(), String> {
    // The plugin's ~/.config/autostart entry is invisible to the host from
    // inside the sandbox; the Background portal writes the real one.
    #[cfg(target_os = "linux")]
    if crate::dbus::in_flatpak() {
        let dir = app.path().app_config_dir().map_err(|e| e.to_string())?;
        return crate::background_portal::set_enabled(&dir, enabled).await;
    }
    use tauri_plugin_autostart::ManagerExt;
    let manager = app.autolaunch();
    if enabled {
        manager.enable()
    } else {
        manager.disable()
    }
    .map_err(|e| e.to_string())
}

/// Decode the bundled tray PNG into the 8-bit RGBA buffer that
/// `tauri::image::Image::new_owned` expects, regardless of the source
/// file's bit depth. `include_bytes!` bakes the asset into the binary
/// so there is no runtime I/O.
fn decode_tray_icon() -> std::result::Result<tauri::image::Image<'static>, image::ImageError> {
    tray_icon(TrayIconStyle::Color, TrayState::NoAccount.into())
}

#[derive(Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrayIconStyle {
    Color,
    White,
    Black,
}

fn tray_icon(
    style: TrayIconStyle,
    view: TrayView,
) -> std::result::Result<tauri::image::Image<'static>, image::ImageError> {
    let bytes: &[u8] = match style {
        TrayIconStyle::Color => include_bytes!("../../icons/32x32.png"),
        _ => include_bytes!("../../icons/tray-monochrome.png"),
    };
    let mut img = image::load_from_memory_with_format(bytes, image::ImageFormat::Png)?.to_rgba8();
    if let TrayIconStyle::White = style {
        for pixel in img.pixels_mut() {
            pixel.0[..3].fill(255);
        }
    }
    // The padlock in the icon's own ink: dark, ringed in white, on the
    // colour logo; the icon's colour, cut out, on the monochrome ones.
    let (ink, halo) = match style {
        TrayIconStyle::Color => (image::Rgba([30, 41, 59, 255]), image::Rgba([255; 4])),
        TrayIconStyle::Black => (image::Rgba([0, 0, 0, 255]), tray_status::CLEAR),
        TrayIconStyle::White => (image::Rgba([255; 4]), tray_status::CLEAR),
    };
    tray_status::decorate(&mut img, view.state, ink, halo);
    if view.notice.is_some() {
        tray_status::decorate_notice(&mut img, halo);
    }
    let (w, h) = img.dimensions();
    Ok(tauri::image::Image::new_owned(img.into_raw(), w, h))
}

/// Apply immediately to the existing tray; persistence lives with the other
/// window preferences and is restored by the renderer on bootstrap.
#[tauri::command]
pub fn set_tray_icon_style(
    app: AppHandle,
    style: TrayIconStyle,
) -> std::result::Result<(), String> {
    *STYLE.lock() = style;
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return Ok(());
    };
    let icon =
        tray_icon(style, tray_status::view(&app)).map_err(|e| format!("decode tray icon: {e}"))?;
    tray.set_icon(Some(icon))
        .map_err(|e| format!("set tray icon: {e}"))
}

/// The menu for `state`: what the vault and the agent are doing (a line
/// that cannot be clicked), then the actions that make sense now. A
/// locked vault offers to unlock, not to lock.
fn build_menu(app: &AppHandle, locale: &str, view: TrayView) -> tauri::Result<Menu<tauri::Wry>> {
    let s = tray_strings(locale);
    let state = view.state;
    let menu = Menu::new(app)?;
    let status = tray_status::status_label(state, locale);
    if let Some(status) = status {
        menu.append(&MenuItem::with_id(
            app,
            ITEM_STATUS,
            status,
            false,
            None::<&str>,
        )?)?;
    }
    // Why the phone was not asked, when it was not: a line that opens
    // the SSH settings, where the reason is spelled out.
    if let Some(notice) = view.notice {
        menu.append(&MenuItem::with_id(
            app,
            ITEM_NOTICE,
            tray_status::notice_label(notice, locale),
            true,
            None::<&str>,
        )?)?;
    }
    if status.is_some() || view.notice.is_some() {
        menu.append(&PredefinedMenuItem::separator(app)?)?;
    }
    let open = tray_status::open_label(state, locale);
    menu.append(&MenuItem::with_id(
        app,
        ITEM_OPEN,
        open,
        true,
        None::<&str>,
    )?)?;
    if state.can_lock() {
        menu.append(&MenuItem::with_id(
            app,
            ITEM_LOCK,
            s.lock,
            true,
            None::<&str>,
        )?)?;
    }
    menu.append(&PredefinedMenuItem::separator(app)?)?;
    menu.append(&MenuItem::with_id(
        app,
        ITEM_QUIT,
        s.quit,
        true,
        None::<&str>,
    )?)?;
    Ok(menu)
}

/// Swap the tray menu strings to match the user's locale.
///
/// Called by the renderer on bootstrap (after `prefs.bootstrap()`
/// reads `clavix.locale` from `localStorage`) and on every locale
/// change. The whole locale-change flow already does a window
/// reload, but `setup()` only runs once, so without this IPC the
/// tray would stay in the language it was built with at process
/// start. Failure is non-fatal: a tray that's gone (no system
/// tray on this WM, build_tray skipped earlier) just no-ops.
#[tauri::command]
pub fn set_tray_locale(app: AppHandle, locale: String) -> Result<()> {
    #[cfg(phone_approval)]
    crate::relay_notice::set_locale(&locale);
    *LOCALE.lock() = locale;
    redraw(&app);
    Ok(())
}

/// Raise the main window and give it focus. Used by the tray
/// (Ouvrir / left-click) and by the single-instance callback in
/// `lib.rs`, where a second launch is answered by surfacing the
/// window the user already has. Two GNOME/X11 quirks stack here:
///
///   1. `tao`'s Linux backend forwards every window op
///      (`show`, `unminimize`, `set_focus`, …) through a glib
///      channel that's only drained once the current callback
///      returns. Worse, `set_focus` short-circuits when
///      `get_visible()` is false — and the visible flag stays
///      false until `show`'s queued request actually runs.
///      Called inline from a tray-menu handler, the Focus
///      request is silently dropped and the window stays buried
///      (or, on Mutter, doesn't appear at all because the
///      always-on-top dance below also needs a Focus to land).
///      `tauri::AppHandle::run_on_main_thread` does *not* fix
///      this: when invoked from the main thread it dispatches
///      synchronously, same problem.
///
///   2. Even with a Focus request queued, Mutter drops focus
///      requests from tray clicks as focus-stealing prevention.
///      Toggling always-on-top forces the WM to raise the
///      window; `set_focus` (which maps to `present_with_time`
///      under the hood) then succeeds.
///
/// Strategy: do the synchronous bring-back-into-visibility ops
/// inline, then hand the focus dance off to the tokio runtime so
/// it bounces back through `run_on_main_thread` from a *non*-main
/// thread. That path uses the tao event proxy, which yields the
/// main loop long enough for the queued show/unminimize to drain
/// and `get_visible()` to return true. No-op on Windows/macOS
/// where `set_focus()` alone already raises — the deferred dance
/// is harmless there.
pub(crate) fn raise_main_window(app: &AppHandle) {
    raise_main_window_pinned(app, |_| false);
}

/// `raise_main_window`, except that the always-on-top flag the focus
/// dance sets is left on when `keep_on_top` says so. The closure runs
/// on the main thread at the end of the dance, so it reads the state at
/// that moment, not at the call: a prompt answered in the meantime does
/// not leave the window pinned. Whoever pins is responsible for unpinning.
pub(crate) fn raise_main_window_pinned(
    app: &AppHandle,
    keep_on_top: impl FnOnce(&AppHandle) -> bool + Send + 'static,
) {
    // A `--tray` login launch drops the dock icon via the Accessory
    // policy (`set_skip_taskbar` is a no-op on macOS); put it back
    // whenever the window comes up.
    #[cfg(target_os = "macos")]
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        // Clear any skip-taskbar hint set on the way down by the
        // hide_dock_on_tray path. Safe to call unconditionally: a
        // no-op when the hint was already false.
        let _ = window.set_skip_taskbar(false);
        let _ = window.unminimize();
        let _ = window.show();

        // Hand off the focus dance to a tokio task so the
        // subsequent `run_on_main_thread` call comes from a
        // worker thread and goes through the tao event proxy
        // rather than the synchronous main-thread fast path.
        // Yielding once is enough on the WMs tested; the sleep
        // is belt-and-braces for slow Mutter under load.
        let win = window.clone();
        let app_handle = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            let app_handle_main = app_handle.clone();
            let _ = app_handle.run_on_main_thread(move || {
                let _ = win.set_always_on_top(true);
                let _ = win.set_focus();
                if !keep_on_top(&app_handle_main) {
                    let _ = win.set_always_on_top(false);
                }
            });
        });
    }
}

/// Safety net for a `--tray` launch on Linux. libayatana registers the
/// indicator even when nothing hosts it (vanilla GNOME without the
/// AppIndicator extension), so `build_tray` reports success and the
/// app would sit there with no window and no icon. Poll for the
/// StatusNotifier host for a while — at login it may start after us —
/// and surface the window if it never shows up.
#[cfg(target_os = "linux")]
pub(crate) fn spawn_tray_host_fallback(app: &AppHandle) {
    const ATTEMPTS: u32 = 20;
    const INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        // No session bus means no indicator host either.
        if let Ok(conn) = crate::dbus::session().await {
            for _ in 0..ATTEMPTS {
                if tray_host_present(&conn).await {
                    return;
                }
                tokio::time::sleep(INTERVAL).await;
            }
        }
        let already_visible = app
            .get_webview_window(MAIN_WINDOW)
            .and_then(|w| w.is_visible().ok())
            .unwrap_or(false);
        if !already_visible {
            eprintln!("[clavix] no system tray host found, showing the window");
            raise_main_window(&app);
        }
    });
}

#[cfg(target_os = "linux")]
async fn tray_host_present(conn: &zbus::Connection) -> bool {
    let reply = conn
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "NameHasOwner",
            &("org.kde.StatusNotifierWatcher",),
        )
        .await;
    match reply {
        Ok(msg) => msg.body().deserialize::<bool>().unwrap_or(false),
        Err(_) => false,
    }
}

fn show_main_window(app: &AppHandle) {
    raise_main_window(app);
}

fn toggle_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        match window.is_visible() {
            Ok(true) => hide_main_window(app, &window),
            Ok(false) | Err(_) => {
                raise_main_window(app);
            }
        }
    }
}

fn lock_session(app: &AppHandle) {
    let state = app.state::<AppState>();
    // Same teardown as `commands::auth::lock`. Inlined rather than
    // calling the Tauri command directly because we hold an
    // `AppHandle`, not the `State<'_, AppState>` shape Tauri's
    // dispatcher would hand us — and we don't need a return value.
    let was_unlocked = crate::commands::ssh::lock_session_sync(&state);
    crate::session::clear_pending_two_factor(&state);
    if was_unlocked {
        crate::commands::phone_sign::after_vault_lock(app);
    }

    // Tell the renderer the session is gone. Without this the UI
    // would happily keep showing the vault until the next IPC call
    // forces a session check — confusing if the window was hidden
    // (close-to-tray) at lock time and the user reopens it later.
    if let Err(e) = app.emit(EVENT_SESSION_LOCKED, ()) {
        eprintln!("[clavix] emit {EVENT_SESSION_LOCKED} failed (non-fatal): {e}");
    }
}

/// Window-event hook. On `CloseRequested`: if `close_to_tray` is set,
/// hide the window and call `prevent_close()` so Tauri leaves the
/// process up. On `Resized` *or* `Focused(false)`: if the window is
/// now minimised and `minimize_to_tray` is set, unminimise + hide so
/// the window lives in the tray rather than the taskbar. Both
/// minimise branches no-op when the preference is off, and the
/// `is_minimized()` guard means clicking through to another window
/// (which also fires `Focused(false)`) is a no-op.
/// Why two minimise triggers: on Windows and most Linux WMs `Resized`
/// fires on every minimise path so `is_minimized()` confirms cleanly.
/// On GNOME Mutter the minimise button is observed *not* to emit
/// `Resized` — Mutter sends focus loss + an `_NET_WM_STATE_HIDDEN`
/// change instead. `Focused(false)` catches that path. On macOS
/// (cmd-M or the yellow button) one of the two does fire, but the
/// window must not be unminimised before the hide; see below.
///
/// Both hide paths go through `hide_main_window`; see there for what
/// it does besides hiding.
pub fn handle_window_event(app: &AppHandle, event: &WindowEvent) {
    match event {
        WindowEvent::CloseRequested { api, .. } => {
            let state = app.state::<AppState>();
            if !state
                .close_to_tray
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                return;
            }
            if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
                if state
                    .hide_dock_on_tray
                    .load(std::sync::atomic::Ordering::Relaxed)
                {
                    let _ = window.set_skip_taskbar(true);
                }
                hide_main_window(app, &window);
            }
            api.prevent_close();
        }
        WindowEvent::Resized(_) | WindowEvent::Focused(false) => {
            let state = app.state::<AppState>();
            if !state
                .minimize_to_tray
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                return;
            }
            if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
                if matches!(window.is_minimized(), Ok(true)) {
                    // Unminimise first so `hide()` doesn't have to
                    // race the OS minimise animation. Cheap on
                    // Windows; a brief flicker on Linux WMs that
                    // animate minimise is acceptable for the
                    // intended UX (the window disappears into the
                    // tray, not the taskbar).
                    //
                    // Not on macOS: `deminiaturize:` is animated and
                    // finishes *after* the `orderOut:` behind
                    // `hide()`, so the window came straight back
                    // instead of going to the tray. `orderOut:` takes
                    // a miniaturised window out of the Dock as is, and
                    // `raise_main_window` unminimises on the way back.
                    #[cfg(not(target_os = "macos"))]
                    let _ = window.unminimize();
                    if state
                        .hide_dock_on_tray
                        .load(std::sync::atomic::Ordering::Relaxed)
                    {
                        let _ = window.set_skip_taskbar(true);
                    }
                    hide_main_window(app, &window);
                }
            }
        }
        _ => {}
    }
}

/// Hide the main window into the tray. Every hide path goes through
/// here, because two things have to happen first, while the window is
/// still mapped:
///
///   - Save the geometry to disk. The window-state plugin only writes
///     on `RunEvent::Exit`, which a Clavix sitting in the tray never
///     reaches when the session ends: logout sends SIGTERM.
///   - On Wayland, pin the size GTK will come back at; see
///     `pin_wayland_restore_size`.
fn hide_main_window(app: &AppHandle, window: &WebviewWindow) {
    persist_window_state(app);
    #[cfg(target_os = "linux")]
    pin_wayland_restore_size(window);
    let _ = window.hide();
}

/// Without this, a window hidden into the tray on KDE Wayland comes
/// back at the size it had when it was first shown (tauri-apps/tao#1389).
///
/// KWin flags windows with server-side decorations as tiled, and GDK 3
/// stops recording the "saved" size while a window is tiled (or
/// maximised, or fullscreen). After a hide, the compositor's first
/// configure leaves the size to the client, and GDK answers with that
/// stale saved size. A `set_size` through Tauri doesn't help: GTK
/// drops a resize to the current size before it reaches GDK.
/// `gdk_window_resize` is the one call that writes the saved size while
/// tiled, and the hide leaves it alone.
///
/// Maximised or fullscreen windows are skipped: GDK already holds their
/// pre-maximise size and this would overwrite it with the full-screen
/// one. Untiled windows don't need it, since hiding clears the saved
/// size and the window keeps its own.
#[cfg(target_os = "linux")]
fn pin_wayland_restore_size(window: &WebviewWindow) {
    use gtk::gdk::WindowState;
    use gtk::prelude::*;

    let Ok(gtk_window) = window.gtk_window() else {
        return;
    };
    let Some(gdk_window) = gtk_window.window() else {
        return;
    };
    if !gdk_window.display().backend().is_wayland() {
        return;
    }
    let state = gdk_window.state();
    if !state.contains(WindowState::TILED)
        || state.intersects(WindowState::MAXIMIZED | WindowState::FULLSCREEN)
    {
        return;
    }
    gdk_window.resize(gdk_window.width(), gdk_window.height());
}

fn persist_window_state(app: &AppHandle) {
    if let Err(e) = app.save_window_state(WINDOW_STATE_FLAGS) {
        eprintln!("[clavix] saving window state failed (non-fatal): {e}");
    }
}
