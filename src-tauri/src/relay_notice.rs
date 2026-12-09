//! A desktop notification when a phone request is refused before it
//! reaches the phone: by a hosted relay, for a reason the user has to act
//! on (no subscription, too many machines), or by this machine's agent,
//! which only passes on what the phone can check (`PhoneKeyRefusal`).
//!
//! Such a refusal happens in the middle of an SSH login: `ssh` only says
//! that the agent refused, and Clavix usually sits in the tray. The
//! settings show the reason next to the pairing, but nobody opens the
//! settings without a hint.
//!
//! Linux only for now, over `org.freedesktop.Notifications`: clicking the
//! notification raises the window and opens the SSH settings. Elsewhere
//! nothing is shown here; the tray (a mark on its icon, a line in its
//! menu), the settings and the log say why.
//!
//! One notification per pairing and per change of state, and at most one
//! an hour while the state lasts: a tool retrying a login in a loop must
//! not fill the notification list.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tauri::AppHandle;

use crate::commands::phone::{PhoneNotice, RelayRefusal};
use crate::ssh_agent::PhoneKeyRefusal;

/// How long the same refusal stays quiet after a notification.
const REPEAT_AFTER: Duration = Duration::from_secs(60 * 60);

static APP: OnceLock<AppHandle> = OnceLock::new();
static LOCALE: Mutex<String> = Mutex::new(String::new());

/// Called once at setup: the requests that get refused run far from any
/// Tauri command, in the agent's tasks.
pub fn init(app: &AppHandle) {
    let _ = APP.set(app.clone());
}

/// The interface language, as the tray has it (`set_tray_locale`).
pub fn set_locale(locale: &str) {
    *LOCALE.lock() = locale.to_string();
}

/// What one pairing was last notified about.
pub struct Notified(Mutex<Option<(PhoneNotice, Instant)>>);

impl Notified {
    pub const fn new() -> Self {
        Self(Mutex::new(None))
    }

    /// A request got through, or the pairing changed: the next refusal is
    /// news again.
    pub fn reset(&self) {
        *self.0.lock() = None;
    }

    /// Whether `refusal`, seen at `now`, deserves a notification; if so,
    /// it is recorded as shown.
    fn due(&self, refusal: PhoneNotice, now: Instant) -> bool {
        let mut last = self.0.lock();
        let quiet = last.is_some_and(|(shown, at)| {
            shown == refusal && now.saturating_duration_since(at) < REPEAT_AFTER
        });
        if !quiet {
            *last = Some((refusal, now));
        }
        !quiet
    }
}

/// A request of the pairing `notified` belongs to was refused, by the
/// relay or by the agent itself.
pub fn refused(notified: &Notified, refusal: PhoneNotice) {
    if !notified.due(refusal, Instant::now()) {
        return;
    }
    let Some(app) = APP.get() else {
        return;
    };
    let text = text(&LOCALE.lock(), refusal);
    show(app.clone(), text);
}

struct Text {
    summary: &'static str,
    body: &'static str,
    /// Label of the notification's action, where the server shows one.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    open: &'static str,
}

fn text(locale: &str, refusal: PhoneNotice) -> Text {
    match refusal {
        PhoneNotice::Relay(refusal) => relay_text(locale, refusal),
        PhoneNotice::Agent(refusal) => agent_text(locale, refusal),
    }
}

/// The agent's own refusals: nothing to fix in Clavix, so the body says
/// what the login lacked and the way around it.
fn agent_text(locale: &str, refusal: PhoneKeyRefusal) -> Text {
    use PhoneKeyRefusal::{NoSessionBinding, NotALogin, PlainPublickey};
    match (locale, refusal) {
        ("en", PlainPublickey) => Text {
            summary: "Clavix: this server is too old for the phone's key",
            body: "It does not support host-bound authentication (OpenSSH 8.9 or later), so \
                   the phone was not asked. Unlock the vault to log in with another key.",
            open: "Open the settings",
        },
        ("en", NoSessionBinding) => Text {
            summary: "Clavix: this SSH client cannot use the phone's key",
            body: "It did not bind the connection to the server (OpenSSH 8.9 or later is \
                   needed on this machine), so the phone was not asked.",
            open: "Open the settings",
        },
        ("en", NotALogin) => Text {
            summary: "Clavix: the phone's key only signs SSH logins",
            body: "The request was something else (a git commit signature, for instance), so \
                   the phone was not asked.",
            open: "Open the settings",
        },
        (_, PlainPublickey) => Text {
            summary: "Clavix : ce serveur est trop ancien pour la clé du téléphone",
            body: "Il ne prend pas en charge l'authentification liée à l'hôte (OpenSSH 8.9 ou \
                   plus récent) : le téléphone n'a pas été sollicité. Déverrouillez le coffre \
                   pour vous connecter avec une autre clé.",
            open: "Ouvrir les préférences",
        },
        (_, NoSessionBinding) => Text {
            summary: "Clavix : ce client SSH ne peut pas utiliser la clé du téléphone",
            body: "Il n'a pas lié la connexion au serveur (il faut OpenSSH 8.9 ou plus récent \
                   sur ce poste) : le téléphone n'a pas été sollicité.",
            open: "Ouvrir les préférences",
        },
        (_, NotALogin) => Text {
            summary: "Clavix : la clé du téléphone ne signe que des connexions SSH",
            body: "La demande était autre chose (une signature de commit git, par exemple) : \
                   le téléphone n'a pas été sollicité.",
            open: "Ouvrir les préférences",
        },
    }
}

fn relay_text(locale: &str, refusal: RelayRefusal) -> Text {
    use RelayRefusal::{MachineLimit, SubscriptionRequired};
    match (locale, refusal) {
        ("en", SubscriptionRequired) => Text {
            summary: "Clavix: a subscription is required to approve from your phone",
            body: "Open Clavix Approve on the iPhone to subscribe or renew.",
            open: "Open the settings",
        },
        ("en", MachineLimit) => Text {
            summary: "Clavix: machine limit reached",
            body: "Your subscription already covers as many machines as it allows.",
            open: "Open the settings",
        },
        // "fr" and any unknown locale share the French default, as the
        // tray does.
        (_, SubscriptionRequired) => Text {
            summary: "Clavix : abonnement requis pour approuver depuis le téléphone",
            body: "Ouvrez Clavix Approve sur l'iPhone pour vous abonner ou renouveler votre \
                   abonnement.",
            open: "Ouvrir les préférences",
        },
        (_, MachineLimit) => Text {
            summary: "Clavix : limite de machines atteinte",
            body: "Votre abonnement couvre déjà le nombre maximal de machines.",
            open: "Ouvrir les préférences",
        },
    }
}

#[cfg(not(target_os = "linux"))]
fn show(_app: AppHandle, text: Text) {
    // No notification on this platform yet; the settings carry the reason.
    let _ = (text.summary, text.body);
}

#[cfg(target_os = "linux")]
fn show(app: AppHandle, text: Text) {
    tauri::async_runtime::spawn(async move {
        match linux::notify(&text).await {
            Ok(true) => {
                use tauri::Emitter;
                crate::commands::tray::raise_main_window(&app);
                let _ = app.emit(crate::commands::tray::EVENT_OPEN_SSH_SETTINGS, ());
            }
            Ok(false) => {}
            Err(e) => eprintln!("[clavix phone] no desktop notification: {e}"),
        }
    });
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::time::Duration;

    use futures_util::StreamExt;
    use zbus::message::Type as MessageType;
    use zbus::zvariant::Variant;
    use zbus::MessageStream;

    use super::Text;

    const DEST: &str = "org.freedesktop.Notifications";
    const PATH: &str = "/org/freedesktop/Notifications";
    /// The action a click on the notification itself invokes.
    const DEFAULT_ACTION: &str = "default";
    /// How long a click is waited for. The notification stays in the
    /// desktop's list after that; a click then does nothing.
    const CLICK_WINDOW: Duration = Duration::from_secs(10 * 60);

    /// Show the notification; `Ok(true)` once the user clicked it.
    pub async fn notify(text: &Text) -> Result<bool, String> {
        let conn = crate::dbus::session()
            .await
            .map_err(|e| format!("session bus unavailable: {e}"))?;

        // Subscribe before the call: the id the signals carry is only
        // known from its reply.
        let rule = format!("type='signal',sender='{DEST}',interface='{DEST}'");
        conn.call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "AddMatch",
            &(rule.as_str(),),
        )
        .await
        .map_err(|e| e.to_string())?;
        let mut stream = MessageStream::from(&conn);

        let mut hints: HashMap<&str, Variant<'_>> = HashMap::new();
        // Groups it under Clavix, with its icon, in the notification list.
        hints.insert("desktop-entry", Variant::from("clavix"));
        let actions = vec![DEFAULT_ACTION, text.open];
        let reply = conn
            .call_method(
                Some(DEST),
                PATH,
                Some(DEST),
                "Notify",
                &(
                    "Clavix",
                    0u32,
                    "clavix",
                    text.summary,
                    text.body,
                    actions,
                    hints,
                    -1i32,
                ),
            )
            .await
            .map_err(|e| format!("notification service unavailable: {e}"))?;
        let id: u32 = reply.body().deserialize().map_err(|e| e.to_string())?;

        let clicked = async {
            while let Some(msg) = stream.next().await {
                let Ok(msg) = msg else { continue };
                let header = msg.header();
                if header.message_type() != MessageType::Signal {
                    continue;
                }
                match header.member().map(|m| m.as_str()) {
                    Some("ActionInvoked") => {
                        if let Ok((of, _action)) = msg.body().deserialize::<(u32, String)>() {
                            if of == id {
                                return true;
                            }
                        }
                    }
                    Some("NotificationClosed") => {
                        if let Ok((of, _reason)) = msg.body().deserialize::<(u32, u32)>() {
                            if of == id {
                                return false;
                            }
                        }
                    }
                    _ => {}
                }
            }
            false
        };
        Ok(tokio::time::timeout(CLICK_WINDOW, clicked)
            .await
            .unwrap_or(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(non_upper_case_globals)]
    const SubscriptionRequired: PhoneNotice =
        PhoneNotice::Relay(RelayRefusal::SubscriptionRequired);
    #[allow(non_upper_case_globals)]
    const MachineLimit: PhoneNotice = PhoneNotice::Relay(RelayRefusal::MachineLimit);

    #[test]
    fn a_refusal_is_notified_once_per_state_and_at_most_hourly() {
        let notified = Notified::new();
        let start = Instant::now();
        let after = |minutes: u64| start + Duration::from_secs(60 * minutes);

        assert!(notified.due(SubscriptionRequired, start));
        // ssh retried, the agent failed again: nothing new to say.
        assert!(!notified.due(SubscriptionRequired, after(1)));
        assert!(!notified.due(SubscriptionRequired, after(59)));
        // Still unpaid an hour later.
        assert!(notified.due(SubscriptionRequired, after(61)));
        assert!(!notified.due(SubscriptionRequired, after(62)));
        // Another reason is news.
        assert!(notified.due(MachineLimit, after(63)));
        assert!(!notified.due(MachineLimit, after(64)));
        // A request got through in between: the next refusal is news.
        notified.reset();
        assert!(notified.due(MachineLimit, after(65)));
    }

    #[test]
    fn the_notification_is_worded_in_the_interface_language() {
        assert!(text("en", SubscriptionRequired)
            .summary
            .contains("subscription is required"));
        assert!(text("fr", SubscriptionRequired)
            .summary
            .contains("abonnement requis"));
        // Before the front end said which: French, as the tray.
        assert!(text("", MachineLimit)
            .summary
            .contains("limite de machines"));
        assert!(text("en", MachineLimit).body.contains("machines"));
    }

    /// The agent's own refusals say that the phone was left alone, and
    /// why, in both languages: nothing else tells the user.
    #[test]
    fn a_refusal_by_the_agent_says_what_the_login_lacked() {
        use PhoneKeyRefusal::{NoSessionBinding, NotALogin, PlainPublickey};
        let agent = |locale, why| text(locale, PhoneNotice::Agent(why));
        assert!(agent("en", PlainPublickey)
            .summary
            .contains("server is too old"));
        assert!(agent("en", PlainPublickey).body.contains("OpenSSH 8.9"));
        assert!(agent("fr", PlainPublickey)
            .summary
            .contains("serveur est trop ancien"));
        assert!(agent("", PlainPublickey)
            .body
            .contains("Déverrouillez le coffre"));
        assert!(agent("en", NoSessionBinding).summary.contains("SSH client"));
        assert!(agent("fr", NoSessionBinding).body.contains("sur ce poste"));
        assert!(agent("en", NotALogin)
            .summary
            .contains("only signs SSH logins"));
        assert!(agent("fr", NotALogin).body.contains("commit git"));
        for why in [PlainPublickey, NoSessionBinding, NotALogin] {
            assert!(agent("en", why).body.contains("the phone was not asked"));
            assert!(agent("fr", why).body.contains("n'a pas été sollicité"));
        }
    }

    /// The relay's refusal and the agent's are told apart: one does not
    /// silence the other.
    #[test]
    fn a_refusal_by_the_agent_is_news_next_to_one_by_the_relay() {
        let notified = Notified::new();
        let start = Instant::now();
        let plain = PhoneNotice::Agent(PhoneKeyRefusal::PlainPublickey);
        assert!(notified.due(SubscriptionRequired, start));
        assert!(notified.due(plain, start));
        assert!(!notified.due(plain, start + Duration::from_secs(60)));
    }
}
