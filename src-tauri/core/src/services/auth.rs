use std::collections::HashMap;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use parking_lot::Mutex;
use rsa::PrivateKey as RsaPrivateKey;
use secrecy::SecretString;

use crate::api::{DeviceInfo, VaultwardenClient};
use crate::crypto::{
    decrypt_private_key, decrypt_user_key, derive_master_key, derive_master_password_hash,
    encrypt_string, EncString, MasterKey, MasterPasswordHash, SymmetricKey,
};
use crate::error::{Error, Result};
use crate::models::{Prelogin, TokenSet};
use crate::session::{PendingTwoFactor, Session, SessionOrigin, PENDING_2FA_TTL_SECS};
use crate::store::{self, PersistedSession};

/// The `sub` claim of a JWT, without verifying it.
///
/// Bitwarden and Vaultwarden both put the user's id there, and it is the
/// id the server compares a cipher's `encryptedFor` against. Not
/// verifying is deliberate: the token was issued by the server we are
/// about to send it back to, and that server verifies it on every
/// request — a forged `sub` buys nothing here, it only makes the next
/// request fail. `None` for anything that does not parse as a JWT with
/// a string `sub`.
pub fn jwt_subject(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    // RFC 7515 base64url without padding; be lenient about a padded one.
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    claims
        .get("sub")?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// The two slots these functions operate on. They used to take the
/// desktop crate's whole `AppState`, which is what kept this module from
/// moving down here with the rest of `services` — that struct also
/// carries the SSH agent handle and the tray flags. Naming the two
/// mutexes it actually touched was the entire decoupling.
pub type SessionSlot = Mutex<Option<Session>>;
pub type PendingTwoFactorSlot = Mutex<Option<PendingTwoFactor>>;

/// Recover the refresh token from a persisted session. Prefers the encrypted
/// field (current format); falls back to the legacy clear-text field for
/// session files written before refresh-token encryption landed. Old files are
/// migrated to the encrypted form on the next `save_session`.
pub fn recover_refresh_token(
    persisted: &PersistedSession,
    user_key: &SymmetricKey,
) -> Result<String> {
    if let Some(enc) = &persisted.encrypted_refresh_token {
        return EncString::parse(enc)?.decrypt_string_sym(user_key);
    }
    if let Some(legacy) = &persisted.refresh_token {
        return Ok(legacy.clone());
    }
    Err(Error::Storage {
        reason: "session has no refresh token (neither encrypted nor legacy)".into(),
    })
}

pub fn device_info() -> Result<DeviceInfo> {
    Ok(DeviceInfo {
        identifier: store::get_or_create_device_id()?,
        name: "Clavix".to_string(),
        device_type: 8,
    })
}

pub async fn prepare_credentials(
    server_url: &str,
    email: &str,
    password: &SecretString,
) -> Result<(VaultwardenClient, Prelogin, MasterKey, MasterPasswordHash)> {
    let client = VaultwardenClient::new(server_url)?;
    let pre = client.prelogin(email).await?;
    let master_key = derive_master_key(
        password,
        email,
        pre.kdf,
        pre.kdf_iterations,
        pre.kdf_memory,
        pre.kdf_parallelism,
    )?;
    let hash = derive_master_password_hash(&master_key, password);
    Ok((client, pre, master_key, hash))
}

pub fn extract_session_keys(
    master_key: &MasterKey,
    tokens: &TokenSet,
) -> Result<(SymmetricKey, Option<RsaPrivateKey>)> {
    let key_str = tokens.key.as_deref().ok_or_else(|| Error::Crypto {
        reason: "TokenSet is missing the 'key' field — cannot derive user key".into(),
    })?;
    let user_key = decrypt_user_key(master_key, key_str)?;

    let private_key = tokens
        .private_key
        .as_deref()
        .map(|pk| decrypt_private_key(&user_key, pk))
        .transpose()?;

    Ok((user_key, private_key))
}

pub fn compute_expires_at(expires_in: u64) -> Instant {
    Instant::now() + Duration::from_secs(expires_in.saturating_sub(30).max(1))
}

pub fn store_session(
    session: &SessionSlot,
    client: VaultwardenClient,
    tokens: TokenSet,
    user_key: SymmetricKey,
    private_key: Option<RsaPrivateKey>,
) {
    let expires_at = compute_expires_at(tokens.expires_in);
    let mut guard = session.lock();
    *guard = Some(Session {
        client: Some(client),
        tokens: Some(tokens),
        expires_at: Some(expires_at),
        origin: SessionOrigin::Server,
        user_key,
        private_key,
        org_keys: HashMap::new(),
        vault: None,
    });
}

/// Park a vault that has no server behind it.
///
/// Used by two flows: an unlock that derived the user key locally but
/// could not reach the server, and an encrypted export file opened
/// directly. Neither can write, which `ensure_fresh_tokens` enforces by
/// refusing any session whose `tokens` is `None`.
pub fn store_standalone_session(
    session: &SessionSlot,
    origin: SessionOrigin,
    user_key: SymmetricKey,
    private_key: Option<RsaPrivateKey>,
    org_keys: HashMap<String, SymmetricKey>,
    vault: Option<crate::models::SyncResponse>,
) {
    let mut guard = session.lock();
    *guard = Some(Session {
        client: None,
        tokens: None,
        expires_at: None,
        origin,
        user_key,
        private_key,
        org_keys,
        vault,
    });
}

/// Refresh `tokens.access_token` if it is within 60 seconds of expiring.
/// No-op otherwise. Commands that hit the Vaultwarden API call this before
/// the first access-token use.
///
/// Takes the session slot rather than any app-wide state, so it is
/// reachable from `tests/` and from a front end with no `AppState` at
/// all. The desktop crate wraps this in `crate::session::
/// ensure_fresh_tokens` to also stamp `last_activity` for the auto-lock
/// watchdog — a refresh is a sign of a live user, but only that crate
/// has somewhere to record it.
pub async fn ensure_fresh_tokens(session: &SessionSlot) -> Result<()> {
    let (client, refresh) = {
        let guard = session.lock();
        let s = guard.as_ref().ok_or(Error::NotAuthenticated)?;

        // This is the write firewall. Every mutating command calls in
        // here before touching the API, and no read path does — so a
        // session with no tokens (offline cache, or an export file) is
        // fenced off from the entire write surface right here, in Rust,
        // whatever the UI chooses to show.
        let (Some(client), Some(tokens), Some(expires_at)) =
            (s.client.as_ref(), s.tokens.as_ref(), s.expires_at)
        else {
            return Err(Error::ReadOnlySession);
        };

        if expires_at > Instant::now() + Duration::from_secs(60) {
            return Ok(());
        }
        (client.clone(), tokens.refresh_token.clone())
    };

    let device = device_info()?;
    let mut new_tokens = client.refresh_token(&refresh, &device).await?;
    if new_tokens.refresh_token.is_empty() {
        new_tokens.refresh_token = refresh.clone();
    }

    let new_refresh = new_tokens.refresh_token.clone();
    let new_access = new_tokens.access_token.clone();
    let new_expires_in = new_tokens.expires_in;

    // Re-encrypt the (possibly rotated) refresh token under the user key while
    // we still hold the session lock, so we never persist clear-text on disk.
    let encrypted_refresh = {
        let guard = session.lock();
        let s = guard.as_ref().ok_or(Error::NotAuthenticated)?;
        encrypt_string(&new_refresh, &s.user_key)?
    };

    {
        let mut guard = session.lock();
        if let Some(tokens) = guard.as_mut().and_then(|s| s.tokens.as_mut()) {
            tokens.access_token = new_access;
            tokens.refresh_token = new_refresh;
            tokens.expires_in = new_expires_in;
        }
        if let Some(s) = guard.as_mut() {
            s.expires_at = Some(compute_expires_at(new_expires_in));
        }
    }

    if let Ok(Some(mut persisted)) = store::load_session() {
        let needs_write = persisted.encrypted_refresh_token.as_deref() != Some(&encrypted_refresh)
            || persisted.refresh_token.is_some();
        if needs_write {
            persisted.encrypted_refresh_token = Some(encrypted_refresh);
            persisted.refresh_token = None;
            let _ = store::save_session(&persisted);
        }
    }

    Ok(())
}

/// Park the in-flight 2FA login material so the second-factor IPC
/// calls can read from a Rust-owned slot instead of taking the same
/// values back from the renderer. Replaces (and zeroizes) any previous
/// pending login, so the user clicking "Se connecter" twice does not
/// leave keys hanging around for the longer of the two TTLs.
pub fn set_pending_two_factor(pending_2fa: &PendingTwoFactorSlot, pending: PendingTwoFactor) {
    let mut slot = pending_2fa.lock();
    *slot = Some(pending);
}

/// Drop and zeroize any pending 2FA slot. Cheap; safe to call when
/// nothing is pending.
pub fn clear_pending_two_factor(pending_2fa: &PendingTwoFactorSlot) {
    let mut slot = pending_2fa.lock();
    *slot = None;
}

/// Drop the pending 2FA slot if it has outlived its TTL. The slot holds the
/// master key + password hash; `with_pending_two_factor` only enforces the TTL
/// lazily on the next IPC read, so a user who triggers a 2FA prompt and walks
/// away would otherwise leave that material in memory indefinitely. The
/// auto-lock watchdog calls this every tick so an abandoned prompt is wiped
/// even when auto-lock is disabled or the idle window hasn't elapsed.
pub fn clear_pending_two_factor_if_stale(pending_2fa: &PendingTwoFactorSlot) {
    let mut slot = pending_2fa.lock();
    let stale = slot
        .as_ref()
        .map(|p| p.created_at.elapsed() > Duration::from_secs(PENDING_2FA_TTL_SECS))
        .unwrap_or(false);
    if stale {
        *slot = None;
    }
}

/// Borrow the pending 2FA slot for a single async section. Returns an
/// error when nothing is pending or when the slot has gone stale past
/// the TTL — the stale path zeroizes the slot on the way out.
pub fn with_pending_two_factor<R>(
    pending_2fa: &PendingTwoFactorSlot,
    f: impl FnOnce(&PendingTwoFactor) -> Result<R>,
) -> Result<R> {
    let mut slot = pending_2fa.lock();
    let stale = slot
        .as_ref()
        .map(|p| p.created_at.elapsed() > Duration::from_secs(PENDING_2FA_TTL_SECS))
        .unwrap_or(false);
    if stale {
        *slot = None;
    }
    let pending = slot.as_ref().ok_or_else(|| Error::Storage {
        reason: "no 2FA login is pending — call `login` first".into(),
    })?;
    f(pending)
}

pub fn persist_session(
    server_url: &str,
    email: &str,
    pre: &Prelogin,
    tokens: &TokenSet,
    user_key: &SymmetricKey,
) -> Result<()> {
    let encrypted_user_key = tokens.key.clone().ok_or_else(|| Error::Crypto {
        reason: "TokenSet is missing the 'key' field — cannot persist session".into(),
    })?;

    let encrypted_refresh_token = encrypt_string(&tokens.refresh_token, user_key)?;

    let persisted = PersistedSession {
        server_url: server_url.to_string(),
        email: email.to_string(),
        refresh_token: None,
        encrypted_refresh_token: Some(encrypted_refresh_token),
        kdf: pre.kdf,
        kdf_iterations: pre.kdf_iterations,
        kdf_memory: pre.kdf_memory,
        kdf_parallelism: pre.kdf_parallelism,
        encrypted_user_key,
        encrypted_private_key: tokens.private_key.clone(),
        // Fresh login replaces any prior wrap that lived against the
        // previous user key. The user re-enrols from Préférences
        // after this if they want the touch shortcut back.
        yubikey_unlock: None,
        // A phone pairing is not tied to a wrap of the user key, only
        // encrypted with it: keep it across a fresh login to the same
        // account. Were the user key rotated, it would fail to decrypt
        // and read as "not paired".
        phone_approval: store::load_session()
            .ok()
            .flatten()
            .filter(|old| old.server_url == server_url && old.email == email)
            .and_then(|old| old.phone_approval),
    };
    store::save_session(&persisted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{encrypt_string, SymmetricKey};
    use crate::models::KdfType;

    fn test_key() -> SymmetricKey {
        let mut bytes = [0u8; 64];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(11);
        }
        SymmetricKey::from_bytes(&bytes).unwrap()
    }

    fn persisted_with(
        encrypted_refresh_token: Option<String>,
        refresh_token: Option<String>,
    ) -> PersistedSession {
        PersistedSession {
            server_url: "https://vault.example.com".into(),
            email: "u@e.com".into(),
            refresh_token,
            encrypted_refresh_token,
            kdf: KdfType::Pbkdf2,
            kdf_iterations: 600_000,
            kdf_memory: None,
            kdf_parallelism: None,
            encrypted_user_key: String::new(),
            encrypted_private_key: None,
            yubikey_unlock: None,
            phone_approval: None,
        }
    }

    #[test]
    fn recover_refresh_prefers_encrypted_over_legacy() {
        // Both fields present (a file written mid-migration). The encrypted
        // field wins — the legacy plaintext must never be returned when a
        // properly-encrypted version exists, otherwise we'd leak plaintext
        // on disk through a channel we thought was closed.
        let key = test_key();
        let enc = encrypt_string("real-token", &key).unwrap();
        let p = persisted_with(Some(enc), Some("legacy-ignored".into()));

        let got = recover_refresh_token(&p, &key).unwrap();
        assert_eq!(got, "real-token");
    }

    #[test]
    fn recover_refresh_falls_back_to_legacy_when_no_encrypted() {
        // Session files written before the refresh-token encryption landed
        // only have the plaintext `refresh_token`. We must still be able to
        // unlock them — the caller is responsible for re-encrypting and
        // clearing the legacy field on the next save.
        let key = test_key();
        let p = persisted_with(None, Some("plain-token".into()));

        let got = recover_refresh_token(&p, &key).unwrap();
        assert_eq!(got, "plain-token");
    }

    #[test]
    fn recover_refresh_errors_when_neither_field_is_set() {
        let key = test_key();
        let p = persisted_with(None, None);

        let err = recover_refresh_token(&p, &key).unwrap_err();
        assert!(matches!(err, Error::Storage { .. }));
    }

    fn jwt_with_payload(payload: &str) -> String {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(payload.as_bytes())
        )
    }

    #[test]
    fn jwt_subject_reads_the_sub_claim() {
        let token = jwt_with_payload(
            r#"{"nbf":1,"exp":2,"iss":"http://vw/|login","sub":"3f1a4b1e-0000-4000-8000-000000000001","premium":true}"#,
        );
        assert_eq!(
            jwt_subject(&token).as_deref(),
            Some("3f1a4b1e-0000-4000-8000-000000000001")
        );
    }

    #[test]
    fn jwt_subject_tolerates_a_padded_payload() {
        use base64::{engine::general_purpose::URL_SAFE, Engine as _};
        let token = format!("h.{}.s", URL_SAFE.encode(br#"{"sub":"u"}"#));
        assert!(
            token.split('.').nth(1).unwrap().ends_with('='),
            "test premise"
        );
        assert_eq!(jwt_subject(&token).as_deref(), Some("u"));
    }

    #[test]
    fn jwt_subject_is_none_for_garbage_or_a_missing_claim() {
        assert_eq!(jwt_subject(""), None);
        assert_eq!(jwt_subject("not-a-jwt"), None);
        assert_eq!(jwt_subject("a.!!!.c"), None);
        assert_eq!(jwt_subject(&jwt_with_payload(r#"{"exp":2}"#)), None);
        assert_eq!(jwt_subject(&jwt_with_payload(r#"{"sub":""}"#)), None);
        assert_eq!(jwt_subject(&jwt_with_payload(r#"{"sub":42}"#)), None);
    }

    #[test]
    fn compute_expires_at_stays_ahead_of_now_and_applies_safety_margin() {
        // The 30-second safety margin means a token the server considers
        // valid for 60s must only be considered valid for ~30s locally, so
        // ensure_fresh_tokens gets a chance to refresh before the server
        // rejects the call.
        let before = Instant::now();
        let deadline = compute_expires_at(60);
        let after = Instant::now();

        let offset_lower = deadline.saturating_duration_since(after);
        let offset_upper = deadline.saturating_duration_since(before);
        assert!(offset_lower <= Duration::from_secs(30));
        assert!(offset_upper >= Duration::from_secs(29));
    }

    #[test]
    fn compute_expires_at_clamps_small_values_to_one_second() {
        // If the server returns a token already expired or about to expire,
        // saturating_sub(30) underflows to zero and max(1) kicks in so the
        // deadline is still strictly in the future (avoids an Instant in
        // the past that would make ensure_fresh_tokens loop forever).
        let now = Instant::now();
        let deadline_zero = compute_expires_at(0);
        let deadline_small = compute_expires_at(10);
        assert!(deadline_zero > now);
        assert!(deadline_small > now);
    }
}
