import * as m from "#lib/paraglide/messages.js";
import type { CipherSummary, StoredAccount } from "./types";

export function formatError(e: unknown): string {
  if (!e || typeof e !== "object") return String(e);
  const err = e as { code?: string; message?: string; data?: Record<string, unknown> };
  const data = err.data ?? {};
  const str = (v: unknown) => (v === null || v === undefined ? "" : String(v));

  switch (err.code) {
    case "invalid_url":
      return m.err_invalid_url({ url: str(data.url) });
    case "network_error":
      return m.err_network({ cause: str(data.cause) });
    case "invalid_response":
      return m.err_invalid_response({ reason: str(data.reason) });
    case "http_status":
      return m.err_http_status({ status: str(data.status), message: str(data.message) });
    case "relay_unreachable":
      return m.err_relay_unreachable({ url: str(data.url) });
    case "phone_error": {
      // Named by the Rust side (`PhoneErrorKind`): none of these is the
      // Vaultwarden server answering badly.
      const reason = str(data.reason);
      switch (str(data.kind)) {
        case "no_pairing":
          return m.err_phone_no_pairing();
        case "not_paired":
          return m.err_phone_not_paired();
        case "bad_relay_url":
          return m.err_phone_bad_relay_url({ reason });
        case "rejected":
          return m.err_phone_rejected();
        case "gone":
          return m.err_phone_gone();
        case "expired":
          return m.err_phone_expired();
        case "outdated":
          return m.err_phone_outdated();
        case "subscription_required":
          return m.err_phone_subscription_required();
        case "machine_limit":
          return m.err_phone_machine_limit();
        case "exposed":
          return m.err_phone_exposed({ reason });
        default:
          return m.err_phone_relay({ reason });
      }
    }
    case "html_response": {
      // A proxy or a login portal answered in place of the server. The
      // Rust side already reduced the page to its <title>, if it had one.
      const title = str(data.title);
      return title
        ? m.err_html_response_titled({ status: str(data.status), title })
        : m.err_html_response({ status: str(data.status) });
    }
    case "auth_failed": {
      // The Rust side classifies known Vaultwarden patterns into a
      // stable `reason` code (see `error::classify_auth_message`).
      // When present, surface a localised string; otherwise fall
      // back to the raw server message verbatim — same behaviour as
      // before this dispatch existed, so an unknown server message
      // is never lost.
      const reason = str(data.reason);
      switch (reason) {
        case "invalid_credentials":
          return m.err_auth_invalid_credentials();
        case "two_factor_invalid":
          return m.err_auth_two_factor_invalid();
        case "refresh_expired":
          return m.err_auth_refresh_expired();
        case "captcha_required":
          return m.err_auth_captcha_required();
        case "user_not_found":
          return m.err_auth_user_not_found();
        default:
          return m.err_auth_failed({ message: str(data.message) });
      }
    }
    case "crypto_error":
      return m.err_crypto({ reason: str(data.reason) });
    case "two_factor_provider_unsupported":
      return m.err_two_factor_provider_unsupported({ provider: str(data.provider) });
    case "not_authenticated":
      return m.err_not_authenticated();
    case "storage_error":
      return m.err_storage({ reason: str(data.reason) });
    case "yubikey_no_device":
      return m.err_yubikey_no_device();
    case "yubikey_pin_required":
      return m.err_yubikey_pin_required();
    case "yubikey_wrong_pin":
      return m.err_yubikey_wrong_pin();
    case "yubikey_user_cancelled":
      return m.err_yubikey_user_cancelled();
    case "yubikey_stale_wrap":
      return m.yubikey_unlock_stale();
    case "yubikey_unwrap_failed":
      return m.err_yubikey_unwrap_failed();
    case "invalid_master_password":
      return m.err_invalid_master_password();
    case "export_wrong_password":
      return m.err_export_wrong_password();
    case "export_malformed":
      return m.err_export_malformed({ reason: str(data.reason) });
    case "read_only_session":
      return m.err_read_only_session();
    default:
      return err.message ?? String(e);
  }
}

export type SessionStatus = "syncing" | "fresh" | "stale" | "offline" | "unknown";

/** Ciphers-staleness threshold: the session dot flips amber after this. */
export const SESSION_FRESH_MS = 10 * 60 * 1000;

/**
 * Derive the 5-state session status used by the toolbar indicator.
 * Split out of the Svelte component so it can be covered by vitest
 * (without needing a DOM) and reused if another surface wants to show
 * the same signal — e.g. a menu badge or a tray icon.
 */
export function computeSessionStatus(input: {
  syncing: boolean;
  lastSyncError: string | null;
  lastSyncAt: number | null;
  now: number;
  freshMs?: number;
}): SessionStatus {
  const { syncing, lastSyncError, lastSyncAt, now, freshMs = SESSION_FRESH_MS } =
    input;
  if (syncing) return "syncing";
  if (lastSyncError) return "offline";
  if (lastSyncAt === null) return "unknown";
  return now - lastSyncAt < freshMs ? "fresh" : "stale";
}

/**
 * Human-friendly "il y a X" string for a past epoch (ms) relative to `nowMs`.
 * Buckets are chosen to match the session-bar freshness palette:
 *   < 45 s  → "à l'instant"
 *   < 1 h   → "il y a N min"
 *   < 24 h  → "il y a N h"
 *   else    → "il y a N j"
 *
 * Returns a paraglide-translated string so it reads in the user's locale.
 */
export function formatRelativeAgo(pastMs: number, nowMs: number = Date.now()): string {
  const deltaSec = Math.max(0, Math.round((nowMs - pastMs) / 1000));
  if (deltaSec < 45) return m.time_ago_now();
  const deltaMin = Math.round(deltaSec / 60);
  if (deltaMin < 60) return m.time_ago_minutes({ n: String(deltaMin) });
  const deltaHour = Math.round(deltaMin / 60);
  if (deltaHour < 24) return m.time_ago_hours({ n: String(deltaHour) });
  const deltaDay = Math.round(deltaHour / 24);
  return m.time_ago_days({ n: String(deltaDay) });
}

export function mask(value: string, length: number = 12): string {
  return "•".repeat(Math.min(value.length, length));
}

/**
 * Human-readable byte size for attachment rows: "812 B", "1.4 MB".
 * Binary units (1024) with the decimal names the OS file managers use —
 * matching what the server itself reports in `sizeName`, which is the
 * value shown whenever it is available.
 */
export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  // One decimal below 10 ("1.4 MB"), none above ("14 MB") — the extra
  // digit stops carrying information once the number is that big.
  return `${value < 10 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
}

export function extractDomain(uri: string): string | null {
  try {
    const url = new URL(uri.startsWith("http") ? uri : `https://${uri}`);
    return url.hostname;
  } catch {
    return null;
  }
}

export function faviconUrl(
  cipher: CipherSummary,
  storedAccount: StoredAccount | null,
): string | null {
  if (cipher.kind !== 1 || !cipher.primaryUri || !storedAccount) return null;
  const domain = extractDomain(cipher.primaryUri);
  if (!domain) return null;
  const base = storedAccount.serverUrl.replace(/\/$/, "");
  return `${base}/icons/${domain}/icon.png`;
}

export function providerLabel(p: number): string {
  switch (p) {
    case 0: return "TOTP (Authenticator)";
    case 1: return "Email";
    case 2: return "Duo";
    case 3: return "YubiKey OTP";
    case 7: return "WebAuthn / FIDO2";
    default: return `Provider #${p}`;
  }
}

export function cipherTypeLabel(k: number): string {
  switch (k) {
    case 1: return m.type_login();
    case 2: return m.type_note();
    case 3: return m.type_card();
    case 4: return m.type_identity();
    case 5: return m.type_ssh_key();
    default: return `Type ${k}`;
  }
}

/** Maps a Bitwarden cipher kind to the right SVG `Icon` name. The
 *  emojis we used to render here looked OK on macOS but rendered as
 *  multicolour bitmap glyphs on most Linux GTK builds, fighting the
 *  rest of the monochrome UI. Returning a name + letting the
 *  consumer do `<Icon name={...}/>` keeps everything inheriting
 *  `currentColor`. */
export function cipherTypeIconName(
  k: number,
): "key" | "note" | "card" | "id-card" | "terminal" | "info" {
  switch (k) {
    case 1: return "key";
    case 2: return "note";
    case 3: return "card";
    case 4: return "id-card";
    case 5: return "terminal";
    default: return "info";
  }
}

/** Date and time of an ISO timestamp, in the UI locale ("" if unparseable). */
export function formatDateTime(iso: string, locale: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  return new Intl.DateTimeFormat(locale === "fr" ? "fr-FR" : "en-US", {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

/** Hour and minute of an epoch-ms instant, in the UI locale. */
export function formatTime(ms: number, locale: string): string {
  return new Intl.DateTimeFormat(locale === "fr" ? "fr-FR" : "en-US", {
    timeStyle: "short",
  }).format(new Date(ms));
}
