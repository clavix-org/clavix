import { getLocale, setLocale } from "#lib/paraglide/runtime.js";
import type { AutoLockTrigger, Locale, PhoneApprovalOptions, ThemePref } from "./types";

const LOCALE_STORAGE_KEY = "clavix.locale";
const THEME_STORAGE_KEY = "clavix.theme";
const TREE_WIDTH_STORAGE_KEY = "clavix.treeWidth";
const DETAIL_HEIGHT_STORAGE_KEY = "clavix.detailHeight";
const DETAIL_WIDTH_STORAGE_KEY = "clavix.detailWidth";
const AUTO_LOCK_STORAGE_KEY = "clavix.autoLockMinutes";
const AUTO_LOCK_TRIGGER_STORAGE_KEY = "clavix.autoLockTrigger";
const CLOSE_TO_TRAY_STORAGE_KEY = "clavix.closeToTray";
const TRAY_ICON_STYLE_STORAGE_KEY = "clavix.trayIconStyle";
export type TrayIconStyle = "color" | "white" | "black";
const MINIMIZE_TO_TRAY_STORAGE_KEY = "clavix.minimizeToTray";
const HIDE_DOCK_ON_TRAY_STORAGE_KEY = "clavix.hideDockOnTray";
const ONBOARDED_STORAGE_KEY = "clavix.onboarded";
const VISIBLE_COLUMNS_STORAGE_KEY = "clavix.visibleColumns";
const REQUIRE_NARROWING_STORAGE_KEY = "clavix.requireNarrowing";
const SSH_AGENT_CONFIRM_STORAGE_KEY = "clavix.sshAgentConfirm";
const SSH_AGENT_AUTOSTART_STORAGE_KEY = "clavix.sshAgentAutoStart";
const PHONE_APPROVAL_STORAGE_KEY = "clavix.phoneApproval";
const BLUR_NOTES_STORAGE_KEY = "clavix.blurNotes";
const SEARCH_NOTES_STORAGE_KEY = "clavix.searchNotes";
const CLI_ACCESS_STORAGE_KEY = "clavix.cliAccess";
const TOOLBAR_ALIGN_STORAGE_KEY = "clavix.toolbarAlign";
const AUTO_SYNC_STORAGE_KEY = "clavix.autoSyncMinutes";

/** Where the toolbar's icon groups sit. The session indicator stays on
 *  the right either way — only the buttons move. */
export type ToolbarAlign = "left" | "center";
const TOOLBAR_ALIGN_DEFAULT: ToolbarAlign = "left";

/** Minutes between two automatic syncs; 0 disables them. Half an hour
 *  keeps a long-running window from drifting hours behind the server
 *  (the state the status dot calls "stale") without turning a 4 000-item
 *  vault into a background download every few minutes. */
const AUTO_SYNC_DEFAULT_MINUTES = 30;

// Off by default, deliberately: starting the agent exposes the vault's
// SSH keys on a socket, and that should follow from someone asking for
// it, not from unlocking. Users who want it can opt in once and have it
// survive every later lock/unlock.
const SSH_AGENT_AUTOSTART_DEFAULT = false;

/** When the embedded SSH agent asks before signing. Mirrors the Rust
 *  `SignPolicy`: "never" signs silently (default), "session" asks once
 *  per key per agent run, "always" asks every time. */
export type SshAgentConfirm = "never" | "session" | "always";
const SSH_AGENT_CONFIRM_DEFAULT: SshAgentConfirm = "never";

/** "Ask the phone too" for SSH-agent confirmations. Off by default; the
 *  delay is how long the dialog is up alone before the paired phone is
 *  asked too (0 = both at once). 10 s by default, so a prompt answered
 *  at the desk never buzzes the phone. Mirrors the Rust
 *  `PhoneApprovalOptions`. */
const PHONE_APPROVAL_DEFAULT: PhoneApprovalOptions = { enabled: false, delayS: 10 };
const PHONE_APPROVAL_MAX_DELAY_S = 60;

function parsePhoneApproval(raw: string | null): PhoneApprovalOptions {
  if (!raw) return { ...PHONE_APPROVAL_DEFAULT };
  try {
    const v = JSON.parse(raw) as Partial<PhoneApprovalOptions>;
    // Only an explicit `true` turns it on.
    const enabled = v.enabled === true;
    const d = Number(v.delayS);
    const delayS =
      Number.isInteger(d) && d >= 0
        ? Math.min(d, PHONE_APPROVAL_MAX_DELAY_S)
        : PHONE_APPROVAL_DEFAULT.delayS;
    return { enabled, delayS };
  } catch {
    return { ...PHONE_APPROVAL_DEFAULT };
  }
}

// On by default: opening a 3000-item vault straight onto the full list
// puts every entry on screen at once, which is noise at best and a
// shoulder-surfing surface at worst. The list is virtualised, so this is
// not a rendering cost — it is a "show me what I asked for" default.
const REQUIRE_NARROWING_DEFAULT = true;

/** Cipher-list columns the user can hide. The Type icon and the Name
 *  are not in here because hiding either makes the list unusable. */
export type CipherListColumns = {
  username: boolean;
  uri: boolean;
};

const VISIBLE_COLUMNS_DEFAULT: CipherListColumns = {
  username: true,
  uri: true,
};

export const TREE_WIDTH_MIN = 180;
export const TREE_WIDTH_MAX = 560;
const TREE_WIDTH_DEFAULT = 260;
export const DETAIL_HEIGHT_MIN = 160;
export const DETAIL_HEIGHT_MAX = 900;
const DETAIL_HEIGHT_DEFAULT = 320;
export const DETAIL_WIDTH_MIN = 320;
export const DETAIL_WIDTH_MAX = 720;
const DETAIL_WIDTH_DEFAULT = 420;
const AUTO_LOCK_DEFAULT_MINUTES = 10;
const AUTO_LOCK_DEFAULT_TRIGGER: AutoLockTrigger = "idle";
// Hide-to-tray default matches the Rust mirror: on for Windows/macOS
// (KeePassXC, Bitwarden Desktop shape), off for Linux. GNOME ships
// tray support behind an extension whose runtime state is unreliable
// (ubuntu-appindicators sits enabled-but-inactive on a stock Ubuntu
// session, Wayland restricts SNI further), so defaulting to hide on
// Linux strands the window with no way back. Users with a working
// tray can flip it on in Préférences.
const IS_LINUX =
  typeof navigator !== "undefined" && /Linux/i.test(navigator.userAgent);
const CLOSE_TO_TRAY_DEFAULT = !IS_LINUX;
const MINIMIZE_TO_TRAY_DEFAULT = !IS_LINUX;

export class PrefsController {
  currentLocale = $state<Locale>("fr");
  themePref = $state<ThemePref>("auto");
  treeWidth = $state<number>(TREE_WIDTH_DEFAULT);
  detailHeight = $state<number>(DETAIL_HEIGHT_DEFAULT);
  detailWidth = $state<number>(DETAIL_WIDTH_DEFAULT);
  autoLockMinutes = $state<number>(AUTO_LOCK_DEFAULT_MINUTES);
  autoLockTrigger = $state<AutoLockTrigger>(AUTO_LOCK_DEFAULT_TRIGGER);
  closeToTray = $state<boolean>(CLOSE_TO_TRAY_DEFAULT);
  minimizeToTray = $state<boolean>(MINIMIZE_TO_TRAY_DEFAULT);
  hideDockOnTray = $state<boolean>(false);
  lastActivityAt = $state<number>(Date.now());
  visibleColumns = $state<CipherListColumns>({ ...VISIBLE_COLUMNS_DEFAULT });
  requireNarrowing = $state<boolean>(REQUIRE_NARROWING_DEFAULT);
  sshAgentConfirm = $state<SshAgentConfirm>(SSH_AGENT_CONFIRM_DEFAULT);
  sshAgentAutoStart = $state<boolean>(SSH_AGENT_AUTOSTART_DEFAULT);
  phoneApproval = $state<PhoneApprovalOptions>({ ...PHONE_APPROVAL_DEFAULT });
  trayIconStyle = $state<TrayIconStyle>("color");
  /** On unless the user turned it off: a malformed or absent value keeps
      notes blurred. */
  blurNotes = $state<boolean>(true);
  /** Whether the search box also looks inside notes. On by default, as
      in Bitwarden and KeePassXC; only an explicit "false" turns it
      off. The backend applies it (`api.setSearchNotes`) because the
      notes only reach the list when it says so — see `VaultController`. */
  searchNotes = $state<boolean>(true);
  /** Whether `clavix item …` may change the vault from a terminal. Off
      unless explicitly "true": it opens a socket other programs of this
      user can write to the vault through. The backend owns the socket
      (`api.setCliAccess`); the page pushes this value on start. */
  cliAccess = $state<boolean>(false);
  toolbarAlign = $state<ToolbarAlign>(TOOLBAR_ALIGN_DEFAULT);
  autoSyncMinutes = $state<number>(AUTO_SYNC_DEFAULT_MINUTES);

  /** Loads persisted values from localStorage and applies side effects. */
  bootstrap() {
    try {
      const savedTheme = localStorage.getItem(THEME_STORAGE_KEY) as ThemePref | null;
      this.applyTheme(savedTheme === "dark" || savedTheme === "light" ? savedTheme : "auto");
    } catch {
      this.applyTheme("auto");
    }

    try {
      const savedLocale = localStorage.getItem(LOCALE_STORAGE_KEY) as Locale | null;
      if (savedLocale === "fr" || savedLocale === "en") {
        this.applyLocale(savedLocale);
      } else {
        // French only for a French system language; English for every
        // other one, since the UI ships in just those two.
        const browser = (navigator.language || "en").toLowerCase();
        this.applyLocale(browser.startsWith("fr") ? "fr" : "en");
      }
    } catch {
      this.applyLocale(getLocale() === "en" ? "en" : "fr");
    }

    try {
      const saved = localStorage.getItem(TREE_WIDTH_STORAGE_KEY);
      if (saved) {
        const parsed = parseInt(saved, 10);
        if (Number.isFinite(parsed)) {
          this.treeWidth = Math.max(TREE_WIDTH_MIN, Math.min(TREE_WIDTH_MAX, parsed));
        }
      }
      const savedDetailWidth = localStorage.getItem(DETAIL_WIDTH_STORAGE_KEY);
      if (savedDetailWidth !== null) {
        const parsed = parseInt(savedDetailWidth, 10);
        if (!Number.isNaN(parsed)) {
          this.detailWidth = Math.max(DETAIL_WIDTH_MIN, Math.min(DETAIL_WIDTH_MAX, parsed));
        }
      }
      const savedDetail = localStorage.getItem(DETAIL_HEIGHT_STORAGE_KEY);
      if (savedDetail) {
        const parsed = parseInt(savedDetail, 10);
        if (Number.isFinite(parsed)) {
          this.detailHeight = Math.max(DETAIL_HEIGHT_MIN, Math.min(DETAIL_HEIGHT_MAX, parsed));
        }
      }
      const savedLock = localStorage.getItem(AUTO_LOCK_STORAGE_KEY);
      if (savedLock) {
        const parsed = parseFloat(savedLock);
        if (Number.isFinite(parsed) && parsed >= 0) {
          this.autoLockMinutes = parsed;
        }
      }
      // The trigger key arrived after the minutes key. When it's absent
      // — every pre-0.14 install, and the E2E helper, which seeds only
      // the minutes — reconstruct the old meaning: a positive window was
      // an idle window, and zero was "Jamais".
      const savedTrigger = localStorage.getItem(AUTO_LOCK_TRIGGER_STORAGE_KEY);
      if (
        savedTrigger === "off" ||
        savedTrigger === "idle" ||
        savedTrigger === "screenLock"
      ) {
        this.autoLockTrigger = savedTrigger;
      } else {
        this.autoLockTrigger = this.autoLockMinutes > 0 ? "idle" : "off";
      }
      // Honour an explicit stored value either way; absence keeps the
      // platform default (off on Linux, on elsewhere) so a user who
      // turned hide-to-tray on under a working tray keeps it across
      // restarts even on Linux.
      const savedTray = localStorage.getItem(CLOSE_TO_TRAY_STORAGE_KEY);
      const savedIconStyle = localStorage.getItem(TRAY_ICON_STYLE_STORAGE_KEY);
      if (savedIconStyle === "color" || savedIconStyle === "white" || savedIconStyle === "black") {
        this.trayIconStyle = savedIconStyle;
      }
      if (savedTray === "true") {
        this.closeToTray = true;
      } else if (savedTray === "false") {
        this.closeToTray = false;
      }
      const savedMinTray = localStorage.getItem(MINIMIZE_TO_TRAY_STORAGE_KEY);
      if (savedMinTray === "true") {
        this.minimizeToTray = true;
      } else if (savedMinTray === "false") {
        this.minimizeToTray = false;
      }
      const savedHideDock = localStorage.getItem(HIDE_DOCK_ON_TRAY_STORAGE_KEY);
      if (savedHideDock === "true") {
        this.hideDockOnTray = true;
      } else if (savedHideDock === "false") {
        this.hideDockOnTray = false;
      }
      const savedNarrowing = localStorage.getItem(REQUIRE_NARROWING_STORAGE_KEY);
      if (savedNarrowing === "true") {
        this.requireNarrowing = true;
      } else if (savedNarrowing === "false") {
        this.requireNarrowing = false;
      }
      const savedSshConfirm = localStorage.getItem(SSH_AGENT_CONFIRM_STORAGE_KEY);
      if (
        savedSshConfirm === "never" ||
        savedSshConfirm === "session" ||
        savedSshConfirm === "always"
      ) {
        this.sshAgentConfirm = savedSshConfirm;
      }
      // Only an explicit "true" enables it — a malformed or absent value
      // must never turn key exposure on by itself.
      this.sshAgentAutoStart =
        localStorage.getItem(SSH_AGENT_AUTOSTART_STORAGE_KEY) === "true";
      this.phoneApproval = parsePhoneApproval(localStorage.getItem(PHONE_APPROVAL_STORAGE_KEY));
      this.blurNotes = localStorage.getItem(BLUR_NOTES_STORAGE_KEY) !== "false";
      this.searchNotes = localStorage.getItem(SEARCH_NOTES_STORAGE_KEY) !== "false";
      this.cliAccess = localStorage.getItem(CLI_ACCESS_STORAGE_KEY) === "true";
      const savedAlign = localStorage.getItem(TOOLBAR_ALIGN_STORAGE_KEY);
      if (savedAlign === "left" || savedAlign === "center") {
        this.toolbarAlign = savedAlign;
      }
      // A stored value only overrides the default when it parses to a
      // sane cadence: 0 (off) or a positive number of minutes. Junk in
      // localStorage must not turn the periodic sync into a busy loop.
      const savedAutoSync = localStorage.getItem(AUTO_SYNC_STORAGE_KEY);
      if (savedAutoSync !== null) {
        const parsed = parseFloat(savedAutoSync);
        if (Number.isFinite(parsed) && parsed >= 0) {
          this.autoSyncMinutes = parsed;
        }
      }
      const savedColumns = localStorage.getItem(VISIBLE_COLUMNS_STORAGE_KEY);
      if (savedColumns) {
        try {
          const parsed = JSON.parse(savedColumns) as Partial<CipherListColumns>;
          this.visibleColumns = {
            username:
              typeof parsed.username === "boolean"
                ? parsed.username
                : VISIBLE_COLUMNS_DEFAULT.username,
            uri:
              typeof parsed.uri === "boolean"
                ? parsed.uri
                : VISIBLE_COLUMNS_DEFAULT.uri,
          };
        } catch {
          // malformed JSON in localStorage — keep defaults
        }
      }
    } catch {
      // ignore
    }
  }

  setRequireNarrowing(value: boolean) {
    this.requireNarrowing = value;
    try {
      localStorage.setItem(REQUIRE_NARROWING_STORAGE_KEY, String(value));
    } catch {
      // best-effort
    }
  }

  setSshAgentConfirm(value: SshAgentConfirm) {
    this.sshAgentConfirm = value;
    try {
      localStorage.setItem(SSH_AGENT_CONFIRM_STORAGE_KEY, value);
    } catch {
      // best-effort
    }
  }

  setBlurNotes(value: boolean) {
    this.blurNotes = value;
    try {
      localStorage.setItem(BLUR_NOTES_STORAGE_KEY, String(value));
    } catch {
      // best-effort
    }
  }

  setSearchNotes(value: boolean) {
    this.searchNotes = value;
    try {
      localStorage.setItem(SEARCH_NOTES_STORAGE_KEY, String(value));
    } catch {
      // best-effort
    }
  }

  setCliAccess(value: boolean) {
    this.cliAccess = value;
    try {
      localStorage.setItem(CLI_ACCESS_STORAGE_KEY, String(value));
    } catch {
      // best-effort
    }
  }

  setPhoneApproval(value: PhoneApprovalOptions) {
    this.phoneApproval = parsePhoneApproval(JSON.stringify(value));
    try {
      localStorage.setItem(PHONE_APPROVAL_STORAGE_KEY, JSON.stringify(this.phoneApproval));
    } catch {
      // best-effort
    }
  }

  setSshAgentAutoStart(value: boolean) {
    this.sshAgentAutoStart = value;
    try {
      localStorage.setItem(SSH_AGENT_AUTOSTART_STORAGE_KEY, String(value));
    } catch {
      // best-effort
    }
  }

  setToolbarAlign(value: ToolbarAlign) {
    this.toolbarAlign = value;
    try {
      localStorage.setItem(TOOLBAR_ALIGN_STORAGE_KEY, value);
    } catch {
      // best-effort
    }
  }

  setAutoSyncMinutes(value: number) {
    this.autoSyncMinutes = value;
    try {
      localStorage.setItem(AUTO_SYNC_STORAGE_KEY, String(value));
    } catch {
      // best-effort
    }
  }

  setVisibleColumn(key: keyof CipherListColumns, value: boolean) {
    this.visibleColumns = { ...this.visibleColumns, [key]: value };
    try {
      localStorage.setItem(
        VISIBLE_COLUMNS_STORAGE_KEY,
        JSON.stringify(this.visibleColumns),
      );
    } catch {
      // best-effort
    }
  }

  applyLocale(loc: Locale, opts: { reload?: boolean } = {}) {
    this.currentLocale = loc;
    try {
      localStorage.setItem(LOCALE_STORAGE_KEY, loc);
    } catch {
      // ignore
    }
    // app.html ships `lang="en"`; without this a French UI was announced
    // as English to screen readers and hyphenated/spell-checked as such.
    if (typeof document !== "undefined") {
      document.documentElement.lang = loc;
    }
    setLocale(loc, { reload: opts.reload === true });
  }

  applyTheme(next: ThemePref) {
    this.themePref = next;
    try {
      if (typeof document !== "undefined") {
        // `force-light` matters on a dark system: without it the "Clair"
        // choice was stored and then ignored, since only the dark class
        // existed and the OS media query kept winning.
        document.documentElement.classList.toggle("force-dark", next === "dark");
        document.documentElement.classList.toggle("force-light", next === "light");
      }
      localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch {
      // best-effort
    }
  }

  setTreeWidth(width: number) {
    this.treeWidth = Math.max(TREE_WIDTH_MIN, Math.min(TREE_WIDTH_MAX, width));
  }

  persistTreeWidth() {
    try {
      localStorage.setItem(TREE_WIDTH_STORAGE_KEY, String(this.treeWidth));
    } catch {
      // ignore
    }
  }

  setDetailHeight(height: number) {
    this.detailHeight = Math.max(DETAIL_HEIGHT_MIN, Math.min(DETAIL_HEIGHT_MAX, height));
  }

  persistDetailHeight() {
    try {
      localStorage.setItem(DETAIL_HEIGHT_STORAGE_KEY, String(this.detailHeight));
    } catch {
      // ignore
    }
  }

  setDetailWidth(width: number) {
    this.detailWidth = Math.max(DETAIL_WIDTH_MIN, Math.min(DETAIL_WIDTH_MAX, width));
  }

  persistDetailWidth() {
    try {
      localStorage.setItem(DETAIL_WIDTH_STORAGE_KEY, String(this.detailWidth));
    } catch {
      // ignore
    }
  }

  /** Both halves move together — `minutes` is a delay measured from
   *  whatever `trigger` names, so persisting one without the other would
   *  leave a coherent-looking but wrong setting behind on reload. */
  setAutoLock(trigger: AutoLockTrigger, minutes: number) {
    this.autoLockTrigger = trigger;
    this.autoLockMinutes = minutes;
    try {
      localStorage.setItem(AUTO_LOCK_TRIGGER_STORAGE_KEY, trigger);
      localStorage.setItem(AUTO_LOCK_STORAGE_KEY, String(minutes));
    } catch {
      // ignore
    }
  }

  setCloseToTray(value: boolean) {
    this.closeToTray = value;
    try {
      localStorage.setItem(CLOSE_TO_TRAY_STORAGE_KEY, String(value));
    } catch {
      // ignore
    }
  }

  setTrayIconStyle(value: TrayIconStyle) {
    this.trayIconStyle = value;
    try {
      localStorage.setItem(TRAY_ICON_STYLE_STORAGE_KEY, value);
    } catch {
      // Storage can be unavailable; the live preference still applies.
    }
  }

  setMinimizeToTray(value: boolean) {
    this.minimizeToTray = value;
    try {
      localStorage.setItem(MINIMIZE_TO_TRAY_STORAGE_KEY, String(value));
    } catch {
      // ignore
    }
  }

  setHideDockOnTray(value: boolean) {
    this.hideDockOnTray = value;
    try {
      localStorage.setItem(HIDE_DOCK_ON_TRAY_STORAGE_KEY, String(value));
    } catch {
      // ignore
    }
  }

  markActivity() {
    this.lastActivityAt = Date.now();
  }

  isOnboarded(): boolean {
    try {
      return localStorage.getItem(ONBOARDED_STORAGE_KEY) === "1";
    } catch {
      return false;
    }
  }

  markOnboarded() {
    try {
      localStorage.setItem(ONBOARDED_STORAGE_KEY, "1");
    } catch {
      // best-effort
    }
  }
}
