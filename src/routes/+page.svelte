<script lang="ts">
  import { onDestroy, onMount, tick } from "svelte";
  import * as m from "#lib/paraglide/messages.js";
  import CipherEditor from "#lib/CipherEditor.svelte";
  import ImportDialog from "#lib/ImportDialog.svelte";
  import ExportDialog from "#lib/ExportDialog.svelte";
  import AuthGate from "#lib/AuthGate.svelte";
  import Toolbar from "#lib/Toolbar.svelte";
  import VaultSidebar from "#lib/VaultSidebar.svelte";
  import CipherList from "#lib/CipherList.svelte";
  import CipherDetail from "#lib/CipherDetail.svelte";
  import ClipboardToast from "#lib/ClipboardToast.svelte";
  import GeneratorDialog from "#lib/GeneratorDialog.svelte";
  import StatsDialog from "#lib/StatsDialog.svelte";
  import PreferencesDialog from "#lib/PreferencesDialog.svelte";
  import AuditDialog from "#lib/AuditDialog.svelte";
  import SshConfirmDialog from "#lib/SshConfirmDialog.svelte";
  import ConfirmDialog from "#lib/ConfirmDialog.svelte";
  import RepromptDialog from "#lib/RepromptDialog.svelte";
  import UpdateBanner from "#lib/UpdateBanner.svelte";
  import StandaloneBanner from "#lib/StandaloneBanner.svelte";
  import { ClipboardController, type ClipboardKind } from "#lib/clipboard.svelte.ts";
  import { DragController } from "#lib/drag.svelte.ts";
  import { topLayer } from "#lib/top-layer.ts";
  import { AuthController } from "#lib/auth.svelte.ts";
  import { VaultController } from "#lib/vault.svelte.ts";
  import {
    DETAIL_HEIGHT_MAX,
    DETAIL_HEIGHT_MIN,
    DETAIL_WIDTH_MAX,
    DETAIL_WIDTH_MIN,
    PrefsController,
    TREE_WIDTH_MAX,
    TREE_WIDTH_MIN,
  } from "#lib/prefs.svelte.ts";
  import { api } from "#lib/api.ts";
  import { setupAutoLock } from "#lib/auto-lock.svelte.ts";
  import { setupAutoSync } from "#lib/auto-sync.svelte.ts";
  import { formatError } from "#lib/format.ts";
  import { startSplitterDrag } from "#lib/splitter.ts";
  import { isPageSelectAll, isQuitShortcut, makeVaultKeyHandler } from "#lib/keyboard.ts";
  import { findNode, folderPathFromKey, splitPath } from "#lib/tree.ts";
  import { isInlineEditable } from "#lib/detail.ts";
  import { openUrl } from "@tauri-apps/plugin-opener";
  import type {
    CipherDetail as CipherDetailData,
    CipherSummary,
    ConfirmFn,
    UpdateInfo,
  } from "#lib/types.ts";
  import { listen, type UnlistenFn } from "@tauri-apps/api/event";

  const prefs = new PrefsController();
  const drag = new DragController();

  // Every drop in this app is a write (move to folder, move to
  // collection, share). With no server behind the vault there is
  // nowhere for one to land, so no drag may start at all.
  $effect(() => {
    drag.disabled = auth.isReadOnly;
  });
  const clipboard = new ClipboardController();
  const auth = new AuthController();
  const vault = new VaultController();

  let searchInput: HTMLInputElement | null = null;
  let statsDialog = $state<{ open: () => Promise<void> } | null>(null);
  let auditDialog = $state<{ open: () => void } | null>(null);
  let preferencesDialog = $state<{ open: (tab?: "ssh") => Promise<void> } | null>(null);
  // The notification about a relay refusal was clicked while the vault
  // was locked: the SSH settings open once it is unlocked.
  let sshSettingsWanted = false;
  let generatorDialog = $state<{ open: () => void } | null>(null);
  let confirmDialog = $state<{ ask: ConfirmFn; optionChosen: () => boolean } | null>(null);
  let repromptDialog = $state<{ ask: (name: string) => Promise<boolean> } | null>(null);
  let importOpen = $state(false);
  let exportOpen = $state(false);

  // Every destructive action funnels through here. The dialog is mounted
  // unconditionally at the bottom of the page, so a null `confirmDialog`
  // would mean the component tree isn't up yet — answer "no" rather than
  // let a delete through unconfirmed.
  const confirm: ConfirmFn = async (request) =>
    (await confirmDialog?.ask(request)) ?? false;

  /**
   * The per-item master-password gate.
   *
   * Owned by the page rather than by the detail panel because a flagged
   * item can be reached from four places — the panel, the row context
   * menu, the Ctrl+B/C/T shortcuts and the editor — and a gate that only
   * covers one of them is decoration. Answering it unlocks the item
   * until the vault locks, so an item with three secrets asks once.
   *
   * Fails closed, like `confirm`: no dialog, no reveal.
   */
  let unlockedItems = $state<Set<string>>(new Set());

  async function requireReprompt(
    item: { id: string; name: string; reprompt: boolean } | null,
  ): Promise<boolean> {
    if (!item) return false;
    // The panel's provisional copy (shown while the item decrypts) does
    // not know the reprompt flag yet; never decide the gate on it.
    if (vault.detailLoading && item === vault.detail) item = await api.getCipher(item.id);
    if (!item.reprompt || unlockedItems.has(item.id)) return true;
    const ok = (await repromptDialog?.ask(item.name)) ?? false;
    if (ok) unlockedItems = new Set(unlockedItems).add(item.id);
    return ok;
  }

  /** The decrypted detail for an id, reusing the open panel's copy. */
  /** The decrypted detail for an id, reusing the open panel's copy only
      once it is the real one, never the provisional row copy. */
  async function loadDetail(id: string): Promise<CipherDetailData> {
    return knownDetail(id) ?? (await api.getCipher(id));
  }

  function knownDetail(id: string): CipherDetailData | null {
    return vault.detail?.id === id && !vault.detailLoading ? vault.detail : null;
  }

  /** Gate for a cipher we only know by id — resolves the loaded detail. */
  async function requireRepromptForId(id: string): Promise<boolean> {
    return requireReprompt(await loadDetail(id));
  }

  async function confirmSoftDelete(id: string, name: string) {
    const ok = await confirm({
      title: m.action_confirm_soft_delete_title(),
      body: m.action_confirm_soft_delete({ name }),
      confirmLabel: m.action_soft_delete(),
      danger: true,
    });
    if (ok) await vault.softDeleteCipher(id);
  }

  async function confirmDeleteForever(id: string, name: string) {
    const ok = await confirm({
      title: m.action_confirm_delete_title(),
      body: m.action_confirm_delete({ name }),
      confirmLabel: m.action_delete_forever(),
      danger: true,
    });
    if (ok) await vault.deleteCipherForever(id);
  }

  // Dropping an item on another organization's collection is not a move:
  // the item is re-encrypted with that organization's key and its members
  // get access. Same-org moves between collections stay one gesture.
  async function moveToCollection(cipherId: string, collectionId: string) {
    const summary = vault.summary;
    const cipher = summary?.ciphers.find((c) => c.id === cipherId);
    const collection = summary?.collections.find((c) => c.id === collectionId);
    if (!summary || !cipher || !collection) return;
    if (cipher.organizationId === collection.organizationId) {
      await vault.moveCipherToCollection(cipherId, collectionId);
      return;
    }
    const org = summary.organizations.find((o) => o.id === collection.organizationId)?.name ?? "";
    const names = { name: cipher.name, org, collection: collection.name };
    const ok = await confirm({
      title: m.share_confirm_title({ org }),
      body: m.share_confirm_body(names),
      confirmLabel: m.share_confirm_action(),
    });
    if (!ok) return;
    const before = vault.error;
    await vault.moveCipherToCollection(cipherId, collectionId);
    const shared = vault.summary?.ciphers.find((c) => c.id === cipherId);
    if (vault.error === before && shared?.organizationId === collection.organizationId) {
      notice = m.share_done(names);
    }
  }

  async function confirmDuplicate(id: string, name: string) {
    const ok = await confirm({
      title: m.action_confirm_duplicate_title(),
      body: m.action_confirm_duplicate({ name }),
      confirmLabel: m.action_duplicate(),
    });
    if (ok) await vault.duplicateCipher(id, m.action_duplicate_suffix());
  }

  // ---- multi-selection ----------------------------------------------
  // The set lives here rather than in the vault store: it is a property
  // of what is on screen, and every filter change or sync that rebuilds
  // the list can leave ids in it that no longer exist. `selectedIds` is
  // therefore reconciled against the visible items before any bulk call.
  let selectedIds = $state<Set<string>>(new Set());
  const trashView = $derived(vault.quickFilter === "trash");

  function toggleSelection(id: string) {
    const next = new Set(selectedIds);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    selectedIds = next;
  }

  function setSelection(ids: string[]) {
    selectedIds = new Set(ids);
  }

  function clearSelection() {
    if (selectedIds.size > 0) selectedIds = new Set();
  }

  /** The selection, minus anything the current list no longer shows. */
  function liveSelection(): string[] {
    const visible = new Set(vault.filteredCiphers.map((c) => c.id));
    return [...selectedIds].filter((id) => visible.has(id));
  }

  function reportBulkFailures(failed: number) {
    vault.error = failed > 0 ? m.bulk_failed({ count: String(failed) }) : null;
  }

  async function bulkDelete() {
    const ids = liveSelection();
    if (ids.length === 0) return;
    const count = String(ids.length);
    // Inside the trash, "delete" is the permanent one — same as the
    // per-item buttons in the detail panel.
    const ok = await confirm(
      trashView
        ? {
            title: m.bulk_delete_forever_confirm_title(),
            body: m.bulk_delete_forever_confirm({ count }),
            confirmLabel: m.action_delete_forever(),
            danger: true,
          }
        : {
            title: m.bulk_delete_confirm_title(),
            body: m.bulk_delete_confirm({ count }),
            confirmLabel: m.action_soft_delete(),
            danger: true,
          },
    );
    if (!ok) return;
    const failed = trashView
      ? await vault.bulkDeleteForever(ids)
      : await vault.bulkSoftDelete(ids);
    clearSelection();
    reportBulkFailures(failed);
  }

  async function bulkRestore() {
    const ids = liveSelection();
    if (ids.length === 0) return;
    const failed = await vault.bulkRestore(ids);
    clearSelection();
    reportBulkFailures(failed);
  }

  async function bulkMove(folderId: string | null) {
    const ids = liveSelection();
    if (ids.length === 0) return;
    const failed = await vault.bulkMoveToFolder(ids, folderId);
    clearSelection();
    reportBulkFailures(failed);
  }

  // Update check: populated once at startup by the Rust check (see api.checkForUpdate).
  // The banner shows only while a newer version exists and the user hasn't
  // dismissed it this session.
  let updateInfo = $state<UpdateInfo | null>(null);
  let updateDismissed = $state(false);
  const showUpdateBanner = $derived(
    updateInfo?.updateAvailable === true && !updateDismissed,
  );

  async function openReleasePage() {
    if (!updateInfo) return;
    try {
      await openUrl(updateInfo.url);
    } catch (e) {
      vault.error = formatError(e);
    }
  }

  // "Show all items" is a per-session escape hatch from the gate: it lasts
  // until the vault is locked, and does not touch the stored preference.
  let showAllOnce = $state(false);
  const listGated = $derived(
    prefs.requireNarrowing &&
      !showAllOnce &&
      !vault.hasNarrowing &&
      vault.quickFilter === "all" &&
      (vault.summary?.ciphers.length ?? 0) > 0,
  );

  // The one row a settled search leaves: the target of Ctrl+C/B/T/U from
  // the search box, outlined while it has focus. "Settled" because the
  // list follows the debounced query: for a moment after a keystroke it
  // still shows the previous result, and Ctrl+C must not copy a match
  // the user has already typed past.
  const soleMatch = $derived(
    !listGated &&
      vault.search.trim() !== "" &&
      vault.search === vault.searchDebounced &&
      vault.filteredCiphers.length === 1
      ? vault.filteredCiphers[0]
      : null,
  );

  auth.on(async (event) => {
    if (event === "loggedIn") {
      if (sshSettingsWanted) {
        sshSettingsWanted = false;
        void preferencesDialog?.open("ssh");
      }
      // A file-backed standalone session already holds its vault; it
      // has no cache entry and nothing to sync against.
      if (auth.origin === "exportFile") {
        await vault.loadStandalone();
        return;
      }

      // Paint the UI immediately from the encrypted local cache, then
      // reconcile against the server in the background. On a fresh
      // profile loadCached finds nothing and syncInBackground fills the
      // vault once the network roundtrip lands — no more empty screen
      // until the user hits "Sync" manually.
      await vault.loadCached();

      // A cache-backed session has no server to reconcile with, and
      // starting the SSH agent in an emergency unlock would expose the
      // vault's keys on a socket without the user asking.
      if (auth.isReadOnly) return;

      vault.syncInBackground();
      void autoStartSshAgent();
    }
  });

  // Bring the SSH agent back after an unlock, when the user opted in.
  //
  // Deliberately placed after `loadCached()`: starting the agent needs a
  // decrypted vault, and the cache supplies one without waiting for the
  // network — so this works offline too. A profile with no cache yet has
  // no keys to load, and the attempt simply fails; the settings dialog
  // still offers Start, so nothing is lost but the automatic step.
  //
  // Failures stay quiet on purpose. This is a convenience the user did
  // not trigger by hand, and an error toast on every unlock (say, on a
  // machine where the socket path is unavailable) would be noise.
  async function autoStartSshAgent() {
    // The backend reads these at each confirmation; push them on every
    // unlock, whether or not the agent starts by itself.
    api.setPhoneApprovalOptions(prefs.phoneApproval).catch((e) =>
      console.warn("[clavix] phone approval options not applied:", e),
    );
    if (!prefs.sshAgentAutoStart) return;
    try {
      await api.startSshAgent(prefs.sshAgentConfirm);
    } catch (e) {
      console.warn("[clavix] ssh agent auto-start failed:", e);
    }
  }

  // Every copy funnels through here. The kind names what was copied for
  // the toast (localised there) and picks its tint; `label` only matters
  // for the generic `field` kind.
  async function copyToClipboard(value: string, kind: ClipboardKind, label?: string) {
    try {
      await clipboard.copy(value, kind, label);
    } catch (e) {
      vault.error = formatError(e);
    }
  }

  // Right-click context menu over a list row. Mirrors the KeePassXC entry
  // menu: open, copy username (Ctrl+B), copy password (Ctrl+C), copy the
  // current TOTP (Ctrl+T), open the URL (Ctrl+U). Username/URL come straight
  // from the summary so the menu paints instantly; password/TOTP need the
  // decrypted detail, which we fetch in the background — those two rows only
  // appear once we actually know the item carries them.
  let menuCipher = $state<CipherSummary | null>(null);
  let menuDetail = $state<CipherDetailData | null>(null);
  let menuX = $state(0);
  let menuY = $state(0);
  let menuEl = $state<HTMLDivElement | null>(null);
  // The row the menu came from, so closing hands focus back to it.
  let menuReturnEl: HTMLElement | null = null;

  function openRowMenu(event: MouseEvent, cipher: CipherSummary) {
    event.preventDefault();
    menuReturnEl = event.currentTarget instanceof HTMLElement ? event.currentTarget : null;
    menuCipher = cipher;
    menuDetail = knownDetail(cipher.id);
    menuX = event.clientX;
    menuY = event.clientY;
    // Only login items can carry a password/TOTP worth decrypting for.
    if (!menuDetail && cipher.kind === 1) {
      void loadMenuDetail(cipher.id);
    }
    void tick().then(() => menuItems()[0]?.focus());
  }

  function menuItems(): HTMLButtonElement[] {
    return Array.from(menuEl?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]') ?? []);
  }

  function onMenuKeydown(event: KeyboardEvent) {
    const items = menuItems();
    if (items.length === 0) return;
    const current = items.indexOf(document.activeElement as HTMLButtonElement);
    let next: number;
    switch (event.key) {
      case "ArrowDown":
        next = (current + 1) % items.length;
        break;
      case "ArrowUp":
        next = current <= 0 ? items.length - 1 : current - 1;
        break;
      case "Home":
        next = 0;
        break;
      case "End":
        next = items.length - 1;
        break;
      case "Tab":
        // A menu is a single tab stop; leaving it closes it.
        closeRowMenu();
        return;
      default:
        return;
    }
    event.preventDefault();
    items[next].focus();
  }

  async function loadMenuDetail(id: string) {
    try {
      const detail = await api.getCipher(id);
      // Guard against a stale response: the menu may have closed or moved
      // to another row while the decrypt was in flight.
      if (menuCipher?.id === id) menuDetail = detail;
    } catch {
      // The menu simply won't gain the decrypt-only actions; opening the
      // item surfaces the real error through the normal path.
    }
  }

  function closeRowMenu() {
    const wasOpen = menuCipher !== null;
    menuCipher = null;
    menuDetail = null;
    if (wasOpen && menuReturnEl?.isConnected) menuReturnEl.focus();
    menuReturnEl = null;
  }

  // Tug the menu back inside the viewport once laid out, so a right-click
  // near the right/bottom edge doesn't clip its actions. Re-measured when
  // the decrypted detail lands: it adds the password and TOTP entries.
  $effect(() => {
    void menuDetail;
    if (menuCipher === null || menuEl === null) return;
    const rect = menuEl.getBoundingClientRect();
    const overflowX = rect.right - window.innerWidth;
    const overflowY = rect.bottom - window.innerHeight;
    if (overflowX > 0) menuX = Math.max(8, menuX - overflowX - 8);
    if (overflowY > 0) menuY = Math.max(8, menuY - overflowY - 8);
  });

  function openMenuCipher() {
    const id = menuCipher?.id;
    closeRowMenu();
    if (id) vault.openCipher(id);
  }

  async function copyMenuUsername() {
    const username = menuDetail?.login?.username ?? menuCipher?.username;
    closeRowMenu();
    if (username) await copyToClipboard(username, "username");
  }

  async function copyMenuPassword() {
    const id = menuCipher?.id;
    const detail = menuDetail;
    const hasPassword = detail?.login?.hasPassword;
    closeRowMenu();
    if (!id || !hasPassword) return;
    if (!(await requireReprompt(detail))) return;
    try {
      const password = await api.revealField(id, "password");
      if (password) await copyToClipboard(password, "password");
    } catch (e) {
      vault.error = formatError(e);
    }
  }

  async function copyMenuTotp() {
    const id = menuCipher?.id;
    const detail = menuDetail;
    const hasTotp = detail?.login?.hasTotp;
    closeRowMenu();
    if (!id || !hasTotp) return;
    if (!(await requireReprompt(detail))) return;
    try {
      const { code } = await api.totpCode(id);
      await copyToClipboard(code, "totp");
    } catch (e) {
      vault.error = formatError(e);
    }
  }

  async function openMenuUri() {
    const uri = menuCipher?.primaryUri;
    closeRowMenu();
    if (!uri) return;
    try {
      await openUrl(uri);
    } catch (e) {
      vault.error = formatError(e);
    }
  }

  // Delete/restore from the row menu, so the trash is reachable without
  // opening the item first. Name and id are read before closing the menu
  // — `closeRowMenu` clears `menuCipher`, and the confirmation that
  // follows is asynchronous.
  async function softDeleteMenuCipher() {
    const cipher = menuCipher;
    closeRowMenu();
    if (cipher) await confirmSoftDelete(cipher.id, cipher.name);
  }

  async function deleteMenuCipherForever() {
    const cipher = menuCipher;
    closeRowMenu();
    if (cipher) await confirmDeleteForever(cipher.id, cipher.name);
  }

  async function duplicateMenuCipher() {
    const cipher = menuCipher;
    closeRowMenu();
    if (cipher) await confirmDuplicate(cipher.id, cipher.name);
  }

  async function setMenuCipherArchived(archived: boolean) {
    const id = menuCipher?.id;
    closeRowMenu();
    if (id) await vault.setArchived(id, archived);
  }

  async function restoreMenuCipher() {
    const id = menuCipher?.id;
    closeRowMenu();
    if (id) await vault.restoreCipher(id);
  }

  async function copySshAgentSocket(socketPath: string) {
    await copyToClipboard(`export SSH_AUTH_SOCK=${socketPath}`, "sshSock");
  }

  // Copies a shell command verbatim — unlike copySshAgentSocket, which
  // wraps its argument in an `export` assignment.
  async function copyShellCommand(command: string) {
    await copyToClipboard(command, "command");
  }

  // Set by the open editor. A lock throws its form away, and nothing of
  // it is kept as a draft (that would leave secrets behind the lock), so
  // the most it can do is say so once the vault is open again.
  let editorDirty = $state(false);
  // One dismissible line under the vault for something that already
  // happened (an edit lost to a lock, an item shared into an org).
  let notice = $state<string | null>(null);

  async function lockAndReset() {
    notice = vault.editorOpen && editorDirty ? m.editor_lost_on_lock() : null;
    editorDirty = false;
    await auth.lock();
    vault.reset();
    showAllOnce = false;
    closeRowMenu();
    clearSelection();
    // A reprompt answered before the lock must not still count after it.
    unlockedItems = new Set();
  }

  async function switchAccountAndReset(keepPhone = false) {
    await auth.switchAccount(keepPhone);
    vault.reset();
    clearSelection();
    unlockedItems = new Set();
  }

  // Lock keeps the account and asks only for the master password again;
  // signing out forgets the server, the email and the cache, and sits one
  // button away from Lock in the toolbar.
  //
  // Signing out also ends the pairing of a phone that signs while the
  // vault is locked, unless the user ticks the box: the phone is then
  // kept and Clavix goes on with no vault, as its agent only.
  async function confirmSignOut() {
    const paired = await api
      .phoneSignStatus()
      .then((s) => s.available && s.paired)
      .catch(() => false);
    const ok = await confirm({
      title: m.logout_confirm_title(),
      body: m.logout_confirm_body(),
      confirmLabel: m.action_logout(),
      option: paired ? { label: m.logout_keep_phone() } : undefined,
    });
    if (ok) await switchAccountAndReset(paired && (confirmDialog?.optionChosen() ?? false));
  }

  function onSplitterMouseDown(event: MouseEvent) {
    startSplitterDrag(event, {
      axis: "x",
      min: TREE_WIDTH_MIN,
      max: TREE_WIDTH_MAX,
      startSize: prefs.treeWidth,
      onChange: (w) => (prefs.treeWidth = w),
      onCommit: () => prefs.persistTreeWidth(),
    });
  }

  // Wide window: the detail is a third column and logins and notes are
  // edited in place. Narrow window: the detail is the bottom pane and
  // every edit takes the dialog. Tracked with a media query so the
  // layout and the edit mode agree.
  const WIDE_QUERY = "(min-width: 1100px)";
  let wideWindow = $state(typeof window !== "undefined" && window.matchMedia(WIDE_QUERY).matches);
  $effect(() => {
    const mq = window.matchMedia(WIDE_QUERY);
    const update = () => (wideWindow = mq.matches);
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  });

  const inlineEdit = $derived(
    wideWindow &&
      vault.editorOpen &&
      vault.editorMode === "edit" &&
      vault.detail !== null &&
      isInlineEditable(vault.detail.kind),
  );

  /** The password of an item, behind the reprompt gate; "" when none or refused. */
  async function getPasswordFor(id: string): Promise<string> {
    const detail = await loadDetail(id);
    if (!detail.login?.hasPassword || !(await requireReprompt(detail))) return "";
    return (await api.revealField(id, "password")) ?? "";
  }

  /** The current TOTP of an item, same gate; "" when none or refused. */
  async function getTotpFor(id: string): Promise<string> {
    const detail = await loadDetail(id);
    if (!detail.login?.hasTotp || !(await requireReprompt(detail))) return "";
    return (await api.totpCode(id)).code;
  }

  // Row quick actions: the same three copies the context menu and the
  // shortcuts offer, one click from the list.
  function copyUsernameFor(id: string) {
    const row = vault.filteredCiphers.find((c) => c.id === id);
    if (row?.username) void copyToClipboard(row.username, "username");
  }

  async function copyPasswordFor(id: string) {
    try {
      const password = await getPasswordFor(id);
      if (password) await copyToClipboard(password, "password");
    } catch (e) {
      vault.error = formatError(e);
    }
  }

  async function openUrlFor(id: string) {
    const row = vault.filteredCiphers.find((c) => c.id === id);
    if (!row?.primaryUri) return;
    try {
      await openUrl(row.primaryUri);
    } catch (e) {
      vault.error = formatError(e);
    }
  }

  function onDetailWidthSplitterMouseDown(event: MouseEvent) {
    startSplitterDrag(event, {
      axis: "x",
      invert: true,
      min: DETAIL_WIDTH_MIN,
      max: DETAIL_WIDTH_MAX,
      startSize: prefs.detailWidth,
      onChange: (w) => (prefs.detailWidth = w),
      onCommit: () => prefs.persistDetailWidth(),
    });
  }

  function onDetailWidthSplitterKeydown(event: KeyboardEvent) {
    // The column grows leftward, so ArrowLeft widens it.
    const delta =
      event.key === "ArrowLeft" ? SPLITTER_STEP : event.key === "ArrowRight" ? -SPLITTER_STEP : 0;
    if (delta === 0) return;
    event.preventDefault();
    prefs.detailWidth = Math.min(DETAIL_WIDTH_MAX, Math.max(DETAIL_WIDTH_MIN, prefs.detailWidth + delta));
    prefs.persistDetailWidth();
  }

  // Keyboard resize for the two splitters, one notch per arrow press.
  const SPLITTER_STEP = 16;

  function onSplitterKeydown(event: KeyboardEvent) {
    const delta =
      event.key === "ArrowLeft" ? -SPLITTER_STEP : event.key === "ArrowRight" ? SPLITTER_STEP : 0;
    if (delta === 0) return;
    event.preventDefault();
    prefs.treeWidth = Math.min(TREE_WIDTH_MAX, Math.max(TREE_WIDTH_MIN, prefs.treeWidth + delta));
    prefs.persistTreeWidth();
  }

  function onDetailSplitterKeydown(event: KeyboardEvent) {
    // The detail pane grows upward, so ArrowUp makes it taller.
    const delta =
      event.key === "ArrowUp" ? SPLITTER_STEP : event.key === "ArrowDown" ? -SPLITTER_STEP : 0;
    if (delta === 0) return;
    event.preventDefault();
    prefs.detailHeight = Math.min(
      DETAIL_HEIGHT_MAX,
      Math.max(DETAIL_HEIGHT_MIN, prefs.detailHeight + delta),
    );
    prefs.persistDetailHeight();
  }

  function onDetailSplitterMouseDown(event: MouseEvent) {
    startSplitterDrag(event, {
      axis: "y",
      invert: true,
      min: DETAIL_HEIGHT_MIN,
      max: DETAIL_HEIGHT_MAX,
      startSize: prefs.detailHeight,
      onChange: (h) => (prefs.detailHeight = h),
      onCommit: () => prefs.persistDetailHeight(),
    });
  }

  const handleGlobalKeydown = makeVaultKeyHandler({
    isLoggedIn: () => auth.phase === "loggedIn",
    getDetail: () => vault.detail,
    getSummary: (id) => vault.filteredCiphers.find((c) => c.id === id) ?? null,
    getSearchInput: () => searchInput,
    clearSearch: () => (vault.search = ""),
    getSoleMatch: () => soleMatch,
    closeDetail: () => vault.closeDetail(),
    lock: () => lockAndReset(),
    copy: copyToClipboard,
    // Ctrl+C / Ctrl+T go through the same reprompt gate the detail panel
    // uses. An empty string means "nothing to copy" to the handler: the
    // item has no such secret, or the prompt was refused. A focused list
    // row only knows its type, so the detail is loaded to check.
    getPassword: getPasswordFor,
    getTotpCode: getTotpFor,
    onError: (e) => (vault.error = formatError(e)),
  });

  // Suppress the WebKitGTK native context menu (Reload / Back / Forward
  // / Inspect Element) everywhere except inside text-editable surfaces,
  // so users keep Paste / Copy / Spell-check on inputs, textareas and
  // contenteditable nodes. The folder-tree right-click in VaultSidebar
  // already calls preventDefault on its own; this handler covers every
  // other surface (cipher list, detail, dialogs, toolbar, empty space)
  // where the default debug menu would otherwise leak through.
  function suppressNativeContextMenu(event: MouseEvent) {
    const t = event.target;
    if (
      t instanceof HTMLInputElement ||
      t instanceof HTMLTextAreaElement ||
      (t instanceof HTMLElement && t.isContentEditable)
    ) {
      return;
    }
    event.preventDefault();
  }

  setupAutoLock({
    getTrigger: () => prefs.autoLockTrigger,
    getMinutes: () => prefs.autoLockMinutes,
    getLastActivityAt: () => prefs.lastActivityAt,
    markActivity: () => prefs.markActivity(),
    isLoggedIn: () => auth.phase === "loggedIn",
    onLock: lockAndReset,
  });

  const autoSync = setupAutoSync({
    getMinutes: () => prefs.autoSyncMinutes,
    isLoggedIn: () => auth.phase === "loggedIn",
    getLastSyncAt: () => vault.lastSyncAt,
    // The editor holds unsaved input against a cipher a sync would
    // replace under it, so an open editor postpones the refresh rather
    // than racing it. A sync already in flight is skipped for the
    // obvious reason.
    canSync: () => !vault.syncing && !vault.editorOpen,
    onSync: () => vault.syncInBackground({ quiet: true }),
  });

  // Mirror the close-to-tray preference into Rust whenever it
  // changes (and once on bootstrap, after `prefs.bootstrap()` lands
  // the localStorage value). The window-event handler reads from
  // an AtomicBool on AppState, so this keeps the X button's
  // behaviour in lockstep with the dialog toggle.
  $effect(() => {
    api.setCloseToTray(prefs.closeToTray).catch((e) => {
      console.warn("[clavix] setCloseToTray failed:", e);
    });
  });
  $effect(() => {
    api.setMinimizeToTray(prefs.minimizeToTray).catch((e) => {
      console.warn("[clavix] setMinimizeToTray failed:", e);
    });
  });
  $effect(() => {
    api.setHideDockOnTray(prefs.hideDockOnTray).catch((e) => {
      console.warn("[clavix] setHideDockOnTray failed:", e);
    });
  });
  // Hand the user's locale to the tray menu builder so the
  // Ouvrir / Verrouiller / Quitter strings switch with the
  // language toggle. Native menus don't go through Paraglide,
  // hence the dedicated IPC.
  $effect(() => {
    api.setTrayLocale(prefs.currentLocale).catch((e) => {
      console.warn("[clavix] setTrayLocale failed:", e);
    });
  });

  let unlistenSessionLocked: UnlistenFn | null = null;
  let unlistenOpenSshSettings: UnlistenFn | null = null;
  let unlistenVaultChanged: UnlistenFn | null = null;

  $effect(() => {
    api.setTrayIconStyle(prefs.trayIconStyle).catch((e) => {
      console.warn("[clavix] setTrayIconStyle failed:", e);
    });
  });

  onMount(async () => {
    prefs.bootstrap();
    // Before the first list is built: whether it carries notes for the
    // search box is decided in Rust at build time, not in the renderer.
    await vault.applySearchNotes(prefs.searchNotes);
    await auth.bootstrap({ onboarded: prefs.isOnboarded() });
    // Tray menu "Verrouiller maintenant" clears the Rust session
    // out-of-band — without this listener the UI would stay on the
    // vault view until the next IPC call hits a session check.
    // The command line's socket is closed until the stored preference
    // says otherwise; nothing is lost if this fails but the command line.
    if (prefs.cliAccess) {
      api.setCliAccess(true).catch((e) => {
        console.warn("[clavix] setCliAccess failed:", e);
      });
    }
    // A change made with `clavix item …` (Rust `commands::cli`).
    unlistenVaultChanged = await listen<{ id: string; action: string }>(
      "clavix:vault-changed",
      (event) => {
        void vault.applyExternalChange(event.payload.id, event.payload.action);
      },
    );
    unlistenSessionLocked = await listen("clavix:session-locked", () => {
      lockAndReset();
    });
    // A click on the "relay refused" notification (Rust `relay_notice`).
    // The preferences belong to the unlocked view; while locked, the
    // window was raised on the unlock form and the settings follow.
    unlistenOpenSshSettings = await listen("clavix:open-ssh-settings", () => {
      if (auth.phase === "loggedIn") void preferencesDialog?.open("ssh");
      // With no vault the screen raised is already the phone's.
      else if (auth.phase !== "phoneOnly") sshSettingsWanted = true;
    });
    // Fire-and-forget: a failed update check must never disrupt startup, so we
    // swallow errors (offline, rate-limited, GitHub down) and simply show no
    // banner. Distribution builds have no update check and skip it entirely.
    api
      .updateCheckEnabled()
      .then((enabled) => (enabled ? api.checkForUpdate() : null))
      .then((info) => {
        updateInfo = info;
      })
      .catch(() => {});
  });

  onDestroy(() => {
    clipboard.dispose();
    vault.dispose();
    unlistenSessionLocked?.();
    unlistenOpenSshSettings?.();
    unlistenVaultChanged?.();
  });

  /**
   * Turn the command line's socket on or off. The preference only
   * changes once the backend has done it, so the checkbox never claims
   * a socket that failed to open.
   */
  async function applyCliAccess(value: boolean) {
    try {
      await api.setCliAccess(value);
      prefs.setCliAccess(value);
    } catch (e) {
      vault.error = formatError(e);
    }
  }

  function completeOnboarding() {
    prefs.markOnboarded();
    auth.phase = "idle";
  }

  // Where the list is: the quick filter's name, or the selected node's
  // path, so the header always says which drawer is open.
  const listPath = $derived.by<string[]>(() => {
    if (vault.quickFilter === "favorites") return [m.tree_favorites()];
    if (vault.quickFilter === "archive") return [m.tree_archive()];
    if (vault.quickFilter === "trash") return [m.tree_trash()];
    const key = vault.selectedKey;
    if (!key) return [m.tree_all_items()];
    const folder = folderPathFromKey(key);
    if (folder) return splitPath(folder);
    const node = findNode(vault.allTrees, key);
    return node ? [node.label] : [];
  });

  const errorMsg = $derived(auth.error ?? vault.error);
  // Items outside the trash and the archive: the one count the tree, the
  // list header and the search gate all show.
  const liveCount = $derived(
    vault.summary?.ciphers.filter((c) => !c.deletedDate && !c.archivedDate).length ?? 0,
  );
  const wide = $derived(auth.phase === "loggedIn" && vault.summary !== null);
</script>

<svelte:window
  onkeydowncapture={(e) => {
    // Capture phase: the editor and the import/export/QR dialogs stop
    // keydown from bubbling, and Ctrl+Q has to quit from there as well
    // as from the login screen.
    if (isQuitShortcut(e)) {
      e.preventDefault();
      api.quitApp().catch((err) => {
        console.warn("[clavix] quitApp failed:", err);
      });
      return;
    }
    if (isPageSelectAll(e)) e.preventDefault();
  }}
  onkeydown={(e) => {
    if (e.key === "Escape" && menuCipher) {
      e.preventDefault();
      closeRowMenu();
      return;
    }
    handleGlobalKeydown(e);
  }}
  oncontextmenu={suppressNativeContextMenu}
/>

<main class="container" class:wide>
  {#key prefs.currentLocale}
    {#if auth.phase !== "loggedIn"}
      <div class="auth-screen">
        <AuthGate
          {auth}
          onOnboardingComplete={completeOnboarding}
          currentLocale={prefs.currentLocale}
          onApplyLocale={(loc) => prefs.applyLocale(loc, { reload: true })}
        />
      </div>
    {:else}
      <AuthGate
        {auth}
        onOnboardingComplete={completeOnboarding}
        currentLocale={prefs.currentLocale}
        onApplyLocale={(loc) => prefs.applyLocale(loc, { reload: true })}
      />
    {/if}

    {#if auth.phase === "loggedIn"}
      {#if auth.isReadOnly && auth.origin}
        <StandaloneBanner origin={auth.origin} />
      {/if}
      {#if showUpdateBanner && updateInfo}
        <UpdateBanner
          info={updateInfo}
          onView={openReleasePage}
          onDismiss={() => (updateDismissed = true)}
        />
      {/if}
      <Toolbar
        align={prefs.toolbarAlign}
        syncing={vault.syncing}
        hasSync={vault.summary !== null}
        lastSyncAt={vault.lastSyncAt}
        lastSyncError={vault.lastSyncError}
        nextSyncAt={autoSync.nextAt}
        syncPostponed={vault.editorOpen}
        readOnly={auth.isReadOnly}
        onSync={() => vault.sync()}
        onLock={lockAndReset}
        onSwitchAccount={confirmSignOut}
        onCreateItem={() => vault.openCreateEditor()}
        onOpenImport={() => (importOpen = true)}
        onOpenExport={() => (exportOpen = true)}
        onOpenGenerator={() => generatorDialog?.open()}
        onOpenAudit={() => auditDialog?.open()}
        onOpenPreferences={() => preferencesDialog?.open()}
        onOpenStats={() => statsDialog?.open()}
      />

      {#if vault.summary}
        <section class="vault-section">
          <div
            class="vault-layout"
            class:three-columns={wideWindow}
            style="--tree-width: {prefs.treeWidth}px; --detail-width: {prefs.detailWidth}px;"
          >
            <VaultSidebar
              summary={vault.summary}
              folderTree={vault.folderTree}
              orgTrees={vault.orgTrees}
              cipherIndex={vault.cipherIndex}
              expanded={vault.expanded}
              selectedKey={vault.selectedKey}
              quickFilter={vault.quickFilter}
              currentLocale={prefs.currentLocale}
              {drag}
              onSelectQuickFilter={(f) => vault.selectQuickFilter(f)}
              onSelectNode={(k) => vault.selectNode(k)}
              onToggleExpanded={(k) => vault.toggleExpanded(k)}
              onExpandAll={() => vault.expandAllNodes()}
              onCollapseAll={() => vault.collapseAllNodes()}
              onMoveCipherToFolder={(id, fid) => vault.moveCipherToFolder(id, fid)}
              onMoveCipherToCollection={moveToCollection}
              onMoveFolderPath={(s, t) => vault.performFolderMove(s, t)}
              onDeleteFolder={(ids) => vault.deleteFolder(ids)}
              {confirm}
              onRenameFolder={(src, dst) => vault.renameFolderPath(src, dst)}
              onCreateFolder={(path) => vault.createFolder(path)}
              readOnly={auth.isReadOnly}
            />

            <!-- A focusable separator is the WAI-ARIA window-splitter
                 pattern; the lint only knows the static one. -->
            <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
            <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
            <div
              class="splitter"
              role="separator"
              aria-orientation="vertical"
              aria-label={m.a11y_resize_tree()}
              aria-valuemin={TREE_WIDTH_MIN}
              aria-valuemax={TREE_WIDTH_MAX}
              aria-valuenow={prefs.treeWidth}
              tabindex="0"
              onmousedown={onSplitterMouseDown}
              onkeydown={onSplitterKeydown}
            ></div>

            <CipherList
              items={vault.filteredCiphers}
              totalCount={liveCount}
              hasNarrowing={vault.hasNarrowing}
              gated={listGated}
              onShowAll={() => (showAllOnce = true)}
              selectedId={vault.detail?.id ?? null}
              soleMatchId={soleMatch?.id ?? null}
              currentLocale={prefs.currentLocale}
              pathSegments={listPath}
              sortKey={vault.sortKey}
              sortAsc={vault.sortAsc}
              storedAccount={auth.storedAccount}
              visibleColumns={prefs.visibleColumns}
              {drag}
              onOpenCipher={(id) => vault.openCipher(id)}
              onEditCipher={(id) =>
                auth.isReadOnly ? undefined : vault.openEditorFor(id, requireReprompt)}
              onRowContextMenu={openRowMenu}
              onToggleSort={(k) => vault.toggleSort(k)}
              onToggleColumn={(k, v) => prefs.setVisibleColumn(k, v)}
              onSearchInputRef={(el) => (searchInput = el)}
              bind:search={vault.search}
              {selectedIds}
              onToggleSelection={toggleSelection}
              onSetSelection={setSelection}
              onClearSelection={clearSelection}
              folders={vault.summary.folders}
              {trashView}
              onBulkMove={bulkMove}
              onBulkDelete={bulkDelete}
              onBulkRestore={bulkRestore}
              readOnly={auth.isReadOnly}
              onCreateItem={() => vault.openCreateEditor()}
              onOpenImport={() => (importOpen = true)}
              onCopyUsername={copyUsernameFor}
              onCopyPassword={copyPasswordFor}
              onOpenUrl={openUrlFor}
            />
            {#if wideWindow}
              <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
              <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
              <div
                class="splitter"
                role="separator"
                aria-orientation="vertical"
                aria-label={m.a11y_resize_detail_column()}
                aria-valuemin={DETAIL_WIDTH_MIN}
                aria-valuemax={DETAIL_WIDTH_MAX}
                aria-valuenow={prefs.detailWidth}
                tabindex="0"
                onmousedown={onDetailWidthSplitterMouseDown}
                onkeydown={onDetailWidthSplitterKeydown}
              ></div>
              <section class="detail-column" aria-label={m.detail_location()}>
                {#if inlineEdit}
                  {@render inlineEditor()}
                {:else if vault.detail}
                  {@render detailPanel()}
                {:else}
                  <div class="detail-empty">
                    <p>{m.detail_empty_placeholder()}</p>
                    <p class="hint">{m.detail_empty_hint()}</p>
                  </div>
                {/if}
              </section>
            {/if}
          </div>

          {#if !wideWindow && vault.detail}
            <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
            <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
            <div
              class="detail-splitter"
              role="separator"
              aria-orientation="horizontal"
              aria-label={m.a11y_resize_detail()}
              aria-valuemin={DETAIL_HEIGHT_MIN}
              aria-valuemax={DETAIL_HEIGHT_MAX}
              aria-valuenow={prefs.detailHeight}
              tabindex="0"
              onmousedown={onDetailSplitterMouseDown}
              onkeydown={onDetailSplitterKeydown}
            ></div>
            <!-- Capped against the window so a small one (800×600, the
                 default) still keeps a few list rows above an open item:
                 380px is the toolbar, search and list chrome plus ~4 rows. -->
            <div class="detail-pane" style="height: max({DETAIL_HEIGHT_MIN}px, min({prefs.detailHeight}px, 100vh - 380px));">
              {@render detailPanel()}
            </div>
          {/if}
        </section>
      {/if}
    {/if}

    {#if notice && auth.phase === "loggedIn"}
      <section class="box notice" role="status">
        <p>{notice}</p>
        <button type="button" class="secondary" onclick={() => (notice = null)}>
          {m.action_close()}
        </button>
      </section>
    {/if}

    {#if errorMsg}
      <section class="box error">
        <h2>{m.error()}</h2>
        <pre>{errorMsg}</pre>
      </section>
    {/if}
  {/key}
</main>


{#snippet detailPanel()}
  {#if vault.detail && vault.summary}
  <CipherDetail
    detail={vault.detail}
    summaryEntry={vault.detailSummaryEntry}
    folders={vault.summary.folders}
    organizations={vault.summary.organizations}
    collections={vault.summary.collections}
    onCopy={copyToClipboard}
    onClose={() => vault.closeDetail()}
    onEdit={async () => {
      if (await requireReprompt(vault.detail)) await vault.openEditEditor();
    }}
    onRestore={(id) => vault.restoreCipher(id)}
    onSoftDelete={(id) => confirmSoftDelete(id, vault.detail?.name ?? "")}
    onDeleteForever={(id) => confirmDeleteForever(id, vault.detail?.name ?? "")}
    onDuplicate={confirmDuplicate}
    onReprompt={() => requireReprompt(vault.detail)}
    {confirm}
    onError={(e) => (vault.error = formatError(e))}
    onRefresh={(id) => vault.openCipher(id)}
    readOnly={auth.isReadOnly}
    loading={vault.detailLoading}
    blurNotes={prefs.blurNotes}
  />
  {/if}
{/snippet}

<!-- Logins and notes edit in place in the detail column; the dialog
     below stays for creation, the complex types, and narrow windows. -->
{#snippet inlineEditor()}
  <CipherEditor
    open={true}
    inline={true}
    mode="edit"
    initial={vault.editorInitial}
    folders={vault.summary?.folders ?? []}
    organizations={vault.summary?.organizations ?? []}
    collections={vault.summary?.collections ?? []}
    usernames={vault.knownUsernames}
    currentLocale={prefs.currentLocale}
    onCancel={() => vault.closeEditor()}
    onSubmit={(input) => vault.submitEditor(input)}
    onCopy={copyToClipboard}
    onDirtyChange={(d) => (editorDirty = d)}
  />
{/snippet}

<ClipboardToast {clipboard} />

{#if menuCipher}
  <!-- Click-anywhere-else dismisses; right-clicking elsewhere is swallowed so
       the native WebKit menu never leaks through. The first entry takes
       focus on open, arrows move between entries, Escape closes it
       (handled on the window) and hands focus back to the row. -->
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <!-- svelte-ignore a11y_click_events_have_key_events -->
  <div
    class="ctx-menu-backdrop"
    onclick={closeRowMenu}
    oncontextmenu={(e) => {
      e.preventDefault();
      closeRowMenu();
    }}
  ></div>
  <div
    bind:this={menuEl}
    class="ctx-menu"
    role="menu"
    use:topLayer
    tabindex="-1"
    style="left: {menuX}px; top: {menuY}px;"
    onkeydown={onMenuKeydown}
  >
    <button type="button" role="menuitem" onclick={openMenuCipher}>
      <span class="ctx-label">{m.ctx_open()}</span>
    </button>
    {#if menuCipher.username}
      <button type="button" role="menuitem" onclick={copyMenuUsername}>
        <span class="ctx-label">{m.ctx_copy_username()}</span>
        <kbd class="ctx-shortcut">Ctrl+B</kbd>
      </button>
    {/if}
    {#if menuDetail?.login?.hasPassword}
      <button type="button" role="menuitem" onclick={copyMenuPassword}>
        <span class="ctx-label">{m.ctx_copy_password()}</span>
        <kbd class="ctx-shortcut">Ctrl+C</kbd>
      </button>
    {/if}
    {#if menuDetail?.login?.hasTotp}
      <button type="button" role="menuitem" onclick={copyMenuTotp}>
        <span class="ctx-label">{m.ctx_copy_totp()}</span>
        <kbd class="ctx-shortcut">Ctrl+T</kbd>
      </button>
    {/if}
    {#if menuCipher.primaryUri}
      <button type="button" role="menuitem" onclick={openMenuUri}>
        <span class="ctx-label">{m.ctx_open_url()}</span>
        <kbd class="ctx-shortcut">Ctrl+U</kbd>
      </button>
    {/if}
    <!-- Everything below writes. In standalone mode the menu keeps only
         its open/copy entries. -->
    {#if !auth.isReadOnly}
      {#if !menuCipher.deletedDate}
        <button type="button" role="menuitem" onclick={duplicateMenuCipher}>
          <span class="ctx-label">{m.action_duplicate()}</span>
        </button>
      {/if}
      <!-- Destructive block, kept below a rule and away from the copy
           actions: the row above it is one the user hits constantly. -->
      <div class="ctx-sep" role="separator"></div>
      {#if menuCipher.deletedDate}
        <button type="button" role="menuitem" onclick={restoreMenuCipher}>
          <span class="ctx-label">{m.action_restore()}</span>
        </button>
        <button type="button" role="menuitem" class="danger" onclick={deleteMenuCipherForever}>
          <span class="ctx-label">{m.action_delete_forever()}</span>
        </button>
      {:else}
        <!-- Archive sits in the destructive block without being one: it
             moves the item out of sight, like the delete under it. -->
        <button
          type="button"
          role="menuitem"
          onclick={() => setMenuCipherArchived(!menuCipher?.archivedDate)}
        >
          <span class="ctx-label">
            {menuCipher.archivedDate ? m.action_unarchive() : m.action_archive()}
          </span>
        </button>
        <button type="button" role="menuitem" class="danger" onclick={softDeleteMenuCipher}>
          <span class="ctx-label">{m.action_soft_delete()}</span>
        </button>
      {/if}
    {/if}
  </div>
{/if}

<GeneratorDialog
  bind:this={generatorDialog}
  currentLocale={prefs.currentLocale}
  onCopy={(value) => copyToClipboard(value, "password")}
/>

{#if vault.summary}
  <StatsDialog
    bind:this={statsDialog}
    summary={vault.summary}
    currentLocale={prefs.currentLocale}
  />
{/if}

<PreferencesDialog
  bind:this={preferencesDialog}
  currentLocale={prefs.currentLocale}
  themePref={prefs.themePref}
  autoLockMinutes={prefs.autoLockMinutes}
  autoLockTrigger={prefs.autoLockTrigger}
  closeToTray={prefs.closeToTray}
  minimizeToTray={prefs.minimizeToTray}
  hideDockOnTray={prefs.hideDockOnTray}
  trayIconStyle={prefs.trayIconStyle}
  onApplyTrayIconStyle={(style) => prefs.setTrayIconStyle(style)}
  requireNarrowing={prefs.requireNarrowing}
  toolbarAlign={prefs.toolbarAlign}
  autoSyncMinutes={prefs.autoSyncMinutes}
  sshAgentConfirm={prefs.sshAgentConfirm}
  sshAgentAutoStart={prefs.sshAgentAutoStart}
  blurNotes={prefs.blurNotes}
  onApplyBlurNotes={(v) => prefs.setBlurNotes(v)}
  searchNotes={prefs.searchNotes}
  onApplySearchNotes={(v) => {
    prefs.setSearchNotes(v);
    void vault.applySearchNotes(v);
  }}
  cliAccess={prefs.cliAccess}
  onApplyCliAccess={applyCliAccess}
  onApplyLocale={(loc) => prefs.applyLocale(loc, { reload: true })}
  onApplyTheme={(t) => prefs.applyTheme(t)}
  onApplyAutoLock={(trigger, min) => prefs.setAutoLock(trigger, min)}
  onApplyCloseToTray={(v) => prefs.setCloseToTray(v)}
  onApplyMinimizeToTray={(v) => prefs.setMinimizeToTray(v)}
  onApplyHideDockOnTray={(v) => prefs.setHideDockOnTray(v)}
  onApplyRequireNarrowing={(v) => prefs.setRequireNarrowing(v)}
  onApplyToolbarAlign={(v) => prefs.setToolbarAlign(v)}
  onApplyAutoSyncMinutes={(v) => prefs.setAutoSyncMinutes(v)}
  onApplySshAgentConfirm={(v) => prefs.setSshAgentConfirm(v)}
  phoneApproval={prefs.phoneApproval}
  onApplyPhoneApproval={(v) => prefs.setPhoneApproval(v)}
  onApplySshAgentAutoStart={(v) => prefs.setSshAgentAutoStart(v)}
  onCopySocketPath={copySshAgentSocket}
  onCopyShellCommand={copyShellCommand}
/>

<AuditDialog
  bind:this={auditDialog}
  currentLocale={prefs.currentLocale}
  onJumpToCipher={(id) => vault.jumpToCipher(id)}
/>

<!-- Always mounted: the SSH agent can request a signature confirmation
     at any time, including while the vault view is up or hidden. -->
<SshConfirmDialog />

<!-- Shared "are you sure?" prompt. Its strings come from the caller, so
     it needs no `{#key currentLocale}` wrapper — each `ask()` builds
     them fresh at the language in force. -->
<ConfirmDialog bind:this={confirmDialog} />

<!-- Per-item master-password gate (Bitwarden's "reprompt"). -->
<RepromptDialog bind:this={repromptDialog} />

{#key prefs.currentLocale}
  <CipherEditor
    open={vault.editorOpen && !inlineEdit}
    mode={vault.editorMode}
    initial={vault.editorInitial}
    folders={vault.summary?.folders ?? []}
    organizations={vault.summary?.organizations ?? []}
    collections={vault.summary?.collections ?? []}
    usernames={vault.knownUsernames}
    currentLocale={prefs.currentLocale}
    onCancel={() => vault.closeEditor()}
    onSubmit={(input) => vault.submitEditor(input)}
    onCopy={copyToClipboard}
    onDirtyChange={(d) => (editorDirty = d)}
  />
  <ImportDialog
    open={importOpen}
    folders={vault.summary?.folders ?? []}
    organizations={vault.summary?.organizations ?? []}
    collections={vault.summary?.collections ?? []}
    existing={vault.summary?.ciphers ?? []}
    onCancel={() => (importOpen = false)}
    onDone={async () => {
      importOpen = false;
      await vault.sync();
    }}
  />
  <ExportDialog
    open={exportOpen}
    ciphers={vault.summary?.ciphers ?? []}
    folders={vault.summary?.folders ?? []}
    onCancel={() => (exportOpen = false)}
  />
{/key}
