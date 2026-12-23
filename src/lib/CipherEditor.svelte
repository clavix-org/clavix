<script lang="ts">
  import * as m from "#lib/paraglide/messages.js";
  import Icon from "#lib/Icon.svelte";
  import QrScanner from "#lib/QrScanner.svelte";
  import GeneratorDialog from "#lib/GeneratorDialog.svelte";
  import PasswordStrength from "#lib/PasswordStrength.svelte";
  import SuggestInput from "#lib/SuggestInput.svelte";
  import { api } from "#lib/api.ts";
  import { focusOnMount, trapFocus } from "#lib/focus.ts";
  import { dropTarget, movedIndex, moveItem } from "#lib/reorder.ts";
  import { tick } from "svelte";
  import type { ClipboardKind } from "#lib/clipboard.svelte.ts";
  import type { Locale, PasswordStrength as Strength, TauriError } from "#lib/types.ts";

  type FolderSummary = { id: string; name: string };
  type OrganizationSummary = { id: string; name: string };
  type CollectionSummary = { id: string; organizationId: string; name: string };

  export type CipherKind = 1 | 2 | 3 | 4 | 5;

  type CardFields = {
    cardholderName: string;
    brand: string;
    number: string;
    expMonth: string;
    expYear: string;
    code: string;
  };

  type IdentityFields = {
    title: string;
    firstName: string;
    middleName: string;
    lastName: string;
    address1: string;
    address2: string;
    address3: string;
    city: string;
    state: string;
    postalCode: string;
    country: string;
    company: string;
    email: string;
    phone: string;
    ssn: string;
    username: string;
    passportNumber: string;
    licenseNumber: string;
  };

  type SshKeyFields = {
    privateKey: string;
    publicKey: string;
    keyFingerprint: string;
  };

  export type EditorField = {
    kind: number;
    name: string;
    value: string;
    linkedId: number | null;
  };

  export type Initial = {
    id: string | null;
    cipherType: CipherKind;
    name: string;
    folderId: string | null;
    favorite: boolean;
    notes: string;
    // login
    username: string;
    password: string;
    uris: string[];
    totp: string;
    // card
    card: CardFields;
    // identity
    identity: IdentityFields;
    // ssh
    sshKey: SshKeyFields;
    // org scoping
    organizationId: string | null;
    collectionIds: string[];
    // custom fields + master-password reprompt
    fields: EditorField[];
    reprompt: boolean;
  };

  export type SubmitPayload = Omit<Initial, "id">;

  const EMPTY_CARD: CardFields = {
    cardholderName: "",
    brand: "",
    number: "",
    expMonth: "",
    expYear: "",
    code: "",
  };

  const EMPTY_IDENTITY: IdentityFields = {
    title: "",
    firstName: "",
    middleName: "",
    lastName: "",
    address1: "",
    address2: "",
    address3: "",
    city: "",
    state: "",
    postalCode: "",
    country: "",
    company: "",
    email: "",
    phone: "",
    ssn: "",
    username: "",
    passportNumber: "",
    licenseNumber: "",
  };

  const EMPTY_SSH: SshKeyFields = {
    privateKey: "",
    publicKey: "",
    keyFingerprint: "",
  };

  let {
    open,
    mode,
    initial,
    folders,
    organizations,
    collections,
    usernames = [],
    currentLocale,
    onCancel,
    onSubmit,
    onCopy,
    inline = false,
    onDirtyChange,
  }: {
    open: boolean;
    mode: "create" | "edit";
    initial: Initial;
    folders: FolderSummary[];
    organizations: OrganizationSummary[];
    collections: CollectionSummary[];
    /** Usernames already in the vault, most used first, offered as
        suggestions on the login and identity username fields. */
    usernames?: string[];
    /** Only forwarded to the generator dialog, which re-renders on it. */
    currentLocale: Locale;
    onCancel: () => void;
    onSubmit: (payload: SubmitPayload) => Promise<void>;
    /** Render the form in place (inside the detail column) instead of
        as a modal dialog over the page. */
    inline?: boolean;
    /** Copy from the generator dialog goes through the page's clipboard
        controller (auto-clear, toast) rather than a bare writeText. */
    onCopy: (value: string, kind: ClipboardKind) => void;
    /** Told whenever the form gains or loses unsaved changes, so a lock
        that closes it can say what was lost. */
    onDirtyChange?: (dirty: boolean) => void;
  } = $props();

  let cipherType = $state<CipherKind>(1);
  let name = $state("");
  let folderId = $state<string | null>(null);
  let favorite = $state(false);
  let notes = $state("");
  let username = $state("");
  let password = $state("");
  let urisInput = $state("");
  let totp = $state("");
  let card = $state<CardFields>({ ...EMPTY_CARD });
  let identity = $state<IdentityFields>({ ...EMPTY_IDENTITY });
  let sshKey = $state<SshKeyFields>({ ...EMPTY_SSH });
  let organizationId = $state<string | null>(null);
  let collectionId = $state<string | null>(null);
  let fields = $state<EditorField[]>([]);
  let reprompt = $state(false);
  // Which hidden custom fields are currently shown in the clear. Indices
  // into `fields`; reset every time the editor opens.
  let shownFields = $state<Set<number>>(new Set());
  let generatorDialog = $state<{ open: () => void } | null>(null);
  let showPassword = $state(false);
  let submitting = $state(false);
  let error = $state<string | null>(null);
  let qrOpen = $state(false);

  let strength = $state<Strength | null>(null);
  // Plain counter, not $state: it exists only to identify the most
  // recent request, and making it reactive would re-run the effect
  // that increments it.
  let strengthSeq = 0;

  /**
   * Score the password as it is typed, debounced.
   *
   * Two things this has to get right. The debounce keeps one IPC round
   * trip per pause instead of one per keystroke; and the sequence check
   * drops out-of-order replies, because a short password typed after a
   * long one can otherwise have its verdict overwritten by the slower
   * earlier request still in flight.
   *
   * The item's own identifiers go along for the ride so zxcvbn can
   * penalise a password that merely echoes them. Failures are
   * swallowed: the meter is advisory, and an editor that refused to
   * work because scoring hiccuped would be worse than no meter.
   */
  $effect(() => {
    const current = password;
    const inputs = [name, username, urisInput.split("\n")[0] ?? ""].filter(
      (s) => s.trim().length > 0,
    );
    if (cipherType !== 1 || current.length === 0) {
      strength = null;
      return;
    }
    const seq = ++strengthSeq;
    const timer = setTimeout(() => {
      api
        .scorePassword(current, inputs)
        .then((result) => {
          if (seq === strengthSeq) strength = result;
        })
        .catch(() => {});
    }, 200);
    return () => clearTimeout(timer);
  });

  // SSH passphrase prompt state — populated when the user pastes an
  // encrypted OpenSSH private key. The passphrase is consumed once
  // (decrypts the PEM, fills publicKey/fingerprint if empty) and never
  // stored anywhere — same model as Bitwarden Desktop's import flow.
  let sshPassphrase = $state("");
  let sshPassphrasePrompt = $state(false);
  let sshPassphraseError = $state<string | null>(null);

  // SSH key generation (create mode only) — calls into the Rust
  // `generate_ssh_key` command which produces a fresh Ed25519 keypair
  // via ssh_key::PrivateKey::random and returns the canonical OpenSSH
  // PEM + ssh-ed25519 line + SHA-256 fingerprint, which we drop straight
  // into the bound state. Mirrors Bitwarden Desktop's "generate" button
  // in the SSH cipher editor.
  let sshGenerating = $state(false);

  const orgCollections = $derived(
    organizationId ? collections.filter((c) => c.organizationId === organizationId) : [],
  );

  function sameFields<T extends Record<string, string>>(a: T, b: T): boolean {
    return Object.keys(a).every((k) => a[k] === b[k]);
  }

  /**
   * Has the user typed anything the close paths would throw away? Compared
   * against `initial` rather than tracked with a flag so undoing an edit
   * back to its starting value stops counting as a change.
   */
  const dirty = $derived(
    open &&
      (cipherType !== initial.cipherType ||
        name !== initial.name ||
        (folderId ?? null) !== (initial.folderId ?? null) ||
        favorite !== initial.favorite ||
        notes !== initial.notes ||
        username !== initial.username ||
        password !== initial.password ||
        urisInput !== initial.uris.join("\n") ||
        totp !== initial.totp ||
        !sameFields(card, initial.card) ||
        !sameFields(identity, initial.identity) ||
        !sameFields(sshKey, initial.sshKey) ||
        (organizationId ?? null) !== (initial.organizationId ?? null) ||
        (collectionId ?? null) !== (initial.collectionIds[0] ?? null) ||
        reprompt !== initial.reprompt ||
        !sameCustomFields(fields, initial.fields)),
  );

  $effect(() => {
    onDirtyChange?.(dirty);
  });

  function sameCustomFields(a: EditorField[], b: EditorField[]): boolean {
    return (
      a.length === b.length &&
      a.every(
        (f, i) =>
          f.kind === b[i].kind && f.name === b[i].name && f.value === b[i].value,
      )
    );
  }

  function addField() {
    fields.push({ kind: 0, name: "", value: "", linkedId: null });
  }

  function removeField(index: number) {
    fields.splice(index, 1);
    // Indices shift under the reveal set, so rebuild it rather than
    // leaving it pointing at whatever moved up.
    const next = new Set<number>();
    for (const i of shownFields) {
      if (i < index) next.add(i);
      else if (i > index) next.add(i - 1);
    }
    shownFields = next;
  }

  function toggleFieldVisible(index: number) {
    const next = new Set(shownFields);
    if (next.has(index)) next.delete(index);
    else next.add(index);
    shownFields = next;
  }

  // Drag-to-reorder for custom fields. Only the grip is draggable, so
  // selecting text inside a row's inputs keeps working. The order is
  // all there is to save: Bitwarden stores fields as an array and the
  // detail panel shows them in that order.
  let fieldsEl = $state<HTMLFieldSetElement | null>(null);
  /** Index of the row being dragged; null when no field drag is live. */
  let dragFrom = $state<number | null>(null);
  /** Gap the row would land in, as an index into the pre-move list
   *  (0 = above the first row, `fields.length` = below the last). */
  let dropGap = $state<number | null>(null);

  /** The insertion line, hidden where dropping would change nothing. */
  let dropLine = $derived(
    dragFrom !== null && dropGap !== null && dropTarget(dragFrom, dropGap, false) !== dragFrom
      ? dropGap
      : null,
  );

  function moveField(from: number, to: number) {
    if (from === to || to < 0 || to >= fields.length) return;
    moveItem(fields, from, to);
    // Same reason as in removeField: the reveal set holds indices, and
    // a revealed field has to stay revealed, not unmask its neighbour.
    const next = new Set<number>();
    for (const i of shownFields) next.add(movedIndex(i, from, to));
    shownFields = next;
  }

  function onHandleDragStart(event: DragEvent, index: number) {
    dragFrom = index;
    dropGap = null;
    const dt = event.dataTransfer;
    if (!dt) return;
    dt.effectAllowed = "move";
    // Deliberately empty: a row can hold a hidden value, and whatever
    // goes in here can be dropped into any other application.
    dt.setData("text/plain", "");
    // The whole row as the ghost, grabbed where the pointer is, rather
    // than six dots floating on their own.
    const row = (event.currentTarget as HTMLElement).closest<HTMLElement>(".custom-field-row");
    if (row) {
      const box = row.getBoundingClientRect();
      dt.setDragImage(row, event.clientX - box.left, event.clientY - box.top);
    }
  }

  // On the fieldset rather than on each row, so the margins between
  // rows and the space around "add a field" are valid drop spots too.
  function onFieldsDragOver(event: DragEvent) {
    // A cipher, a folder or a file dragged over the editor is not ours.
    if (dragFrom === null || !fieldsEl) return;
    event.preventDefault();
    if (event.dataTransfer) event.dataTransfer.dropEffect = "move";
    const rows = fieldsEl.querySelectorAll<HTMLElement>(".custom-field-row");
    let gap = rows.length;
    for (const [i, row] of rows.entries()) {
      const box = row.getBoundingClientRect();
      if (event.clientY < box.top + box.height / 2) {
        gap = i;
        break;
      }
    }
    dropGap = gap;
  }

  function onFieldsDragLeave(event: DragEvent) {
    // Moving between two rows fires a leave on the first one; only a
    // leave out of the whole list hides the insertion line. dragover
    // fires continuously, so a wrong guess here only flickers.
    if (!fieldsEl?.contains(event.relatedTarget as Node | null)) dropGap = null;
  }

  function onFieldsDrop(event: DragEvent) {
    if (dragFrom === null) return;
    event.preventDefault();
    if (dropGap !== null) moveField(dragFrom, dropTarget(dragFrom, dropGap, false));
    endFieldDrag();
  }

  function endFieldDrag() {
    dragFrom = null;
    dropGap = null;
  }

  // The keyboard path for the same thing: ↑/↓ on a focused grip.
  async function onHandleKeydown(event: KeyboardEvent, index: number) {
    const delta = event.key === "ArrowUp" ? -1 : event.key === "ArrowDown" ? 1 : 0;
    if (delta === 0) return;
    event.preventDefault();
    const to = index + delta;
    if (to < 0 || to >= fields.length) return;
    moveField(index, to);
    // Rows are keyed by index, so focus would stay on the old position
    // and the next press would move a different field.
    await tick();
    fieldsEl?.querySelectorAll<HTMLElement>(".drag-handle")[to]?.focus();
  }

  /**
   * Close paths that can lose work, split by how deliberate they are.
   *
   * A click on the backdrop or a stray Escape is nearly always a slip — a
   * missed button, a drag that ended outside the panel, a reflex after
   * closing a native picker — so a form with something in it ignores both.
   * ✕ and Annuler say exactly one thing, so they always close: prompting
   * there is nagging, and a `window.confirm` in front of Annuler is also a
   * native modal sitting in the middle of a WebView, which the E2E driver
   * can't dismiss.
   *
   * An untouched form closes on any of the four.
   */
  function requestClose(via: "accidental" | "explicit") {
    if (via === "explicit" || !dirty) onCancel();
  }

  $effect(() => {
    if (open) {
      cipherType = initial.cipherType;
      name = initial.name;
      folderId = initial.folderId;
      favorite = initial.favorite;
      notes = initial.notes;
      username = initial.username;
      password = initial.password;
      urisInput = initial.uris.join("\n");
      totp = initial.totp;
      card = { ...initial.card };
      identity = { ...initial.identity };
      sshKey = { ...initial.sshKey };
      organizationId = initial.organizationId;
      collectionId = initial.collectionIds[0] ?? null;
      // Copied, not aliased: the rows are edited in place and `initial`
      // is what `dirty` compares against.
      fields = initial.fields.map((f) => ({ ...f }));
      reprompt = initial.reprompt;
      shownFields = new Set();
      showPassword = false;
      submitting = false;
      error = null;
      sshPassphrase = "";
      sshPassphrasePrompt = false;
      sshPassphraseError = null;
      sshGenerating = false;
    }
  });

  async function handleGenerateSshKey() {
    if (sshGenerating) return;
    sshGenerating = true;
    error = null;
    try {
      const fresh = await api.generateSshKey();
      sshKey.privateKey = fresh.privateKey;
      sshKey.publicKey = fresh.publicKey;
      sshKey.keyFingerprint = fresh.keyFingerprint;
    } catch (e) {
      error = (e as Error).message ?? String(e);
    } finally {
      sshGenerating = false;
    }
  }

  function tauriCode(e: unknown): string | null {
    if (e && typeof e === "object" && "code" in e) {
      return (e as TauriError).code;
    }
    return null;
  }

  /**
   * Normalize the SSH key fields before submit. Returns true if the editor
   * can proceed with submit; false if we showed a passphrase prompt and need
   * the user to fill it in. Fills `publicKey`/`keyFingerprint` if empty.
   */
  async function prepareSshKey(): Promise<boolean> {
    if (cipherType !== 5) return true;
    const pem = sshKey.privateKey.trim();
    if (pem.length === 0) return true;
    // Skip work when the private key is unchanged from what the cipher
    // already holds — we don't want to re-normalize on every save.
    if (mode === "edit" && pem === initial.sshKey.privateKey.trim()) return true;

    try {
      const decrypted = await api.decryptSshPrivateKey(
        pem,
        sshPassphrase.length > 0 ? sshPassphrase : null,
      );
      sshKey.privateKey = decrypted.privateKey;
      if (sshKey.publicKey.trim().length === 0) sshKey.publicKey = decrypted.publicKey;
      if (sshKey.keyFingerprint.trim().length === 0)
        sshKey.keyFingerprint = decrypted.keyFingerprint;
      sshPassphrase = "";
      sshPassphrasePrompt = false;
      sshPassphraseError = null;
      return true;
    } catch (e) {
      const code = tauriCode(e);
      if (code === "ssh_passphrase_required") {
        sshPassphrasePrompt = true;
        sshPassphraseError = null;
        return false;
      }
      if (code === "ssh_wrong_passphrase") {
        sshPassphrasePrompt = true;
        sshPassphraseError = m.ssh_passphrase_wrong();
        return false;
      }
      // Any other error (parse, unsupported algorithm) — surface it on the
      // main editor error line and let the user fix the input.
      throw e;
    }
  }

  // The editor used to roll its own 20-character password with a fixed
  // character set, which meant the one place people actually create
  // passwords was the one place the generator's options were out of
  // reach. It now opens the same dialog as the toolbar and takes the
  // result back through `onUse`.
  function openGenerator() {
    generatorDialog?.open();
  }

  function useGeneratedPassword(value: string) {
    password = value;
    showPassword = true;
  }

  async function handleSubmit(e: Event) {
    e.preventDefault();
    if (!name.trim()) return;
    submitting = true;
    error = null;
    try {
      const ready = await prepareSshKey();
      if (!ready) {
        submitting = false;
        return;
      }
      const uris = urisInput
        .split(/\r?\n/)
        .map((u) => u.trim())
        .filter((u) => u.length > 0);
      await onSubmit({
        cipherType,
        name: name.trim(),
        folderId: organizationId ? null : folderId || null,
        favorite,
        notes,
        username,
        password,
        uris,
        totp,
        card: { ...card },
        identity: { ...identity },
        sshKey: { ...sshKey },
        organizationId,
        collectionIds: organizationId && collectionId ? [collectionId] : [],
        fields: fields.map((f) => ({ ...f, name: f.name.trim() })),
        reprompt,
      });
    } catch (e) {
      error = (e as Error).message ?? String(e);
    } finally {
      submitting = false;
    }
  }
</script>

{#snippet editorForm()}
  <form onsubmit={handleSubmit}>
    {#if mode === "create"}
      <label>
        {m.editor_type()}
        <select bind:value={cipherType}>
          <option value={1}>{m.type_login()}</option>
          <option value={2}>{m.type_note()}</option>
          <option value={3}>{m.type_card()}</option>
          <option value={4}>{m.type_identity()}</option>
          <option value={5}>{m.type_ssh_key()}</option>
        </select>
      </label>
    {/if}

    <label>
      {m.editor_name()}
      <input id="editor-name" type="text" bind:value={name} required use:focusOnMount />
    </label>

    {#if organizations.length > 0}
      <label>
        {m.editor_owner()}
        <select
          bind:value={organizationId}
          disabled={mode === "edit"}
          title={mode === "edit" ? m.editor_owner_locked() : undefined}
        >
          <option value={null}>{m.editor_owner_personal()}</option>
          {#each organizations as org (org.id)}
            <option value={org.id}>{org.name}</option>
          {/each}
        </select>
      </label>
    {/if}

    {#if organizationId}
      <label>
        {m.editor_collection()}
        <select bind:value={collectionId}>
          {#if orgCollections.length === 0}
            <option value={null} disabled>{m.editor_no_collection()}</option>
          {:else}
            {#each orgCollections as c (c.id)}
              <option value={c.id}>{c.name}</option>
            {/each}
          {/if}
        </select>
      </label>
    {:else}
      <label>
        {m.editor_folder()}
        <select bind:value={folderId}>
          <option value={null}>{m.editor_no_folder()}</option>
          {#each folders as f (f.id)}
            <option value={f.id}>{f.name}</option>
          {/each}
        </select>
      </label>
    {/if}

    {#if cipherType === 1}
      <label>
        {m.detail_field_username()}
        <SuggestInput bind:value={username} suggestions={usernames} />
      </label>
      <label>
        {m.detail_field_password()}
        <div class="password-row">
          <input
            type={showPassword ? "text" : "password"}
            bind:value={password}
            autocomplete="off"
            autocorrect="off"
            autocapitalize="off"
            spellcheck="false"
          />
          <button
            type="button"
            class="secondary small"
            onclick={() => (showPassword = !showPassword)}
          >
            {showPassword ? m.action_hide() : m.action_show()}
          </button>
          <button
            type="button"
            class="secondary small"
            onclick={openGenerator}
            title={m.generator_title()}
            aria-label={m.generator_title()}
          >
            <Icon name="dice" size={16} />
          </button>
        </div>
        {#if password.length > 0}
          <PasswordStrength
            score={strength?.score ?? null}
            warning={strength?.warning ?? null}
          />
        {/if}
      </label>
      <label>
        {m.editor_uris()}
        <textarea bind:value={urisInput} rows="2" placeholder={m.editor_uris_placeholder()}></textarea>
      </label>
      <label>
        {m.detail_field_totp()}
        <div class="totp-row">
          <input type="text" bind:value={totp} autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" placeholder="otpauth://…" />
          <button
            type="button"
            class="secondary small"
            onclick={() => (qrOpen = true)}
            title={m.qr_button_title()}
            aria-label={m.qr_button_title()}
          >
            <Icon name="camera" size={16} />
          </button>
        </div>
      </label>
    {:else if cipherType === 3}
      <label>
        {m.detail_field_cardholder()}
        <input type="text" bind:value={card.cardholderName} autocomplete="off" />
      </label>
      <label>
        {m.detail_field_brand()}
        <input type="text" bind:value={card.brand} autocomplete="off" />
      </label>
      <label>
        {m.detail_field_number()}
        <input type="text" bind:value={card.number} autocomplete="off" />
      </label>
      <div class="two-col">
        <label>
          {m.detail_field_expiry()}
          <div class="expiry-row">
            <input type="text" bind:value={card.expMonth} placeholder="MM" maxlength="2" />
            <span>/</span>
            <input type="text" bind:value={card.expYear} placeholder="YY" maxlength="4" />
          </div>
        </label>
        <label>
          {m.detail_field_cvv()}
          <input type="text" bind:value={card.code} autocomplete="off" maxlength="4" />
        </label>
      </div>
    {:else if cipherType === 4}
      <div class="two-col">
        <label>
          {m.identity_title()}
          <input type="text" bind:value={identity.title} autocomplete="off" />
        </label>
        <label>
          {m.identity_first_name()}
          <input type="text" bind:value={identity.firstName} autocomplete="off" />
        </label>
      </div>
      <div class="two-col">
        <label>
          {m.identity_middle_name()}
          <input type="text" bind:value={identity.middleName} autocomplete="off" />
        </label>
        <label>
          {m.identity_last_name()}
          <input type="text" bind:value={identity.lastName} autocomplete="off" />
        </label>
      </div>
      <label>
        {m.identity_username()}
        <SuggestInput bind:value={identity.username} suggestions={usernames} />
      </label>
      <label>
        {m.identity_email()}
        <input type="email" bind:value={identity.email} autocomplete="off" />
      </label>
      <label>
        {m.identity_phone()}
        <input type="tel" bind:value={identity.phone} autocomplete="off" />
      </label>
      <label>
        {m.identity_company()}
        <input type="text" bind:value={identity.company} autocomplete="off" />
      </label>
      <label>
        {m.identity_address1()}
        <input type="text" bind:value={identity.address1} autocomplete="off" />
      </label>
      <label>
        {m.identity_address2()}
        <input type="text" bind:value={identity.address2} autocomplete="off" />
      </label>
      <div class="two-col">
        <label>
          {m.identity_city()}
          <input type="text" bind:value={identity.city} autocomplete="off" />
        </label>
        <label>
          {m.identity_postal_code()}
          <input type="text" bind:value={identity.postalCode} autocomplete="off" />
        </label>
      </div>
      <div class="two-col">
        <label>
          {m.identity_state()}
          <input type="text" bind:value={identity.state} autocomplete="off" />
        </label>
        <label>
          {m.identity_country()}
          <input type="text" bind:value={identity.country} autocomplete="off" />
        </label>
      </div>
      <label>
        {m.detail_field_ssn()}
        <input type="text" bind:value={identity.ssn} autocomplete="off" />
      </label>
      <div class="two-col">
        <label>
          {m.identity_passport()}
          <input type="text" bind:value={identity.passportNumber} autocomplete="off" />
        </label>
        <label>
          {m.identity_license()}
          <input type="text" bind:value={identity.licenseNumber} autocomplete="off" />
        </label>
      </div>
    {:else if cipherType === 5}
      {#if mode === "create" && sshKey.privateKey.trim().length === 0}
        <div class="ssh-generate-row">
          <button
            type="button"
            class="ssh-generate-btn"
            onclick={handleGenerateSshKey}
            disabled={sshGenerating}
          >
            {sshGenerating ? m.ssh_generate_running() : m.ssh_generate_action()}
          </button>
          <small class="ssh-generate-hint">{m.ssh_generate_hint()}</small>
        </div>
      {/if}
      <label>
        {m.detail_field_private_key()}
        <textarea
          bind:value={sshKey.privateKey}
          rows="6"
          placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
          class="ssh-private-key"
        ></textarea>
      </label>
      {#if sshPassphrasePrompt}
        <label>
          {m.ssh_passphrase_label()}
          <input
            type="password"
            bind:value={sshPassphrase}
            autocomplete="off"
            placeholder="••••••••"
          />
          <small class="ssh-passphrase-hint">
            {sshPassphraseError ?? m.ssh_passphrase_required()}
          </small>
          <small class="ssh-passphrase-note">{m.ssh_passphrase_hint()}</small>
        </label>
      {/if}
      <label>
        {m.detail_field_public_key()}
        <textarea bind:value={sshKey.publicKey} rows="2" placeholder="ssh-ed25519 AAAA…"></textarea>
      </label>
      <label>
        {m.detail_field_fingerprint()}
        <input type="text" bind:value={sshKey.keyFingerprint} autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" placeholder="SHA256:…" />
      </label>
    {/if}

    <label>
      {m.detail_field_notes()}
      <textarea bind:value={notes} rows="3"></textarea>
    </label>

    <!-- Custom fields. Every item type can carry them, so this sits
         outside the per-type blocks. The whole list is the drop target;
         the grip on each row is the drag source and, with ↑/↓, the
         keyboard path to the same move. -->
    <fieldset
      class="custom-fields"
      bind:this={fieldsEl}
      ondragover={onFieldsDragOver}
      ondragleave={onFieldsDragLeave}
      ondrop={onFieldsDrop}
    >
      <legend>{m.editor_custom_fields()}</legend>
      {#each fields as field, index (index)}
        <div
          class="custom-field-row"
          class:dragging={dragFrom === index}
          class:drop-before={dropLine === index}
          class:drop-after={dropLine === fields.length && index === fields.length - 1}
        >
          <button
            type="button"
            class="icon-btn drag-handle"
            draggable="true"
            title={m.editor_field_reorder()}
            aria-label={m.editor_field_reorder()}
            ondragstart={(e) => onHandleDragStart(e, index)}
            ondragend={endFieldDrag}
            onkeydown={(e) => onHandleKeydown(e, index)}
          >
            <Icon name="grip-vertical" size={14} />
          </button>
          <select bind:value={field.kind} aria-label={m.editor_field_type()}>
            <option value={0}>{m.editor_field_text()}</option>
            <option value={1}>{m.editor_field_hidden()}</option>
            <option value={2}>{m.editor_field_boolean()}</option>
            {#if field.kind === 3}
              <!-- Linked fields come from the browser extension we
                   don't ship; offered only so an existing one can be
                   kept as it is rather than silently retyped. -->
              <option value={3}>{m.editor_field_linked()}</option>
            {/if}
          </select>
          <input
            type="text"
            bind:value={field.name}
            placeholder={m.editor_field_name()}
            aria-label={m.editor_field_name()}
            autocomplete="off"
          />
          {#if field.kind === 2}
            <label class="custom-field-bool">
              <input
                type="checkbox"
                checked={field.value === "true"}
                onchange={(e) =>
                  (field.value = e.currentTarget.checked ? "true" : "false")}
              />
              <span>{field.value === "true" ? m.editor_field_true() : m.editor_field_false()}</span>
            </label>
          {:else}
            <input
              type={field.kind === 1 && !shownFields.has(index) ? "password" : "text"}
              bind:value={field.value}
              placeholder={m.editor_field_value()}
              aria-label={m.editor_field_value()}
              autocomplete="off"
              autocorrect="off"
              autocapitalize="off"
              spellcheck="false"
              readonly={field.kind === 3}
            />
          {/if}
          {#if field.kind === 1}
            <button
              type="button"
              class="secondary small"
              onclick={() => toggleFieldVisible(index)}
            >
              {shownFields.has(index) ? m.action_hide() : m.action_show()}
            </button>
          {/if}
          <button
            type="button"
            class="secondary small"
            onclick={() => removeField(index)}
            aria-label={m.editor_field_remove()}
            title={m.editor_field_remove()}
          >
            <Icon name="x" size={14} />
          </button>
        </div>
      {/each}
      <button type="button" class="secondary small" onclick={addField}>
        + {m.editor_field_add()}
      </button>
    </fieldset>

    <label class="checkbox-row">
      <input type="checkbox" bind:checked={favorite} />
      <span>★ {m.items_favorite()}</span>
    </label>

    <label class="checkbox-row">
      <input type="checkbox" bind:checked={reprompt} />
      <span>{m.editor_reprompt()}</span>
    </label>
    <small class="reprompt-hint">{m.editor_reprompt_hint()}</small>

    {#if error}
      <p class="editor-error">{error}</p>
    {/if}

    <div class="row">
      <button
        type="button"
        class="secondary"
        onclick={() => requestClose("explicit")}
        disabled={submitting}
      >
        {m.action_cancel()}
      </button>
      <button type="submit" disabled={submitting || !name.trim()}>
        {submitting ? m.editor_saving() : m.action_save()}
      </button>
    </div>
  </form>
{/snippet}

{#if open}
  {#if inline}
    <!-- In place: the detail column is the dialog. Escape backs out the
         same way (ignored while the form is dirty), other keys stay
         inside so the vault shortcuts do not fire while typing. -->
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <section
      class="editor-inline"
      aria-label={m.editor_edit_title()}
      onkeydown={(e) => {
        if (e.key === "Escape") requestClose("accidental");
        e.stopPropagation();
      }}
    >
      <p class="editor-inline-label">{m.editor_edit_title()}</p>
      {@render editorForm()}
    </section>
  {:else}
  <div
    class="editor-backdrop"
    onclick={() => requestClose("accidental")}
    onkeydown={(e) => e.key === "Escape" && requestClose("accidental")}
    role="presentation"
  >
    <div
      class="editor-panel"
      onclick={(e) => e.stopPropagation()}
      onkeydown={(e) => {
        // Escape needs to bubble *to the panel* so the dialog actually
        // closes when the user is focused inside an input. Without this,
        // stopPropagation prevented the backdrop's keydown handler from
        // ever seeing it. We still swallow non-Escape keystrokes so the
        // global vault shortcuts (Ctrl+L, /, etc.) don't fire while
        // editing a field.
        if (e.key === "Escape") requestClose("accidental");
        e.stopPropagation();
      }}
      role="dialog"
      aria-modal="true"
      aria-labelledby="editor-title"
      tabindex="-1"
      use:trapFocus={{ initial: "#editor-name" }}
    >
      <header class="editor-header">
        <h2 id="editor-title">
          {mode === "create" ? m.editor_create_title_generic() : m.editor_edit_title()}
        </h2>
        <button
          type="button"
          class="secondary small"
          onclick={() => requestClose("explicit")}
          aria-label={m.action_close()}
        >
          <Icon name="x" size={14} />
        </button>
      </header>

      {@render editorForm()}
    </div>
  </div>
  {/if}

  <QrScanner
    open={qrOpen}
    onCancel={() => (qrOpen = false)}
    onDetected={(uri) => {
      totp = uri;
      qrOpen = false;
    }}
  />

  <!-- The same generator as the toolbar's, options and all. It is a
       native modal <dialog>, so it stacks above the editor panel. -->
  <GeneratorDialog
    bind:this={generatorDialog}
    {currentLocale}
    onCopy={(value) => onCopy(value, "password")}
    onUse={useGeneratedPassword}
  />
{/if}

<style>
  .editor-backdrop {
    position: fixed;
    inset: 0;
    background: var(--backdrop);
    animation: backdrop-in 150ms ease-out;
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 100;
  }

  @keyframes backdrop-in {
    from { opacity: 0; }
    to { opacity: 1; }
  }

  .editor-panel {
    animation: panel-in 150ms ease-out;
    background: var(--surface);
    color: var(--text);
    border-radius: 10px;
    padding: 1.25rem 1.5rem 0;
    width: min(560px, 94vw);
    max-height: 90vh;
    display: flex;
    flex-direction: column;
    box-shadow: var(--shadow-dialog);
  }

  /* The form is the scrolling region; the action row below it stays in
     view whatever the item's length. */
  .editor-inline {
    flex: 1 1 auto;
    min-height: 0;
    display: flex;
    flex-direction: column;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.85rem 1rem 0;
    box-sizing: border-box;
    animation: editor-in 140ms ease-out;
  }

  .editor-inline-label {
    margin: 0 0 0.5rem;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: var(--text-muted);
  }

  @keyframes editor-in {
    from { opacity: 0; transform: translateY(4px); }
    to { opacity: 1; transform: translateY(0); }
  }

  .editor-panel > form,
  .editor-inline > form {
    flex: 1 1 auto;
    min-height: 0;
    overflow-y: auto;
    border: none;
    padding: 0 0.25rem 0 0;
  }

  .editor-panel > form > .row,
  .editor-inline > form > .row {
    position: sticky;
    bottom: 0;
    margin: 0.75rem -0.25rem 0 0;
    padding: 0.75rem 0 1.25rem;
    background: var(--surface);
    border-top: 1px solid var(--border);
  }

  @keyframes panel-in {
    from { opacity: 0; transform: translateY(6px) scale(0.985); }
    to { opacity: 1; transform: none; }
  }

  .editor-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 0.75rem;
  }

  .editor-header h2 {
    margin: 0;
    font-size: 1.05rem;
  }

  form {
    display: flex;
    flex-direction: column;
    gap: 0.65rem;
    background: none;
    padding: 0;
    box-shadow: none;
  }

  label {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
    font-size: 0.85rem;
    color: var(--text-secondary);
  }

  input[type="text"],
  input[type="email"],
  input[type="tel"],
  input[type="password"],
  /* SuggestInput's input lives in a child component. */
  label > :global(input[role="combobox"]),
  select,
  textarea {
    font: inherit;
    padding: 0.45rem 0.65rem;
    border-radius: 6px;
    border: 1px solid var(--border-input);
    background: var(--surface);
  }

  /* What the user types is data: identifiers, passwords, URLs, notes
     read in the same confusable-free face as the detail panel shows
     them. Selects stay in the UI face. */
  input[type="text"],
  input[type="email"],
  input[type="tel"],
  input[type="password"],
  label > :global(input[role="combobox"]),
  textarea {
    font-family: var(--font-data);
  }

  textarea {
    resize: vertical;
  }

  .ssh-private-key {
    font-family: ui-monospace, monospace;
    font-size: 0.82rem;
  }

  .ssh-generate-row {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
    margin-bottom: 0.25rem;
  }

  .ssh-generate-btn {
    align-self: flex-start;
  }

  .ssh-generate-hint {
    color: var(--text-muted);
    font-size: 0.8rem;
  }

  .ssh-passphrase-hint {
    display: block;
    margin-top: 0.25rem;
    color: var(--warning-text);
    font-size: 0.8rem;
  }

  .ssh-passphrase-note {
    display: block;
    margin-top: 0.15rem;
    color: var(--text-muted);
    font-size: 0.72rem;
    font-style: italic;
  }

  .password-row,
  .totp-row {
    display: flex;
    gap: 0.35rem;
  }

  .password-row input,
  .totp-row input {
    flex: 1;
  }

  /* Monospace so a revealed password / TOTP secret reads cleanly (1 vs l,
     0 vs O). Per-character colouring isn't possible inside an editable
     <input>; the read-only detail view handles that. */
  .password-row input,
  .totp-row input {
    font-family: "Atkinson Hyperlegible", ui-monospace, monospace;
    letter-spacing: 0.04em;
  }

  .two-col {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 0.6rem;
  }

  .expiry-row {
    display: flex;
    align-items: center;
    gap: 0.3rem;
  }

  .expiry-row input {
    width: 4rem;
  }

  .checkbox-row {
    flex-direction: row;
    align-items: center;
    gap: 0.5rem;
  }

  .reprompt-hint {
    display: block;
    margin: -0.35rem 0 0.6rem 1.6rem;
    color: var(--text-muted);
    font-size: 0.8rem;
  }

  /* A section of the form, not a boxed widget: a rule above and the
     tracked-caps label the detail panel uses for the same group. */
  .custom-fields {
    border: none;
    border-top: 1px solid var(--border);
    padding: 0.75rem 0 0;
    margin: 0.5rem 0 0.75rem;
    min-width: 0;
  }

  /* The rows start below the floated legend, never beside it. */
  .custom-fields > :not(legend) {
    clear: both;
  }

  /* Floated full-width so the browser stops threading the fieldset's
     top rule through the legend text; the rule then spans the row
     above and the label sits under it like every other section label. */
  .custom-fields legend {
    float: left;
    width: 100%;
    padding: 0.1rem 0 0.5rem;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: var(--text-muted);
  }


  /* Grip, type, name, value, then the buttons. The value column takes
     the slack so a long secret stays readable in a 560px panel. */
  .custom-field-row {
    position: relative;
    display: grid;
    grid-template-columns: auto auto minmax(6rem, 1fr) minmax(6rem, 1.4fr) auto auto;
    align-items: center;
    gap: 0.4rem;
    margin-bottom: 0.4rem;
  }

  /* Narrower than a plain icon button: it is only a grip, and the
     name and value columns need the width more. */
  .drag-handle {
    width: 1.2rem;
    cursor: grab;
  }

  .drag-handle:active {
    cursor: grabbing;
  }

  .custom-field-row.dragging {
    opacity: 0.5;
  }

  /* The insertion line, drawn in the middle of the 0.4rem gap between
     rows so it never shifts the layout under the pointer. */
  .custom-field-row.drop-before::before,
  .custom-field-row.drop-after::after {
    content: "";
    position: absolute;
    left: 0;
    right: 0;
    height: 2px;
    border-radius: 1px;
    background: var(--accent-text);
    pointer-events: none;
  }

  .custom-field-row.drop-before::before {
    top: calc(-0.2rem - 1px);
  }

  .custom-field-row.drop-after::after {
    bottom: calc(-0.2rem - 1px);
  }

  .custom-field-row select,
  .custom-field-row input[type="text"],
  .custom-field-row input[type="password"] {
    font: inherit;
    padding: 0.3rem 0.4rem;
    min-width: 0;
  }

  .custom-field-bool {
    flex-direction: row;
    align-items: center;
    gap: 0.35rem;
    margin: 0;
    font-size: 0.85rem;
  }

  .editor-error {
    color: var(--error-text);
    background: var(--error-bg);
    padding: 0.5rem 0.7rem;
    border-radius: 6px;
    margin: 0;
  }

  .row {
    display: flex;
    gap: 0.5rem;
    justify-content: flex-end;
    margin-top: 0.5rem;
  }

  button {
    cursor: pointer;
    background: var(--primary);
    color: var(--on-primary);
    border: 1px solid var(--primary);
    border-radius: 6px;
    padding: 0.5rem 0.9rem;
    font: inherit;
    font-weight: 500;
  }

  button.secondary {
    background: var(--surface);
    color: var(--text-secondary);
    border-color: var(--border-input);
  }

  button.small {
    padding: 0.3rem 0.6rem;
    font-size: 0.85rem;
  }

  button:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  button:hover:not(:disabled) {

    background: var(--primary-pressed);

    border-color: var(--primary-pressed);

  }

  button.secondary:hover:not(:disabled) {

    background: var(--hover-soft);

    border-color: var(--border-input);

  }
</style>
