<script lang="ts">
  import { onDestroy, untrack } from "svelte";
  import * as m from "#lib/paraglide/messages.js";
  import { getLocale } from "#lib/paraglide/runtime.js";
  import {
    computeSessionStatus,
    formatRelativeAgo,
    formatTime,
    type SessionStatus,
  } from "./format";
  import Icon from "./Icon.svelte";
  import Mark from "./Mark.svelte";
  import RelayStatus from "./RelayStatus.svelte";
  import type { ToolbarAlign } from "./prefs.svelte";

  type Props = {
    align?: ToolbarAlign;
    syncing: boolean;
    hasSync: boolean;
    lastSyncAt: number | null;
    lastSyncError: string | null;
    /** When the automatic sync is next due; null when it is turned off. */
    nextSyncAt?: number | null;
    /** The editor is open, so the automatic sync waits for it to close. */
    syncPostponed?: boolean;
    /** Vault opened without a server (offline cache, or an export
        file): everything that writes is hidden rather than left to
        fail against the Rust-side refusal. */
    readOnly?: boolean;
    onSync: () => void;
    onLock: () => void;
    onSwitchAccount: () => void;
    onCreateItem: () => void;
    onOpenImport: () => void;
    onOpenExport: () => void;
    onOpenGenerator: () => void;
    onOpenAudit: () => void;
    onOpenPreferences: () => void;
    onOpenStats: () => void;
  };

  let {
    align = "left",
    syncing,
    hasSync,
    lastSyncAt,
    lastSyncError,
    nextSyncAt = null,
    syncPostponed = false,
    readOnly = false,
    onSync,
    onLock,
    onSwitchAccount,
    onCreateItem,
    onOpenImport,
    onOpenExport,
    onOpenGenerator,
    onOpenAudit,
    onOpenPreferences,
    onOpenStats,
  }: Props = $props();

  // `now` ticks once a minute so the "il y a N min" text and the
  // session-status dot stay accurate without user interaction.
  let now = $state(Date.now());
  const tick = setInterval(() => (now = Date.now()), 60_000);
  onDestroy(() => clearInterval(tick));

  let status = $derived<SessionStatus>(
    computeSessionStatus({ syncing, lastSyncError, lastSyncAt, now }),
  );

  let agoText = $derived(
    lastSyncAt !== null ? formatRelativeAgo(lastSyncAt, now) : "",
  );

  let statusLabel = $derived.by(() => {
    switch (status) {
      case "syncing":
        return m.session_status_syncing();
      case "fresh":
        return m.session_status_fresh({ when: agoText });
      case "stale":
        return m.session_status_stale({ when: agoText });
      case "offline":
        return lastSyncAt === null
          ? m.session_status_offline_never()
          : m.session_status_offline({ when: agoText });
      case "unknown":
        return m.session_status_unknown();
    }
  });

  // Screen readers hear the status only when it changes kind (syncing,
  // fresh, stale, offline), not every minute when "il y a N min" ticks.
  let announced = $state("");
  $effect(() => {
    void status;
    announced = untrack(() => statusLabel);
  });

  // Hover detail on the status: when the automatic sync comes next. An
  // hour rather than a countdown, so it never has to tick, and it says
  // so plainly when the timer is off or waiting on the editor.
  // The status line leads, because below 760px the label is hidden and
  // this tooltip is all that is left of it.
  let nextSyncTitle = $derived.by(() => {
    if (readOnly || syncing) return statusLabel;
    const next =
      nextSyncAt === null
        ? m.auto_sync_next_off()
        : syncPostponed
          ? m.auto_sync_next_postponed()
          : m.auto_sync_next_at({ time: formatTime(nextSyncAt, getLocale()) });
    return `${statusLabel}\n${next}`;
  });

  let syncTitle = $derived(
    syncing ? m.action_syncing() : hasSync ? m.action_resync() : m.action_sync(),
  );
</script>

<!-- The brand sits in the first cell in both modes. In centred mode that
     cell is one of the two equal side columns, so the buttons stay on the
     window's centre line whatever the brand and the status take. -->
<nav class="toolbar" class:centered={align === "center"} aria-label="Actions">
  <div class="tb-brand" aria-hidden="true">
    <Mark size={20} />
    <span class="tb-wordmark">Clavix</span>
  </div>
  <div class="tb-main">
    <!-- Section: session -->
    <div class="tb-group">
      {#if !readOnly}
        <button
          type="button"
          class="tb-btn"
          onclick={onSync}
          disabled={syncing}
          title={syncTitle}
          aria-label={syncTitle}
        >
          <Icon name="refresh" size={18} class={syncing ? "icon-spin" : ""} />
        </button>
      {/if}
      <button
        type="button"
        class="tb-btn"
        onclick={onLock}
        title={m.action_lock()}
        aria-label={m.action_lock()}
      >
        <Icon name="lock" size={18} />
      </button>
      <button
        type="button"
        class="tb-btn"
        onclick={onSwitchAccount}
        title={m.action_logout()}
        aria-label={m.action_logout()}
      >
        <Icon name="log-out" size={18} />
      </button>
    </div>

    <span class="tb-divider" aria-hidden="true"></span>

    <!-- Section: items -->
    <div class="tb-group">
      {#if !readOnly}
        <button
          type="button"
          class="tb-btn"
          onclick={onCreateItem}
          title={m.action_new_item()}
          aria-label={m.action_new_item()}
        >
          <Icon name="plus" size={18} />
        </button>
        <button
          type="button"
          class="tb-btn"
          onclick={onOpenImport}
          title={m.import_label()}
          aria-label={m.import_label()}
        >
          <Icon name="download" size={18} />
        </button>
      {/if}
      <button
        type="button"
        class="tb-btn"
        onclick={onOpenExport}
        title={m.export_label()}
        aria-label={m.export_label()}
      >
        <Icon name="upload" size={18} />
      </button>
    </div>

    <span class="tb-divider" aria-hidden="true"></span>

    <!-- Section: tools -->
    <div class="tb-group">
      <button
        type="button"
        class="tb-btn"
        onclick={onOpenGenerator}
        title={m.generator_label()}
        aria-label={m.generator_label()}
      >
        <Icon name="dice" size={18} />
      </button>
      {#if !readOnly}
        <!-- The audit queries HIBP over the network; the local
             "reused"/"weak" halves would work, but a half-audit
             presented as an audit is worse than none. -->
        <button
          type="button"
          class="tb-btn"
          onclick={onOpenAudit}
          title={m.audit_label()}
          aria-label={m.audit_label()}
        >
          <Icon name="shield" size={18} />
        </button>
      {/if}
      <button
        type="button"
        class="tb-btn"
        onclick={onOpenPreferences}
        title={m.settings_title()}
        aria-label={m.settings_title()}
      >
        <Icon name="settings" size={18} />
      </button>
      <button
        type="button"
        class="tb-btn"
        onclick={onOpenStats}
        title={m.infos_title()}
        aria-label={m.infos_title()}
      >
        <Icon name="info" size={18} />
      </button>
    </div>
  </div>

  <!-- Session indicator, right-aligned in both modes -->
  <div class="tb-status">
    <RelayStatus separator />
    <span class="tb-session" title={nextSyncTitle} data-testid="session-status">
      <span
        class="tb-dot tb-dot--{status}"
        class:pulse={status === "syncing"}
        aria-hidden="true"
      ></span>
      <span class="tb-status-label" aria-hidden="true">{statusLabel}</span>
    </span>
    <span class="visually-hidden" aria-live="polite">{announced}</span>
  </div>
</nav>

<style>
  .toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.4rem;
    padding: 0.3rem 0.5rem;
    background: var(--surface-accent);
    border: 1px solid var(--border-accent);
    border-radius: 6px;
    flex: 0 0 auto;
  }

  /* Left mode stays a plain flex row: groups first, status pushed right
     by its own auto margin. Centred mode switches to a three-column
     grid with equal side columns, which is the only way to put the
     buttons on the window's centre line while the status keeps its
     place on the right. The side columns are minmax(0, 1fr) so a long
     status label ("Dernière sync il y a 2 h") shrinks its own column
     instead of nudging the buttons off-centre. */
  .toolbar.centered {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto minmax(0, 1fr);
  }

  .toolbar.centered .tb-status {
    margin-left: 0;
    justify-self: end;
  }

  .tb-brand {
    display: flex;
    align-items: center;
    gap: 0.45rem;
    padding: 0 0.6rem 0 0.25rem;
    margin-right: 0.2rem;
    border-right: 1px solid var(--border);
    height: 1.4rem;
    flex: 0 0 auto;
  }

  .tb-wordmark {
    font-weight: 600;
    font-size: 0.95rem;
    letter-spacing: -0.01em;
    color: var(--text);
  }

  .toolbar.centered .tb-brand {
    justify-self: start;
    border-right: none;
  }

  .tb-main {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.4rem;
    min-width: 0;
  }

  .tb-group {
    display: flex;
    align-items: center;
    gap: 0.15rem;
  }

  .tb-divider {
    width: 1px;
    height: 1.4rem;
    background: var(--border-accent);
    margin: 0 0.2rem;
    flex: 0 0 auto;
  }

  .tb-btn {
    background: transparent;
    border: 1px solid transparent;
    color: inherit;
    width: 2rem;
    height: 2rem;
    padding: 0;
    border-radius: 4px;
    font-size: 1.05rem;
    line-height: 1;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: background-color 100ms ease, border-color 100ms ease;
  }

  .tb-btn:hover:not(:disabled) {
    background: var(--primary-hover-bg);
    border-color: var(--primary-hover-border);
    filter: none;
  }

  .tb-btn:active:not(:disabled) {
    background: var(--primary-active-bg);
  }

  .tb-btn:disabled {
    opacity: 0.5;
    cursor: progress;
  }

  .tb-btn:focus-visible {
    outline: 2px solid var(--focus-ring);
    outline-offset: 1px;
  }

  .tb-status {
    margin-left: auto;
    display: flex;
    align-items: center;
    gap: 0.4rem;
    font-size: 0.8rem;
    color: var(--text-muted);
    padding-right: 0.2rem;
  }

  .tb-session {
    display: flex;
    align-items: center;
    gap: 0.4rem;
  }

  .tb-status-label {
    font-weight: 500;
  }

  /* Below the tree/list breakpoint the row has no room for the status
     sentence; the dot and its tooltip carry the state. */
  @media (max-width: 760px) {
    .tb-status-label {
      display: none;
    }
    .tb-wordmark {
      display: none;
    }
    .tb-brand {
      border-right: none;
      padding-right: 0.2rem;
    }
  }

  .tb-dot {
    width: 0.5rem;
    height: 0.5rem;
    border-radius: 50%;
    flex: 0 0 auto;
    transition:
      background-color 150ms ease,
      box-shadow 150ms ease;
  }

  /* The halo is the dot's own colour at 20% alpha. The status colours
     are the same in both themes, so the rgba values are not themed; they
     stay literal because there is no colour-mix in the supported
     WebViews to derive them from the token. */
  .tb-dot--fresh {
    background: var(--status-fresh);
    box-shadow: 0 0 0 2px rgba(34, 197, 94, 0.2);
  }
  .tb-dot--syncing {
    background: var(--status-busy);
    box-shadow: 0 0 0 2px rgba(245, 158, 11, 0.2);
  }
  .tb-dot--stale {
    background: var(--status-busy);
    box-shadow: 0 0 0 2px rgba(245, 158, 11, 0.2);
  }
  .tb-dot--offline {
    background: var(--status-offline);
    box-shadow: 0 0 0 2px rgba(239, 68, 68, 0.2);
  }
  .tb-dot--unknown {
    background: var(--status-unknown);
    box-shadow: 0 0 0 2px rgba(156, 163, 175, 0.2);
  }

  .pulse {
    animation: tb-dot-pulse 1.2s ease-in-out infinite;
  }

  @keyframes tb-dot-pulse {
    0%, 100% { opacity: 1; }
    50% { opacity: 0.4; }
  }
</style>
