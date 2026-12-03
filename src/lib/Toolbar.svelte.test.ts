// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render } from "@testing-library/svelte";
import * as m from "#lib/paraglide/messages.js";
import { getLocale } from "#lib/paraglide/runtime.js";

vi.mock("./api", () => ({ api: { phoneRelayHealth: vi.fn().mockResolvedValue([]) } }));

import Toolbar from "./Toolbar.svelte";
import { formatTime } from "./format";

const noop = () => {};

function mount(over: Record<string, unknown> = {}) {
  const { getByTestId } = render(Toolbar, {
    props: {
      syncing: false,
      hasSync: true,
      lastSyncAt: Date.now() - 8 * 60_000,
      lastSyncError: null,
      onSync: noop,
      onLock: noop,
      onSwitchAccount: noop,
      onCreateItem: noop,
      onOpenImport: noop,
      onOpenExport: noop,
      onOpenGenerator: noop,
      onOpenAudit: noop,
      onOpenPreferences: noop,
      onOpenStats: noop,
      ...over,
    },
  });
  return getByTestId("session-status").getAttribute("title") ?? "";
}

afterEach(cleanup);

describe("Toolbar next-sync tooltip", () => {
  it("gives the hour of the next automatic sync under the status", () => {
    const next = Date.now() + 7 * 60_000;
    const title = mount({ nextSyncAt: next });
    const [status, detail] = title.split("\n");
    expect(status).not.toBe("");
    expect(detail).toBe(m.auto_sync_next_at({ time: formatTime(next, getLocale()) }));
  });

  it("says the timer is off", () => {
    expect(mount({ nextSyncAt: null }).split("\n")[1]).toBe(m.auto_sync_next_off());
  });

  it("says it waits for the editor", () => {
    const title = mount({ nextSyncAt: Date.now() + 60_000, syncPostponed: true });
    expect(title.split("\n")[1]).toBe(m.auto_sync_next_postponed());
  });

  it("only shows the status while syncing or read-only", () => {
    expect(mount({ syncing: true, nextSyncAt: Date.now() })).not.toContain("\n");
    cleanup();
    expect(mount({ readOnly: true, nextSyncAt: Date.now() })).not.toContain("\n");
  });
});
