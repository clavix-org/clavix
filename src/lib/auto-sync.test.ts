import { describe, expect, it } from "vitest";
import { nextAutoSyncAt } from "./auto-sync.svelte";

const MIN = 60_000;

describe("nextAutoSyncAt", () => {
  it("is off when the timer is disabled or has not started", () => {
    expect(nextAutoSyncAt(0, 1_000, 1_000)).toBeNull();
    expect(nextAutoSyncAt(15, null, 1_000)).toBeNull();
  });

  it("counts a full window from the last sync that landed", () => {
    expect(nextAutoSyncAt(15, 1_000, 5_000)).toBe(5_000 + 15 * MIN);
  });

  it("counts from a later skipped attempt (editor open) instead", () => {
    expect(nextAutoSyncAt(15, 9_000, 5_000)).toBe(9_000 + 15 * MIN);
  });

  it("falls back to the attempt when no sync ever landed", () => {
    expect(nextAutoSyncAt(30, 2_000, null)).toBe(2_000 + 30 * MIN);
  });
});
