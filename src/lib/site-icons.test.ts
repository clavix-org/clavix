// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  FAILURE_WINDOW_MS,
  MAX_FAILURES,
  SETTLE_MS,
  siteIcons,
  type IconRequest,
} from "./site-icons";
import { VaultController } from "./vault.svelte";

const url = (n: number) => `https://vault.example.com/icons/site${n}.example/icon.png`;

describe("siteIcons", () => {
  let started: string[] = [];
  let open: IconRequest[] = [];

  beforeEach(() => {
    vi.useFakeTimers();
    started = [];
    open = [];
  });
  afterEach(() => {
    open.forEach((r) => r.cancel());
    vi.advanceTimersByTime(FAILURE_WINDOW_MS);
    siteIcons.clear();
    vi.useRealTimers();
  });

  function ask(n: number): IconRequest {
    const r = siteIcons.request(url(n), () => started.push(url(n)));
    open.push(r);
    return r;
  }
  const askMany = (from: number, count: number) =>
    Array.from({ length: count }, (_, i) => ask(from + i));

  it("requests nothing for a row that leaves before it settles", () => {
    const r = ask(1);
    vi.advanceTimersByTime(SETTLE_MS - 1);
    r.cancel();
    vi.advanceTimersByTime(SETTLE_MS);
    expect(started).toEqual([]);
  });

  it("never has more failures than the limit, even when they start together", () => {
    const first = askMany(0, MAX_FAILURES + 10);
    vi.advanceTimersByTime(SETTLE_MS);
    expect(started).toHaveLength(MAX_FAILURES);

    first.slice(0, MAX_FAILURES).forEach((r) => r.finish(false));
    expect(started).toHaveLength(MAX_FAILURES);

    vi.advanceTimersByTime(FAILURE_WINDOW_MS - 1);
    expect(started).toHaveLength(MAX_FAILURES);
    vi.advanceTimersByTime(1);
    expect(started).toHaveLength(MAX_FAILURES + 10);
  });

  it("does not hold back icons that load", () => {
    const first = askMany(0, MAX_FAILURES * 2);
    vi.advanceTimersByTime(SETTLE_MS);
    first.slice(0, MAX_FAILURES).forEach((r) => r.finish(true));
    expect(started).toHaveLength(MAX_FAILURES * 2);
  });

  it("gives the slot of a row that left to the next one", () => {
    const first = askMany(0, MAX_FAILURES + 1);
    vi.advanceTimersByTime(SETTLE_MS);
    first[0].cancel();
    expect(started).toHaveLength(MAX_FAILURES + 1);
  });

  it("asks once for a missing icon shared by several items", () => {
    const first = askMany(0, MAX_FAILURES);
    ask(0);
    vi.advanceTimersByTime(SETTLE_MS);
    first[0].finish(false);
    first[1].finish(true);
    vi.advanceTimersByTime(FAILURE_WINDOW_MS);
    expect(started.filter((u) => u === url(0))).toHaveLength(1);
  });

  it("shows an icon that already loaded without waiting", () => {
    const r = ask(1);
    vi.advanceTimersByTime(SETTLE_MS);
    r.finish(true);
    started = [];
    ask(1);
    expect(started).toEqual([url(1)]);
  });

  it("forgets the URLs on lock, but not how many requests failed", () => {
    const first = askMany(0, MAX_FAILURES);
    vi.advanceTimersByTime(SETTLE_MS);
    first.forEach((r) => r.finish(false));
    expect(siteIcons.isMissing(url(0))).toBe(true);

    new VaultController().reset();
    expect(siteIcons.isMissing(url(0))).toBe(false);

    started = [];
    ask(0);
    vi.advanceTimersByTime(SETTLE_MS);
    expect(started).toEqual([]);
  });
});
