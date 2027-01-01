const RETRY_AFTER_MS = 60 * 60 * 1000;

/** A row scrolled past faster than this requests nothing. */
export const SETTLE_MS = 200;
/**
 * At most this many failed icons per window. Reverse proxies ban an address
 * on counts like 30 errors a minute, and the ban blocks sync too.
 */
export const MAX_FAILURES = 20;
export const FAILURE_WINDOW_MS = 60 * 1000;

export type IconRequest = {
  finish: (ok: boolean) => void;
  cancel: () => void;
};

type Waiting = { url: string; start: () => void };

/**
 * Decides when a site icon may be requested.
 *
 * Requests in flight count as failures until they succeed: a whole screen of
 * icons starts at once, so counting only the errors already received would
 * let the total run past the limit.
 *
 * URLs are kept in memory only, and dropped on lock: they name the vault's
 * sites. Misses expire because an `<img>` error does not tell a missing icon
 * from a network failure.
 */
class SiteIcons {
  private missedAt = new Map<string, number>();
  private loaded = new Set<string>();
  private inFlight = new Set<Waiting>();
  private queue = new Set<Waiting>();
  private recentFailures: number[] = [];
  private wakeTimer: ReturnType<typeof setTimeout> | null = null;

  isMissing(url: string): boolean {
    const at = this.missedAt.get(url);
    return at !== undefined && Date.now() - at < RETRY_AFTER_MS;
  }

  /** Calls `start` once the icon may be requested, at once if it has
      already loaded: the webview has it, and a delay would flicker. */
  request(url: string, start: () => void): IconRequest {
    const entry: Waiting = { url, start };
    let settle: ReturnType<typeof setTimeout> | null = null;
    if (this.loaded.has(url)) {
      start();
    } else {
      settle = setTimeout(() => {
        this.queue.add(entry);
        this.pump();
      }, SETTLE_MS);
    }
    const release = () => {
      if (settle !== null) clearTimeout(settle);
      this.queue.delete(entry);
      this.inFlight.delete(entry);
    };
    return {
      finish: (ok) => {
        release();
        if (ok) {
          this.loaded.add(url);
        } else {
          this.loaded.delete(url);
          this.missedAt.set(url, Date.now());
          this.recentFailures.push(Date.now());
        }
        this.pump();
      },
      cancel: () => {
        release();
        this.pump();
      },
    };
  }

  /** Forgets the URLs. The failure count stays: the proxy has not
      forgotten it, and locking must not open a new allowance. */
  clear() {
    this.missedAt.clear();
    this.loaded.clear();
  }

  private pump() {
    const now = Date.now();
    this.recentFailures = this.recentFailures.filter((at) => now - at < FAILURE_WINDOW_MS);
    for (const entry of this.queue) {
      // Several items can share a site: one failure answers for all.
      if (this.isMissing(entry.url)) {
        this.queue.delete(entry);
        continue;
      }
      if (this.recentFailures.length + this.inFlight.size >= MAX_FAILURES) break;
      this.queue.delete(entry);
      this.inFlight.add(entry);
      entry.start();
    }
    if (this.wakeTimer !== null) clearTimeout(this.wakeTimer);
    this.wakeTimer = null;
    if (this.queue.size > 0 && this.recentFailures.length > 0) {
      this.wakeTimer = setTimeout(
        () => this.pump(),
        this.recentFailures[0] + FAILURE_WINDOW_MS - now,
      );
    }
  }
}

export const siteIcons = new SiteIcons();
