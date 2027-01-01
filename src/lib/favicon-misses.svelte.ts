import { SvelteMap } from "svelte/reactivity";

const RETRY_AFTER_MS = 60 * 60 * 1000;

/**
 * Icon URLs that failed to load, so a row scrolled back into view does not
 * ask again. The list is virtualised and a 404 is not cached by the webview:
 * without this, scrolling repeats the same misses, and a reverse proxy that
 * counts 404s can ban the user's address, which then blocks sync too.
 *
 * Kept in memory only, and dropped on lock: the URLs name the vault's sites.
 * Entries expire because an `<img>` error does not tell a missing icon from
 * a network failure.
 */
class FaviconMisses {
  private failedAt = new SvelteMap<string, number>();

  add(url: string) {
    this.failedAt.set(url, Date.now());
  }

  has(url: string): boolean {
    const at = this.failedAt.get(url);
    return at !== undefined && Date.now() - at < RETRY_AFTER_MS;
  }

  clear() {
    this.failedAt.clear();
  }
}

export const faviconMisses = new FaviconMisses();
