// @vitest-environment jsdom
import { expect, it } from "vitest";

import { faviconMisses } from "./favicon-misses.svelte";
import { VaultController } from "./vault.svelte";

it("forgets the failed icon URLs on lock", () => {
  const url = "https://vault.example.com/icons/gone.example/icon.png";
  faviconMisses.add(url);
  expect(faviconMisses.has(url)).toBe(true);
  new VaultController().reset();
  expect(faviconMisses.has(url)).toBe(false);
});
