// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("./api", () => ({
  api: {
    revealField: vi.fn(),
    revealLoginTotp: vi.fn(),
  },
}));

import { api } from "./api";
import { VaultController } from "./vault.svelte";
import type { CipherDetail } from "./types";

function secureNote(fields: CipherDetail["fields"]): CipherDetail {
  return {
    id: "c1",
    kind: 2,
    name: "Bank",
    notes: null,
    organizationId: null,
    folderId: null,
    collectionIds: [],
    revisionDate: null,
    favorite: false,
    login: null,
    card: null,
    identity: null,
    sshKey: null,
    fields,
    passwordHistoryCount: 0,
    attachments: [],
    reprompt: false,
  };
}

let vault: VaultController | null = null;

afterEach(() => {
  vault?.dispose();
  vault = null;
  vi.restoreAllMocks();
});

describe("VaultController.openEditEditor", () => {
  // The cipher PUT replaces the server's copy, so whatever the editor
  // starts from is what gets saved. A linked field set up in another
  // client (e.g. "PIN" pointing at the password, link id 101) used to
  // come back with its link nulled on every edit.
  it("hands linked fields to the editor with their link intact", async () => {
    vi.mocked(api.revealField).mockResolvedValue("s3cret");
    vault = new VaultController();
    vault.detail = secureNote([
      { name: "PIN", kind: 3, value: null, hidden: false, linkedId: 101 },
      { name: "Recovery", kind: 1, value: null, hidden: true, linkedId: null },
    ]);

    await vault.openEditEditor();

    expect(vault.editorInitial.fields).toEqual([
      { kind: 3, name: "PIN", value: "", linkedId: 101 },
      { kind: 1, name: "Recovery", value: "s3cret", linkedId: null },
    ]);
  });
});
