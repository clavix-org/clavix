// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { render, cleanup } from "@testing-library/svelte";
import { tick } from "svelte";

// The editor talks to Rust only for SSH key work, which none of these
// cases reach — stubbed so the component mounts without a backend.
vi.mock("./api", () => ({
  api: {
    generateSshKey: vi.fn(),
    decryptSshPrivateKey: vi.fn(),
  },
}));

import CipherEditor from "./CipherEditor.svelte";
import { EMPTY_EDITOR_INITIAL } from "./types";

function mount(overrides: Record<string, unknown> = {}) {
  const onCancel = vi.fn();
  const { container } = render(CipherEditor, {
    props: {
      open: true,
      mode: "create" as const,
      initial: { ...EMPTY_EDITOR_INITIAL },
      folders: [],
      organizations: [],
      collections: [],
      currentLocale: "fr" as const,
      onCancel,
      onSubmit: vi.fn().mockResolvedValue(undefined),
      onCopy: vi.fn(),
      ...overrides,
    },
  });
  const backdrop = container.querySelector(".editor-backdrop") as HTMLElement;
  const panel = container.querySelector(".editor-panel") as HTMLElement;
  return { onCancel, container, backdrop, panel };
}

/** Type into the "Nom" field — the cheapest way to make the form dirty. */
async function typeName(container: HTMLElement, value: string) {
  const input = container.querySelector("input[type='text']") as HTMLInputElement;
  input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true }));
  await tick();
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("CipherEditor close guards", () => {
  it("closes on a backdrop click while the form is untouched", async () => {
    const { onCancel, backdrop } = mount();
    await tick();
    backdrop.click();
    expect(onCancel).toHaveBeenCalledTimes(1);
  });

  it("ignores a backdrop click once something has been typed", async () => {
    const { onCancel, backdrop, container } = mount();
    await tick();
    await typeName(container, "Nouveau compte");
    backdrop.click();
    expect(onCancel).not.toHaveBeenCalled();
  });

  it("ignores Escape on a dirty form", async () => {
    const { onCancel, panel, container } = mount();
    await tick();
    await typeName(container, "Nouveau compte");
    panel.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    expect(onCancel).not.toHaveBeenCalled();
  });

  it("still closes on Escape while the form is untouched", async () => {
    const { onCancel, panel } = mount();
    await tick();
    panel.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    expect(onCancel).toHaveBeenCalledTimes(1);
  });

  // Annuler and ✕ are unambiguous, so they close a dirty form outright.
  // Users rely on this to back out of a half-filled form, e.g. after a
  // key the algorithm gate rejects.
  it("closes on Annuler even with unsaved changes", async () => {
    const { onCancel, container } = mount();
    await tick();
    await typeName(container, "Nouveau compte");
    const cancel = [...container.querySelectorAll("button")].find(
      (b) => b.textContent?.trim() === "Annuler",
    ) as HTMLButtonElement;
    expect(cancel).toBeTruthy();
    cancel.click();
    expect(onCancel).toHaveBeenCalledTimes(1);
  });

  it("treats a field edited back to its starting value as clean", async () => {
    const { onCancel, backdrop, container } = mount({
      mode: "edit" as const,
      initial: { ...EMPTY_EDITOR_INITIAL, id: "abc", name: "CloudFlare" },
    });
    await tick();
    await typeName(container, "CloudFlar");
    await typeName(container, "CloudFlare");
    backdrop.click();
    expect(onCancel).toHaveBeenCalledTimes(1);
  });
});

/** The "+ Ajouter un champ" button, whatever the surrounding markup. */
function addFieldButton(container: HTMLElement): HTMLButtonElement {
  return [...container.querySelectorAll("button")].find((b) =>
    b.textContent?.includes("Ajouter un champ"),
  ) as HTMLButtonElement;
}

function fieldRows(container: HTMLElement): NodeListOf<HTMLElement> {
  return container.querySelectorAll(".custom-field-row");
}

describe("CipherEditor custom fields", () => {
  it("adds and removes rows", async () => {
    const { container } = mount();
    await tick();
    expect(fieldRows(container).length).toBe(0);

    addFieldButton(container).click();
    await tick();
    expect(fieldRows(container).length).toBe(1);

    // The ✕ at the end of the row.
    const remove = [...fieldRows(container)[0].querySelectorAll("button")].at(
      -1,
    ) as HTMLButtonElement;
    remove.click();
    await tick();
    expect(fieldRows(container).length).toBe(0);
  });

  it("submits the fields it was given, hidden ones included", async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    const { container } = mount({
      mode: "edit" as const,
      onSubmit,
      initial: {
        ...EMPTY_EDITOR_INITIAL,
        id: "abc",
        name: "Bank",
        fields: [
          { kind: 0, name: "Account", value: "AC-42", linkedId: null },
          { kind: 1, name: "Recovery", value: "code-123", linkedId: null },
        ],
        reprompt: true,
      },
    });
    await tick();
    expect(fieldRows(container).length).toBe(2);

    (container.querySelector("form") as HTMLFormElement).dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    await tick();

    expect(onSubmit).toHaveBeenCalledTimes(1);
    const payload = onSubmit.mock.calls[0][0];
    // Custom fields and the reprompt flag have to make the round trip:
    // the cipher PUT replaces the server's copy, so anything the editor
    // fails to send back is deleted from the item.
    expect(payload.fields).toEqual([
      { kind: 0, name: "Account", value: "AC-42", linkedId: null },
      { kind: 1, name: "Recovery", value: "code-123", linkedId: null },
    ]);
    expect(payload.reprompt).toBe(true);
  });

  it("counts an added field as an unsaved change", async () => {
    const { onCancel, backdrop, container } = mount();
    await tick();
    addFieldButton(container).click();
    await tick();
    backdrop.click();
    expect(onCancel).not.toHaveBeenCalled();
  });
});

// jsdom has no DragEvent, so the drag gesture itself is checked by hand;
// these go through the keyboard path, which shares `moveField` with it.
describe("CipherEditor custom field reordering", () => {
  const THREE_FIELDS = [
    { kind: 0, name: "Codice cliente", value: "12345", linkedId: null },
    { kind: 1, name: "PIN", value: "9876", linkedId: null },
    { kind: 0, name: "Filiale", value: "Milano", linkedId: null },
  ];

  function mountWith(fields: typeof THREE_FIELDS, onSubmit = vi.fn().mockResolvedValue(undefined)) {
    const mounted = mount({
      mode: "edit" as const,
      onSubmit,
      initial: { ...EMPTY_EDITOR_INITIAL, id: "abc", name: "Bank", fields },
    });
    return { ...mounted, onSubmit };
  }

  function handles(container: HTMLElement): HTMLButtonElement[] {
    return [...container.querySelectorAll<HTMLButtonElement>(".drag-handle")];
  }

  /** ↑/↓ on a grip, then let the move and the refocus settle. */
  async function press(handle: HTMLElement, key: "ArrowUp" | "ArrowDown") {
    handle.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true }));
    await tick();
    await tick();
  }

  function names(container: HTMLElement): string[] {
    return [...fieldRows(container)].map(
      (row) => (row.querySelector('input[aria-label="Nom"]') as HTMLInputElement).value,
    );
  }

  function valueInput(row: HTMLElement): HTMLInputElement {
    return row.querySelector('input[aria-label="Valeur"]') as HTMLInputElement;
  }

  async function submit(container: HTMLElement) {
    (container.querySelector("form") as HTMLFormElement).dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    await tick();
  }

  it("gives every row a grip", async () => {
    const { container } = mountWith(THREE_FIELDS);
    await tick();
    const grips = handles(container);
    expect(grips.length).toBe(3);
    expect(grips.every((g) => g.draggable)).toBe(true);
  });

  it("submits the fields in their new order", async () => {
    const { container, onSubmit } = mountWith(THREE_FIELDS);
    await tick();
    await press(handles(container)[1], "ArrowUp");
    expect(names(container)).toEqual(["PIN", "Codice cliente", "Filiale"]);

    await submit(container);
    expect(onSubmit).toHaveBeenCalledTimes(1);
    expect(onSubmit.mock.calls[0][0].fields).toEqual([
      THREE_FIELDS[1],
      THREE_FIELDS[0],
      THREE_FIELDS[2],
    ]);
  });

  it("keeps focus on the grip of the field that moved", async () => {
    const { container } = mountWith(THREE_FIELDS);
    await tick();
    handles(container)[0].focus();
    await press(handles(container)[0], "ArrowDown");
    expect(document.activeElement).toBe(handles(container)[1]);
    // A second press keeps moving the same field.
    await press(handles(container)[1], "ArrowDown");
    expect(names(container)).toEqual(["PIN", "Filiale", "Codice cliente"]);
  });

  it("does nothing past either end", async () => {
    const { container, onCancel, backdrop } = mountWith(THREE_FIELDS);
    await tick();
    await press(handles(container)[0], "ArrowUp");
    await press(handles(container)[2], "ArrowDown");
    expect(names(container)).toEqual(["Codice cliente", "PIN", "Filiale"]);
    // Nothing moved, so the form is still clean.
    backdrop.click();
    expect(onCancel).toHaveBeenCalledTimes(1);
  });

  it("counts a reorder as an unsaved change", async () => {
    const { container, onCancel, backdrop } = mountWith(THREE_FIELDS);
    await tick();
    await press(handles(container)[2], "ArrowUp");
    backdrop.click();
    expect(onCancel).not.toHaveBeenCalled();
  });

  it("keeps a revealed hidden field revealed, and its neighbour masked", async () => {
    const { container } = mountWith([
      { kind: 1, name: "A", value: "aaa", linkedId: null },
      { kind: 1, name: "B", value: "bbb", linkedId: null },
    ]);
    await tick();
    const show = [...fieldRows(container)[1].querySelectorAll("button")].find(
      (b) => b.textContent?.trim() === "Afficher",
    ) as HTMLButtonElement;
    show.click();
    await tick();
    expect(valueInput(fieldRows(container)[1]).type).toBe("text");

    await press(handles(container)[1], "ArrowUp");
    const [first, second] = fieldRows(container);
    expect(valueInput(first).value).toBe("bbb");
    expect(valueInput(first).type).toBe("text");
    expect(valueInput(second).value).toBe("aaa");
    expect(valueInput(second).type).toBe("password");
  });
});

describe("CipherEditor inline presentation", () => {
  it("renders in place, without backdrop or dialog role", async () => {
    const { container } = mount({ inline: true, mode: "edit" });
    await tick();
    expect(container.querySelector(".editor-backdrop")).toBeNull();
    expect(container.querySelector('[role="dialog"]')).toBeNull();
    expect(container.querySelector(".editor-inline form")).not.toBeNull();
  });

  it("Escape on an untouched inline form cancels the edit", async () => {
    const { container, onCancel } = mount({ inline: true, mode: "edit" });
    await tick();
    const host = container.querySelector(".editor-inline") as HTMLElement;
    host.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    expect(onCancel).toHaveBeenCalledTimes(1);
  });

  it("Escape on a dirty inline form keeps the edit", async () => {
    const { container, onCancel } = mount({ inline: true, mode: "edit" });
    await typeName(container, "Changed");
    const host = container.querySelector(".editor-inline") as HTMLElement;
    host.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    expect(onCancel).not.toHaveBeenCalled();
  });
});

describe("CipherEditor username suggestions", () => {
  function combos(container: HTMLElement) {
    return [...container.querySelectorAll<HTMLInputElement>('input[role="combobox"]')];
  }

  async function type(input: HTMLInputElement, text: string) {
    input.focus();
    input.value = text;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    await tick();
  }

  function shownOptions() {
    return [...document.querySelectorAll('[role="listbox"] [role="option"]')].map((o) => o.textContent?.trim());
  }

  it("offers the vault's usernames on a login's username field", async () => {
    const { container } = mount({ usernames: ["me@example.com", "admin"] });
    await tick();
    const inputs = combos(container);
    expect(inputs).toHaveLength(1);
    await type(inputs[0], "m");
    expect(shownOptions()).toEqual(["me@example.com", "admin"]);
    await type(inputs[0], "ad");
    expect(shownOptions()).toEqual(["admin"]);
  });

  it("offers the same list on an identity's username field", async () => {
    const { container } = mount({
      usernames: ["me@example.com"],
      initial: { ...EMPTY_EDITOR_INITIAL, cipherType: 4 },
    });
    await tick();
    const inputs = combos(container);
    expect(inputs).toHaveLength(1);
    await type(inputs[0], "me");
    expect(shownOptions()).toEqual(["me@example.com"]);
  });

  it("fills the field from the keyboard and closes on Escape without leaving the form", async () => {
    const { container, onCancel } = mount({ inline: true, usernames: ["me@example.com", "admin"] });
    await tick();
    const [input] = combos(container);
    await type(input, "a");
    input.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true }));
    await tick();
    expect(input.getAttribute("aria-activedescendant")).toBeTruthy();
    input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
    await tick();
    expect(input.value).toBe("admin");
    expect(shownOptions()).toEqual([]);

    await type(input, "m");
    input.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
    await tick();
    expect(shownOptions()).toEqual([]);
    expect(onCancel).not.toHaveBeenCalled();
  });

  it("shows no list when the vault has no usernames", async () => {
    const { container } = mount();
    await tick();
    await type(combos(container)[0], "a");
    expect(document.querySelector('[role="listbox"]')).toBeNull();
  });
});
