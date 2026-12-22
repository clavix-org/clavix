import { describe, expect, it } from "vitest";
import { dropTarget, movedIndex, moveItem } from "./reorder";

describe("moveItem", () => {
  it("moves an item down", () => {
    const list = ["a", "b", "c", "d"];
    moveItem(list, 0, 2);
    expect(list).toEqual(["b", "c", "a", "d"]);
  });

  it("moves an item up", () => {
    const list = ["a", "b", "c", "d"];
    moveItem(list, 3, 1);
    expect(list).toEqual(["a", "d", "b", "c"]);
  });

  it("ignores a move onto itself or out of range", () => {
    const list = ["a", "b", "c"];
    moveItem(list, 1, 1);
    moveItem(list, 0, -1);
    moveItem(list, 2, 3);
    expect(list).toEqual(["a", "b", "c"]);
  });
});

describe("dropTarget", () => {
  it("drops above a row further down", () => {
    // Row 0 dropped on the top half of row 3 lands just before it,
    // which is index 2 once row 0 is gone.
    expect(dropTarget(0, 3, false)).toBe(2);
  });

  it("drops below a row further down", () => {
    expect(dropTarget(0, 3, true)).toBe(3);
  });

  it("drops above a row further up", () => {
    expect(dropTarget(3, 1, false)).toBe(1);
  });

  it("drops below a row further up", () => {
    expect(dropTarget(3, 1, true)).toBe(2);
  });

  it("leaves a row dropped on either half of itself in place", () => {
    expect(dropTarget(2, 2, false)).toBe(2);
    expect(dropTarget(2, 2, true)).toBe(2);
  });

  it("leaves a row dropped on the gap just below it in place", () => {
    // The top half of the next row is the same gap as its own bottom half.
    expect(dropTarget(1, 2, false)).toBe(1);
  });
});

describe("movedIndex", () => {
  // Every index has to follow its item for every possible move, or a
  // revealed hidden field would unmask its neighbour after a drag.
  it("tracks every item through every move", () => {
    const size = 5;
    for (let from = 0; from < size; from++) {
      for (let to = 0; to < size; to++) {
        const list = Array.from({ length: size }, (_, i) => i);
        moveItem(list, from, to);
        for (let i = 0; i < size; i++) {
          expect(list[movedIndex(i, from, to)]).toBe(i);
        }
      }
    }
  });
});
