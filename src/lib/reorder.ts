/**
 * Index arithmetic for drag-to-reorder lists (the editor's custom
 * fields). Kept out of the component because jsdom has no DragEvent:
 * the gesture itself is checked by hand, the maths here is not.
 */

/** Move `list[from]` to `to`, in place. Out-of-range moves are ignored. */
export function moveItem<T>(list: T[], from: number, to: number): void {
  if (from === to) return;
  if (from < 0 || from >= list.length || to < 0 || to >= list.length) return;
  const [item] = list.splice(from, 1);
  list.splice(to, 0, item);
}

/**
 * Final index of a row dragged from `from` and dropped on the top
 * (`after` false) or bottom (`after` true) half of row `overIndex`.
 *
 * The drop names a gap in the list as it looks *before* the move; once
 * the source row is lifted out, every gap below it shifts up by one.
 * Dropping a row on either half of itself lands it where it was.
 */
export function dropTarget(from: number, overIndex: number, after: boolean): number {
  const gap = after ? overIndex + 1 : overIndex;
  return gap > from ? gap - 1 : gap;
}

/** Where the row at index `i` sits after `moveItem(list, from, to)`. */
export function movedIndex(i: number, from: number, to: number): number {
  if (i === from) return to;
  if (from < to && i > from && i <= to) return i - 1;
  if (from > to && i >= to && i < from) return i + 1;
  return i;
}
