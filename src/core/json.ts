/** Deepest nesting of arrays and objects the readers take (no format of this package nests deeper: values stop at `maxDepth`, 6 by default). */
export const MAX_JSON_DEPTH = 64;

/**
 * True when the text must be refused: any object of the JSON text has the same key twice (after
 * decoding escapes, so `"a"` and `"a"` are the same key), or it nests deeper than `MAX_JSON_DEPTH`.
 * `JSON.parse` keeps the last of two equal keys silently and other languages keep the first or fail,
 * so a text entry point refuses such a text (see "Cross-language notes" in `docs/wire-format.md`).
 * One linear pass; the depth cap bounds the stack (memory is bounded by the text itself), so a
 * depth bomb ends after `MAX_JSON_DEPTH` brackets. Text that is not valid JSON gives no promise
 * (`JSON.parse` refuses it); never throws.
 */
export function hasDuplicateKeys(text: string): boolean {
  // One set of keys per open object (0 until its first key); arrays have none.
  const stack: (Set<string> | null | 0)[] = [];
  const n = text.length;
  let i = 0;
  while (i < n) {
    const ch = text.charCodeAt(i);
    if (ch === 0x22) {
      let end = i + 1;
      let escaped = false;
      while (end < n && text.charCodeAt(end) !== 0x22) {
        if (text.charCodeAt(end) === 0x5c) escaped = true;
        end += text.charCodeAt(end) === 0x5c ? 2 : 1;
      }
      const start = i;
      i = end + 1;
      if (stack.length === 0 || stack[stack.length - 1] === null) continue;
      let next = i;
      for (;;) {
        const c = text.charCodeAt(next);
        if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) next += 1;
        else break;
      }
      // A text followed by a colon is a key; values never are.
      if (text.charCodeAt(next) !== 0x3a) continue;
      let key: string;
      if (escaped) {
        try {
          key = JSON.parse(text.slice(start, end + 1)) as string;
        } catch {
          return true;
        }
      } else {
        key = text.slice(start + 1, end);
      }
      let keys = stack[stack.length - 1] as Set<string> | 0;
      if (keys === 0) {
        keys = new Set();
        stack[stack.length - 1] = keys;
      }
      if (keys.has(key)) return true;
      keys.add(key);
      continue;
    }
    if (ch === 0x7b || ch === 0x5b) {
      if (stack.length >= MAX_JSON_DEPTH) return true;
      stack.push(ch === 0x7b ? 0 : null);
    } else if (ch === 0x7d || ch === 0x5d) stack.pop();
    i += 1;
  }
  return false;
}

/**
 * True when `text` is exactly the compact JSON of the value `raw` it parsed to (no white space
 * between tokens, one spelling of strings and numbers; members stay in the order they had). A
 * text reader for messages between devices uses it so a message has one spelling.
 */
export function isCompactJson(text: string, raw: unknown): boolean {
  try {
    return JSON.stringify(raw) === text;
  } catch {
    return false;
  }
}

/** True when the own members of `raw` are all in `order` and appear in that order (a member of `order` may be missing). */
export function membersInOrder(raw: object, order: readonly string[]): boolean {
  let at = -1;
  for (const key of Object.keys(raw)) {
    const next = order.indexOf(key);
    if (next <= at) return false;
    at = next;
  }
  return true;
}
