// One shared, seeded harness for fuzzing strict readers (see tests/fuzz-all.test.ts).
// Inputs are mutations of valid samples (text, JSON value or bytes) plus random garbage. For every input
// the harness asserts: the reader does not throw, returns within a generous time budget, answers in the
// documented shape, does not change its input, pollutes no prototype, and what it accepts reads again
// from its own re-spelling (and is that exact spelling where the reader is strict about spelling).

export function prng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export const seedOf = (name: string): number => {
  let h = 2166136261;
  for (let i = 0; i < name.length; i += 1) h = Math.imul(h ^ name.charCodeAt(i), 16777619);
  return h >>> 0;
};

type Rnd = () => number;
const pick = <T>(r: Rnd, list: readonly T[]): T => list[Math.floor(r() * list.length)] as T;
const int = (r: Rnd, n: number): number => Math.floor(r() * n);

const SPECIAL_KEYS = ['__proto__', 'constructor', 'prototype', 'toString', 'hasOwnProperty', ''];
const NUMBERS = [
  0,
  -0,
  -1,
  0.5,
  1e21,
  1e308,
  Number.MAX_SAFE_INTEGER,
  Number.MAX_SAFE_INTEGER + 2,
  2 ** 31,
  2 ** 32,
  -(2 ** 53),
  Number.MIN_VALUE,
];
const ODD_VALUES: readonly unknown[] = [
  null,
  true,
  false,
  undefined,
  NaN,
  Infinity,
  -Infinity,
  '',
  '\ud800',
  '\udc00x',
  '\u0000',
  '\u202e',
  [],
  {},
  [[]],
  [null],
  { __proto__: null },
];

export interface FuzzSpec<I, R> {
  readonly name: string;
  readonly kind: 'text' | 'value' | 'bytes';
  /** Valid inputs; the first of each is read as is and must be accepted. */
  readonly samples: readonly I[];
  readonly call: (input: unknown) => R | Promise<R>;
  /** Whether the answer is an acceptance. */
  readonly accepted: (r: R) => boolean;
  /** Whether the answer has the documented shape (accepted or refused). Default: any answer. */
  readonly shape?: (r: R) => boolean;
  /** The reader's own writer: the input that reads as this result. */
  readonly respell?: (r: R) => I;
  /** The re-spelling must equal the accepted input exactly (one spelling only). */
  readonly exact?: boolean;
  /** Lengths to try for string values (around the reader's limits). */
  readonly lengths?: readonly number[];
  readonly count?: number;
  /** Compare two answers (default: JSON text). */
  readonly same?: (a: R, b: R) => boolean;
  /** Mutations that make no sense for this reader (for example byte-level ones for a value reader). */
  readonly noDeep?: boolean;
  readonly budgetMs?: number;
}

// ---- mutations ---------------------------------------------------------------------------------

function pathsOf(
  v: unknown,
  path: (string | number)[],
  out: (string | number)[][],
  depth = 0,
): void {
  out.push(path);
  if (depth > 12 || typeof v !== 'object' || v === null) return;
  if (Array.isArray(v)) {
    for (let i = 0; i < Math.min(v.length, 40); i += 1) pathsOf(v[i], [...path, i], out, depth + 1);
  } else {
    for (const k of Object.keys(v).slice(0, 40))
      pathsOf((v as Record<string, unknown>)[k], [...path, k], out, depth + 1);
  }
}

function clone(v: unknown, depth = 0): unknown {
  if (typeof v !== 'object' || v === null || depth > 40) return v;
  if (v instanceof Uint8Array) return v.slice();
  if (Array.isArray(v)) return v.map((x) => clone(x, depth + 1));
  const o: Record<string, unknown> = {};
  for (const k of Object.keys(v)) {
    Object.defineProperty(o, k, {
      value: clone((v as Record<string, unknown>)[k], depth + 1),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return o;
}

function setAt(root: unknown, path: (string | number)[], f: (old: unknown) => unknown): unknown {
  if (path.length === 0) return f(root);
  let cur = root as Record<string | number, unknown>;
  for (let i = 0; i < path.length - 1; i += 1) cur = cur[path[i] as string] as typeof cur;
  const last = path[path.length - 1] as string | number;
  Object.defineProperty(cur, last, {
    value: f(cur[last]),
    enumerable: true,
    writable: true,
    configurable: true,
  });
  return root;
}

function deepNest(r: Rnd, depth: number): unknown {
  let v: unknown = r() < 0.5 ? 1 : 'x';
  const object = r() < 0.5;
  for (let i = 0; i < depth; i += 1) v = object ? { a: v } : [v];
  return v;
}

/** Changes one thing in a JSON value (a fresh copy). */
export function mutateValue(r: Rnd, sample: unknown, lengths: readonly number[]): unknown {
  const root = clone(sample);
  const paths: (string | number)[][] = [];
  pathsOf(root, [], paths);
  const p = pick(r, paths);
  const op = int(r, 15);
  if (op === 0) return setAt(root, p, () => pick(r, ODD_VALUES));
  if (op === 1) return setAt(root, p, () => pick(r, NUMBERS));
  if (op === 2) return setAt(root, p, () => 'a'.repeat(pick(r, lengths)));
  if (op === 3)
    return setAt(root, p, (old) =>
      typeof old === 'string'
        ? old + pick(r, ['\ud800', '\udc00', '\u0000', ' ', '\n', 'é', '='])
        : old,
    );
  if (op === 4)
    return setAt(root, p, (old) => {
      if (typeof old !== 'string' || old.length === 0) return old;
      const i = int(r, old.length);
      return (
        old.slice(0, i) +
        String.fromCharCode(old.charCodeAt(i) ^ (1 << int(r, 7))) +
        old.slice(i + 1)
      );
    });
  if (op === 5)
    return setAt(root, p, (old) => {
      if (typeof old !== 'object' || old === null) return old;
      if (Array.isArray(old)) return old.slice(0, int(r, old.length + 1));
      return Object.fromEntries(Object.entries(old).slice(0, int(r, Object.keys(old).length + 1)));
    });
  if (op === 6)
    return setAt(root, p, (old) => {
      if (typeof old !== 'object' || old === null) return old;
      if (Array.isArray(old)) return old.length ? [...old, clone(pick(r, old))] : old;
      const e = Object.entries(old);
      return e.length ? Object.fromEntries([...e, pick(r, e)]) : old;
    });
  if (op === 7)
    return setAt(root, p, (old) => {
      if (typeof old !== 'object' || old === null) return old;
      const copy = clone(old) as Record<string, unknown>;
      Object.defineProperty(copy, pick(r, SPECIAL_KEYS), {
        value: pick(r, [1, 'x', {}, [], { polluted: true }]),
        enumerable: true,
        writable: true,
        configurable: true,
      });
      return copy;
    });
  if (op === 8)
    return setAt(root, p, (old) => {
      if (typeof old !== 'object' || old === null || Array.isArray(old)) return old;
      const e = Object.entries(old);
      for (let i = e.length - 1; i > 0; i -= 1) {
        const j = int(r, i + 1);
        [e[i], e[j]] = [e[j] as [string, unknown], e[i] as [string, unknown]];
      }
      return Object.fromEntries(e);
    });
  if (op === 9)
    return setAt(root, p, (old) => {
      if (typeof old !== 'object' || old === null || Array.isArray(old)) return old;
      const keys = Object.keys(old);
      if (!keys.length) return old;
      const copy = { ...(old as Record<string, unknown>) };
      delete copy[pick(r, keys)];
      return copy;
    });
  if (op === 10)
    return setAt(root, p, (old) => {
      if (typeof old !== 'object' || old === null || Array.isArray(old)) return old;
      return { ...(old as Record<string, unknown>), [`k${int(r, 9)}`]: pick(r, ODD_VALUES) };
    });
  if (op === 11) return setAt(root, p, () => deepNest(r, pick(r, [8, 40, 200, 3000])));
  if (op === 12)
    return setAt(root, p, (old) =>
      typeof old === 'number' ? old + pick(r, [-1, 1, 0.5, 2 ** 32, -(2 ** 53)]) : old,
    );
  if (op === 13) return setAt(root, p, (old) => (Array.isArray(old) ? old.reverse() : old));
  return setAt(root, p, (old) => [old]);
}

/** Changes the characters of a text. */
export function mutateText(r: Rnd, text: string, lengths: readonly number[]): string {
  let s = text;
  const rounds = 1 + int(r, 3);
  for (let k = 0; k < rounds; k += 1) {
    const op = int(r, 13);
    const i = s.length ? int(r, s.length) : 0;
    if (op === 0) s = s.slice(0, i) + String.fromCharCode(int(r, 0xffff)) + s.slice(i + 1);
    else if (op === 1 && s.length)
      s = s.slice(0, i) + String.fromCharCode(s.charCodeAt(i) ^ (1 << int(r, 7))) + s.slice(i + 1);
    else if (op === 2) s = s.slice(0, i);
    else if (op === 3) s = s.slice(0, i) + s.slice(i + 1 + int(r, 8));
    else if (op === 4) s = s.slice(0, i) + s.slice(i, i + 1 + int(r, 30)) + s.slice(i);
    else if (op === 5)
      s =
        s.slice(0, i) +
        pick(r, ['\ud800', '\udc00', '\u0000', '\u2028', '\ufeff', '\\ud800']) +
        s.slice(i);
    else if (op === 6) {
      // a duplicated key: copy a member spelling after the first brace
      const m = [...s.matchAll(/"([^"\\]{1,40})":/g)];
      const at = s.indexOf('{');
      if (m.length && at >= 0) {
        const name = (pick(r, m)[1] as string).replace(/"/g, '');
        s =
          s.slice(0, at + 1) +
          `"${name}":${pick(r, ['0', 'null', '"x"', '{}', '[]'])},` +
          s.slice(at + 1);
      }
    } else if (op === 7) {
      const at = s.indexOf('{');
      if (at >= 0)
        s =
          s.slice(0, at + 1) +
          `"${pick(r, SPECIAL_KEYS)}":${pick(r, ['1', '{"a":1}', 'null'])},` +
          s.slice(at + 1);
    } else if (op === 8) {
      const nums = [...s.matchAll(/-?\d+(\.\d+)?/g)];
      if (nums.length) {
        const m = pick(r, nums);
        const idx = m.index as number;
        const big = pick(r, [
          '1e400',
          '1e308',
          '99999999999999999999',
          '-0',
          '9007199254740993',
          '0.1e1',
          '01',
          '1.0',
          '1E3',
        ]);
        s = s.slice(0, idx) + big + s.slice(idx + m[0].length);
      }
    } else if (op === 9) {
      const strs = [...s.matchAll(/"[a-zA-Z0-9_\-=]{4,}"/g)];
      if (strs.length) {
        const m = pick(r, strs);
        const idx = m.index as number;
        s = s.slice(0, idx) + `"${'a'.repeat(pick(r, lengths))}"` + s.slice(idx + m[0].length);
      }
    } else if (op === 10) {
      const depth = pick(r, [10, 100, 5000, 40000]);
      const at = int(r, 2) ? s.length : 0;
      s = s.slice(0, at) + (int(r, 2) ? '['.repeat(depth) : '{"a":'.repeat(depth)) + s.slice(at);
    } else if (op === 11) s = s + pick(r, [' ', '\n', '}', ']', ',', '\u0000', 'x']);
    else s = pick(r, [' ', '\ufeff', '\n']) + s;
  }
  return s;
}

const encoder = new TextEncoder();

export function mutateBytes(r: Rnd, bytes: Uint8Array): Uint8Array {
  let b = bytes.slice();
  const rounds = 1 + int(r, 3);
  for (let k = 0; k < rounds; k += 1) {
    const op = int(r, 7);
    const i = b.length ? int(r, b.length) : 0;
    if (op === 0 && b.length) b[i] = int(r, 256);
    else if (op === 1 && b.length) b[i] = (b[i] as number) ^ (1 << int(r, 8));
    else if (op === 2) b = b.slice(0, i);
    else if (op === 3) b = Uint8Array.from([...b.slice(0, i), ...b.slice(i + 1 + int(r, 8))]);
    else if (op === 4)
      b = Uint8Array.from([...b.slice(0, i), ...b.slice(i, i + 1 + int(r, 40)), ...b.slice(i)]);
    else if (op === 5)
      b = Uint8Array.from([
        ...b.slice(0, i),
        ...pick(r, [
          [0xff],
          [0xc0, 0x80],
          [0xed, 0xa0, 0x80],
          [0xef, 0xbb, 0xbf],
          [0xf4, 0x90, 0x80, 0x80],
        ]),
        ...b.slice(i),
      ]);
    else b = Uint8Array.from([...b, ...Array.from({ length: 1 + int(r, 5) }, () => int(r, 256))]);
  }
  return b;
}

const GARBAGE_TEXT = [
  '',
  ' ',
  '{}',
  '[]',
  'null',
  '0',
  '"',
  '{"',
  '\\',
  '{"v":1}',
  '[[[[',
  '\u0000',
  '\ud800',
  '{"__proto__":{}}',
];

export function garbage(r: Rnd, kind: 'text' | 'value' | 'bytes'): unknown {
  const text = () => {
    if (r() < 0.4) return pick(r, GARBAGE_TEXT);
    const n = int(r, 200);
    let s = '';
    const alpha = '{}[]",:0123456789abcXYZ_- \\\u0000é\ud800\n';
    for (let i = 0; i < n; i += 1) s += alpha[int(r, alpha.length)];
    return s;
  };
  if (kind === 'text') return text();
  if (kind === 'bytes')
    return r() < 0.3
      ? new Uint8Array(0)
      : Uint8Array.from({ length: int(r, 300) }, () => int(r, 256));
  const c = int(r, 6);
  if (c === 0) return pick(r, ODD_VALUES);
  if (c === 1) return pick(r, NUMBERS);
  if (c === 2) return text();
  if (c === 3) return Array.from({ length: int(r, 6) }, () => pick(r, ODD_VALUES));
  if (c === 4)
    return Object.fromEntries(
      Array.from({ length: int(r, 6) }, (_, i) => [
        pick(r, ['v', 'm', 'a', `k${i}`, ...SPECIAL_KEYS]),
        pick(r, ODD_VALUES),
      ]),
    );
  return [new Uint8Array(3), new Float32Array(2), new Date(0), new Map(), Symbol.iterator, () => 1][
    int(r, 6)
  ];
}

// ---- the runner --------------------------------------------------------------------------------

const toText = (v: unknown): string => {
  try {
    return JSON.stringify(v, (_k, x: unknown) =>
      x instanceof Uint8Array
        ? `bytes:${Array.from(x).join(',')}`
        : typeof x === 'number' && !Number.isFinite(x)
          ? String(x)
          : x === undefined
            ? 'undefined'
            : x,
    ) as string;
  } catch {
    return String(v);
  }
};

const bytesEqual = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((x, i) => x === b[i]);

export interface FuzzReport {
  readonly cases: number;
  readonly accepted: number;
  readonly slowest: number;
  readonly problems: string[];
}

function makeInput<I>(r: Rnd, spec: FuzzSpec<I, unknown>): unknown {
  const lengths = spec.lengths ?? [255, 256, 257, 4097, 65_537];
  const sample = pick(r, spec.samples);
  const roll = r();
  if (roll < 0.1) return garbage(r, spec.kind);
  if (spec.kind === 'value') {
    if (roll < 0.6) return mutateValue(r, sample, lengths);
    if (roll < 0.9) {
      const t = mutateText(r, toText(sample), lengths);
      try {
        return JSON.parse(t) as unknown;
      } catch {
        return t;
      }
    }
    return mutateValue(r, mutateValue(r, sample, lengths), lengths);
  }
  if (spec.kind === 'text') {
    if (roll < 0.35 && typeof sample === 'string') return mutateText(r, sample, lengths);
    if (roll < 0.65) {
      try {
        const parsed: unknown = JSON.parse(sample as string);
        return JSON.stringify(mutateValue(r, parsed, lengths));
      } catch {
        return mutateText(r, String(sample), lengths);
      }
    }
    return mutateText(r, mutateText(r, String(sample), lengths), lengths);
  }
  const bytes = sample as Uint8Array;
  if (roll < 0.5) return mutateBytes(r, bytes);
  if (roll < 0.8) {
    try {
      const parsed: unknown = JSON.parse(new TextDecoder().decode(bytes));
      return encoder.encode(JSON.stringify(mutateValue(r, parsed, lengths)));
    } catch {
      return mutateBytes(r, bytes);
    }
  }
  return encoder.encode(mutateText(r, new TextDecoder().decode(bytes), lengths));
}

/** Runs one reader over `count` seeded inputs and returns what went wrong (an empty list if nothing). */
export async function fuzzReader<I, R>(spec: FuzzSpec<I, R>): Promise<FuzzReport> {
  const r = prng(seedOf(spec.name));
  const count = spec.count ?? 1500;
  const budget = spec.budgetMs ?? 1500;
  const same = spec.same ?? ((a: R, b: R) => toText(a) === toText(b));
  const problems: string[] = [];
  const note = (i: number, what: string): void => {
    if (problems.length < 8) problems.push(`#${i}: ${what}`);
  };
  let accepted = 0;
  let slowest = 0;
  const protoBefore = Object.getOwnPropertyNames(Object.prototype).sort().join();

  // the samples themselves are read (the run is not vacuous)
  for (const sample of spec.samples) {
    const res = await spec.call(sample);
    if (!spec.accepted(res))
      note(-1, `a valid sample is not accepted: ${toText(res).slice(0, 120)}`);
  }

  for (let i = 0; i < count; i += 1) {
    const input = makeInput(r, spec as FuzzSpec<I, unknown>);
    const before =
      spec.kind === 'bytes' && input instanceof Uint8Array ? input.slice() : toText(input);
    const t0 = performance.now();
    let res: R;
    try {
      res = await spec.call(input);
    } catch (e) {
      note(
        i,
        `threw ${(e as Error)?.name ?? '?'}: ${String((e as Error)?.message).slice(0, 100)} on ${toText(input).slice(0, 100)}`,
      );
      continue;
    }
    const took = performance.now() - t0;
    slowest = Math.max(slowest, took);
    if (took > budget) note(i, `took ${Math.round(took)} ms on ${toText(input).slice(0, 80)}`);
    if (spec.shape && !spec.shape(res))
      note(i, `answer of the wrong shape: ${toText(res).slice(0, 100)}`);
    const unchanged =
      before instanceof Uint8Array
        ? bytesEqual(before, input as Uint8Array)
        : before === toText(input);
    if (!unchanged) note(i, 'the reader changed its input');
    if (!spec.accepted(res)) continue;
    accepted += 1;
    if (spec.respell) {
      let again: R;
      let back: I;
      try {
        back = spec.respell(res);
        again = await spec.call(back);
      } catch (e) {
        note(
          i,
          `re-spelling of an accepted input threw: ${String((e as Error)?.message).slice(0, 100)}`,
        );
        continue;
      }
      if (!spec.accepted(again)) note(i, 'the re-spelling of an accepted input is refused');
      else if (!same(res, again)) note(i, 'the re-spelling reads as something else');
      if (spec.exact) {
        const equal =
          back instanceof Uint8Array && input instanceof Uint8Array
            ? bytesEqual(back, input)
            : toText(back) === toText(input);
        if (!equal) note(i, `accepted a second spelling: ${toText(input).slice(0, 120)}`);
      }
    }
  }
  if (Object.getOwnPropertyNames(Object.prototype).sort().join() !== protoBefore) {
    note(count, 'Object.prototype was changed');
  }
  if (({} as Record<string, unknown>)['polluted'] !== undefined) note(count, 'prototype polluted');
  return { cases: count, accepted, slowest, problems };
}
