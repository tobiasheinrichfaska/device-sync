// Audit round 69 (log): the fixpoint of erased changes must not cost one full merge per level of a
// cascade that runs through clock jumps. A deletion that `merge` holds back for `MAX_CLOCK_JUMP`
// was invisible to the linear pass, so each round dropped one erased change (L levels, L merges).
// The merge count is measured with a counting wrapper around `merge`, so the test does not depend
// on timing.
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  MAX_CLOCK_JUMP,
  changeLink,
  emptyReplica,
  judgeDetailed,
  merge,
  readChanges,
  signChange,
  type Change,
  type JudgeOptions,
  type Replica,
} from '../../src/log/index.ts';
import { redacted } from '../../src/log/merge.ts';
import { prng } from './helpers.ts';

const counter = vi.hoisted(() => ({ merges: 0 }));
vi.mock('../../src/log/merge.ts', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../src/log/merge.ts')>();
  return {
    ...real,
    merge: (...args: Parameters<typeof real.merge>) => {
      counter.merges += 1;
      return real.merge(...args);
    },
  };
});

const APP = 'syncdemo';
const SET = 'main';
const COL = 'items';
const J = MAX_CLOCK_JUMP;
let pair: CryptoKeyPair;
beforeAll(async () => {
  pair = (await generateDeviceKeys()).signing;
}, 60_000);

const judge = (): JudgeOptions => ({
  appId: APP,
  dataSet: SET,
  keys: { keyFor: () => pair.publicKey },
  ownDevice: 'me',
  allowFinalDelete: () => true,
});
const sign = (c: Change): Promise<Change> => signChange(APP, pair.privateKey, c, SET);

/** Signs one device's changes in order, each after the first carrying `prev`. */
async function chain(changes: Omit<Change, 'prev'>[]): Promise<Change[]> {
  const out: Change[] = [];
  for (const c of changes) {
    const before = out[out.length - 1];
    out.push(await sign(before ? { ...c, prev: changeLink(before) as string } : c));
  }
  return out;
}

/**
 * L authors q_i: q_i#1 an erased write of r_i, q_i#2 and q_i#3 writes with clocks (2i-1)J and 2iJ.
 * One author a: L final deletions D_i of r_i with clock (2i+2)J, so D_i applies only when the clock
 * reaches (2i+1)J, which only q_{i+1}#2 gives. D_L can never apply (attack), unless `support` adds
 * q_{L+1} (then everything applies: an honest-looking cascade that resolves whole).
 */
async function levels(l: number, support: boolean): Promise<Change[]> {
  const all: Change[] = [];
  const top = support ? l + 1 : l;
  for (let i = 1; i <= top; i += 1) {
    const q = `q${i}`;
    const [first, ...rest] = await chain([
      {
        device: q,
        seq: 1,
        clock: 1,
        collection: COL,
        id: `r${i}`,
        kind: 'set',
        fields: { t: i },
        knew: {},
      },
      {
        device: q,
        seq: 2,
        clock: (2 * i - 1) * J,
        collection: COL,
        id: `s${i}`,
        kind: 'set',
        fields: { t: 2 },
        knew: {},
      },
      {
        device: q,
        seq: 3,
        clock: 2 * i * J,
        collection: COL,
        id: `s${i}`,
        kind: 'set',
        fields: { t: 3 },
        knew: { [q]: 2 },
      },
    ]);
    all.push(i <= l ? redacted(first as Change) : (first as Change), ...rest);
  }
  const deletions: Omit<Change, 'prev'>[] = [];
  for (let i = 1; i <= l; i += 1) {
    deletions.push({
      device: 'a',
      seq: i,
      clock: (2 * i + 2) * J,
      collection: COL,
      id: `r${i}`,
      kind: 'delete',
      knew: { [`q${i}`]: 1 },
    });
  }
  all.push(...(await chain(deletions)));
  return all;
}

async function read(
  changes: Change[],
): Promise<{ merges: number; accepted: number; pending: number; rejected: number }> {
  counter.merges = 0;
  const r = await readChanges(emptyReplica('me'), changes, judge());
  return {
    merges: counter.merges,
    accepted: r.accepted.length,
    pending: r.pending.length,
    rejected: r.rejected,
  };
}

describe('audit 69: an erasure cascade through clock jumps is not one merge per level', () => {
  it('the attack takes nothing, refuses nothing, and the merges do not grow with the levels', async () => {
    const merges: number[] = [];
    for (const l of [100, 200, 400]) {
      const r = await read(await levels(l, false));
      expect(r.rejected).toBe(0);
      // nothing of a level can apply: each erased change waits for a deletion that never applies
      expect(r.pending).toBe(l);
      merges.push(r.merges);
    }
    process.stderr.write(`\naudit 69 merges for 100/200/400 levels: ${merges.join(', ')}\n`);
    for (const m of merges) expect(m).toBeLessThanOrEqual(12);
  }, 120_000);

  it('the same levels with the last one supported are taken whole, in a few merges', async () => {
    for (const l of [100, 400]) {
      const r = await read(await levels(l, true));
      expect(r.rejected).toBe(0);
      expect(r.pending).toBe(0);
      expect(r.accepted).toBe(4 * l + 3);
      expect(r.merges).toBeLessThanOrEqual(12);
    }
  }, 120_000);

  it('a cascade that needs cyclic clock support (each level held by a write that knew its deletion) stays bounded', async () => {
    // As the attack, plus per level a device w_i with clock (2i+1)J that knew a#i: in the static
    // model w_i could lift the clock for D_i, but merge applies w_i only after D_i (a cycle).
    const merges: number[] = [];
    for (const l of [100, 400]) {
      const changes = await levels(l, false);
      for (let i = 1; i <= l; i += 1) {
        changes.push(
          await sign({
            device: `w${i}`,
            seq: 1,
            clock: (2 * i + 1) * J,
            collection: COL,
            id: `u${i}`,
            kind: 'set',
            fields: { t: 1 },
            knew: { a: i },
          }),
        );
      }
      const r = await read(changes);
      expect(r.rejected).toBe(0);
      merges.push(r.merges);
    }
    process.stderr.write(
      `\naudit 69 merges with cyclic support for 100/400 levels: ${merges.join(', ')}\n`,
    );
    for (const m of merges) expect(m).toBeLessThanOrEqual(24);
  }, 120_000);

  it('seeded random batches with clock jumps: the erased changes that count are exactly the greatest consistent set', async () => {
    // Reference: the plain fixpoint (merge, keep what has its deletion applied, repeat), no shortcut.
    const deletedIn = (r: Replica, c: Change): boolean =>
      r.collections[c.collection]?.[c.id]?.deleted === true ||
      r.log.some((x) => x.kind === 'delete' && x.collection === c.collection && x.id === c.id);
    const reference = (state: Replica, base: Change[], erased: Change[]): Set<Change> => {
      let s = erased;
      for (;;) {
        const now = merge(state, [...base, ...s]).replica;
        const next = s.filter((c) => deletedIn(now, c));
        if (next.length === s.length) return new Set(s);
        s = next;
      }
    };
    const steps = [1, 2, J / 2, J, J + 1, 2 * J];
    let erasedSeen = 0;
    let counted = 0;
    for (let run = 0; run < 1500; run += 1) {
      const rnd = prng(6900 + run);
      const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)] as T;
      const devices = ['d0', 'd1', 'd2', 'd3', 'd4'].slice(0, 2 + Math.floor(rnd() * 4));
      const records = ['r0', 'r1', 'r2'];
      const changes: Change[] = [];
      for (const device of devices) {
        let clock = 0;
        const length = 1 + Math.floor(rnd() * 5);
        for (let seq = 1; seq <= length; seq += 1) {
          clock += pick(steps);
          const knew: Record<string, number> = {};
          for (const other of devices)
            if (other !== device && rnd() < 0.3) knew[other] = 1 + Math.floor(rnd() * 3);
          const roll = rnd();
          const kind = roll < 0.4 ? 'set' : roll < 0.65 ? 'delete' : 'redacted';
          const id = pick(records);
          changes.push(
            kind === 'set'
              ? { device, seq, clock, collection: COL, id, kind, fields: { v: seq }, knew }
              : kind === 'delete'
                ? { device, seq, clock, collection: COL, id, kind, knew }
                : {
                    device,
                    seq,
                    clock,
                    collection: COL,
                    id,
                    kind,
                  },
          );
        }
      }
      const state = merge(emptyReplica('me'), [
        {
          device: 'z',
          seq: 1,
          clock: pick([1, J]),
          collection: COL,
          id: 'z',
          kind: 'set',
          fields: { v: 1 },
          knew: {},
        },
      ]).replica;
      const batch = changes
        .slice(0, 1 + Math.floor(rnd() * changes.length))
        .sort(() => rnd() - 0.5);
      const erased = batch.filter((c) => c.kind === 'redacted');
      const expected = reference(
        state,
        batch.filter((c) => c.kind !== 'redacted'),
        erased,
      );
      const verdicts = await judgeDetailed({ ...judge(), state, special: () => 'checked' }, batch);
      expect(
        verdicts.filter((v) => v.verdict === 'false' && v.reason !== 'redacted-without-deletion'),
      ).toEqual([]);
      batch.forEach((c, i) => {
        if (c.kind !== 'redacted') return;
        erasedSeen += 1;
        if (expected.has(c)) counted += 1;
        expect(verdicts[i]?.verdict === 'checked', `run ${run} ${c.device}#${c.seq}`).toBe(
          expected.has(c),
        );
      });
    }
    expect(erasedSeen).toBeGreaterThan(1000);
    expect(counted).toBeGreaterThan(100);
  }, 120_000);
});
