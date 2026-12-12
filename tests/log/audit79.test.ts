// Audit round 79 (log): `settle` ran the erasure fixpoint (a full merge of everything accepted) in
// every key-learning round once an erased change was waiting, so a chain of L devices that each
// introduce the next cost O(L x accepted). The fixpoint now runs only when something it depends on
// changed. The cost is measured as the number of changes handed to `merge` (no timing), and the
// result is compared with the every-round reference (`SettleOptions.everyRound`) on seeded batches.
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  changeLink,
  emptyReplica,
  signChange,
  type Change,
  type JudgeOptions,
  type Replica,
} from '../../src/log/index.ts';
import { redacted } from '../../src/log/merge.ts';
import { admit, emptyJudging, settle, type ReadResult } from '../../src/log/signing.ts';
import { prng } from './helpers.ts';

const counter = vi.hoisted(() => ({ merges: 0, changes: 0 }));
vi.mock('../../src/log/merge.ts', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../src/log/merge.ts')>();
  return {
    ...real,
    merge: (...args: Parameters<typeof real.merge>) => {
      counter.merges += 1;
      counter.changes += args[1].length;
      return real.merge(...args);
    },
  };
});

const APP = 'syncdemo';
const SET = 'main';
const COL = 'items';
let pair: CryptoKeyPair;
beforeAll(async () => {
  pair = (await generateDeviceKeys()).signing;
}, 60_000);

const sign = (c: Change): Promise<Change> => signChange(APP, pair.privateKey, c, SET);

async function chain(changes: Omit<Change, 'prev'>[]): Promise<Change[]> {
  const out: Change[] = [];
  for (const c of changes) {
    const before = out[out.length - 1];
    out.push(await sign(before ? { ...c, prev: changeLink(before) as string } : c));
  }
  return out;
}

/** Device d_i is checkable once d_(i-1) is in the replica (a chain of introductions); `open` always. */
const options = (open: ReadonlySet<string>): JudgeOptions => ({
  appId: APP,
  dataSet: SET,
  keys: {
    keyFor: (device: string, state: Replica) => {
      if (open.has(device)) return pair.publicKey;
      const m = /^d(\d+)$/.exec(device);
      if (!m) return undefined;
      const i = Number(m[1]);
      return i === 0 || (state.vector[`d${i - 1}`] ?? 0) > 0 ? pair.publicKey : undefined;
    },
  },
  ownDevice: 'me',
  allowFinalDelete: () => true,
});

async function run(
  changes: Change[],
  open: ReadonlySet<string>,
  everyRound: boolean,
): Promise<ReadResult> {
  const o = options(open);
  const adm = await admit(emptyReplica('me'), emptyJudging(), changes, o);
  if (!adm.ok) throw new Error('refused');
  return settle(emptyReplica('me'), adm.judging, o, { everyRound });
}

const ids = (list: readonly Change[]): string[] =>
  list.map((c) => `${c.device}#${c.seq}${c.kind === 'redacted' ? 'x' : ''}`).sort();
const summary = (r: ReadResult): unknown => ({
  accepted: ids(r.accepted),
  pending: ids(r.pending),
  rejected: r.rejected,
  reasons: r.rejections.map((x) => `${x.change.device}#${x.change.seq}:${x.reason}`).sort(),
  truncated: r.truncated,
});

describe('audit 79: the erasure fixpoint is not rerun in every key-learning round', () => {
  it('a chain of introductions with an erased pair merges about the batch once, not once per level', async () => {
    const l = 300;
    const per = 10;
    const all: Change[] = [];
    for (let i = 0; i < l; i += 1) {
      const d = `d${i}`;
      const list: Omit<Change, 'prev'>[] = [];
      for (let s = 1; s <= per; s += 1) {
        list.push({
          device: d,
          seq: s,
          clock: s,
          collection: COL,
          id: `${d}-${s}`,
          kind: 'set',
          fields: { v: s },
          knew: {},
        });
      }
      all.push(...(await chain(list)));
    }
    const [e, x] = [
      await sign({
        device: 'e',
        seq: 1,
        clock: 1,
        collection: COL,
        id: 'gone',
        kind: 'set',
        fields: { v: 1 },
        knew: {},
      }),
      await sign({
        device: 'x',
        seq: 1,
        clock: 2,
        collection: COL,
        id: 'gone',
        kind: 'delete',
        knew: { e: 1 },
      }),
    ];
    const batch = [...all, redacted(e), x].reverse();
    const open = new Set(['e', 'x']);
    const n = batch.length;

    counter.merges = 0;
    counter.changes = 0;
    const fast = await run(batch, open, false);
    const fastChanges = counter.changes;
    expect(fast.accepted.length).toBe(n);
    expect(fast.pending.length).toBe(0);
    // the merged volume is a small multiple of the batch, not levels x batch
    expect(fastChanges).toBeLessThan(8 * n);

    counter.changes = 0;
    const slow = await run(batch, open, true);
    expect(summary(slow)).toEqual(summary(fast));
    // the reference really is quadratic, so the bound above would fail without the fix
    expect(counter.changes).toBeGreaterThan(20 * n);
  }, 300_000);

  it('gives the same result as running it every round on 150 seeded batches', async () => {
    let withPending = 0;
    let withErased = 0;
    for (let seed = 1; seed <= 150; seed += 1) {
      const rnd = prng(seed);
      const m = 3 + Math.floor(rnd() * 5);
      const open = new Set<string>();
      for (let i = 0; i < m; i += 1) if (rnd() < 0.2) open.add(`d${i}`);
      const all: Change[] = [];
      let clock = 1;
      for (let i = 0; i < m; i += 1) {
        const d = `d${i}`;
        const count = 1 + Math.floor(rnd() * 4);
        const list: Omit<Change, 'prev'>[] = [];
        const erasedAt = new Set<number>();
        for (let s = 1; s <= count; s += 1) {
          const roll = rnd();
          const other = `d${Math.floor(rnd() * m)}`;
          if (roll < 0.25) {
            erasedAt.add(s);
            list.push({
              device: d,
              seq: s,
              clock: clock++,
              collection: COL,
              id: `r-${d}-${s}`,
              kind: 'set',
              fields: { v: s },
              knew: {},
            });
          } else if (roll < 0.5) {
            // a final deletion of one of that other device's records, sometimes naming too much
            const seq = 1 + Math.floor(rnd() * 3);
            const id = `r-${other}-${seq}`;
            const bogus = rnd() < 0.15;
            list.push({
              device: d,
              seq: s,
              clock: clock++,
              collection: COL,
              id,
              kind: 'delete',
              knew: { [other]: bogus ? seq + 9 : seq },
            });
          } else {
            list.push({
              device: d,
              seq: s,
              clock: clock++,
              collection: COL,
              id: `b-${d}-${s}`,
              kind: 'set',
              fields: { v: s },
              knew: {},
            });
          }
        }
        const signed = await chain(list);
        all.push(...signed.map((c) => (erasedAt.has(c.seq) ? redacted(c) : c)));
      }
      if (all.some((c) => c.kind === 'redacted')) withErased += 1;
      for (let i = all.length - 1; i > 0; i -= 1) {
        const j = Math.floor(rnd() * (i + 1));
        [all[i], all[j]] = [all[j] as Change, all[i] as Change];
      }
      const fast = await run(all, open, false);
      const slow = await run(all, open, true);
      expect(summary(fast), `seed ${seed}`).toEqual(summary(slow));
      if (fast.pending.length > 0) withPending += 1;
    }
    // the generator really exercises erased changes and waiting ones
    expect(withErased).toBeGreaterThan(100);
    expect(withPending).toBeGreaterThan(10);
  }, 300_000);
});
