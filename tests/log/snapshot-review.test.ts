// A device that caught up from a snapshot derives the same office review as a device with the whole
// log: the condensed log keeps the writes whose knowledge the review reads (docs/snapshot.md, docs/review.md).
import { beforeAll, describe, expect, it } from 'vitest';
import { canonical, generateDeviceKeys } from '../../src/core/index.ts';
import {
  approveAll,
  approveChange,
  catchUp,
  condense,
  correctValue,
  emptyReplica,
  insertSignatures,
  keepValue,
  merge,
  missingFor,
  reviewConflicts,
  reviewRequests,
  reviewSettlements,
  reviewView,
  signOwnChanges,
  snapshot,
  takeApproverValue,
  write,
  type KeySource,
  type Replica,
  type ReviewConfig,
  type ReviewWriteResult,
  type Snapshot,
} from '../../src/log/index.ts';
import { prng } from './helpers.ts';

const APP = 'snaprev';
const SET = 'main';
const DEVICES = ['b1', 'b2', 'l1', 'l2', 'l3'];
const APPROVERS = new Set(['b1', 'b2']);
const config: ReviewConfig = { isApprover: (d) => APPROVERS.has(d) };
const IDS = ['r1', 'r2', 'r3'];
const FIELDS = ['a', 'b', 'c'];
const pairs: Record<string, CryptoKeyPair> = {};
const keys: KeySource = { keyFor: (device) => pairs[device]?.publicKey };

beforeAll(async () => {
  for (const id of [...DEVICES, 'x']) pairs[id] = (await generateDeviceKeys()).signing;
});

const sync = (to: Replica, from: Replica): Replica =>
  merge(to, missingFor(from, to.vector)).replica;

// What a caught-up replica must derive exactly: requests, conflicts, the approved view.
const digest = (r: Replica): string =>
  canonical([
    reviewRequests(r, config),
    reviewConflicts(r, config),
    reviewView(r, config).collections,
  ]);

type Settled = ReturnType<typeof reviewSettlements>[number];
const settledKey = (x: Settled): string =>
  `${x.collection}.${x.id}.${x.field}#${x.device}#${x.seq}:${x.values.map((v) => `${v.device}${v.seq}`).join(',')}`;

/**
 * The settlements by the writes that no other device's last write of the field knew (the guarantee of
 * docs/snapshot.md covers these; the hint of an older write may differ). Knowledge is recomputed here
 * from the log: transitive over a device's earlier writes and over the heads a write's `knew` names.
 */
function frontierSettlements(r: Replica, whole: Replica): string[] {
  const stale = new Set<string>();
  const byField = new Map<string, typeof r.log>();
  for (const c of whole.log) {
    if (c.kind !== 'set' || !c.fields) continue;
    for (const f of Object.keys(c.fields)) {
      const k = `${c.collection}.${c.id}.${f}`;
      byField.set(k, [...(byField.get(k) ?? []), c]);
    }
  }
  for (const [k, list] of byField) {
    const sorted = [...list].sort((a, b) => a.clock - b.clock || (a.device < b.device ? -1 : 1));
    const cov = new Map<(typeof list)[number], Map<string, number>>();
    const mine = new Map<string, typeof list>();
    for (const c of sorted) {
      const m = new Map<string, number>();
      const prev = mine.get(c.device)?.at(-1);
      if (prev) for (const [d, n] of cov.get(prev) as Map<string, number>) m.set(d, n);
      for (const [d, n] of Object.entries(c.knew ?? {})) {
        m.set(d, Math.max(m.get(d) ?? 0, n));
        const upTo = (mine.get(d) ?? []).filter((w) => w.seq <= n).at(-1);
        if (upTo)
          for (const [e, x] of cov.get(upTo) as Map<string, number>)
            m.set(e, Math.max(m.get(e) ?? 0, x));
      }
      cov.set(c, m);
      mine.set(c.device, [...(mine.get(c.device) ?? []), c]);
    }
    const lasts = [...mine.values()].map((l) => l.at(-1) as (typeof list)[number]);
    for (const l of lasts)
      if (
        lasts.some(
          (o) => o !== l && o.device !== l.device && (cov.get(o)?.get(l.device) ?? 0) >= l.seq,
        )
      )
        stale.add(`${k}#${l.device}#${l.seq}`);
  }
  return reviewSettlements(r, config)
    .filter((x) => !stale.has(`${x.collection}.${x.id}.${x.field}#${x.device}#${x.seq}`))
    .map(settledKey)
    .sort();
}

function schedule(seed: number, steps = 70): Replica[] {
  const rnd = prng(seed);
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)] as T;
  let replicas = DEVICES.map((d) => emptyReplica(d));
  for (let step = 0; step < steps; step += 1) {
    const i = Math.floor(rnd() * DEVICES.length);
    const r = replicas[i] as Replica;
    const roll = rnd();
    if (roll < 0.4) {
      const fields = Object.fromEntries(
        FIELDS.filter(() => rnd() < 0.5).map((f) => [f, pick(['x', 'y', 'z'])]),
      );
      if (Object.keys(fields).length > 0) {
        const done = write(r, 'plan', pick(IDS), fields, { time: 1000, by: r.device });
        if (done.ok) replicas[i] = done.replica;
      }
    } else if (roll < 0.65) {
      const j = Math.floor(rnd() * DEVICES.length);
      if (j !== i) replicas[i] = sync(r, replicas[j] as Replica);
    } else if (APPROVERS.has(r.device)) {
      const open = reviewRequests(r, config);
      const clashes = reviewConflicts(r, config).filter((c) => c.kind === 'approver-clash');
      const kind = pick(['take', 'keep', 'correct', 'all', 'clash']);
      let result: ReviewWriteResult | undefined;
      if (kind === 'all') {
        replicas[i] = approveAll(r, open, config, { select: () => rnd() < 0.8 }).replica;
      } else if (kind === 'clash' && clashes.length > 0) {
        const c = pick(clashes);
        result = takeApproverValue(r, c, pick(c.values).value, config);
      } else if (open.length > 0) {
        const q = pick(open);
        result =
          kind === 'take'
            ? approveChange(r, q, config)
            : kind === 'keep'
              ? keepValue(r, q, config)
              : correctValue(r, q, pick(['x', 'y', 'q']), config);
      }
      if (result?.ok) replicas[i] = result.replica;
    }
  }
  for (let round = 0; round < 2; round += 1) {
    replicas = replicas.map((r) =>
      replicas.reduce((acc, other) => (other === r ? acc : sync(acc, other)), r),
    );
  }
  return replicas;
}

/** The first device's replica with every device's signatures inserted. */
async function signedFull(replicas: Replica[]): Promise<Replica> {
  let full = replicas[0] as Replica;
  for (const r of replicas) {
    const signatures = await signOwnChanges(
      APP,
      (pairs[r.device] as CryptoKeyPair).privateKey,
      r,
      SET,
    );
    full = insertSignatures(full, signatures);
  }
  return full;
}

describe('review derivations survive catch-up', () => {
  it('300 seeded schedules: the caught-up device derives exactly what the full-log device derives', async () => {
    let settlements = 0;
    let conflicts = 0;
    for (let seed = 1; seed <= 300; seed += 1) {
      const full = await signedFull(schedule(seed));
      const made = await snapshot(full, {
        appId: APP,
        dataSet: SET,
        signingKey: (pairs.b1 as CryptoKeyPair).privateKey,
      });
      if (!made.ok) throw new Error(`seed ${seed}: ${made.reason}`);
      const shipped = JSON.parse(JSON.stringify(made.snapshot)) as Snapshot;
      const got = await catchUp(emptyReplica('x'), shipped, {
        judge: { appId: APP, dataSet: SET, keys, ownDevice: 'x', allowFinalDelete: () => true },
        trustProducer: () => true,
      });
      if (!got.ok) throw new Error(`seed ${seed}: ${got.reason}`);
      expect(digest(got.replica), `seed ${seed}`).toBe(digest(full));
      expect(frontierSettlements(got.replica, full), `seed ${seed} settlements`).toEqual(
        frontierSettlements(full, full),
      );
      settlements += reviewSettlements(full, config).length;
      conflicts += reviewConflicts(full, config).length;
    }
    // the schedules do exercise what the retention exists for
    expect(settlements).toBeGreaterThan(20);
    expect(conflicts).toBeGreaterThan(50);
  }, 300_000);

  it('the condensed log stays far below the whole log for a long single-device history', async () => {
    let r = emptyReplica('l1');
    for (let i = 0; i < 200; i += 1) {
      const done = write(r, 'plan', 'r1', { a: `v${i}` }, { time: 1000, by: 'l1' });
      if (done.ok) r = done.replica;
    }
    const signatures = await signOwnChanges(APP, (pairs.l1 as CryptoKeyPair).privateKey, r, SET);
    const kept = condense(insertSignatures(r, signatures));
    expect(Array.isArray(kept) && kept.length).toBeLessThanOrEqual(2);
  });

  // Size of the condensed log for contested fields (the audit finding: the retention used to keep the
  // whole history of a contested field). Bound: at most SIZE_FACTOR x devices changes.
  const SIZE_FACTOR = 3;
  // Best of three runs (the first one also warms up): one slow run is garbage collection or load.
  const bestMs = (run: () => unknown): number => {
    let best = Infinity;
    for (let i = 0; i < 3; i += 1) {
      const t = performance.now();
      run();
      best = Math.min(best, performance.now() - t);
    }
    return best;
  };
  const condensed = (r: Replica): number => {
    const kept = condense(r);
    if (!Array.isArray(kept)) throw new Error(String(kept));
    return kept.length;
  };
  const signedAll = async (rs: Replica[]): Promise<Replica> => {
    let full = rs[0] as Replica;
    for (const r of rs) {
      const sigs = await signOwnChanges(APP, (pairs[r.device] as CryptoKeyPair).privateKey, r, SET);
      full = insertSignatures(full, sigs);
    }
    return full;
  };

  it('two devices alternating 500 writes each to one field condense to a handful', async () => {
    let a = emptyReplica('l1');
    let b = emptyReplica('l2');
    const t0 = Date.now();
    for (let i = 0; i < 500; i += 1) {
      const wa = write(a, 'plan', 'r1', { a: `a${i}` }, { time: 1000, by: 'l1' });
      if (wa.ok) a = wa.replica;
      b = sync(b, a);
      const wb = write(b, 'plan', 'r1', { a: `b${i}` }, { time: 1000, by: 'l2' });
      if (wb.ok) b = wb.replica;
      a = sync(a, b);
    }
    const full = await signedAll([a, b]);
    const size = condensed(full);
    expect(size).toBeLessThanOrEqual(SIZE_FACTOR * 2);
    expect(Date.now() - t0).toBeLessThan(10_000);
    expect(bestMs(() => condense(full))).toBeLessThan(1000);
  }, 60_000);

  const rounds = async (devices: number, roundCount: number, perRound: number, seed: number) => {
    const rnd = prng(seed);
    const ids = Array.from({ length: devices }, (_, i) => `d${i}`);
    for (const id of ids) pairs[id] ??= (await generateDeviceKeys()).signing;
    let reps = ids.map((d) => emptyReplica(d));
    for (let round = 0; round < roundCount; round += 1) {
      const writers = new Set<number>();
      while (writers.size < Math.min(perRound, devices)) writers.add(Math.floor(rnd() * devices));
      reps = reps.map((r, i) => {
        if (!writers.has(i)) return r;
        const done = write(r, 'plan', 'r1', { a: `v${round}-${i}` }, { time: 1000, by: r.device });
        return done.ok ? done.replica : r;
      });
      // full sync after the round: the next round's writes know this round's
      reps = reps.map((r) => reps.reduce((acc, o) => (o === r ? acc : sync(acc, o)), r));
    }
    return reps;
  };

  it('25 devices writing concurrently in rounds (200 writes) stay within the bound', async () => {
    const reps = await rounds(25, 8, 25, 7);
    const full = await signedAll(reps);
    const size = condensed(full);
    expect(bestMs(() => condense(full))).toBeLessThan(1000);
    expect(size).toBeLessThanOrEqual(SIZE_FACTOR * 25);
  }, 120_000);

  it('200 devices over 30 rounds stay within the bound', async () => {
    const reps = await rounds(200, 30, 40, 11);
    const full = await signedAll(reps);
    const size = condensed(full);
    expect(bestMs(() => condense(full))).toBeLessThan(1000);
    expect(size).toBeLessThanOrEqual(SIZE_FACTOR * 200);
  }, 300_000);
});
