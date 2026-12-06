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

const digest = (r: Replica): string =>
  canonical([
    reviewRequests(r, config),
    reviewConflicts(r, config),
    reviewSettlements(r, config),
    reviewView(r, config).collections,
  ]);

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
});
