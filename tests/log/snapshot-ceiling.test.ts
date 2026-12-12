// Absolute ceiling of the counters a snapshot carries (SNAPSHOT_COUNTER_MAX).
import { beforeAll, expect, it } from 'vitest';
import { generateDeviceKeys, signText } from '../../src/core/index.ts';
import {
  catchUp,
  emptyReplica,
  insertSignatures,
  signChange,
  signOwnChanges,
  snapshot,
  write,
  type KeySource,
  type Replica,
} from '../../src/log/index.ts';
import { SNAPSHOT_COUNTER_MAX, snapshotSigningText } from '../../src/log/snapshot.ts';

const APP = 'ceiltest';
const SET = 'main';
const pairs: Record<string, CryptoKeyPair> = {};
const keys: KeySource = { keyFor: (d) => pairs[d]?.publicKey };
beforeAll(async () => {
  for (const id of ['a', 'b']) pairs[id] = (await generateDeviceKeys()).signing;
});
const take = (snap: unknown) =>
  catchUp(emptyReplica('b'), snap, {
    judge: { appId: APP, dataSet: SET, keys, ownDevice: 'b' },
    trustProducer: () => true,
  });

async function base(clock?: number): Promise<{ a: Replica; snap: any }> {
  let a: Replica = emptyReplica('a');
  const w = write(a, 'c', 'r', { v: 1 });
  if (!w.ok) throw new Error('write');
  a = insertSignatures(w.replica, await signOwnChanges(APP, pairs.a!.privateKey, w.replica, SET));
  if (clock !== undefined) a = { ...a, clock };
  const m = await snapshot(a, { appId: APP, dataSet: SET, signingKey: pairs.a!.privateKey });
  if (!m.ok) throw new Error(m.reason);
  return { a, snap: JSON.parse(JSON.stringify(m.snapshot)) };
}

async function resign(s: any): Promise<any> {
  const { sig: _sig, ...body } = s;
  s.sig = await signText(pairs.a!.privateKey, snapshotSigningText(APP, body, SET));
  return s;
}

/** Snapshot whose only retained change has the given clock and number, with the matching vector. */
async function forged(clock: number, seq: number, snapClock: number): Promise<any> {
  const { snap } = await base();
  const c = await signChange(
    APP,
    pairs.a!.privateKey,
    { ...snap.changes[0], clock, seq, ...(seq > 1 ? { prev: 'A'.repeat(43) } : {}) },
    SET,
  );
  snap.changes = [c];
  snap.vector = { a: seq };
  snap.clock = snapClock;
  snap.fingerprint = '0'.repeat(32);
  return resign(snap);
}

it('refuses clock and retained change clock both near MAX_SAFE_INTEGER (probe 1)', async () => {
  const big = Number.MAX_SAFE_INTEGER - 1;
  const res = await take(await forged(big, 1, big));
  expect(res.ok).toBe(false);
  if (!res.ok) expect(res.reason).toBe('clock-jump');
});

it('refuses a retained change number of MAX_SAFE_INTEGER (probe 3)', async () => {
  const res = await take(await forged(1, Number.MAX_SAFE_INTEGER, 1));
  expect(res.ok).toBe(false);
  if (!res.ok) expect(res.reason).toBe('counter-limit');
});

it('does not refuse a clock exactly at the ceiling for the ceiling reason', async () => {
  // The relative check still applies, so use a replica whose clock is already near it.
  const { snap } = await base(SNAPSHOT_COUNTER_MAX);
  const res = await catchUp({ ...emptyReplica('b'), clock: SNAPSHOT_COUNTER_MAX }, snap, {
    judge: { appId: APP, dataSet: SET, keys, ownDevice: 'b' },
    trustProducer: () => true,
  });
  expect(snap.clock).toBe(SNAPSHOT_COUNTER_MAX);
  if (!res.ok) expect(res.reason).not.toBe('clock-jump');
  const over = await base(SNAPSHOT_COUNTER_MAX + 1);
  const r2 = await catchUp({ ...emptyReplica('b'), clock: SNAPSHOT_COUNTER_MAX + 1 }, over.snap, {
    judge: { appId: APP, dataSet: SET, keys, ownDevice: 'b' },
    trustProducer: () => true,
  });
  expect(r2.ok).toBe(false);
  if (!r2.ok) expect(r2.reason).toBe('clock-jump');
});

it('accepts a vector entry exactly at the ceiling (the fingerprint is not checked here)', async () => {
  const res = await take(await forged(1, SNAPSHOT_COUNTER_MAX, 1));
  if (!res.ok) expect(['counter-limit', 'clock-jump']).not.toContain(res.reason);
});

it('a long honest history still catches up', async () => {
  let a: Replica = emptyReplica('a');
  for (let i = 0; i < 300; i += 1) {
    const w = write(a, 'c', `r${i % 7}`, { v: i });
    if (!w.ok) throw new Error('write');
    a = w.replica;
  }
  a = insertSignatures(a, await signOwnChanges(APP, pairs.a!.privateKey, a, SET));
  const m = await snapshot(a, { appId: APP, dataSet: SET, signingKey: pairs.a!.privateKey });
  if (!m.ok) throw new Error(m.reason);
  const res = await take(JSON.parse(JSON.stringify(m.snapshot)));
  expect(res.ok).toBe(true);
});
