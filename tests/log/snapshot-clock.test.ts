// A snapshot may not raise the replica's clock past MAX_CLOCK_JUMP (the normal merge path's cap).
import { beforeAll, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  MAX_CLOCK_JUMP,
  catchUp,
  emptyReplica,
  insertSignatures,
  signOwnChanges,
  snapshot,
  write,
  type KeySource,
  type Replica,
} from '../../src/log/index.ts';

const APP = 'clocktest';
const SET = 'main';
const pairs: Record<string, CryptoKeyPair> = {};
const keys: KeySource = { keyFor: (d) => pairs[d]?.publicKey };

beforeAll(async () => {
  for (const id of ['a', 'b']) pairs[id] = (await generateDeviceKeys()).signing;
});

async function producer(clock: (own: number) => number): Promise<unknown> {
  let a: Replica = emptyReplica('a');
  const r = write(a, 'c', 'i', { v: 1 });
  if (!r.ok) throw new Error('write');
  a = r.replica;
  a = insertSignatures(a, await signOwnChanges(APP, pairs.a!.privateKey, a, SET));
  a = { ...a, clock: clock(a.clock) };
  const made = await snapshot(a, { appId: APP, dataSet: SET, signingKey: pairs.a!.privateKey });
  if (!made.ok) throw new Error(made.reason);
  return JSON.parse(JSON.stringify(made.snapshot));
}

const take = (snap: unknown) =>
  catchUp(emptyReplica('b'), snap, {
    judge: { appId: APP, dataSet: SET, keys, ownDevice: 'b' },
    trustProducer: () => true,
  });

it('refuses a clock of MAX_SAFE_INTEGER', async () => {
  const res = await take(await producer(() => Number.MAX_SAFE_INTEGER));
  expect(res.ok).toBe(false);
  if (!res.ok) expect(res.reason).toBe('clock-jump');
});

it('accepts a clock exactly at the cap and the replica still writes', async () => {
  let top = 0;
  const snap = await producer((own) => {
    top = own;
    return own + MAX_CLOCK_JUMP;
  });
  const res = await take(snap);
  expect(top).toBeGreaterThan(0);
  expect(res.ok).toBe(true);
  if (res.ok) expect(write(res.replica, 'c', 'j', { v: 2 }).ok).toBe(true);
});

it('refuses a clock one past the cap', async () => {
  const res = await take(await producer((own) => own + MAX_CLOCK_JUMP + 1));
  expect(res.ok).toBe(false);
  if (!res.ok) expect(res.reason).toBe('clock-jump');
});
