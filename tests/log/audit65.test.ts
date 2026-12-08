// Audit 65: a live caught-up replica keeps a causal log, so the answer to a stand does not cut a
// change whose `knew` names a device that sorts later (and everything later from its author).
import { beforeAll, describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  catchUp,
  emptyReplica,
  insertSignatures,
  merge,
  onSyncMessage,
  signOwnChanges,
  snapshot,
  startSession,
  tipsOf,
  write,
  type Replica,
  type Snapshot,
} from '../../src/log/index.ts';
import { COL } from './helpers.ts';

const APP = 'syncdemo';
const SET = 'main';
const pairs: Record<string, CryptoKeyPair> = {};

beforeAll(async () => {
  for (const id of ['a', 'b', 'c', 'x', 'y']) pairs[id] = (await generateDeviceKeys()).signing;
});

async function signed(replica: Replica): Promise<Replica> {
  const key = (pairs[replica.device] as CryptoKeyPair).privateKey;
  return insertSignatures(replica, await signOwnChanges(APP, key, replica, SET));
}
const w = (r: Replica, fields: Record<string, unknown>): Replica => {
  const res = write(r, COL, 'r', fields);
  if (!res.ok) throw new Error(res.reason);
  return res.replica;
};

describe('audit 65: catchUp keeps a causal log', () => {
  it('a caught-up replica answers a dependent change in one session', async () => {
    let b = emptyReplica('b');
    for (const v of ['1', '2', '3']) b = w(b, { f: v });
    b = await signed(b);
    const c = merge(
      emptyReplica('c'),
      b.log.filter((ch) => ch.seq <= 2),
    ).replica;
    let a = merge(emptyReplica('a'), b.log).replica;
    a = await signed(w(a, { f: 'a' }));
    expect(a.log.find((ch) => ch.device === 'a')?.knew).toEqual({ b: 3 });
    const x = await signed(merge(emptyReplica('x'), [...a.log, ...b.log]).replica);
    const made = await snapshot(x, { appId: APP, dataSet: SET, signingKey: pairs.x!.privateKey });
    if (!made.ok) throw new Error(made.reason);
    const snap = JSON.parse(JSON.stringify(made.snapshot)) as Snapshot;
    const got = await catchUp(emptyReplica('y'), snap, {
      judge: {
        appId: APP,
        dataSet: SET,
        keys: { keyFor: (d) => pairs[d]?.publicKey },
        ownDevice: 'y',
      },
      trustProducer: () => true,
    });
    if (!got.ok) throw new Error(got.reason);
    const y = got.replica;
    expect(y.log.map((ch) => `${ch.device}${ch.seq}`)).toEqual(['b3', 'a1']);
    const step = onSyncMessage(startSession(y).session, y, {
      t: 'stand',
      vector: c.vector,
      tips: tipsOf(c),
    });
    const sent = step.send.flatMap((m) => (m.t === 'changes' ? m.changes : []));
    expect(sent.map((ch) => `${ch.device}${ch.seq}`)).toEqual(['b3', 'a1']);
    expect(step.session.withheld).toBe(0);
  });
});
