import { beforeAll, describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  approve,
  catchUp,
  emptyReplica,
  insertSignatures,
  mergeApproved,
  pendingApproval,
  signOwnChanges,
  snapshot,
  write,
  type ApprovalHook,
  type CatchUpOptions,
  type Replica,
  type Snapshot,
} from '../../src/log/index.ts';
import { COL } from './helpers.ts';

const APP = 'syncdemo';
const SET = 'main';
const pairs: Record<string, CryptoKeyPair> = {};

beforeAll(async () => {
  for (const id of ['a', 'b']) pairs[id] = (await generateDeviceKeys()).signing;
});

const options = (extra: Partial<CatchUpOptions> = {}): CatchUpOptions => ({
  judge: {
    appId: APP,
    dataSet: SET,
    keys: { keyFor: (device) => pairs[device]?.publicKey },
    ownDevice: 'b',
  },
  trustProducer: () => true,
  ...extra,
});

async function setup(): Promise<{ made: Snapshot; held: Replica }> {
  let a = emptyReplica('a');
  for (const id of ['r1', 'r2']) {
    const r = write(a, COL, id, { v: id });
    if (!r.ok) throw new Error(r.reason);
    a = r.replica;
  }
  const key = (pairs.a as CryptoKeyPair).privateKey;
  a = insertSignatures(a, await signOwnChanges(APP, key, a, SET));
  const m = await snapshot(a, { appId: APP, dataSet: SET, signingKey: key });
  if (!m.ok) throw new Error(m.reason);
  const made = JSON.parse(JSON.stringify(m.snapshot)) as Snapshot;
  // b holds a#1 back (the hook says hold) and has not seen a#2
  const held = mergeApproved(emptyReplica('b'), [a.log[0]!], { hook: () => 'hold' }).replica;
  expect(pendingApproval(held)).toHaveLength(1);
  return { made, held };
}

describe('catchUp and the approval hook', () => {
  it('refuses to raise the stand over a change that is held back, and keeps it held', async () => {
    const { made, held } = await setup();
    const got = await catchUp(held, made, options());
    expect(got.ok).toBe(false);
    if (!got.ok) expect(got.reason).toBe('held-change');
    // the replica is untouched: a#1 is still held and can still be approved
    expect(pendingApproval(held)).toHaveLength(1);
    const after = approve(held, [{ device: 'a', seq: 1 }]);
    expect(after.replica.vector).toEqual({ a: 1 });
    expect(pendingApproval(after.replica)).toHaveLength(0);
  });

  it('once the held change is decided, the snapshot is taken', async () => {
    const { made, held } = await setup();
    const decided = approve(held, [{ device: 'a', seq: 1 }]).replica;
    const got = await catchUp(decided, made, options());
    expect(got.ok).toBe(true);
    if (!got.ok) return;
    // the held change is now an ordinary one and the stand reaches the snapshot's: nothing is held, nothing lost
    expect(got.replica.vector).toEqual({ a: 2 });
    expect(pendingApproval(got.replica)).toHaveLength(0);
    expect(Object.keys(got.replica.collections[COL] ?? {}).sort()).toEqual(['r1', 'r2']);
    // the refusal above ('held-change') is what separates it: the undecided replica is refused
    expect((await catchUp(held, made, options())).ok).toBe(false);
  });

  it('asks the hook for every new retained change; anything but apply refuses', async () => {
    const { made } = await setup();
    const asked: string[] = [];
    const hook: ApprovalHook = (c) => {
      asked.push(`${c.device}#${c.seq}`);
      return 'hold';
    };
    const refused = await catchUp(emptyReplica('b'), made, options({ approval: hook }));
    expect(refused.ok).toBe(false);
    if (!refused.ok) {
      expect(refused.reason).toBe('not-approved');
      expect(refused.refusedChange).toEqual({
        device: expect.any(String),
        seq: expect.any(Number),
      });
      expect(`${refused.refusedChange?.device}#${refused.refusedChange?.seq}`).toBe(asked[0]);
    }
    expect(asked.length).toBeGreaterThan(0);
    const throwing = await catchUp(
      emptyReplica('b'),
      made,
      options({
        approval: () => {
          throw new Error('boom');
        },
      }),
    );
    expect(throwing.ok).toBe(false);
    const fine = await catchUp(emptyReplica('b'), made, options({ approval: () => 'apply' }));
    expect(fine.ok).toBe(true);
  });
});
