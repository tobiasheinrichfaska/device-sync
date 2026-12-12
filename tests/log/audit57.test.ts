// Audit 57: the erased change of a rejected write is not forwarded after the replica was stored and
// read back (the empty approval state is not stored), and `missingFor` leaves it out.
import { beforeAll, describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  approve,
  emptyReplica,
  findRecord,
  insertSignatures,
  mergeApproved,
  missingFor,
  readReplica,
  receiveJudged,
  reject,
  replicaToStored,
  signOwnChanges,
  startSession,
  type ApprovalDecision,
  type KeySource,
  type Replica,
} from '../../src/log/index.ts';
import { COL, written } from './helpers.ts';

const APP = 'syncdemo';
const SET = 'main';
const pairs: Record<string, CryptoKeyPair> = {};
const keySource: KeySource = { keyFor: (device) => pairs[device]?.publicKey };

beforeAll(async () => {
  for (const id of ['a', 'b', 'c']) pairs[id] = (await generateDeviceKeys()).signing;
});

const json = (m: unknown): unknown => JSON.parse(JSON.stringify(m));

async function signed(replica: Replica): Promise<Replica> {
  const key = (pairs[replica.device] as CryptoKeyPair).privateKey;
  return insertSignatures(replica, await signOwnChanges(APP, key, replica, SET));
}

describe('audit 57: rejected write after store and read', () => {
  it('is withheld, not refused, and missingFor leaves it and its author successors out', async () => {
    let a = emptyReplica('a');
    for (let i = 0; i < 3; i += 1) a = written(a, `r${i}`, { v: i });
    a = await signed(a);
    let b = mergeApproved(emptyReplica('b'), a.log, {
      hook: (): ApprovalDecision => 'hold',
    }).replica;
    b = approve(b, [{ device: 'a', seq: 1 }]).replica;
    b = reject(b, [{ device: 'a', seq: 2 }]).replica;
    b = approve(b, [{ device: 'a', seq: 3 }]).replica;
    expect(b.log[1]?.kind).toBe('redacted');
    // store and read back: the approval state is empty and gone
    const read = readReplica(json(replicaToStored(b)), { device: 'b' });
    if (!read.ok) throw new Error(read.reason);
    const r = read.replica;
    expect(r.approval?.entries ?? []).toEqual([]);
    expect(r.log[1]?.kind).toBe('redacted');
    // missingFor: number 1 only (the erased 2 and everything after it of a stay here)
    expect(missingFor(r, {}).map((c) => c.seq)).toEqual([1]);
    // a session to a fresh peer is not refused and the change is withheld
    const fresh = await signed(emptyReplica('c'));
    const mine = startSession(await signed(r));
    const theirs = startSession(fresh);
    let me = mine.session;
    let you = theirs.session;
    let meR = mine.replica;
    let youR = theirs.replica;
    const inbox: Record<'me' | 'you', unknown[]> = {
      me: theirs.send.map(json),
      you: mine.send.map(json),
    };
    for (let round = 0; round < 20 && (inbox.me.length > 0 || inbox.you.length > 0); round += 1) {
      for (const m of inbox.me.splice(0)) {
        const s = await receiveJudged(me, meR, m, {
          appId: APP,
          dataSet: SET,
          keys: keySource,
          ownDevice: 'b',
        });
        me = s.session;
        meR = s.replica;
        inbox.you.push(...s.send.map(json));
      }
      for (const m of inbox.you.splice(0)) {
        const s = await receiveJudged(you, youR, m, {
          appId: APP,
          dataSet: SET,
          keys: keySource,
          ownDevice: 'c',
        });
        you = s.session;
        youR = s.replica;
        inbox.me.push(...s.send.map(json));
      }
    }
    expect(me.refusal).toBeUndefined();
    expect(you.refusal).toBeUndefined();
    expect(me.withheld).toBe(2);
    expect(youR.vector).toEqual({ a: 1 });
    expect(findRecord(youR, COL, 'r0')).toBeDefined();
    expect(findRecord(youR, COL, 'r1')).toBeUndefined();
  });
});
