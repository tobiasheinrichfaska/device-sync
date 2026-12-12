// Audit 81 (log): a `changes` piece after the last piece was merged or spoiled a completed session.
import { beforeAll, describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  emptyReplica,
  insertSignatures,
  onSyncMessage,
  outcome,
  receiveJudged,
  signOwnChanges,
  startSession,
  type Change,
  type JudgeOptions,
  type Replica,
  type Step,
  type SyncMessage,
} from '../../src/log/index.ts';
import { written } from './helpers.ts';

const APP = 'syncdemo';
const SET = 'main';
let pair: CryptoKeyPair;
let log: Change[] = [];
beforeAll(async () => {
  pair = (await generateDeviceKeys()).signing;
  let x: Replica = emptyReplica('x');
  for (let i = 0; i < 6; i += 1) x = written(x, `r${i}`, { t: 'v' });
  x = insertSignatures(x, await signOwnChanges(APP, pair.privateKey, x, SET));
  log = [...x.log];
});

const judge: JudgeOptions = {
  appId: APP,
  dataSet: SET,
  keys: { keyFor: (d) => (d === 'x' ? pair.publicKey : undefined) },
  ownDevice: 'n',
  allowFinalDelete: () => true,
};
const piece = (changes: Change[], last: boolean): SyncMessage => ({ t: 'changes', changes, last });
const json = (m: SyncMessage): unknown => JSON.parse(JSON.stringify(m));
const start = (): Step => {
  const n = emptyReplica('n');
  return { session: startSession(n).session, replica: n, send: [] };
};

describe('a changes piece after the last piece', () => {
  it('plain path: a different non-last piece is refused, nothing merged', () => {
    let s = onSyncMessage(start().session, emptyReplica('n'), piece(log.slice(0, 2), true));
    const before = s.replica.vector;
    s = onSyncMessage(s.session, s.replica, piece(log.slice(2, 4), false));
    expect(s.session.refusal).toBe('unexpected');
    expect(s.session.refusalReason).toBe('repeated-changes');
    expect(s.replica.vector).toEqual(before);
  });

  it('judged path: a forged piece after the last keeps the completed session', async () => {
    let s = start();
    s = await receiveJudged(s.session, s.replica, json(piece(log.slice(0, 3), true)), judge);
    expect(s.session.refusal).toBeUndefined();
    const forged = log.slice(3, 4).map((c) => ({ ...c, sig: 'A'.repeat(86) }));
    const after = await receiveJudged(
      s.session,
      s.replica,
      json(piece(forged as Change[], false)),
      judge,
    );
    expect(after.session.refusal).toBe('unexpected');
    expect(after.session.refusalReason).toBe('repeated-changes');
    expect(after.replica).toBe(s.replica);
    expect(after.replica.vector).toEqual({ x: 3 });
    expect(after.session.taken).toBe(3);
  });

  it('judged path: a genuine different non-last piece after the last is refused', async () => {
    let s = start();
    s = await receiveJudged(s.session, s.replica, json(piece(log.slice(0, 3), true)), judge);
    const after = await receiveJudged(
      s.session,
      s.replica,
      json(piece(log.slice(3, 5), false)),
      judge,
    );
    expect(after.session.refusalReason).toBe('repeated-changes');
    expect(after.replica.vector).toEqual({ x: 3 });
  });

  it('identical repeats of received pieces (before or after the last) change nothing', async () => {
    let s = start();
    const parts = [piece(log.slice(0, 2), false), piece(log.slice(2, 4), false)];
    for (const p of parts) s = await receiveJudged(s.session, s.replica, json(p), judge);
    s = await receiveJudged(s.session, s.replica, json(piece(log.slice(4, 6), true)), judge);
    const done = s;
    for (const p of [
      parts[0] as SyncMessage,
      piece(log.slice(4, 6), true),
      parts[1] as SyncMessage,
    ]) {
      s = await receiveJudged(s.session, s.replica, json(p), judge);
    }
    expect(s.session.refusal).toBeUndefined();
    expect(s.replica).toBe(done.replica);
    expect(s.session.taken).toBe(6);
    expect(s.replica.vector).toEqual({ x: 6 });
    expect(outcome(s.session, s.replica)).toBeUndefined(); // peer done not yet received
  });

  it('plain path: identical repeat of a non-last piece after the last is ignored', () => {
    let s = onSyncMessage(start().session, emptyReplica('n'), piece(log.slice(0, 2), false));
    s = onSyncMessage(s.session, s.replica, piece(log.slice(2, 4), true));
    const again = onSyncMessage(s.session, s.replica, piece(log.slice(0, 2), false));
    expect(again.session.refusal).toBeUndefined();
    expect(again.replica).toBe(s.replica);
  });
});
