// Audit 84 (log): an identical repeat of a non-last piece was judged (and counted) a second time.
import { beforeAll, describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  emptyReplica,
  insertSignatures,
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
  for (let i = 0; i < 4; i += 1) x = written(x, `r${i}`, { t: 'v' });
  x = insertSignatures(x, await signOwnChanges(APP, pair.privateKey, x, SET));
  log = [...x.log];
});

const judge: JudgeOptions = {
  get appId() {
    return APP;
  },
  dataSet: SET,
  keys: { keyFor: (d) => (d === 'x' ? pair.publicKey : undefined) },
  ownDevice: 'n',
  allowFinalDelete: () => true,
  quota: (_d, n) => n <= 4,
};
const piece = (changes: Change[], last: boolean): SyncMessage => ({ t: 'changes', changes, last });
const json = (m: SyncMessage): unknown => JSON.parse(JSON.stringify(m));

describe('a duplicated non-last piece is not counted twice', () => {
  it('takes all four changes', async () => {
    const n = emptyReplica('n');
    let step: Step = { session: startSession(n).session, replica: n, send: [] };
    const parts = [
      piece(log.slice(0, 2), false),
      piece(log.slice(0, 2), false),
      piece(log.slice(2, 4), true),
    ];
    for (const p of parts)
      step = await receiveJudged(step.session, step.replica, json(p), judge, {});
    expect(step.session.refusal).toBeUndefined();
    expect(step.session.taken).toBe(4);
  });
});
