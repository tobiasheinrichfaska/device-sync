// Audit 77 (log), F1: a `changes` message after the last piece restarted the per-session budgets.
import { beforeAll, describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  emptyReplica,
  insertSignatures,
  onSyncMessage,
  receive,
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
  for (let i = 0; i < 9; i += 1) x = written(x, `r${i}`, { t: 'v' });
  x = insertSignatures(x, await signOwnChanges(APP, pair.privateKey, x, SET));
  log = [...x.log];
});

const judgeFor = (extra: Partial<JudgeOptions> = {}): JudgeOptions => ({
  appId: APP,
  dataSet: SET,
  keys: { keyFor: (d) => (d === 'x' ? pair.publicKey : undefined) },
  ownDevice: 'n',
  allowFinalDelete: () => true,
  ...extra,
});
const piece = (changes: Change[], last: boolean): SyncMessage => ({ t: 'changes', changes, last });
const json = (m: SyncMessage): unknown => JSON.parse(JSON.stringify(m));

async function run(parts: SyncMessage[], judge: JudgeOptions, limits?: Record<string, number>) {
  const n = emptyReplica('n');
  let step: Step = { session: startSession(n).session, replica: n, send: [] };
  for (const p of parts) {
    step = await receiveJudged(
      step.session,
      step.replica,
      json(p),
      judge,
      limits ? { limits } : {},
    );
  }
  return step;
}

describe('F1: one session, one budget', () => {
  const three = (): SyncMessage[] => [
    piece(log.slice(0, 3), true),
    piece(log.slice(3, 6), true),
    piece(log.slice(6, 9), true),
  ];

  it('quota counts the session, a second last piece is refused', async () => {
    const quota = (_a: string, count: number): boolean => count <= 3;
    const one = await run([piece(log, true)], judgeFor({ quota }));
    expect(one.session.taken).toBe(3);
    expect(one.session.truncated).toBe(true);
    const step = await run(three(), judgeFor({ quota }));
    expect(step.session.refusal).toBe('unexpected');
    expect(step.session.refusalReason).toBe('repeated-changes');
    expect(step.session.taken).toBeLessThanOrEqual(3);
  });

  it('maxSessionChanges holds for the session', async () => {
    const step = await run(three(), judgeFor(), { maxSessionChanges: 3 });
    expect(step.session.refusalReason).toBe('repeated-changes');
    expect(step.session.taken).toBeLessThanOrEqual(3);
  });

  it('onSyncMessage and receive refuse it too; an honest session is unaffected', async () => {
    const n = emptyReplica('n');
    const first = onSyncMessage(startSession(n).session, n, piece(log.slice(0, 3), true));
    expect(first.session.refusal).toBeUndefined();
    const second = onSyncMessage(first.session, first.replica, piece(log.slice(3, 6), true));
    expect(second.session.refusalReason).toBe('repeated-changes');
    expect(second.replica).toBe(first.replica);
    const viaReceive = receive(first.session, first.replica, json(piece(log.slice(3, 6), true)));
    expect(viaReceive.session.refusalReason).toBe('repeated-changes');
    const again = onSyncMessage(first.session, first.replica, piece(log.slice(0, 3), true));
    expect(again.session.refusal).toBeUndefined();
    const honest = await run(
      [piece(log.slice(0, 3), false), piece(log.slice(3, 9), true)],
      judgeFor(),
    );
    expect(honest.session.refusal).toBeUndefined();
    expect(honest.session.taken).toBe(9);
  });
});
