// Audit 51: rule hooks that read the state give the same verdicts whether the author's key was known up
// front or learned from the same batch: allowFinalDelete (readChanges) and mayWrite (receiveJudged).
import { describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  emptyReplica,
  insertSignatures,
  pieces,
  readChanges,
  receiveJudged,
  remove,
  signOwnChanges,
  startSession,
  write,
  type Change,
  type JudgeOptions,
  type KeySource,
  type Replica,
} from '../../src/log/index.ts';
import { ok, written } from './helpers.ts';

const APP = 'syncdemo';
const SET = 'main';

async function signed(r: Replica, key: CryptoKey): Promise<Replica> {
  return insertSignatures(r, await signOwnChanges(APP, key, r, SET));
}

async function scenario() {
  const a = (await generateDeviceKeys()).signing;
  const c = (await generateDeviceKeys()).signing;
  // a registers c in the device list and writes items/r1; c writes and finally deletes items/r2
  const fromA = await signed(
    written(ok(write(emptyReplica('a'), 'devices', 'c', { known: true })), 'r1', { title: '1' }),
    a.privateKey,
  );
  const fromC = await signed(
    ok(remove(written(emptyReplica('c'), 'r2', { title: 'c' }), 'items', 'r2')),
    c.privateKey,
  );
  const batch: Change[] = [...fromA.log, ...fromC.log];
  const upFront: KeySource = {
    keyFor: (d) => (d === 'a' ? a.publicKey : d === 'c' ? c.publicKey : undefined),
  };
  const learned: KeySource = {
    keyFor: (d, state) =>
      d === 'a'
        ? a.publicKey
        : d === 'c' && state.collections.devices?.['c']
          ? c.publicKey
          : undefined,
  };
  const exists = (state: Replica): boolean => state.collections.items?.['r1'] !== undefined;
  return { batch, upFront, learned, exists };
}

describe('audit 51: rule hooks and a key learned inside the batch', () => {
  it('allowFinalDelete gives the same verdicts', async () => {
    const { batch, upFront, learned, exists } = await scenario();
    const verdicts: unknown[] = [];
    for (const keys of [upFront, learned]) {
      const out = await readChanges(emptyReplica('x'), batch, {
        appId: APP,
        dataSet: SET,
        keys,
        // c may not delete once r1 exists in the state the rule sees (it is in the same batch: not yet)
        allowFinalDelete: (_d: string, change: Change, state: Replica) =>
          change.device !== 'c' || !exists(state),
      } as never);
      verdicts.push([out.accepted.length, out.rejected, out.pending.length]);
    }
    expect(verdicts[1]).toEqual(verdicts[0]);
    expect((verdicts[0] as number[][])[0]).toBe(batch.length);
  });

  it('receiveJudged with a mayWrite that reads the state gives the same verdicts', async () => {
    const { batch, upFront, learned, exists } = await scenario();
    const results: unknown[] = [];
    for (const keys of [upFront, learned]) {
      const judge: JudgeOptions = {
        appId: APP,
        dataSet: SET,
        keys,
        ownDevice: 'x',
        allowFinalDelete: () => true,
        mayWrite: (_d, change, state) => change.device !== 'c' || !exists(state),
      };
      const start = emptyReplica('x');
      let session = startSession(start).session;
      let replica = start;
      for (const part of pieces(batch)) {
        const step = await receiveJudged(session, replica, JSON.parse(JSON.stringify(part)), judge);
        session = step.session;
        replica = step.replica;
      }
      results.push([session.refusal, session.waiting, replica.log.length]);
    }
    expect(results[1]).toEqual(results[0]);
    expect((results[0] as unknown[])[0]).toBeUndefined();
  });
});
