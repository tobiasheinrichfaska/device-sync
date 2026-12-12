// Audit 50: rule hooks see the state before the batch, also for changes that waited for a key.
import { describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  emptyReplica,
  insertSignatures,
  readChanges,
  signOwnChanges,
  write,
  type Change,
  type KeySource,
  type Replica,
} from '../../src/log/index.ts';
import { ok, written } from './helpers.ts';

const APP = 'syncdemo';
const SET = 'main';

async function signed(r: Replica, key: CryptoKey): Promise<Replica> {
  return insertSignatures(r, await signOwnChanges(APP, key, r, SET));
}

describe('audit 50: rule hooks and a change that waited for its key', () => {
  it('mayWrite and fieldRules give the same verdicts whether the key was known up front or learned in the batch', async () => {
    const a = (await generateDeviceKeys()).signing;
    const c = (await generateDeviceKeys()).signing;
    const fromA = await signed(
      written(ok(write(emptyReplica('a'), 'devices', 'c', { known: true })), 'r1', { title: '1' }),
      a.privateKey,
    );
    const fromC = await signed(written(emptyReplica('c'), 'r1', { title: 'c' }), c.privateKey);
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
    const exists = (state: Replica) => state.collections.items?.['r1'] !== undefined;
    const hooks = {
      mayWrite: (_d: string, change: Change, state: Replica) =>
        change.device !== 'c' || !exists(state),
    };
    const rules = {
      fieldRules: (change: Change, state: Replica) =>
        change.device === 'c' && exists(state) ? 'exists' : undefined,
    };
    for (const extra of [hooks, rules]) {
      const verdicts: unknown[] = [];
      for (const keys of [upFront, learned]) {
        const out = await readChanges(emptyReplica('x'), batch, {
          appId: APP,
          dataSet: SET,
          keys,
          ...extra,
        } as never);
        verdicts.push([out.accepted.length, out.rejected, out.pending.length]);
      }
      expect(verdicts[1]).toEqual(verdicts[0]);
    }
  });
});
