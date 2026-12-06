// Written after hand-rolled mutation testing of the signing layer.
import { describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  emptyReplica,
  insertSignatures,
  judgeChange,
  merge,
  proveEquivocation,
  signOwnChanges,
  type Change,
  type Replica,
} from '../../src/log/index.ts';
import { written } from '../log/helpers.ts';

const APP = 'syncdemo';
const SET = 'main';

async function signedBy(device: string, key: CryptoKey, ids: string[]): Promise<Replica> {
  let r = emptyReplica(device);
  for (const id of ids) r = written(r, id, { title: id }, { time: 1_700_000_000_000, by: 'u' });
  return insertSignatures(r, await signOwnChanges(APP, key, r, SET));
}

describe('a repeat of a held change is not trusted on its text alone', () => {
  it('the same signed text with another signature is false, not "already verified"', async () => {
    const keys = (await generateDeviceKeys()).signing;
    const author = await signedBy('a', keys.privateKey, ['r1']);
    const real = author.log[0] as Change;
    const receiver = merge(emptyReplica('b'), author.log).replica;
    const context = {
      appId: APP,
      dataSet: SET,
      keys: { keyFor: (d: string) => (d === 'a' ? keys.publicKey : undefined) },
      state: receiver,
    };
    // the very change again: fine (and not verified a second time)
    expect(await judgeChange(context, real)).toBe('checked');
    // same device, number and text, a signature that is only well formed
    const junk = Buffer.alloc(64, 9).toString('base64url');
    expect(junk).not.toBe(real.sig);
    expect(await judgeChange(context, { ...real, sig: junk })).toBe('false');
  });
});

describe('proveEquivocation needs the same device and the same number', () => {
  it('two honest, differently numbered changes of one device prove nothing', async () => {
    const keys = (await generateDeviceKeys()).signing;
    const r = await signedBy('m', keys.privateKey, ['r1', 'r2']);
    const [one, two] = r.log as [Change, Change];
    expect([one.seq, two.seq]).toEqual([1, 2]);
    expect(await proveEquivocation(one, two, keys.publicKey, APP, SET)).toBe(false);
  });

  it('the same key signing for two device ids is no equivocation of either', async () => {
    const keys = (await generateDeviceKeys()).signing;
    const m = (await signedBy('m', keys.privateKey, ['r1'])).log[0] as Change;
    const n = (await signedBy('n', keys.privateKey, ['r1'])).log[0] as Change;
    expect(m.seq).toBe(n.seq);
    expect(await proveEquivocation(m, n, keys.publicKey, APP, SET)).toBe(false);
  });
});
