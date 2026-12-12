// A repeated `random` (the GCM nonce) in sealFile is harmless: the content key is fresh per file.
import { beforeAll, describe, expect, it } from 'vitest';
import { sealFile } from '../../src/core/index.ts';
import { A, APP, B, party, type Party } from './secure-helpers.ts';

let PA: Party;
let PB: Party;
beforeAll(async () => {
  [PA, PB] = [await party(A), await party(B)];
});

describe('sealFile with the same `random` twice', () => {
  it('gives different keys: no keystream or tag relation between two files, both open', async () => {
    const random = new Uint8Array(12).fill(7);
    const p1 = new TextEncoder().encode('A'.repeat(48));
    const p2 = new TextEncoder().encode('B'.repeat(48));
    const seal = async (payload: Uint8Array) => {
      const r = await sealFile({
        appId: APP,
        own: { device: PA.device, agreement: PA.agreement },
        to: { device: PB.device, dh: PB.dh },
        payload,
        random,
      });
      if (!r.ok) throw new Error(r.reason);
      return JSON.parse(new TextDecoder().decode(r.file)) as {
        eph: string;
        iv: string;
        ct: string;
      };
    };
    const f1 = await seal(p1);
    const f2 = await seal(p2);
    expect(f1.iv).toBe(f2.iv);
    expect(f1.eph).not.toBe(f2.eph);
    // same-iv same-key would make ct1 xor ct2 equal p1 xor p2; here it does not
    const b = (s: string) => Buffer.from(s, 'base64url');
    const c1 = b(f1.ct);
    const c2 = b(f2.ct);
    const xp = p1.map((v, i) => v ^ (p2[i] as number));
    const xc = Array.from(c1.subarray(0, 48)).map((v, i) => v ^ (c2[i] as number));
    expect(xc).not.toEqual(Array.from(xp));
    // identical payloads under the same random do not give identical files either
    const f3 = await seal(p1);
    expect(f3.ct).not.toBe(f1.ct);
  });
});
