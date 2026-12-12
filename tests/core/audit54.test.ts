// audit 54: `openSession` answers `bad-own` for an ephemeral pair whose public point cannot be read.
import { beforeAll, describe, expect, it } from 'vitest';
import { createHello, openSession } from '../../src/core/index.ts';
import { A, APP, B, party, type Party } from './secure-helpers.ts';

let PA: Party;
let PB: Party;
beforeAll(async () => {
  [PA, PB] = [await party(A), await party(B)];
});

describe('core audit 54', () => {
  it('an unreadable ephemeral pair is bad-own, not own-hello-mismatch', async () => {
    const ha = await createHello(A);
    const hb = await createHello(B);
    for (const ephemeral of [{}, { publicKey: {}, privateKey: {} }]) {
      const r = await openSession({
        appId: APP,
        own: { device: A, agreement: PA.agreement },
        peer: { device: B, dh: PB.dh },
        ephemeral: ephemeral as never,
        ownHello: ha.hello,
        peerHello: hb.hello,
      });
      expect(r).toEqual({ ok: false, reason: 'bad-own' });
    }
  });
});
