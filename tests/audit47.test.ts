// Audit 47: an invalid app id is a code in checkReply and every group driver; tone plan bounds.
import { describe, expect, it } from 'vitest';
import { checkReply } from '../src/trust/index.ts';
import {
  acceptGrant,
  decryptGroup,
  encryptGroup,
  issueGrants,
  openGroupState,
  openRotationRequest,
  rotateGroup,
  sealGroupState,
  sealRotationRequest,
} from '../src/group/index.ts';
import { TONE_PLANS, encodeToneMessage } from '../src/transfer/tone.ts';
import { APP, fresh, seeded, world } from './group/helpers.ts';

const BAD: unknown[] = ['Bad', '', 5, null, undefined, {}, 'a', 'a'.repeat(17)];

describe('audit 47', () => {
  it('checkReply: an invalid app id is bad-proof before any hook or ledger is asked', async () => {
    let asked = 0;
    const voucher = {
      canVouch: () => (asked++, true),
      mayInvite: () => (asked++, true),
    };
    const ledger = { has: () => (asked++, false) };
    for (const appId of BAD) {
      const r = await checkReply(
        { appId, voucher } as never,
        { role: 'member', until: 10, code: 'x' } as never,
        'dev-a',
        { to: 'dev-a', introduction: {}, proof: 'x' } as never,
        1,
        { device: 'dev-a' } as never,
        ledger,
      );
      expect(r, String(appId)).toEqual({ ok: false, reason: 'bad-proof' });
    }
    expect(asked).toBe(0);
  });

  it('group drivers answer bad-input for an invalid app id', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.devs as [(typeof w.devs)[0], (typeof w.devs)[0]];
    const trust = await w.trustOf(a);
    const good = await rotateGroup({
      appId: APP,
      own: w.own(a),
      trust,
      state: fresh(),
      random: seeded(1),
    });
    if (!good.ok) throw new Error(good.reason);
    const wrap = await crypto.subtle.importKey('raw', new Uint8Array(32), 'AES-GCM', false, [
      'encrypt',
      'decrypt',
    ]);
    const res = { ok: false, reason: 'bad-input' };
    for (const appId of BAD as string[]) {
      const base = { appId, own: w.own(a), trust, state: good.state, random: seeded(2) };
      expect(await rotateGroup({ ...base, state: fresh() })).toEqual(res);
      expect(await issueGrants({ ...base, to: [b.id], which: 'current' })).toEqual(res);
      expect(await acceptGrant({ ...base, file: new Uint8Array(4) })).toEqual(res);
      expect(await sealRotationRequest({ ...base, to: { device: b.id, dh: 'x' } })).toEqual(res);
      expect(await openRotationRequest({ ...base, file: new Uint8Array(4) })).toEqual(res);
      expect(
        await encryptGroup({
          appId,
          state: good.state,
          plaintext: new Uint8Array(1),
          random: seeded(3),
        }),
      ).toEqual(res);
      expect(await decryptGroup({ appId, state: good.state, text: 'x' })).toEqual(res);
      expect(await sealGroupState(good.state, wrap, { appId, random: seeded(4) })).toEqual(res);
      expect(await openGroupState('x', wrap, { appId })).toEqual(res);
    }
  });

  it('tone plans: amplitude over 1 and unusable minSnr/minPower are bad-rate', () => {
    const base = TONE_PLANS[0]!;
    const enc = (p: object) => encodeToneMessage(APP, new Uint8Array([1]), p as never, 44100);
    expect(enc(base).ok).toBe(true);
    for (const plan of TONE_PLANS) expect(enc(plan).ok).toBe(true);
    expect(enc({ ...base, amplitude: 1 }).ok).toBe(true);
    for (const bad of [
      { amplitude: 1.01 },
      { amplitude: 2 },
      { minSnr: -1 },
      { minSnr: NaN },
      { minSnr: Infinity },
      { minSnr: undefined },
      { minPower: -1e-10 },
      { minPower: NaN },
      { minPower: '1' },
    ]) {
      expect(enc({ ...base, ...bad }), JSON.stringify(bad)).toMatchObject({
        ok: false,
        reason: 'bad-rate',
      });
    }
  });
});
