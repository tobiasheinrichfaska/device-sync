// Audit 46: invalid app id in sealChannel, day arithmetic at the end of year 9999, tone amplitude.
import { describe, expect, it } from 'vitest';
import { generateDeviceKeys, publicKeys } from '../src/core/index.ts';
import { sealChannel } from '../src/channel/index.ts';
import { emptyReplica, write } from '../src/log/index.ts';
import { noteBlock, readBlockPlan } from '../src/relay/index.ts';
import { TONE_PLANS, decodeToneMessage, encodeToneMessage } from '../src/transfer/tone.ts';

describe('audit 46', () => {
  it('sealChannel: an invalid app id is bad-input, with or without something to sign', async () => {
    const keys = await generateDeviceKeys();
    const reader = (await publicKeys(await generateDeviceKeys())).dh;
    const out = write(emptyReplica('dev-a'), 'times', 't1', { text: 'x' }, { time: 1 });
    if (!out.ok) throw new Error(out.reason);
    for (const appId of ['A', '', 'x'.repeat(40)]) {
      for (const replica of [out.replica, emptyReplica('dev-a')]) {
        const r = await sealChannel({
          appId,
          author: { device: 'dev-a', signing: keys.signing.privateKey },
          channel: 'times:c',
          replica,
          readers: [reader],
          day: '2027-01-15',
          random: (n) => crypto.getRandomValues(new Uint8Array(n)),
        });
        expect(r, appId).toMatchObject({ ok: false, reason: 'bad-input' });
      }
    }
  });

  it('noteBlock at the last day stores a readable plan', () => {
    const plan = noteBlock([], { device: `geraet-${'0'.repeat(32)}`, today: '9999-12-31' });
    const back = readBlockPlan(JSON.parse(JSON.stringify(plan)));
    expect(back).toEqual(plan);
    expect(plan[0]?.until).toBe('9999-12-31');
  });

  it('tone plans with amplitude 0 or below are bad-rate; positive ones that encode are found', () => {
    const app = 'times';
    for (const base of TONE_PLANS) {
      for (const amplitude of [0, -0.5, -1e-9]) {
        const e = encodeToneMessage(app, new Uint8Array([1, 2]), { ...base, amplitude }, 44100);
        expect(e).toEqual({ ok: false, reason: 'bad-rate' });
      }
      for (const amplitude of [1e-3, 0.1, 1]) {
        const p = { ...base, amplitude };
        const e = encodeToneMessage(app, new Uint8Array([1, 2]), p, 44100);
        expect(e.ok).toBe(true);
        if (e.ok) expect(decodeToneMessage(app, e.value, p, 44100).ok).toBe(true);
      }
    }
  });
});
