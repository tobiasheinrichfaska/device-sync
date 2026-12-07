// An invalid appId: encryptGroup / decryptGroup answer `bad-input`, readGroupDataHeader answers
// undefined. None of them throws (docs/group.md, "Wire formats").
import { describe, expect, it } from 'vitest';
import {
  decryptGroup,
  encryptGroup,
  readGroupDataHeader,
  rotateGroup,
} from '../../src/group/index.ts';
import { APP, fresh, seeded, world } from './helpers.ts';

const BAD = ['', 'Bad-App', 'a', 'UPPER', 'x'.repeat(40), 'sp ace', '1abc'];

describe('group data with an invalid appId', () => {
  it('never throws; codes only', async () => {
    const w = await world(['A', 'B']);
    const a = w.devs[0]!;
    const r = await rotateGroup({
      appId: APP,
      own: w.own(a),
      trust: await w.trustOf(a),
      state: fresh(),
      random: seeded(1),
    });
    if (!r.ok) throw new Error(r.reason);
    const enc = await encryptGroup({
      appId: APP,
      state: r.state,
      plaintext: new TextEncoder().encode('x'),
      random: seeded(2),
    });
    if (!enc.ok) throw new Error(enc.reason);
    for (const bad of [...BAD, undefined as unknown as string, 5 as unknown as string]) {
      expect(
        await encryptGroup({
          appId: bad,
          state: r.state,
          plaintext: new TextEncoder().encode('x'),
          random: seeded(3),
        }),
      ).toEqual({ ok: false, reason: 'bad-input' });
      expect(await decryptGroup({ appId: bad, state: r.state, text: enc.text })).toEqual({
        ok: false,
        reason: 'bad-input',
      });
      expect(readGroupDataHeader(bad, enc.text)).toBeUndefined();
    }
    // the valid app still works
    expect((await decryptGroup({ appId: APP, state: r.state, text: enc.text })).ok).toBe(true);
    expect(readGroupDataHeader(APP, enc.text)?.epoch).toBe(enc.epoch);
  });
});
