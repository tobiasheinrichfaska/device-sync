// Audit 45: what the tone encoder accepts, the decoder finds again (tone length at least one analysis frame).
import { describe, expect, it } from 'vitest';
import {
  TONE_PLANS,
  decodeToneMessage,
  encodeToneMessage,
  frameSizeFor,
} from '../../src/transfer/tone.ts';
import { APP, bytes } from './helpers.ts';

describe('audit 45: encoder ok implies decoder ok', () => {
  const rates = [8000, 11025, 16000, 22050, 44100, 48000, 96000];
  it('sweep of tone lengths around two analysis frames, every shipped plan', () => {
    for (const rate of rates) {
      const frame = frameSizeFor(rate);
      const lens = new Set<number>();
      for (let n = 1; n <= 4 * frame; n += Math.max(1, Math.floor(frame / 8))) lens.add(n);
      for (let n = 2 * frame - 3; n <= 2 * frame + 12; n++) lens.add(n);
      for (const plan of TONE_PLANS) {
        for (const n of lens) {
          const p = { ...plan, toneMs: (n / rate) * 1000 };
          const e = encodeToneMessage(APP, bytes(2, n), p, rate);
          if (!e.ok) {
            expect(['bad-samples', 'bad-rate']).toContain(e.reason);
            continue;
          }
          const d = decodeToneMessage(APP, e.value, p, rate);
          expect(d, `rate ${rate} plan ${plan.baseHz} samples ${n}`).toEqual({
            ok: true,
            value: bytes(2, n),
          });
        }
      }
    }
  });
  it('a tone shorter than two analysis frames is refused, exactly two is accepted', () => {
    for (const rate of [8000, 44100, 48000]) {
      const frame = frameSizeFor(rate);
      const plan = TONE_PLANS[1]!;
      const at = (n: number) =>
        encodeToneMessage(APP, bytes(1, 1), { ...plan, toneMs: (n / rate) * 1000 }, rate);
      expect(at(2 * frame - 1)).toEqual({ ok: false, reason: 'bad-samples' });
      expect(at(2 * frame).ok).toBe(true);
    }
  });
  it('5, 10 and 20 ms tones at the audible plan are refused', () => {
    for (const rate of [8000, 44100, 48000])
      for (const ms of [5, 10, 20]) {
        const plan = { ...TONE_PLANS[1]!, toneMs: ms };
        expect(encodeToneMessage(APP, bytes(1, 1), plan, rate)).toEqual({
          ok: false,
          reason: 'bad-samples',
        });
      }
  });
  it('the shipped plans are accepted at every rate they are usable at', () => {
    for (const rate of rates)
      for (const plan of TONE_PLANS) {
        const e = encodeToneMessage(APP, bytes(3, 3), plan, rate);
        if (e.ok) expect(decodeToneMessage(APP, e.value, plan, rate).ok).toBe(true);
        else expect(e.reason).toBe('bad-rate');
      }
  });
});
