import { describe, expect, it } from 'vitest';
import {
  TONE_PLANS,
  createToneListener,
  decodeToneMessage,
  encodeToneMessage,
  mixOf,
  synthesizeByte,
} from '../../src/transfer/index.ts';

const plan = TONE_PLANS[1]!;
describe('audit 42', () => {
  it('a plan with unusable numbers is bad-rate, never a throw', () => {
    for (const bad of [0, -1, 1e-9, 1.5, NaN, Infinity]) {
      const p = { ...plan, repeats: bad };
      expect(encodeToneMessage('alpha', new Uint8Array(4), p, 48000)).toEqual({
        ok: false,
        reason: 'bad-rate',
      });
      expect(synthesizeByte(1, p, 48000)).toEqual({ ok: false, reason: 'bad-rate' });
      expect(decodeToneMessage('alpha', new Float32Array(10), p, 48000)).toEqual({
        ok: false,
        reason: 'bad-rate',
      });
      expect(createToneListener('alpha', p, 48000)).toEqual({ ok: false, reason: 'bad-rate' });
    }
    for (const k of ['toneMs', 'gapMs', 'fadeMs'] as const) {
      const p = { ...plan, [k]: -5 };
      expect(encodeToneMessage('alpha', new Uint8Array(4), p, 48000)).toEqual({
        ok: false,
        reason: 'bad-rate',
      });
    }
    expect(encodeToneMessage('alpha', new Uint8Array(4), plan, 48000).ok).toBe(true);
  });
  it('mixOf with non-counts is the empty set', () => {
    for (const [t, s, b] of [
      [1, 1, Infinity],
      [1e15, -1, 1e15],
      [1, 1, NaN],
      [1, 1, 0],
      [1, 1.5, 4],
    ] as const)
      expect(mixOf(t, s, b).length).toBe(0);
    expect(mixOf(1, 2, 4)[0]).toBe(4);
  });
});
