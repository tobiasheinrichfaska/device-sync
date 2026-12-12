import { describe, expect, it } from 'vitest';
import {
  TONE_PLANS,
  encodeToneMessage,
  synthesizeByte,
  type TonePlan,
} from '../../src/transfer/tone.ts';
import { APP, bytes } from './helpers.ts';

describe('audit 44: tone sizes are checked before allocation', () => {
  const audible = TONE_PLANS[1] as TonePlan;
  it('synthesizeByte answers bad-samples for a huge plan, never throws', () => {
    const huge = { ...audible, toneMs: 1e9, repeats: 1000 };
    expect(synthesizeByte(5, huge, 44100)).toEqual({ ok: false, reason: 'bad-samples' });
    expect(encodeToneMessage(APP, bytes(1, 1), huge, 44100)).toEqual({
      ok: false,
      reason: 'bad-samples',
    });
  });
  it('a tone that rounds to no samples is refused by both', () => {
    const tiny = { ...audible, toneMs: 0.01, gapMs: 0 };
    expect(encodeToneMessage(APP, bytes(1, 1), tiny, 44100)).toEqual({
      ok: false,
      reason: 'bad-samples',
    });
    expect(synthesizeByte(5, tiny, 44100)).toEqual({ ok: false, reason: 'bad-samples' });
  });
  it('the shipped plans still work', () => {
    expect(synthesizeByte(5, audible, 44100).ok).toBe(true);
  });
});
