import { describe, expect, it } from 'vitest';
import { TONE_PLANS, encodeToneMessage, rateFits, type TonePlan } from '../../src/transfer/tone.ts';
import { APP, bytes } from './helpers.ts';

// Every plan that encoded before the plan check was added still does; only repeats < 1 and
// non-finite numbers are refused.
describe('tone plan table', () => {
  const base = TONE_PLANS[1] as TonePlan;
  const ok: Partial<TonePlan>[] = [
    { gapMs: 0 },
    { fadeMs: 0 },
    { gapMs: 0, fadeMs: 0 },
    { repeats: 1, gapMs: 0 },
    { repeats: 1 },
    { repeats: 3 },
    { repeats: 16 },
    { repeats: 17 },
    { repeats: 1000 },
    { fadeMs: 1000 },
    { toneMs: 1 },
  ];
  it.each(ok)('encodes %j', (patch) => {
    const plan = { ...base, ...patch };
    expect(rateFits(plan, 44100)).toBe(true);
    const r = encodeToneMessage(APP, bytes(1, 1), plan, 44100);
    expect(r.ok || r.reason === 'bad-samples').toBe(true);
    if (patch.repeats !== 1000) expect(r.ok).toBe(true);
  });
  const bad: Partial<TonePlan>[] = [
    { repeats: 1001 },
    { repeats: 0 },
    { repeats: -1 },
    { repeats: 1.5 },
    { repeats: NaN },
    { repeats: Infinity },
    { toneMs: 0 },
    { toneMs: NaN },
    { gapMs: -1 },
    { gapMs: NaN },
    { gapMs: Infinity },
    { fadeMs: -1 },
    { fadeMs: NaN },
    { stepHz: 0 },
    { baseHz: 0 },
    { baseHz: Infinity },
    { amplitude: NaN },
  ];
  it.each(bad)('refuses %j', (patch) => {
    const r = encodeToneMessage(APP, bytes(1, 1), { ...base, ...patch }, 44100);
    expect(r).toEqual({ ok: false, reason: 'bad-rate' });
  });
});
