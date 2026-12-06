// A clock set back ends a rate-limit window instead of stalling it: stored timestamps that lie in the
// future of the clock must not keep a peer rate-limited for the length of the step-back.
import { describe, expect, it } from 'vitest';
import { note, rounds, step, text, world } from './helpers.ts';

const HOUR = 3_600_000;

describe('sync: clock set back', () => {
  it('asks are not rate-limited for an hour after the clock steps back', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.members;
    // a burst of small steps with a write each: fills the ask windows with recent timestamps
    for (let i = 0; i < 12; i += 1) {
      note(a!, `n${i}`, `v${i}`);
      await step(w, a!);
      await step(w, b!);
      w.advance(50);
    }
    w.advance(-HOUR);
    note(a!, 'after', 'back');
    await rounds(w, 6);
    expect(text(b!, 'after')).toBe('back');
    const limited = [a!, b!].reduce(
      (n, m) =>
        n + m.reports.slice(-6).reduce((k, r) => k + (r.dropped['ask-rate-limited'] ?? 0), 0),
      0,
    );
    expect(limited).toBe(0);
  });
});
