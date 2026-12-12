// A clock set back ends a rate-limit window instead of stalling it: stored timestamps that lie in the
// future of the clock must not keep a peer rate-limited for the length of the step-back.
import { describe, expect, it } from 'vitest';
import { note, rounds, step, text, world } from './helpers.ts';
import { scenario } from './helpers-snapshot.ts';
import { setPeer } from '../../src/sync/state.ts';
import { SET } from './helpers.ts';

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

// The snapshot windows of `src/sync/step.ts`: a stored timestamp in the future of the clock ends the window.
describe('sync: clock set back, snapshot windows', () => {
  /** D asked C for a snapshot and got it; then D wants one again, with the clock an hour back. */
  async function again() {
    const s = await scenario();
    await rounds(s.w, 14, [s.c, s.d]);
    const dps = setPeer(s.d.state, s.c.id, SET);
    const cps = setPeer(s.c.state, s.d.id, SET);
    expect(dps.snapAskedMs).toBeDefined();
    expect(cps.snapMadeMs).toBeDefined();
    expect(cps.snapTriedMs).toBeDefined();
    return { s, dps, cps };
  }
  const limited = (
    m: { reports: readonly { events: readonly { code: string }[] }[] },
    from: number,
  ): number =>
    m.reports
      .slice(from)
      .reduce((n, r) => n + r.events.filter((e) => e.code === 'snapshot-rate-limited').length, 0);

  it('snapAskedMs: a new want is asked for at once after the clock steps back', async () => {
    const { s, dps } = await again();
    dps.snapWait = undefined;
    dps.snapBlock = undefined;
    dps.wantSnapshot = true;
    s.w.advance(-HOUR);
    await step(s.w, s.d);
    expect(dps.snapWait).toBeDefined();
  });

  it('snapBlock: an approval backoff does not outlast a clock stepped back', async () => {
    const s = await scenario();
    s.d.config = { ...s.d.config, approval: { hook: () => 'hold' } };
    await rounds(s.w, 14, [s.c, s.d]);
    const ps = setPeer(s.d.state, s.c.id, SET);
    expect(ps.snapBlock).toBeDefined();
    delete (ps as { snapAskedMs?: number }).snapAskedMs;
    ps.wantSnapshot = true;
    s.w.advance(-HOUR);
    await step(s.w, s.d);
    expect(ps.snapWait).toBeDefined();
  });

  for (const which of ['snapMadeMs', 'snapTriedMs'] as const) {
    it(`${which}: the maker is not rate-limited after the clock steps back`, async () => {
      const { s, dps, cps } = await again();
      // only the window under test may stop the answer
      if (which === 'snapMadeMs') delete (cps as { snapTriedMs?: number }).snapTriedMs;
      else delete (cps as { snapMadeMs?: number }).snapMadeMs;
      dps.snapWait = undefined;
      dps.snapBlock = undefined;
      dps.wantSnapshot = true;
      delete (dps as { snapAskedMs?: number }).snapAskedMs;
      s.w.advance(-HOUR);
      const from = s.c.reports.length;
      for (let i = 0; i < 4; i += 1) {
        await step(s.w, s.d);
        await step(s.w, s.c);
      }
      // the want did reach C (it answered or ignored it), and the window did not stop it
      expect(cps.answered.length).toBeGreaterThan(1);
      expect(limited(s.c, from)).toBe(0);
    });
  }
});
