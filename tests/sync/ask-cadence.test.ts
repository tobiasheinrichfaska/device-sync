// Honest devices that write every second ask at the busy cadence; the answerer drops asks beyond
// `maxAsksPerWindow` per window silently, so the asker keeps its own asks below that limit (a little
// later instead of a lost round). A peer that does not (a hostile one) is still limited.
import { describe, expect, it } from 'vitest';
import { note, step, text, world, type Member } from './helpers.ts';

async function run(askerLimits?: object) {
  const w = await world(['A', 'B']);
  const [a, b] = w.members as [Member, Member];
  if (askerLimits) a.config = { ...a.config, limits: askerLimits } as never;
  for (let t = 0; t < 4; t += 1) {
    for (const m of w.members) await step(w, m);
    w.advance(1000);
  }
  const wrote = new Map<string, number>();
  const lat: number[] = [];
  let limited = 0;
  let timeouts = 0;
  for (let t = 0; t < 80; t += 1) {
    if (t < 60) {
      note(a, `k${t}`, 'v');
      wrote.set(`k${t}`, t);
      note(b, `j${t}`, 'v');
    }
    for (const m of w.members) {
      const r = await step(w, m);
      limited += r.dropped['ask-rate-limited'] ?? 0;
      timeouts += r.events.filter((e) => e.code === 'round-timeout').length;
    }
    for (const [k, t0] of [...wrote]) {
      if (text(b, k) !== undefined) {
        lat.push(t - t0);
        wrote.delete(k);
      }
    }
    w.advance(1000);
  }
  return { undelivered: wrote.size, max: Math.max(...lat), limited, timeouts };
}

describe('sync: ask cadence against the answerer window', () => {
  it('two honest devices writing every second converge fast, nothing is dropped', async () => {
    const r = await run();
    expect(r.undelivered).toBe(0);
    expect(r.limited).toBe(0);
    expect(r.timeouts).toBe(0);
    expect(r.max).toBeLessThanOrEqual(5);
  }, 120000);

  it('a peer that ignores the window is still limited by the answerer', async () => {
    const r = await run({ maxAsksPerWindow: 1000 });
    expect(r.limited).toBeGreaterThan(0);
  }, 120000);
});
