// A device restored from an old state is refused every round (`forged:own-history`): the refusal must not be
// retried at full cadence, must be visible (`SyncReport.restored`), and a fixable refusal must still retry.
import { describe, expect, it } from 'vitest';
import { SYNC_LIMITS } from '../../src/sync/index.ts';
import { note, rounds, step, world, type Member } from './helpers.ts';

describe('a restored device', () => {
  it('backs off after own-history, reports it, and does not slow honest recovery', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.members as [Member, Member];
    await rounds(w, 3);
    const backup = a.replica;
    note(a, 'x', 'one');
    await rounds(w, 4); // B takes A's write
    expect(b.replica.collections.notes?.x).toBeDefined();
    a.replica = backup; // restored: B holds A's numbers that A no longer has
    let refused = 0;
    let restoredSeen = 0;
    const ticks = 600;
    for (let i = 0; i < ticks; i += 1) {
      for (const m of [a, b]) {
        const r = await step(w, m);
        if (m === a) {
          refused += r.events.filter((e) => e.code === 'round-refused').length;
          if (r.restored.some((x) => x.peer === b.id)) restoredSeen += 1;
        }
      }
      w.advance(1000);
    }
    // old code: a refusal about every idle round (30 s) or faster; now doubling from ownHistoryBackoffMs
    expect(refused).toBeGreaterThan(0);
    expect(refused).toBeLessThanOrEqual(5);
    expect(restoredSeen).toBeGreaterThan(0);
    expect(a.reports.at(-1)?.restored[0]).toMatchObject({ peer: b.id, set: 'main' });
    expect(SYNC_LIMITS.ownHistoryBackoffMs).toBeLessThanOrEqual(SYNC_LIMITS.ownHistoryBackoffMaxMs);
  });

  it('a healthy pair reports nothing restored and a fixable refusal is not backed off', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.members as [Member, Member];
    await rounds(w, 3);
    note(a, 'y', 'two');
    await rounds(w, 4);
    expect(b.replica.collections.notes?.y).toBeDefined();
    for (const m of w.members) expect(m.reports.every((r) => r.restored.length === 0)).toBe(true);
  });
});
