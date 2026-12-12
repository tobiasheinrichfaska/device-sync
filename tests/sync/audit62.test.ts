// audit 62: a file queued for a device that left the roster is noted (`recipient-not-trusted`)
// even when the device had peer state.
import { describe, expect, it } from 'vitest';
import { sealFile } from '../../src/core/index.ts';
import { queueFile } from '../../src/sync/index.ts';
import { APP, freshRandom, note, removeFrom, rounds, step, world, type Member } from './helpers.ts';

describe('sync audit 62', () => {
  it('queueFile to a removed device with peer state is noted and the outbox is gone', async () => {
    const w = await world(['A', 'B', 'C', 'D']);
    const [a, , c] = w.members as [Member, Member, Member, Member];
    note(a, 'n1', 'x');
    await rounds(w, 4);
    expect(a.state.peers.has(c.id)).toBe(true);
    removeFrom(a, c);
    const sealed = await sealFile({
      appId: APP,
      own: { device: a.id, agreement: a.keys.agreement },
      to: { device: c.id, dh: c.intro.dh },
      payload: new TextEncoder().encode('grant'),
      random: freshRandom(3)(12),
    });
    if (!sealed.ok) throw new Error(sealed.reason);
    expect(queueFile(a.config, a.state, c.id, sealed.file, w.now()).ok).toBe(true);
    const before = a.reports.length;
    await step(w, a);
    const events = a.reports.slice(before).flatMap((r) => r.events);
    expect(events.some((e) => e.code === 'recipient-not-trusted' && e.device === c.id)).toBe(true);
    expect(a.state.outbox.has(c.id)).toBe(false);
    expect(a.state.peers.has(c.id)).toBe(false);
  }, 60000);
});
