// docs/sync.md "SyncState must live across steps": an app that makes a fresh `newSyncState()` for every
// step never receives anything (an ask is answered in a LATER step, and the round is looked up in the state),
// and the only sign is the event `stale-round` in the reports. A kept state converges.
import { describe, expect, it } from 'vitest';
import { newSyncState } from '../../src/sync/index.ts';
import { APP, note, step, text, world } from './helpers.ts';

const run = async (fresh: boolean) => {
  const w = await world(['A', 'B']);
  const [a, b] = w.members as [(typeof w.members)[0], (typeof w.members)[0]];
  note(a, 'n1', 'hello');
  let stale = 0;
  for (let i = 0; i < 20; i += 1) {
    for (const m of [a, b]) {
      if (fresh) m.state = newSyncState(APP);
      const report = await step(w, m);
      stale += report.events.filter((e) => e.code === 'stale-round').length;
    }
    w.advance(1000);
  }
  return { b, stale };
};

describe('SyncState lives across steps (docs/sync.md)', () => {
  it('a kept state converges', async () => {
    const { b } = await run(false);
    expect(text(b, 'n1')).toBe('hello');
  });

  it('a state made fresh at every step receives nothing and shows `stale-round` events', async () => {
    const { b, stale } = await run(true);
    expect(text(b, 'n1')).toBeUndefined();
    expect(stale).toBeGreaterThan(0);
  });
});
