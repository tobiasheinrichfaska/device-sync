// Audit 89 (sync): a lone surrogate in the notice slot, and a stand memory under an app's own device id rule.
import { describe, expect, it } from 'vitest';
import {
  makeExchangeFile,
  readStandMemory,
  rememberStand,
  EMPTY_STANDS,
} from '../../src/sync/index.ts';
import { world, type Member } from './helpers.ts';

describe('audit 89', () => {
  it('a notice with a lone surrogate is refused when made', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.members as [Member, Member];
    const made = await makeExchangeFile(
      { ...a.config, sets: { plan: {} }, post: {} },
      { to: b.id, replica: a.replica, notice: 'a\ud800b', nowMs: 1_800_000_000_000 },
    );
    expect(made).toMatchObject({ ok: false, reason: 'bad-input' });
  });

  it('readStandMemory takes the app device id predicate', () => {
    const id = 'dev' + 'x'.repeat(100);
    const m = rememberStand(EMPTY_STANDS, 'peer', 'main', { [id]: 3 });
    const stored: unknown = JSON.parse(JSON.stringify(m));
    expect(readStandMemory(stored)).toBeUndefined();
    expect(readStandMemory(stored, { deviceId: (d) => d.length <= 200 })).toBeDefined();
  });

  it('rememberStand keeps at most as many data sets per peer as the reader takes (audit 91)', () => {
    let m = EMPTY_STANDS;
    for (let i = 0; i < 30; i += 1) m = rememberStand(m, 'peer', `set${i}`, { a: i });
    const back = readStandMemory(JSON.parse(JSON.stringify(m)));
    expect(back).toBeDefined();
    expect(Object.keys(back?.peer ?? {})).toContain('set29');
    expect(Object.keys(back?.peer ?? {})).not.toContain('set0');
  });
});
