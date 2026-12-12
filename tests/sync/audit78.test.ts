// Audit 78: a snapshot over `maxSnapshotsPerStep` is kept and judged in a later step; it is not lost with the wait
// still open (before, the asker stayed uncaught-up for a whole `snapshotWindowMs`).
import { describe, expect, it } from 'vitest';
import { rounds } from './helpers.ts';
import { scenario } from './helpers-snapshot.ts';

describe('audit 78: snapshot over the per-step cap', () => {
  it('is judged in a later step instead of being dropped', async () => {
    const s = await scenario();
    s.d.config = { ...s.d.config, limits: { maxSnapshotsPerStep: 0 } };
    await rounds(s.w, 14, [s.c, s.d]);
    expect(s.d.reports.flatMap((r) => r.caughtUp)).toHaveLength(0);
    expect(s.d.replica.base).toBeUndefined();
    const { limits: _drop, ...rest } = s.d.config;
    s.d.config = rest;
    await rounds(s.w, 60, [s.c, s.d]);
    expect(s.d.reports.flatMap((r) => r.caughtUp)).toHaveLength(1);
    expect(s.d.replica.base).toBeDefined();
  }, 60000);
});
