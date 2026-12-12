// Audit 66: a snapshot packet while SyncConfig.snapshot is unset is noted as `snapshot-disabled`
// (as the docs say), not `stale-round`.
import { describe, expect, it } from 'vitest';
import { sealFile } from '../../src/core/index.ts';
import { queueFile, totals, writeSnapshotPacket } from '../../src/sync/index.ts';
import { APP, SET, freshRandom, rounds } from './helpers.ts';
import { scenario } from './helpers-snapshot.ts';

describe('audit 66: snapshot packet without snapshot config', () => {
  it('is noted as snapshot-disabled, not stale-round', async () => {
    const s = await scenario({ snapshotD: null });
    // baseline: what the scenario itself notes without the crafted packet
    await rounds(s.w, 3, [s.c, s.d]);
    const base = { ...totals(s.d.state) };
    const sealed = await sealFile({
      appId: APP,
      own: { device: s.c.id, agreement: s.c.keys.agreement },
      to: { device: s.d.id, dh: s.d.intro.dh },
      payload: writeSnapshotPacket(APP, '0123456789abcdef', SET, {} as never),
      random: freshRandom(7)(12),
    });
    if (!sealed.ok) throw new Error(sealed.reason);
    const q = queueFile(s.c.config, s.c.state, s.d.id, sealed.file, s.w.now());
    if (!q.ok) throw new Error(q.reason);
    await rounds(s.w, 3, [s.c, s.d]);
    expect(totals(s.d.state)['snapshot-disabled'] ?? 0).toBe((base['snapshot-disabled'] ?? 0) + 1);
    expect(totals(s.d.state)['stale-round'] ?? 0).toBe(base['stale-round'] ?? 0);
    expect(totals(s.d.state)['bad-packet'] ?? 0).toBe(base['bad-packet'] ?? 0);
  });
});
