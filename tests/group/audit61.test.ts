// Audit 61: issueGrants does not forward a key whose author is removed (acceptGrant would refuse it);
// rotateAfterRemoval on an empty state answers no-key.
import { describe, expect, it } from 'vitest';
import { acceptGrant, issueGrants, needsRotation, rotateGroup } from '../../src/group/index.ts';
import { rotateAfterRemoval } from '../../src/sync/index.ts';
import { APP, fresh, seeded, world } from './helpers.ts';

describe('audit 61', () => {
  it('a key authored by a removed device is not forwarded and the audience does not grow', async () => {
    const w = await world(['A', 'B', 'C']);
    const [a, b, c] = w.devs;
    const trust = await w.trustOf(a!);
    // B authors a key for A and B only.
    const rot = await rotateGroup({
      appId: APP,
      own: w.own(b!),
      trust: { ...trust, trusted: trust.trusted.filter((d) => d.device !== c!.id) },
      state: fresh(),
      random: seeded(1),
    });
    if (!rot.ok) throw new Error(rot.reason);
    const stateB = rot.state;
    expect(stateB.keys[0]!.author).toBe(b!.id);
    const removedB = {
      ...trust,
      removed: [b!.id],
      trusted: trust.trusted.filter((d) => d.device !== b!.id),
    };
    for (const which of ['current', 'all'] as const) {
      const out = await issueGrants({
        appId: APP,
        own: w.own(a!),
        trust: removedB,
        state: stateB,
        to: [c!.id],
        which,
        random: seeded(2),
      });
      if (!out.ok) throw new Error(out.reason);
      expect(out.grants).toEqual([]);
      expect(out.skipped).toEqual([c!.id]);
      expect(out.state.keys[0]!.audience).not.toContain(c!.id);
      expect(needsRotation(out.state, removedB).missing).toContain(c!.id);
    }
    // A rotation after the removal makes a key authored by a live device that is forwarded and accepted.
    const next = await rotateGroup({
      appId: APP,
      own: w.own(a!),
      trust: removedB,
      state: stateB,
      random: seeded(3),
    });
    if (!next.ok) throw new Error(next.reason);
    expect(next.grants.map((g) => g.to)).toContain(c!.id);
    const acc = await acceptGrant({
      appId: APP,
      own: w.own(c!),
      trust: await w.trustOf(c!).then((t) => ({ ...t, removed: [b!.id] })),
      state: fresh(),
      file: next.grants.find((g) => g.to === c!.id)!.file,
    });
    expect(acc.ok).toBe(true);
  });

  it('rotateAfterRemoval on an empty state answers no-key', async () => {
    const w = await world(['A', 'B']);
    const [a] = w.devs;
    const trust = await w.trustOf(a!);
    const out = await rotateAfterRemoval({
      appId: APP,
      own: w.own(a!),
      trust: trust as never,
      state: fresh(),
      random: seeded(4),
    });
    expect(out).toEqual({ ok: false, reason: 'no-key' });
  });
});
