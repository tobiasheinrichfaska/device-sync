// Audit 53: rotateGroup audience of the grants that were really made, whole-call refusals, acceptGrant self-removed.
import { describe, expect, it } from 'vitest';
import { acceptGrant, issueGrants, needsRotation, rotateGroup } from '../../src/group/index.ts';
import { APP, fresh, seeded, world } from './helpers.ts';

describe('audit 53: rotateGroup and issueGrants', () => {
  it('a recipient whose grant cannot be sealed is skipped and not in the audience', async () => {
    const w = await world(['A', 'B', 'C']);
    const [a, , c] = w.devs;
    const trust = await w.trustOf(a!);
    const broken = {
      ...trust,
      trusted: trust.trusted.map((d) => (d.device === c!.id ? { ...d, dh: 'AAAA' } : d)),
    };
    const r = await rotateGroup({
      appId: APP,
      own: w.own(a!),
      trust: broken,
      state: fresh(),
      random: seeded(3),
    });
    if (!r.ok) throw new Error(r.reason);
    expect(r.skipped).toEqual([c!.id]);
    expect(r.grants.map((g) => g.to)).not.toContain(c!.id);
    expect(r.state.keys[0]!.audience).not.toContain(c!.id);
    expect(needsRotation(r.state, trust).missing).toContain(c!.id);
  });

  it('an unusable own agreement key refuses the whole call', async () => {
    const w = await world(['A', 'B']);
    const [a] = w.devs;
    const trust = await w.trustOf(a!);
    const own = { ...w.own(a!), agreement: {} as CryptoKeyPair };
    const rot = await rotateGroup({ appId: APP, own, trust, state: fresh(), random: seeded(4) });
    expect(rot).toEqual({ ok: false, reason: 'bad-own' });
    const good = await rotateGroup({
      appId: APP,
      own: w.own(a!),
      trust,
      state: fresh(),
      random: seeded(5),
    });
    if (!good.ok) throw new Error(good.reason);
    const issued = await issueGrants({
      appId: APP,
      own,
      trust,
      state: good.state,
      random: seeded(6),
      to: [w.devs[1]!.id],
      which: 'current',
    });
    expect(issued).toEqual({ ok: false, reason: 'bad-own' });
  });

  it('acceptGrant refuses a grant on a removed device', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.devs;
    const rot = await rotateGroup({
      appId: APP,
      own: w.own(a!),
      trust: await w.trustOf(a!),
      state: fresh(),
      random: seeded(7),
    });
    if (!rot.ok) throw new Error(rot.reason);
    const trust = { ...(await w.trustOf(b!)), selfRemoved: true };
    const r = await acceptGrant({
      appId: APP,
      own: w.own(b!),
      trust,
      state: fresh(),
      file: rot.grants[0]!.file,
    });
    expect(r).toEqual({ ok: false, reason: 'self-removed' });
  });
});
