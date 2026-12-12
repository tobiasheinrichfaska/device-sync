// Audit 50: grants issued to several recipients at once carry one audience that names all of them.
import { describe, expect, it } from 'vitest';
import { issueGrants, needsRotation, type GroupState } from '../../src/group/index.ts';
import { deliver, seeded, world, APP } from './helpers.ts';
import { rotateGroup } from '../../src/group/index.ts';
import { enter, opts } from '../trust/helpers.ts';

describe('audit 50: one audience for all recipients of one issue', () => {
  it('each recipient lists the other as a holder', async () => {
    const w = await world(['A', 'B']);
    const a = w.devs[0]!;
    const r = await rotateGroup({
      appId: APP,
      own: w.own(a),
      trust: await w.trustOf(a),
      state: (await import('./helpers.ts')).fresh(),
      random: seeded(1),
    });
    if (!r.ok) throw new Error(r.reason);
    const j = (await world(['J'])).devs[0]!;
    const k = (await world(['K'])).devs[0]!;
    w.replica = await enter(w.admin, w.replica, j, 'member', opts());
    w.replica = await enter(w.admin, w.replica, k, 'member', opts());
    const trust = await w.trustOf(a);
    const issued = await issueGrants({
      appId: APP,
      own: w.own(a),
      trust,
      state: r.state,
      to: [j.id, k.id],
      which: 'current',
      random: seeded(2),
    });
    if (!issued.ok) throw new Error(issued.reason);
    const states = new Map<string, GroupState>();
    await deliver({ ...w, devs: [...w.devs, j, k] } as typeof w, states, issued.grants);
    for (const d of [j, k]) {
      const st = states.get(d.id)!;
      expect(needsRotation(st, trust).missing).not.toContain(j.id);
      expect(needsRotation(st, trust).missing).not.toContain(k.id);
    }
  });
});
