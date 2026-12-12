// Audit regressions: one author per (epoch, key id); a rotation into a full state is answered
// `prune-first` and evicts nothing.
import { describe, expect, it } from 'vitest';
import {
  addGroupKey,
  emptyGroupState,
  pruneGroup,
  rotateGroup,
  type GroupKey,
  type GroupState,
} from '../../src/group/index.ts';
import { APP, fresh, seeded, world } from './helpers.ts';

const key = (epoch: number, author: string, kid: string, n = 1): GroupKey => ({
  epoch,
  author,
  kid,
  key: Buffer.alloc(32, n).toString('base64url'),
  audience: [author],
});

describe('GR2: one entry per (epoch, key id), whoever claims to be its author', () => {
  it('copies under other authors never fill an epoch: one entry, lowest author, united audience', () => {
    let s: GroupState = emptyGroupState('main');
    s = (addGroupKey(s, key(1, 'm', 'kid-x')) as { state: GroupState }).state;
    for (const fake of ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h']) {
      const r = addGroupKey(s, key(1, fake, 'kid-x'));
      if (!r.ok) throw new Error(r.reason);
      s = r.state;
    }
    expect(s.keys).toHaveLength(1);
    expect(s.keys[0]?.author).toBe('a');
    expect(s.keys[0]?.audience).toEqual(['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'm']);
  });

  it('the result does not depend on the arrival order of grants for one key (audit W2)', () => {
    const copies = [
      key(1, 'c', 'kid-x'),
      { ...key(1, 'a', 'kid-x'), audience: ['a', 'z'] },
      { ...key(1, 'b', 'kid-x'), audience: ['b', 'c'] },
      key(1, 'd', 'kid-y', 2),
    ];
    const perms = (xs: GroupKey[]): GroupKey[][] =>
      xs.length <= 1
        ? [xs]
        : xs.flatMap((x, i) =>
            perms([...xs.slice(0, i), ...xs.slice(i + 1)]).map((p) => [x, ...p]),
          );
    const finals = new Set<string>();
    for (const order of perms(copies)) {
      let s: GroupState = emptyGroupState('main');
      for (const k of order) {
        const r = addGroupKey(s, k);
        if (!r.ok) throw new Error(r.reason);
        s = r.state;
      }
      finals.add(JSON.stringify(s));
    }
    expect(finals.size).toBe(1);
    const state = JSON.parse([...finals][0] as string) as GroupState;
    expect(state.keys.map((k) => [k.kid, k.author])).toEqual([
      ['kid-x', 'a'],
      ['kid-y', 'd'],
    ]);
  });

  it('honest forwarding (same author) and concurrent rotations (different kids) still work', () => {
    let s: GroupState = emptyGroupState('main');
    s = (addGroupKey(s, key(1, 'm', 'kid-x')) as { state: GroupState }).state;
    expect(addGroupKey(s, { ...key(1, 'm', 'kid-x'), audience: ['m', 'n'] })).toMatchObject({
      ok: true,
      change: 'audience',
    });
    const t = addGroupKey(s, key(1, 'a', 'kid-y', 2));
    expect(t).toMatchObject({ ok: true, change: 'added' });
  });
});

describe('GR1: a full state answers prune-first', () => {
  it('rotateGroup refuses with prune-first, evicts nothing, and works after pruneGroup', async () => {
    const w = await world(['A', 'B']);
    const a = w.devs[0]!;
    const limits = { maxKeys: 2 };
    let state = fresh();
    for (let i = 1; i <= 2; i++) {
      const r = await rotateGroup({
        appId: APP,
        own: w.own(a),
        trust: await w.trustOf(a),
        state,
        random: seeded(i),
        limits,
      });
      if (!r.ok) throw new Error(r.reason);
      state = r.state;
    }
    const full = await rotateGroup({
      appId: APP,
      own: w.own(a),
      trust: await w.trustOf(a),
      state,
      random: seeded(9),
      limits,
    });
    expect(full).toEqual({ ok: false, reason: 'prune-first' });
    expect(state.keys).toHaveLength(2);
    const pruned = pruneGroup(state, 2);
    const again = await rotateGroup({
      appId: APP,
      own: w.own(a),
      trust: await w.trustOf(a),
      state: pruned,
      random: seeded(9),
      limits,
    });
    expect(again.ok).toBe(true);
  });
});
