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

describe('GR2: one author per (epoch, key id)', () => {
  it('a copy under another author is refused, so an epoch cannot be filled with fake authors', () => {
    let s: GroupState = emptyGroupState('main');
    s = (addGroupKey(s, key(1, 'm', 'kid-x')) as { state: GroupState }).state;
    for (const fake of ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h']) {
      expect(addGroupKey(s, key(1, fake, 'kid-x'))).toEqual({ ok: false, reason: 'duplicate-key' });
    }
    expect(s.keys).toHaveLength(1);
    expect(s.keys[0]?.author).toBe('m');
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
