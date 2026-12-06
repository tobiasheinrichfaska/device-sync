import { describe, expect, it } from 'vitest';
import {
  addGroupKey,
  emptyGroupState,
  pruneGroup,
  rotateGroup,
  storeGroupState,
  type GroupKey,
  type GroupState,
} from '../../src/group/index.ts';
import { APP, fresh, prng, seeded, world } from './helpers.ts';

const key = (epoch: number, author: string, n: number, audience = [author]): GroupKey => ({
  epoch,
  author,
  kid: `kid-${epoch}-${n}`,
  key: Buffer.alloc(32, n).toString('base64url'),
  audience,
});

const feed = (keys: readonly GroupKey[]): GroupState => {
  let s = emptyGroupState('main');
  for (const k of keys) {
    const r = addGroupKey(s, k);
    if (r.ok) s = r.state;
  }
  return s;
};

describe('two keys of one author and epoch (a repeated rotation)', () => {
  it('both are kept and the state does not depend on arrival order (seeded shuffles of hostile mixes)', () => {
    const rnd = prng(7);
    for (let run = 0; run < 400; run++) {
      const pool: GroupKey[] = [];
      for (let i = 0; i < 6; i++) {
        const author = ['a', 'b', 'c'][Math.floor(rnd() * 3)] as string;
        const n = 1 + Math.floor(rnd() * 3);
        const epoch = 1 + Math.floor(rnd() * 2);
        pool.push(
          key(epoch, author, n * 10 + epoch, [
            author,
            ['x', 'y', 'z'][Math.floor(rnd() * 3)] as string,
          ]),
        );
      }
      const shuffled = [...pool].sort(() => rnd() - 0.5);
      expect(storeGroupState(APP, feed(shuffled))).toBe(storeGroupState(APP, feed(pool)));
    }
  });

  it('a real double rotation from one state: both keys are held by every device in any order', async () => {
    const w = await world(['A', 'B']);
    const a = w.devs[0]!;
    const rot = async (seed: number) => {
      const r = await rotateGroup({
        appId: APP,
        own: w.own(a),
        trust: await w.trustOf(a),
        state: fresh(),
        random: seeded(seed),
      });
      if (!r.ok) throw new Error('rotate');
      return r.state.keys[0] as GroupKey;
    };
    const k1 = await rot(1);
    const k2 = await rot(2);
    expect(k1.kid).not.toBe(k2.kid);
    const x = feed([k1, k2]);
    const y = feed([k2, k1]);
    expect(x.keys).toHaveLength(2);
    expect(storeGroupState(APP, x)).toBe(storeGroupState(APP, y));
  });
});

describe('the first epoch of an empty state', () => {
  it('a first grant at the top epoch is refused, a plausible large one is accepted', () => {
    const top = 4_294_967_295;
    expect(addGroupKey(emptyGroupState('main'), key(top, 'a', 1))).toEqual({
      ok: false,
      reason: 'epoch-jump',
    });
    expect(addGroupKey(emptyGroupState('main'), key(5000, 'a', 1))).toMatchObject({ ok: true });
    expect(addGroupKey(emptyGroupState('main'), key(1_048_577, 'a', 1))).toMatchObject({
      ok: false,
    });
  });

  it('the state stays rotatable and prunable after a refused first grant', () => {
    const s = feed([key(4_294_967_295, 'a', 1), key(3, 'a', 2)]);
    expect(s.keys.map((k) => k.epoch)).toEqual([3]);
    expect(pruneGroup(s, 10).keys).toHaveLength(1);
  });
});
