import { describe, expect, it } from 'vitest';
import {
  addGroupKey,
  emptyGroupState,
  pruneGroup,
  readGroupState,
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
        const n = 1 + Math.floor(rnd() * 3);
        const epoch = 1 + Math.floor(rnd() * 2);
        // one key has one author (its grant is signed); claims of several authors for one key: see docs
        const author = ['a', 'b', 'c'][(n + epoch) % 3] as string;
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

describe('one author cannot fill an epoch (maxPerAuthor)', () => {
  it('nine keys of one author leave room for an honest author, in any arrival order', () => {
    const rnd = prng(11);
    const evil = Array.from({ length: 9 }, (_, i) => key(1, 'evil', i + 1));
    const honest = key(1, 'honest', 50);
    const base = storeGroupState(APP, feed([...evil, honest]));
    const s = feed([...evil, honest]);
    expect(s.keys.filter((k) => k.author === 'evil')).toHaveLength(2);
    expect(s.keys.filter((k) => k.author === 'evil').map((k) => k.key)).toEqual(
      [evil[0]!.key, evil[1]!.key].sort(),
    );
    expect(s.keys.some((k) => k.author === 'honest')).toBe(true);
    for (let run = 0; run < 200; run++) {
      const pool = [...evil, honest].sort(() => rnd() - 0.5);
      expect(storeGroupState(APP, feed(pool))).toBe(base);
    }
  });
  it('a lower key replaces the highest of the author, a higher one is refused', () => {
    let s = feed([key(1, 'a', 5), key(1, 'a', 6)]);
    expect(addGroupKey(s, key(1, 'a', 7))).toEqual({ ok: false, reason: 'epoch-full' });
    const r = addGroupKey(s, key(1, 'a', 4));
    expect(r).toMatchObject({ ok: true, change: 'added' });
    if (r.ok) s = r.state;
    expect(s.keys).toHaveLength(2);
  });
});

describe('stored state with duplicates', () => {
  it('refuses one key under two authors and three keys of one author in an epoch', async () => {
    const dup = { ...emptyGroupState('main'), keys: [key(1, 'a', 1), key(1, 'b', 1)] };
    expect(await readGroupState(APP, storeGroupState(APP, dup))).toBeUndefined();
    const three = { ...emptyGroupState('main'), keys: [1, 2, 3].map((n) => key(1, 'a', n)) };
    expect(await readGroupState(APP, storeGroupState(APP, three))).toBeUndefined();
    const ok = { ...emptyGroupState('main'), keys: [1, 2].map((n) => key(1, 'a', n)) };
    expect(await readGroupState(APP, storeGroupState(APP, ok))).toBeDefined();
  });
});
