import { describe, expect, it } from 'vitest';
import {
  acceptGrant,
  addGroupKey,
  emptyGroupState,
  GROUP_LIMITS,
  issueGrants,
  pruneGroup,
  readGroupState,
  rotateGroup,
  storeGroupState,
  type GroupKey,
  type GroupState,
} from '../../src/group/index.ts';
import { APP, deliver, fresh, prng, seeded, world } from './helpers.ts';

const key = (epoch: number, author: string, n: number, audience = [author]): GroupKey => ({
  epoch,
  author,
  kid: `kid-${epoch}-${n}`,
  key: Buffer.alloc(32, n).toString('base64url'),
  audience,
});

type D5 = Awaited<ReturnType<typeof world>>['devs'][number];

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

// A key as a SIGNER delivered it: `author` is only the claim, `signer` the authenticated device.
const claim = (epoch: number, author: string, n: number, signer: string): GroupKey => ({
  ...key(epoch, author, n),
  signers: [signer],
});

describe('one signer cannot fill an epoch or evict a held key (own and forwarded allowances)', () => {
  const junkOf = (signer: string, base: number, count: number, claimed?: string): GroupKey[] =>
    Array.from({ length: count }, (_, i) => claim(1, claimed ?? 'h', base + i, signer));

  it('a compromised signer forging the honest author cannot evict the honest key (low-text junk)', () => {
    const honest = claim(1, 'h', 50, 'h');
    let s = feed([honest]);
    // the junk claims author 'h' but is signed by 'x': forwarded class, 8 of them fit, not the 9th
    const results = Array.from({ length: 10 }, (_, i) => claim(1, 'h', 1 + i, 'x')).map((j) => {
      const r = addGroupKey(s, j);
      if (r.ok) s = r.state;
      return r.ok ? 'ok' : r.reason;
    });
    expect(results).toEqual([...Array(8).fill('ok'), 'epoch-full', 'epoch-full']);
    expect(s.keys.some((k) => k.kid === honest.kid)).toBe(true);
    expect(addGroupKey(s, honest)).toMatchObject({ ok: true, change: 'same' });
    expect(addGroupKey(s, claim(1, 'h', 60, 'h'))).toMatchObject({ ok: true, change: 'added' });
  });

  it('a held key is never evicted: honest key first or last, junk in any order', () => {
    const rnd = prng(21);
    const honest = claim(1, 'h', 50, 'h');
    const junk = [...junkOf('x', 1, 8), ...junkOf('y', 20, 6)]; // 14 junk + the honest key fit in 16
    for (let run = 0; run < 200; run++) {
      const s = feed([honest, ...junk].sort(() => rnd() - 0.5));
      expect(s.keys.some((k) => k.kid === honest.kid)).toBe(true);
      expect(s.keys.length).toBeLessThanOrEqual(GROUP_LIMITS.maxPerEpoch);
    }
  });

  it('bound arithmetic: one signer takes at most 2 + 8 of 16, two compromised signers fill an epoch', () => {
    const own = ['p', 'p', 'p'].map((sg, i) => claim(1, sg, 100 + i, sg));
    const fwd = junkOf('p', 1, 10);
    const one = feed([...own, ...fwd]);
    expect(one.keys).toHaveLength(10); // 2 own + 8 forwarded, nothing more
    expect(one.keys.filter((k) => k.author === 'p')).toHaveLength(2);
    // a second compromised signer fills 6 more; the honest signer's own keys find no room, so two
    // signers are enough to fill an epoch (availability, not secrecy), but never to evict
    const two = feed([...own, ...fwd, ...junkOf('q', 30, 10), ...junkOf('q', 90, 3, 'q')]);
    expect(two.keys).toHaveLength(16);
    expect(addGroupKey(two, claim(1, 'h', 99, 'h'))).toEqual({ ok: false, reason: 'epoch-full' });
    for (const k of one.keys) expect(two.keys.some((x) => x.kid === k.kid)).toBe(true);
    // one compromised signer alone leaves room for honest rotations
    expect(addGroupKey(one, claim(1, 'h', 90, 'h'))).toMatchObject({ ok: true });
  });

  it('honest concurrent rotations A, B, C then a forwarder D: E holds all three keys (reported scenario)', async () => {
    const w = await world(['A', 'B', 'C', 'D', 'E']);
    const [a, b, c, d, e] = w.devs as [D5, D5, D5, D5, D5];
    const states = new Map<string, GroupState>();
    for (const [i, r] of [a, b, c].entries()) {
      const rot = await rotateGroup({
        appId: APP,
        own: w.own(r),
        trust: await w.trustOf(r),
        state: fresh(),
        random: seeded(10 + i),
      });
      if (!rot.ok) throw new Error('rotate');
      const out = await deliver(
        w,
        states,
        rot.grants.filter((g) => g.to === d.id),
      );
      expect(out.get(d.id)).toBe('ok');
    }
    const ds = states.get(d.id)!;
    expect(ds.keys).toHaveLength(3);
    const iss = await issueGrants({
      appId: APP,
      own: w.own(d),
      trust: await w.trustOf(d),
      state: ds,
      to: [e.id],
      which: 'all',
      random: seeded(99),
    });
    if (!iss.ok) throw new Error('issue');
    const out: string[] = [];
    let es = fresh();
    for (const g of iss.grants) {
      const r = await acceptGrant({
        appId: APP,
        own: w.own(e),
        trust: await w.trustOf(e),
        state: es,
        file: g.file,
      });
      out.push(r.ok ? 'ok' : r.reason);
      if (r.ok) es = r.state;
    }
    expect(out).toEqual(['ok', 'ok', 'ok']);
    expect(es.keys.map((k) => k.kid).sort()).toEqual(ds.keys.map((k) => k.kid).sort());
  });

  it('a device repeats its own rotation three times: still capped (own allowance 2), forwarded not affected', () => {
    const s = feed([1, 2, 3].map((n) => claim(1, 'p', n, 'p')));
    expect(s.keys).toHaveLength(2);
    expect(addGroupKey(s, claim(1, 'a', 9, 'p'))).toMatchObject({ ok: true, change: 'added' });
  });

  it('seeded shuffles of a hostile mix: no held key is lost, the epoch never exceeds its bound', () => {
    const rnd = prng(77);
    const pool = [
      ...junkOf('x', 1, 12),
      ...junkOf('y', 30, 12, 'y'),
      ...junkOf('z', 60, 12, 'q'),
      claim(1, 'h', 200, 'h'),
    ];
    for (let run = 0; run < 100; run++) {
      const s = feed([...pool].sort(() => rnd() - 0.5));
      expect(s.keys.length).toBeLessThanOrEqual(GROUP_LIMITS.maxPerEpoch);
      for (const sg of ['x', 'y', 'z']) {
        expect(s.keys.filter((k) => k.signers?.includes(sg)).length).toBeLessThanOrEqual(
          GROUP_LIMITS.maxPerSigner + GROUP_LIMITS.maxPerSignerForwarded,
        );
      }
    }
  });

  it('a relabel (the same key under a lower author claim) never drops a held key', () => {
    const k3 = claim(1, 'c', 3, 'c');
    let s = feed([claim(1, 'b', 1, 'b'), claim(1, 'b', 2, 'b'), k3]);
    expect(s.keys).toHaveLength(3);
    const r = addGroupKey(s, { ...k3, author: 'a', audience: ['a', 'c'], signers: ['x'] });
    expect(r).toMatchObject({ ok: true, change: 'audience' });
    if (r.ok) s = r.state;
    expect(s.keys).toHaveLength(3);
    expect(s.keys.find((k) => k.kid === k3.kid)).toMatchObject({
      author: 'a',
      signers: ['c', 'x'],
    });
  });

  it('two claims for one key give one state in either order (the reported pair of orders)', () => {
    const o1 = [
      claim(1, 'a', 1, 'a'),
      claim(1, 'a', 3, 'a'),
      claim(1, 'a', 4, 'b'),
      claim(1, 'c', 4, 'c'),
    ];
    const o2 = [o1[0]!, o1[1]!, o1[3]!, o1[2]!];
    const x = feed(o1);
    expect(x.keys).toHaveLength(3);
    expect(x.keys.find((k) => k.kid === 'kid-1-4')).toMatchObject({ author: 'a' });
    expect(storeGroupState(APP, x)).toBe(storeGroupState(APP, feed(o2)));
  });

  it('seeded shuffles below the bounds: every claim of every key in any order gives one state', () => {
    const rnd = prng(33);
    for (let run = 0; run < 300; run++) {
      const claims: GroupKey[] = [];
      // per (epoch, signer): the distinct keys it delivers, at most 2 so no bound is ever reached
      const delivered = new Map<string, Set<number>>();
      for (let i = 0; i < 10; i++) {
        const epoch = 1 + Math.floor(rnd() * 2);
        const n = 1 + Math.floor(rnd() * 4);
        const sg = ['p', 'q', 'r', 's', 't', 'u'][Math.floor(rnd() * 6)] as string;
        const au = ['a', 'b', 'c'][Math.floor(rnd() * 3)] as string;
        const set = delivered.get(`${epoch}${sg}`) ?? new Set<number>();
        if (!set.has(n) && set.size >= 2) continue;
        set.add(n);
        delivered.set(`${epoch}${sg}`, set);
        claims.push({ ...key(epoch, au, n * 10 + epoch, [au, 'm']), signers: [sg] });
      }
      const base = storeGroupState(APP, feed(claims));
      for (let k = 0; k < 4; k++) {
        const shuffled = [...claims].sort(() => rnd() - 0.5);
        expect(storeGroupState(APP, feed(shuffled))).toBe(base);
      }
    }
  });

  it('own rotation and a real accepted grant carry the signer', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.devs as [(typeof w.devs)[0], (typeof w.devs)[0]];
    const r = await rotateGroup({
      appId: APP,
      own: w.own(a),
      trust: await w.trustOf(a),
      state: fresh(),
      random: seeded(1),
    });
    if (!r.ok) throw new Error('rotate');
    expect(r.state.keys[0]!.signers).toEqual([a.id]);
    const acc = await acceptGrant({
      appId: APP,
      own: w.own(b),
      trust: await w.trustOf(b),
      state: fresh(),
      file: r.grants[0]!.file,
    });
    expect(acc).toMatchObject({ ok: true });
    if (acc.ok) expect(acc.state.keys[0]!.signers).toEqual([a.id]);
  });
});

describe('stored state', () => {
  const sign = (k: GroupKey, signers: string[]): GroupKey => ({ ...k, signers });
  it('refuses one key under two authors, a signer over its cap and an empty signers member', async () => {
    const dup = { ...emptyGroupState('main'), keys: [key(1, 'a', 1), key(1, 'b', 1)] };
    expect(await readGroupState(APP, storeGroupState(APP, dup))).toBeUndefined();
    const three = {
      ...emptyGroupState('main'),
      keys: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11].map((n) => sign(key(1, 'a', n), ['x'])),
    };
    expect(await readGroupState(APP, storeGroupState(APP, three))).toBeUndefined();
    const ok = {
      ...emptyGroupState('main'),
      keys: [1, 2].map((n) => sign(key(1, 'a', n), ['x'])),
    };
    expect(await readGroupState(APP, storeGroupState(APP, ok))).toBeDefined();
    const empty = storeGroupState(APP, {
      ...emptyGroupState('main'),
      keys: [key(1, 'a', 1)],
    }).replace('"audience":["a"]}', '"audience":["a"],"signers":[]}');
    expect(empty).toContain('"signers":[]');
    expect(await readGroupState(APP, empty)).toBeUndefined();
  });

  it('a state written before signers existed (three keys of one author, no signers) still reads', async () => {
    const old = { ...emptyGroupState('main'), keys: [1, 2, 3].map((n) => key(1, 'a', n)) };
    const text = storeGroupState(APP, old);
    expect(text).not.toContain('signers');
    const back = await readGroupState(APP, text);
    expect(back?.keys).toHaveLength(3);
    expect(storeGroupState(APP, back!)).toBe(text);
  });
});
