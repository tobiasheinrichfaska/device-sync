// issueGrants forwards, it does not endorse: a key planted by a removed signer is never revived by a re-issue.
import { describe, expect, it } from 'vitest';
import {
  acceptGrant,
  decryptGroup,
  encryptGroup,
  issueGrants,
  preferredKeyFor,
  rotateGroup,
  type GroupKey,
  type GroupState,
} from '../../src/group/index.ts';
import { addKey } from '../../src/group/state.ts';
import { APP, deliver, fresh, realRandom, seeded, text, world } from './helpers.ts';

describe('re-issuing grants cannot revive a planted key', () => {
  it('which:all by an honest device leaves the planted epoch 1000 unpreferred', async () => {
    const w = await world(['A', 'B', 'C', 'D']);
    const [a, b, c, d] = w.devs as [
      (typeof w.devs)[0],
      (typeof w.devs)[0],
      (typeof w.devs)[0],
      (typeof w.devs)[0],
    ];
    const st = new Map<string, GroupState>();
    const r1 = await rotateGroup({
      appId: APP,
      own: w.own(a),
      trust: await w.trustOf(a),
      state: fresh(),
      random: seeded(1),
    });
    if (!r1.ok) throw new Error(r1.reason);
    st.set(a.id, r1.state);
    await deliver(w, st, r1.grants);
    // B plants epoch 1000 and grants it to C only
    const evil = st.get(b.id)!;
    const fake: GroupState = {
      ...evil,
      keys: [...evil.keys, { ...evil.keys[0]!, epoch: 999, kid: 'x'.repeat(22), author: 'zz' }],
    };
    const plant = await rotateGroup({
      appId: APP,
      own: w.own(b),
      trust: await w.trustOf(b),
      state: fake,
      random: seeded(2),
    });
    if (!plant.ok) throw new Error(plant.reason);
    const acc = await acceptGrant({
      appId: APP,
      own: w.own(c),
      trust: await w.trustOf(c),
      state: st.get(c.id)!,
      file: plant.grants.find((g) => g.to === c.id)!.file,
    });
    if (!acc.ok) throw new Error(acc.reason);
    st.set(c.id, acc.state);
    expect(acc.state.keys.map((k) => k.epoch)).toEqual([1, 1000]);
    await w.remove(b);
    const tc = await w.trustOf(c);
    expect(preferredKeyFor(st.get(c.id)!, tc)?.epoch).toBe(1);
    const iss = await issueGrants({
      appId: APP,
      own: w.own(c),
      trust: tc,
      state: st.get(c.id)!,
      to: [d.id],
      which: 'all',
      random: seeded(3),
    });
    if (!iss.ok) throw new Error(iss.reason);
    expect(preferredKeyFor(iss.state, tc)?.epoch).toBe(1);
    expect(iss.state.keys.find((k) => k.epoch === 1000)?.signers).toEqual([b.id]);
    // D never receives the planted key
    const got = await deliver(w, st, iss.grants);
    expect(got.get(d.id)).toBe('ok');
    expect(st.get(d.id)!.keys.map((k) => k.epoch)).toEqual([1]);
    expect(preferredKeyFor(st.get(d.id)!, await w.trustOf(d))?.epoch).toBe(1);
    // new data of C is under an honest key
    const enc = await encryptGroup({
      appId: APP,
      state: iss.state,
      plaintext: text('x'),
      random: realRandom,
      trust: tc,
    });
    if (!enc.ok) throw new Error('enc');
    expect(enc.epoch).toBe(1);
    expect((await decryptGroup({ appId: APP, state: st.get(d.id)!, text: enc.text })).ok).toBe(
      true,
    );
  });
});

describe('signers do not depend on the delivery path', () => {
  it('the same deliveries in any order give the same state and the same preferred key', () => {
    const mk = (epoch: number, kid: string, signer: string, author: string): GroupKey => ({
      epoch,
      kid,
      author,
      key: kid.padEnd(43, 'k'),
      audience: [...new Set([author, signer])].sort(),
      signers: [signer],
    });
    const people = ['a', 'b', 'c', 'd'];
    let s = 7;
    const rnd = (n: number): number => {
      s = (s * 1103515245 + 12345) & 0x7fffffff;
      return s % n;
    };
    for (let run = 0; run < 100; run++) {
      const deliveries: GroupKey[] = [];
      for (let i = 0; i < 6; i++) {
        const epoch = 1 + rnd(3);
        deliveries.push(mk(epoch, `kid${epoch}${rnd(2)}`, people[rnd(4)]!, people[rnd(4)]!));
      }
      const apply = (order: GroupKey[]): GroupState => {
        let st = fresh();
        for (const k of order) {
          const r = addKey(st, k);
          if (r.ok) st = r.state;
        }
        return st;
      };
      const base = apply(deliveries);
      const removed = people.filter(() => rnd(2) === 0);
      for (let t = 0; t < 5; t++) {
        const order = [...deliveries].sort(() => rnd(3) - 1);
        const other = apply(order);
        expect(other).toEqual(base);
        expect(preferredKeyFor(other, { removed })).toEqual(preferredKeyFor(base, { removed }));
      }
    }
  });
});
