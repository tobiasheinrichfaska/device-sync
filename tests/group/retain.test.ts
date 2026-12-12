// Retain for decrypting, prefer for encrypting: acceptGrant never deletes a held key to make room unless the
// add would fail; the key new data goes under ignores keys that only removed devices delivered.
import { describe, expect, it } from 'vitest';
import {
  acceptGrant,
  decryptGroup,
  encryptGroup,
  MAX_EPOCH,
  needsRotation,
  preferredKeyFor,
  rotateGroup,
  type GroupState,
} from '../../src/group/index.ts';
import { APP, fresh, realRandom, seeded, show, text, world } from './helpers.ts';

const perms = <T>(xs: T[]): T[][] =>
  xs.length <= 1
    ? [xs]
    : xs.flatMap((x, i) => perms([...xs.slice(0, i), ...xs.slice(i + 1)]).map((p) => [x, ...p]));

async function setup() {
  const w = await world(['A', 'B', 'C']);
  const [a, b, c] = w.devs;
  const mk = async (dv: typeof a, state: GroupState, seed: number) => {
    const r = await rotateGroup({
      appId: APP,
      own: w.own(dv!),
      trust: await w.trustOf(dv!),
      state,
      random: seeded(seed),
    });
    if (!r.ok) throw new Error(r.reason);
    return r;
  };
  const take = async (dv: typeof a, state: GroupState, file: Uint8Array, version?: number) => {
    const r = await acceptGrant({
      appId: APP,
      own: w.own(dv!),
      trust: await w.trustOf(dv!, version),
      state,
      file,
    });
    if (!r.ok) throw new Error(r.reason);
    return r.state;
  };
  return { w, a: a!, b: b!, c: c!, mk, take };
}

describe('retain for decrypting, prefer for encrypting', () => {
  it('a later removal of an honest rotator loses no data and new data avoids its keys', async () => {
    const { w, a, b, c, mk, take } = await setup();
    const r1 = await mk(a, fresh(), 1);
    const sb = await take(b, fresh(), r1.grants.find((g) => g.to === b.id)!.file);
    const r2 = await mk(b, sb, 2);
    let sc = await take(c, fresh(), r2.grants.find((g) => g.to === c.id)!.file);
    const enc = await encryptGroup({
      appId: APP,
      state: sc,
      plaintext: text('x'),
      random: realRandom,
    });
    if (!enc.ok) throw new Error('enc');
    expect(enc.epoch).toBe(2);
    await w.remove(b);
    const tc = await w.trustOf(c);
    sc = await take(c, sc, r1.grants.find((g) => g.to === c.id)!.file);
    expect(sc.keys.map((k) => k.epoch)).toEqual([1, 2]);
    const dec = await decryptGroup({ appId: APP, state: sc, text: enc.text });
    expect(dec.ok && show(dec.plaintext)).toBe('x');
    const enc2 = await encryptGroup({
      appId: APP,
      state: sc,
      plaintext: text('y'),
      random: realRandom,
      trust: tc,
    });
    if (!enc2.ok) throw new Error('enc2');
    expect(enc2.epoch).toBe(1);
    // epoch 1 was also given to B: a rotation is still due, and it continues from the preferred key
    expect(needsRotation(sc, tc).needed).toBe(true);
    // the demoted key's audience holds the removed device: `needsRotation` names it (documented: the app
    // rotates before it writes; `encryptGroup` does not refuse)
    expect(needsRotation(sc, tc).removedHolders).toContain(b.id);
  });

  it('the same keys give the same state and preferred key in every delivery order, with replays', async () => {
    const { w, a, b, c, mk, take } = await setup();
    const r1 = await mk(a, fresh(), 1);
    const sb = await take(b, fresh(), r1.grants.find((g) => g.to === b.id)!.file);
    const r2 = await mk(b, sb, 2);
    const r3 = await mk(b, r2.state, 3);
    const files = [
      r1.grants.find((g) => g.to === c.id)!.file,
      r2.grants.find((g) => g.to === c.id)!.file,
      r3.grants.find((g) => g.to === c.id)!.file,
    ];
    await w.remove(b);
    const tc = await w.trustOf(c);
    const seen = new Set<string>();
    for (const order of perms([0, 1, 2])) {
      for (const replay of [false, true]) {
        let s = fresh();
        for (const i of order) {
          s = await take(c, s, files[i]!, 0);
          if (replay) s = await take(c, s, files[order[0]!]!, 0);
        }
        const k = preferredKeyFor(s, tc)!;
        seen.add(`${s.keys.map((x) => x.epoch + x.kid).join()}|${k.epoch}`);
      }
    }
    expect([...seen]).toHaveLength(1);
    expect([...seen][0]!.endsWith('|1')).toBe(true);
  });

  it('a planted key near the epoch cap does not block rotation', async () => {
    const { w, a, b, mk } = await setup();
    const r1 = await mk(a, fresh(), 1);
    const planted: GroupState = {
      ...r1.state,
      keys: [
        ...r1.state.keys,
        {
          ...r1.state.keys[0]!,
          epoch: MAX_EPOCH,
          kid: 'x'.repeat(22),
          author: 'zz',
          signers: [b.id],
        },
      ],
    };
    await w.remove(b);
    const rot = await mk(a, planted, 9);
    expect(rot.rotated?.epoch).toBe(2);
    expect(rot.state.keys.map((k) => k.epoch)).toEqual([1, 2, MAX_EPOCH]);
  });
});
