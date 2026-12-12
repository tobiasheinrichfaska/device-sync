// A compromised signer plants keys at far epochs; after its removal the rotation is not blocked.
import { describe, expect, it } from 'vitest';
import {
  acceptGrant,
  decryptGroup,
  dropRemovedSigners,
  encryptGroup,
  needsRotation,
  rotateGroup,
  type GroupState,
} from '../../src/group/index.ts';
import { APP, deliver, fresh, realRandom, seeded, text, world } from './helpers.ts';

describe('keys planted by a compromised signer', () => {
  it('rotation after its removal works and old epoch-1 data stays readable', async () => {
    const w = await world(['A', 'B', 'C']);
    const [a, b, c] = w.devs;
    const st = new Map<string, GroupState>();
    const r1 = await rotateGroup({
      appId: APP,
      own: w.own(a!),
      trust: await w.trustOf(a!),
      state: fresh(),
      random: seeded(1),
    });
    if (!r1.ok) throw new Error(r1.reason);
    st.set(a!.id, r1.state);
    await deliver(w, st, r1.grants);
    const enc = await encryptGroup({
      appId: APP,
      state: st.get(a!.id)!,
      plaintext: text('secret'),
      random: realRandom,
    });
    if (!enc.ok) throw new Error('enc');
    // B fills the state of A and C: every rotation jumps 1000 epochs, two keys per epoch (maxPerSigner)
    const evil = st.get(b!.id)!;
    let top = 1;
    for (let i = 0; i < 32; i++) {
      const fake: GroupState = {
        ...evil,
        keys: [
          ...evil.keys,
          { ...evil.keys[0]!, epoch: top + 999, kid: 'x'.repeat(22), author: 'zz' },
        ],
      };
      for (let k = 0; k < 2; k++) {
        const r = await rotateGroup({
          appId: APP,
          own: w.own(b!),
          trust: await w.trustOf(b!),
          state: fake,
          random: seeded(100 + i * 2 + k),
        });
        if (!r.ok) throw new Error(r.reason);
        for (const t of [a!, c!]) {
          const g = r.grants.find((x) => x.to === t.id)!;
          const res = await acceptGrant({
            appId: APP,
            own: w.own(t),
            trust: await w.trustOf(t),
            state: st.get(t.id) ?? fresh(),
            file: g.file,
          });
          if (res.ok) st.set(t.id, res.state);
        }
      }
      top += 1000;
    }
    const sa = st.get(a!.id)!;
    expect(sa.keys.length).toBe(64);
    await w.remove(b!);
    const ta = await w.trustOf(a!);
    // the state is full: without the fix the rotation answered prune-first
    const dropped = dropRemovedSigners(sa, ta);
    expect(dropped.keys.map((k) => k.epoch)).toEqual([1]);
    const rot = await rotateGroup({
      appId: APP,
      own: w.own(a!),
      trust: ta,
      state: sa,
      random: seeded(9),
    });
    if (!rot.ok) throw new Error(rot.reason);
    expect(rot.state.keys.map((k) => k.epoch)).toEqual([1, 2]);
    expect(needsRotation(rot.state, ta).needed).toBe(false);
    const old = await decryptGroup({ appId: APP, state: rot.state, text: enc.text });
    expect(old.ok).toBe(true);
    // C takes the new grant and drops the planted keys by itself
    const g = rot.grants.find((x) => x.to === c!.id)!;
    const res = await acceptGrant({
      appId: APP,
      own: w.own(c!),
      trust: await w.trustOf(c!),
      state: st.get(c!.id)!,
      file: g.file,
    });
    if (!res.ok) throw new Error(res.reason);
    expect(res.state.keys.map((k) => k.epoch)).toEqual([1, 2]);
  });

  it('keeps a key that an honest device also delivered, and keys without signers', () => {
    const k = { epoch: 3, author: 'A', kid: 'k', key: 'x', audience: ['A'] } as const;
    const s: GroupState = {
      dataSet: 'd',
      floor: 0,
      keys: [
        { ...k, signers: ['B', 'A'] } as any,
        { ...k, epoch: 4, kid: 'k4' } as any,
        { ...k, epoch: 5, kid: 'k5', signers: ['B'] } as any,
      ],
    };
    const out = dropRemovedSigners(s, { removed: ['B'] });
    expect(out.keys.map((x) => x.epoch)).toEqual([3, 4]);
    expect(dropRemovedSigners(s, { removed: [] })).toBe(s);
  });
});
