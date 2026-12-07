// A replayed genuine grant never evicts a held key (round 6: acceptGrant dropped higher-epoch keys of removed signers first).
import { describe, expect, it } from 'vitest';
import { acceptGrant, decryptGroup, encryptGroup, rotateGroup } from '../../src/group/index.ts';
import type { GroupState } from '../../src/group/index.ts';
import { APP, deliver, fresh, realRandom, seeded, text, world } from './helpers.ts';

describe('replay of an old grant', () => {
  it('does not delete a held epoch-2 key whose only signer was removed later', async () => {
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
    const r2 = await rotateGroup({
      appId: APP,
      own: w.own(b!),
      trust: await w.trustOf(b!),
      state: st.get(b!.id)!,
      random: seeded(2),
    });
    if (!r2.ok) throw new Error(r2.reason);
    st.set(b!.id, r2.state);
    await deliver(w, st, r2.grants);
    const before = st.get(c!.id)!;
    expect(before.keys.map((k) => k.epoch)).toEqual([1, 2]);
    const enc = await encryptGroup({
      appId: APP,
      state: before,
      plaintext: text('under two'),
      random: realRandom,
    });
    if (!enc.ok) throw new Error('enc');
    await w.remove(b!);
    // A's genuine epoch-1 grant to C, delivered again
    const old = r1.grants.find((g) => g.to === c!.id)!;
    const res = await acceptGrant({
      appId: APP,
      own: w.own(c!),
      trust: await w.trustOf(c!),
      state: before,
      file: old.file,
    });
    if (!res.ok) throw new Error(res.reason);
    expect(res.change).toBe('same');
    expect(res.state.keys.map((k) => k.epoch)).toEqual([1, 2]);
    const dec = await decryptGroup({ appId: APP, state: res.state, text: enc.text });
    expect(dec.ok).toBe(true);
  });
});
