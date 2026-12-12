// Audit 51: decryptGroup computes `current` with the chooser encryptGroup used.
import { describe, expect, it } from 'vitest';
import { decryptGroup, encryptGroup, rotateGroup, type GroupState } from '../../src/group/index.ts';
import { APP, fresh, realRandom, seeded, text, world } from './helpers.ts';

describe('audit 51: decryptGroup current with trust and usable', () => {
  it('a message encrypted under the trust-chosen key reads current when the same trust is given', async () => {
    const w = await world(['A', 'B']);
    const [a] = w.devs;
    const r1 = await rotateGroup({
      appId: APP,
      own: w.own(a!),
      trust: await w.trustOf(a!),
      state: fresh(),
      random: seeded(1),
    });
    if (!r1.ok) throw new Error(r1.reason);
    const honest = r1.state.keys[0]!;
    const planted = { ...honest, epoch: 50, kid: 'p'.repeat(22), author: 'zz', signers: ['zz'] };
    const state: GroupState = { ...r1.state, keys: [honest, planted] };
    const trust = { removed: ['zz'] };
    const enc = await encryptGroup({
      appId: APP,
      state,
      plaintext: text('x'),
      random: realRandom,
      trust,
    });
    if (!enc.ok) throw new Error(enc.reason);
    expect(enc.kid).toBe(honest.kid);
    const withTrust = await decryptGroup({ appId: APP, state, text: enc.text, trust });
    expect(withTrust.ok && withTrust.current).toBe(true);
    // without the trust view the planted key still counts as the current one (documented)
    const without = await decryptGroup({ appId: APP, state, text: enc.text });
    expect(without.ok && without.current).toBe(false);
    // `usable` is honoured too
    const usable = (k: { kid: string }): boolean => k.kid !== planted.kid;
    const enc2 = await encryptGroup({
      appId: APP,
      state,
      plaintext: text('y'),
      random: realRandom,
      usable,
    });
    if (!enc2.ok) throw new Error(enc2.reason);
    const dec2 = await decryptGroup({ appId: APP, state, text: enc2.text, usable });
    expect(dec2.ok && dec2.current).toBe(true);
  });
});
