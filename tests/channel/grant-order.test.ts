import { describe, expect, it } from 'vitest';
import { channelKeys, openChannel, sealChannel } from '../../src/channel/index.ts';
import { emptyReplica, write, type Replica } from '../../src/log/index.ts';
import { computeTrust } from '../../src/trust/index.ts';
import { APP, TRUST, world, type Member } from '../sync/helpers.ts';

const CH = 'times:c';
const rand = (n: number): Uint8Array => crypto.getRandomValues(new Uint8Array(n));
const put = (r: Replica, col: string, id: string, f: Record<string, unknown>): Replica => {
  const o = write(r, col, id, f, { time: 1 });
  if (!o.ok) throw new Error(o.reason);
  return o.replica;
};

describe('openChannel: a right granted in a held envelope of the same call', () => {
  it('every delivery order gives the same result', async () => {
    const w = await world(['A', 'B', 'C']);
    const [a, b, c] = w.members as [Member, Member, Member];
    const direct = typeof c.config.direct === 'function' ? c.config.direct() : c.config.direct;
    const trust = await computeTrust(c.replica, direct, TRUST);
    const keys = channelKeys(trust, { device: c.id, publicKey: c.keys.signing.publicKey });
    const seal = async (m: Member, replica: Replica, known?: Replica['vector']) => {
      const s = await sealChannel({
        appId: APP,
        author: { device: m.id, signing: m.keys.signing.privateKey },
        channel: CH,
        replica,
        readers: [c.intro.dh],
        day: '2027-01-15',
        random: rand,
        ...(known ? { known } : {}),
      });
      if (!s.ok) throw new Error('seal');
      return s;
    };
    const s1 = await seal(a, put(emptyReplica(a.id), 'misc', 'x', { v: 1 }));
    const s2 = await seal(a, put(s1.replica, 'grants', b.id, { ok: true }), s1.replica.vector);
    const eb = (await seal(b, put(emptyReplica(b.id), 'notes', 'n1', { t: 1 }))).envelopes;
    const [ea1, ea2] = [s1.envelopes, s2.envelopes];
    const parts = { ea1, ea2, eb };
    const orders = [
      ['ea1', 'ea2', 'eb'],
      ['ea1', 'eb', 'ea2'],
      ['ea2', 'ea1', 'eb'],
      ['ea2', 'eb', 'ea1'],
      ['eb', 'ea1', 'ea2'],
      ['eb', 'ea2', 'ea1'],
    ] as const;
    const results: string[] = [];
    for (const order of orders) {
      const r = await openChannel({
        appId: APP,
        own: { device: c.id, agreements: [c.keys.agreement] },
        envelopes: order.flatMap((k) => parts[k]),
        authorKey: keys.authorKey,
        keys: keys.keys,
        mayWrite: () => true,
        judge: () => ({
          mayWrite: (au: string, _c: unknown, st: Replica) =>
            au !== b.id || st.collections.grants?.[b.id] !== undefined,
        }),
      });
      expect(r.rejected).toEqual([]);
      expect(r.waiting).toEqual([]);
      results.push(`${r.taken.length}:${r.applied}`);
    }
    expect(results.every((x) => x === '3:3')).toBe(true);
  });

  it('without the grant the envelope is still refused for good', async () => {
    const w = await world(['A', 'B', 'C']);
    const [, b, c] = w.members as [Member, Member, Member];
    const direct = typeof c.config.direct === 'function' ? c.config.direct() : c.config.direct;
    const trust = await computeTrust(c.replica, direct, TRUST);
    const keys = channelKeys(trust, { device: c.id, publicKey: c.keys.signing.publicKey });
    const s = await sealChannel({
      appId: APP,
      author: { device: b.id, signing: b.keys.signing.privateKey },
      channel: CH,
      replica: put(emptyReplica(b.id), 'notes', 'n1', { t: 1 }),
      readers: [c.intro.dh],
      day: '2027-01-15',
      random: rand,
    });
    if (!s.ok) throw new Error('seal');
    const r = await openChannel({
      appId: APP,
      own: { device: c.id, agreements: [c.keys.agreement] },
      envelopes: s.envelopes,
      authorKey: keys.authorKey,
      keys: keys.keys,
      mayWrite: () => true,
      judge: () => ({ mayWrite: (au: string) => au !== b.id }),
    });
    expect(r.taken).toHaveLength(0);
    expect(r.rejected).toHaveLength(1);
  });

  it('copies of one envelope are skipped before the key agreement', async () => {
    const w = await world(['A', 'B', 'C']);
    const [a, , c] = w.members as [Member, Member, Member];
    const direct = typeof c.config.direct === 'function' ? c.config.direct() : c.config.direct;
    const trust = await computeTrust(c.replica, direct, TRUST);
    const keys = channelKeys(trust, { device: c.id, publicKey: c.keys.signing.publicKey });
    const s = await sealChannel({
      appId: APP,
      author: { device: a.id, signing: a.keys.signing.privateKey },
      channel: CH,
      replica: put(emptyReplica(a.id), 'misc', 'x', { v: 1 }),
      readers: [c.intro.dh],
      day: '2027-01-15',
      random: rand,
    });
    if (!s.ok) throw new Error('seal');
    const orig = crypto.subtle.deriveBits.bind(crypto.subtle);
    let derivations = 0;
    crypto.subtle.deriveBits = ((...args: Parameters<typeof orig>) => {
      derivations += 1;
      return orig(...args);
    }) as typeof orig;
    try {
      const one = await openChannel({
        appId: APP,
        own: { device: c.id, agreements: [c.keys.agreement] },
        envelopes: s.envelopes,
        authorKey: keys.authorKey,
        keys: keys.keys,
        mayWrite: () => true,
      });
      const base = derivations;
      derivations = 0;
      const many = await openChannel({
        appId: APP,
        own: { device: c.id, agreements: [c.keys.agreement] },
        envelopes: Array.from({ length: 50 }, () => s.envelopes[0]!),
        authorKey: keys.authorKey,
        keys: keys.keys,
        mayWrite: () => true,
      });
      expect(one.taken).toHaveLength(1);
      expect(many.taken).toHaveLength(1);
      expect(derivations).toBe(base);
    } finally {
      crypto.subtle.deriveBits = orig;
    }
  });
});
