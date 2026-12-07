// openChannel gives the same result for every order of the envelopes, also when a state-refused envelope
// (`not-allowed` until a grant is held) sits next to an envelope that only waits on a gap.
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
const perms = <T>(xs: readonly T[]): T[][] =>
  xs.length <= 1
    ? [[...xs]]
    : xs.flatMap((x, i) => perms([...xs.slice(0, i), ...xs.slice(i + 1)]).map((p) => [x, ...p]));

async function setup() {
  const w = await world(['A', 'B', 'C']);
  const [a, b, c] = w.members as [Member, Member, Member];
  const direct = typeof c.config.direct === 'function' ? c.config.direct() : c.config.direct;
  const trust = await computeTrust(c.replica, direct, TRUST);
  const keys = channelKeys(trust, { device: c.id, publicKey: c.keys.signing.publicKey });
  // Seals what `replica` holds beyond `known` (a one-number envelope when known = the vector before).
  const seal = async (m: Member, replica: Replica, known?: Record<string, number>) => {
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
    return { envs: s.envelopes, replica: s.replica };
  };
  const params = (envs: any[], mayWrite: (au: string, ch: any, st: Replica) => boolean) => ({
    appId: APP,
    own: { device: c.id, agreements: [c.keys.agreement] },
    envelopes: envs,
    authorKey: keys.authorKey,
    keys: keys.keys,
    mayWrite: () => true,
    judge: () => ({ mayWrite }),
  });
  return { a, b, c, seal, params };
}

describe('openChannel: every order of the envelopes gives the same result', () => {
  it('A: a state-refused envelope next to a gap-only envelope of the same author', async () => {
    const { a, b, seal, params } = await setup();
    const ea = (await seal(a, put(emptyReplica(a.id), 'grants', b.id, { ok: true }))).envs;
    const b1 = await seal(b, put(emptyReplica(b.id), 'notes', 'n1', { t: 1 }));
    const b2 = await seal(b, put(b1.replica, 'notes', 'n2', { t: 2 }), { [b.id]: 1 });
    expect(ea.length + b1.envs.length + b2.envs.length).toBe(3);
    const rule = (au: string, ch: any, st: Replica) =>
      au !== b.id || ch.collection !== 'notes' || st.collections.grants?.[b.id] !== undefined;
    const all = [...ea, ...b1.envs, ...b2.envs];
    for (const order of perms(all)) {
      const r = await openChannel(params(order, rule));
      expect(r.taken.length).toBe(3);
      expect(r.waiting).toEqual([]);
      expect(r.rejected).toEqual([]);
      expect(r.applied).toBe(3);
    }
  });

  it('B: a four-step chain of grants and notes', async () => {
    const { a, b, seal, params } = await setup();
    const a1 = await seal(a, put(emptyReplica(a.id), 'grants', b.id, { ok: true }));
    const b1 = await seal(b, put(emptyReplica(b.id), 'notes', 'nb', { t: 1 }));
    const b2 = await seal(b, put(b1.replica, 'grants', a.id, { ok: true }), { [b.id]: 1 });
    const a2 = await seal(a, put(a1.replica, 'notes', 'na', { t: 2 }), { [a.id]: 1 });
    const rule = (au: string, ch: any, st: Replica) => {
      if (ch.collection !== 'notes') return true;
      return st.collections.grants?.[au] !== undefined;
    };
    const all = [...a1.envs, ...b1.envs, ...b2.envs, ...a2.envs];
    expect(all.length).toBe(4);
    for (const order of perms(all)) {
      const r = await openChannel(params(order, rule));
      expect(r.taken.length).toBe(4);
      expect(r.waiting).toEqual([]);
      expect(r.rejected).toEqual([]);
    }
  });
});
