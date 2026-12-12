// A refusal that depends on the state another envelope of the same call brings (`not-allowed` from a
// state-dependent `mayWrite`) is not final until the retry after the others are merged; the same
// envelope twice in one call is taken once.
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

async function setup() {
  const w = await world(['A', 'B', 'C']);
  const [a, b, c] = w.members as [Member, Member, Member];
  const direct = typeof c.config.direct === 'function' ? c.config.direct() : c.config.direct;
  const trust = await computeTrust(c.replica, direct, TRUST);
  const keys = channelKeys(trust, { device: c.id, publicKey: c.keys.signing.publicKey });
  const seal = async (m: Member, replica: Replica) => {
    const s = await sealChannel({
      appId: APP,
      author: { device: m.id, signing: m.keys.signing.privateKey },
      channel: CH,
      replica,
      readers: [c.intro.dh],
      day: '2027-01-15',
      random: rand,
    });
    if (!s.ok) throw new Error('seal');
    return s.envelopes;
  };
  const ea = await seal(a, put(emptyReplica(a.id), 'grants', b.id, { ok: true }));
  const eb = await seal(b, put(emptyReplica(b.id), 'notes', 'n1', { t: 1 }));
  const params = (envs: any[], replicas?: any) => ({
    appId: APP,
    own: { device: c.id, agreements: [c.keys.agreement] },
    envelopes: envs,
    replicas,
    authorKey: keys.authorKey,
    keys: keys.keys,
    mayWrite: () => true,
    judge: () => ({
      mayWrite: (au: string, _ch: unknown, st: Replica) =>
        au !== b.id || st.collections.grants?.[b.id] !== undefined,
    }),
  });
  return { ea, eb, params };
}

describe('openChannel: order-dependent refusals', () => {
  it('B before A in one call: both taken', async () => {
    const { ea, eb, params } = await setup();
    const r = await openChannel(params([...eb, ...ea]));
    expect(r.rejected).toEqual([]);
    expect(r.waiting).toEqual([]);
    expect(r.taken.length).toBe(2);
  });

  it('A before B in one call: both taken', async () => {
    const { ea, eb, params } = await setup();
    const r = await openChannel(params([...ea, ...eb]));
    expect(r.rejected).toEqual([]);
    expect(r.taken.length).toBe(2);
  });

  it('B alone is still refused for good (bad-change:not-allowed)', async () => {
    const { eb, params } = await setup();
    const r = await openChannel(params([...eb]));
    expect(r.taken).toEqual([]);
    expect(r.waiting).toEqual([]);
    expect(r.rejected.map((x) => `${x.code}:${x.detail}`)).toEqual(['bad-change:not-allowed']);
  });

  it('the same envelope twice in one call gives one taken entry', async () => {
    const { ea, params } = await setup();
    const r = await openChannel(params([...ea, ...ea]));
    expect(r.taken.length).toBe(1);
    expect(r.applied).toBe(1);
  });
});
