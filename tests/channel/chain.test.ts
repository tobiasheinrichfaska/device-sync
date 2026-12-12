// A chain of state-dependent rights (each writer's right is granted by the previous writer, all in one
// call) gives the same result for every delivery order.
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

async function chain(n: number) {
  const names = ['A', 'B', 'C', 'D', 'E', 'F'].slice(0, n + 1);
  const w = await world(names);
  const ms = w.members as Member[];
  const reader = ms[ms.length - 1] as Member;
  const writers = ms.slice(0, n);
  const direct =
    typeof reader.config.direct === 'function' ? reader.config.direct() : reader.config.direct;
  const trust = await computeTrust(reader.replica, direct, TRUST);
  const keys = channelKeys(trust, {
    device: reader.id,
    publicKey: reader.keys.signing.publicKey,
  });
  const envs: any[][] = [];
  for (let i = 0; i < n; i += 1) {
    const m = writers[i] as Member;
    const base = emptyReplica(m.id);
    const next = writers[i + 1];
    const replica = next
      ? put(base, 'grants', next.id, { ok: true })
      : put(base, 'notes', 'n1', { t: 1 });
    const s = await sealChannel({
      appId: APP,
      author: { device: m.id, signing: m.keys.signing.privateKey },
      channel: CH,
      replica,
      readers: [reader.intro.dh],
      day: '2027-01-15',
      random: rand,
    });
    if (!s.ok) throw new Error('seal');
    envs.push([...s.envelopes]);
  }
  const first = (writers[0] as Member).id;
  const params = (order: number[]) => ({
    appId: APP,
    own: { device: reader.id, agreements: [reader.keys.agreement] },
    envelopes: order.flatMap((i) => envs[i] as any[]),
    authorKey: keys.authorKey,
    keys: keys.keys,
    mayWrite: () => true,
    judge: () => ({
      mayWrite: (au: string, _c: unknown, st: Replica) =>
        au === first || st.collections.grants?.[au] !== undefined,
    }),
  });
  return { params };
}

const perms = <T>(xs: T[]): T[][] =>
  xs.length <= 1
    ? [xs]
    : xs.flatMap((x, i) => perms([...xs.slice(0, i), ...xs.slice(i + 1)]).map((p) => [x, ...p]));

describe('openChannel: chains of state-dependent rights', () => {
  it('all 6 orders of a 3-chain take all three', async () => {
    const { params } = await chain(3);
    for (const order of perms([0, 1, 2])) {
      const r = await openChannel(params(order));
      expect(r.rejected, order.join()).toEqual([]);
      expect(r.waiting, order.join()).toEqual([]);
      expect(r.taken.length, order.join()).toBe(3);
    }
  });

  it('a 5-chain in random orders takes all five', async () => {
    const { params } = await chain(5);
    let seed = 12345;
    const rnd = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
    for (let k = 0; k < 25; k += 1) {
      const order = [0, 1, 2, 3, 4].sort(() => rnd() - 0.5);
      const r = await openChannel(params(order));
      expect(r.rejected, order.join()).toEqual([]);
      expect(r.taken.length, order.join()).toBe(5);
    }
  });

  it('a broken chain (middle missing) still refuses the rest for good', async () => {
    const { params } = await chain(3);
    const r = await openChannel(params([2, 0]));
    expect(r.taken.length).toBe(1);
    expect(r.rejected.map((x) => x.detail)).toEqual(['not-allowed']);
  });
});
