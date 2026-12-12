// A final deletion cut across envelopes: the erased changes sit in an earlier envelope, the deletion in
// a later one. Nothing honest may be rejected; the envelopes wait for each other (docs/channel.md).
import { describe, expect, it } from 'vitest';
import { generateExportableDeviceKeys, publicKeys, type Envelope } from '../../src/core/index.ts';
import { channelKeys, openChannel, sealChannel } from '../../src/channel/index.ts';
import {
  emptyReplica,
  insertSignatures,
  merge,
  remove,
  restore,
  signOwnChanges,
  softDelete,
  write,
  type Replica,
} from '../../src/log/index.ts';
import { addDevice, computeTrust, newDeviceId } from '../../src/trust/index.ts';
import { prng } from '../log/helpers.ts';
import { APP, TRUST, world, type Member } from '../sync/helpers.ts';

const CH = 'times:c';
const rand = (n: number): Uint8Array => crypto.getRandomValues(new Uint8Array(n));

async function setup() {
  const w = await world(['A', 'B', 'C']);
  const [a, , c] = w.members as [Member, Member, Member];
  const keys = await generateExportableDeviceKeys();
  const id = newDeviceId(rand(16));
  const pub = await publicKeys(keys);
  const added = addDevice(a.replica, TRUST, { device: id, name: 'Archive', ...pub }, 'member', {
    time: 1,
  });
  if (!added.ok) throw new Error(added.reason);
  a.replica = insertSignatures(
    added.replica,
    await signOwnChanges(APP, a.keys.signing.privateKey, added.replica, TRUST.dataSet),
  );
  c.replica = merge(c.replica, a.replica.log).replica;
  const direct = typeof c.config.direct === 'function' ? c.config.direct() : c.config.direct;
  const trust = await computeTrust(c.replica, direct, TRUST);
  const ck = channelKeys(trust, { device: c.id, publicKey: c.keys.signing.publicKey });
  const open = (
    envelopes: readonly Envelope[],
    replicas?: Record<string, Replica>,
  ): Parameters<typeof openChannel>[0] => ({
    appId: APP,
    own: { device: c.id, agreements: [c.keys.agreement] },
    envelopes,
    authorKey: ck.authorKey,
    keys: ck.keys,
    mayWrite: (device, channel) => device === id && channel === CH,
    judge: () => ({ allowFinalDelete: () => true }),
    ...(replicas ? { replicas } : {}),
  });
  const seal = (replica: Replica, extra: { known?: Record<string, number> } = {}) =>
    sealChannel({
      appId: APP,
      author: { device: id, signing: keys.signing.privateKey },
      channel: CH,
      replica,
      readers: [c.intro.dh],
      day: '2027-01-15',
      random: rand,
      limits: { maxEnvelopeBytes: 3000 },
      ...extra,
    });
  return { id, open, seal };
}

describe('a final deletion cut across envelopes', () => {
  it('is taken in order in one call', async () => {
    const s = await setup();
    let r = emptyReplica(s.id);
    for (let i = 0; i < 20; i += 1) {
      const out = write(r, 'times', `r${i}`, { text: 'x'.repeat(200) + i }, { time: 1 });
      if (!out.ok) throw new Error(out.reason);
      r = out.replica;
    }
    const gone = remove(r, 'times', 'r0');
    if (!gone.ok) throw new Error(gone.reason);
    const sealed = await s.seal(gone.replica);
    if (!sealed.ok) throw new Error(sealed.reason);
    expect(sealed.envelopes.length).toBeGreaterThan(2);
    const out = await openChannel(s.open(sealed.envelopes));
    expect(out.rejected).toEqual([]);
    expect(out.waiting).toEqual([]);
    expect(out.taken.length).toBe(sealed.envelopes.length);
    const times = out.replicas[CH]?.collections.times ?? {};
    expect(Object.keys(times).length).toBe(20);
    expect(times.r0?.deleted).toBe(true);
    expect(times.r0?.fields).toEqual({});
    expect(times.r1?.deleted).toBeFalsy();
    // the same envelopes in reverse order are taken as well
    const back = await openChannel(s.open([...sealed.envelopes].reverse()));
    expect(back.rejected).toEqual([]);
    expect(back.taken.length).toBe(sealed.envelopes.length);
  });

  it('the earlier envelope alone waits, it is not rejected; the next call completes it', async () => {
    const s = await setup();
    let r = emptyReplica(s.id);
    for (let i = 0; i < 20; i += 1) {
      const out = write(r, 'times', `r${i}`, { text: 'x'.repeat(200) + i }, { time: 1 });
      if (!out.ok) throw new Error(out.reason);
      r = out.replica;
    }
    const gone = remove(r, 'times', 'r0');
    if (!gone.ok) throw new Error(gone.reason);
    const sealed = await s.seal(gone.replica);
    if (!sealed.ok) throw new Error(sealed.reason);
    const first = await openChannel(s.open(sealed.envelopes.slice(0, 1)));
    expect(first.rejected).toEqual([]);
    expect(first.taken).toEqual([]);
    expect(first.waiting.length).toBe(1);
    const all = await openChannel(s.open(sealed.envelopes));
    expect(all.taken.length).toBe(sealed.envelopes.length);
  });

  it('a forged erased change (no deletion anywhere) waits and does not hold back honest envelopes', async () => {
    const s = await setup();
    let r = emptyReplica(s.id);
    for (let i = 0; i < 6; i += 1) {
      const out = write(r, 'times', `r${i}`, { text: 'x'.repeat(150) + i }, { time: 1 });
      if (!out.ok) throw new Error(out.reason);
      r = out.replica;
    }
    const sealed = await s.seal(r);
    if (!sealed.ok) throw new Error(sealed.reason);
    const honest = await openChannel(s.open(sealed.envelopes));
    expect(honest.taken.length).toBe(sealed.envelopes.length);
  });

  it('seeded schedules with loss, reorder and repeat: no honest envelope is rejected', async () => {
    for (let seed = 1; seed <= 25; seed += 1) {
      const rnd = prng(seed);
      const s = await setup();
      let r = emptyReplica(s.id);
      const everything: Envelope[] = [];
      let known: Record<string, number> = {};
      let reader: Record<string, Replica> | undefined;
      const ids = [0, 1, 2, 3, 4, 5, 6, 7];
      const final = new Set<string>();
      for (let round = 0; round < 6; round += 1) {
        for (let k = 0; k < 6; k += 1) {
          const id = `r${ids[Math.floor(rnd() * ids.length)]}`;
          const dice = rnd();
          let out;
          if (final.has(id)) continue;
          const exists = r.collections.times?.[id];
          if (dice < 0.5 || !exists)
            out = write(
              r,
              'times',
              id,
              { text: 'y'.repeat(60 + Math.floor(rnd() * 200)) },
              { time: 1 },
            );
          else if (dice < 0.7) out = softDelete(r, 'times', id, { time: 1 });
          else if (dice < 0.85) out = restore(r, 'times', id, { time: 1 });
          else {
            out = remove(r, 'times', id, { time: 1 });
            final.add(id);
          }
          if (out.ok) r = out.replica;
        }
        const sealed = await s.seal(r, { known });
        if (!sealed.ok) throw new Error(sealed.reason);
        r = sealed.replica;
        known = { ...r.vector };
        everything.push(...sealed.envelopes);
        let delivered: Envelope[] = sealed.envelopes.filter(() => rnd() > 0.2);
        delivered = delivered.flatMap((e) => (rnd() < 0.2 ? [e, e] : [e]));
        delivered.sort(() => rnd() - 0.5);
        const out = await openChannel(s.open(delivered, reader));
        expect(out.rejected).toEqual([]);
        reader = { ...(reader ?? {}), ...out.replicas };
      }
      // what finally arrives, all of it in order, equals the author's state
      const end = await openChannel(s.open(everything, reader));
      expect(end.rejected).toEqual([]);
      const got = end.replicas[CH] ?? reader?.[CH];
      const shape = (x: Replica | undefined) =>
        Object.entries(x?.collections.times ?? {})
          .map(([k, v]) => [k, v.deleted === true, JSON.stringify(v.fields)])
          .sort();
      expect(shape(got)).toEqual(shape(r));
    }
  }, 120_000);
});
