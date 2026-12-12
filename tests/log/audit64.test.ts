// Audit 64: a log whose order is not seq order (a stored replica with a base) gives the same
// per-field last writes, and a peer one change below the base is served.
import { beforeAll, describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  catchUp,
  condense,
  emptyReplica,
  insertSignatures,
  knownFor,
  merge,
  missingFor,
  needsSnapshot,
  receiveJudged,
  signOwnChanges,
  snapshot,
  startSession,
  write,
  type Change,
  type KeySource,
  type Replica,
  type Snapshot,
} from '../../src/log/index.ts';
import { COL, prng } from './helpers.ts';

const APP = 'syncdemo';
const SET = 'main';
const pairs: Record<string, CryptoKeyPair> = {};
const keySource: KeySource = { keyFor: (device) => pairs[device]?.publicKey };

beforeAll(async () => {
  for (const id of ['a', 'b', 'c']) pairs[id] = (await generateDeviceKeys()).signing;
});

async function signed(replica: Replica): Promise<Replica> {
  const key = (pairs[replica.device] as CryptoKeyPair).privateKey;
  return insertSignatures(replica, await signOwnChanges(APP, key, replica, SET));
}

const w = (r: Replica, id: string, fields: Record<string, unknown>): Replica => {
  const res = write(r, COL, id, fields);
  if (!res.ok) throw new Error(res.reason);
  return res.replica;
};

const names = (list: readonly Change[]): string[] => list.map((c) => `${c.device}${c.seq}`).sort();

describe('audit 64: log order is not seq order', () => {
  it('knownFor and condense do not depend on the order of the log', async () => {
    let failures = 0;
    for (let seed = 1; seed <= 40; seed += 1) {
      const rnd = prng(seed);
      let a = emptyReplica('a');
      let b = emptyReplica('b');
      for (let i = 0; i < 8; i += 1) {
        a = w(a, 'r', { f: `a${i}`, g: i });
        if (rnd() < 0.5) b = w(b, 'r', { f: `b${i}` });
        if (rnd() < 0.3) b = merge(b, missingFor(a, b.vector)).replica;
      }
      a = await signed(a);
      b = await signed(b);
      const live = merge(a, missingFor(b, a.vector)).replica;
      // the same log in another order (what a stored replica with a base can produce)
      const log = [...live.log];
      for (let i = log.length - 1; i > 0; i -= 1) {
        const j = Math.floor(rnd() * (i + 1));
        [log[i], log[j]] = [log[j] as Change, log[i] as Change];
      }
      const shuffled: Replica = { ...live, log };
      const k1 = knownFor(live, COL, 'r', null);
      const k2 = knownFor(shuffled, COL, 'r', null);
      if (JSON.stringify(k1) !== JSON.stringify(k2)) failures += 1;
      const c1 = condense(live);
      const c2 = condense(shuffled);
      if (Array.isArray(c1) !== Array.isArray(c2)) failures += 1;
      else if (
        Array.isArray(c1) &&
        JSON.stringify(names(c1)) !== JSON.stringify(names(c2 as Change[]))
      ) {
        failures += 1;
      }
    }
    expect(failures).toBe(0);
  });
});

describe('audit 64: a peer one below the base is served', () => {
  it('needsSnapshot is empty for seen = base - 1 and a session brings the peer to base', async () => {
    let a = emptyReplica('a');
    for (let i = 1; i <= 3; i += 1) a = w(a, `r${i}`, { v: i });
    a = await signed(a);
    const made = await snapshot(a, {
      appId: APP,
      dataSet: SET,
      signingKey: (pairs['a'] as CryptoKeyPair).privateKey,
    });
    if (!made.ok) throw new Error(made.reason);
    const snap = JSON.parse(JSON.stringify(made.snapshot)) as Snapshot;
    const got = await catchUp(emptyReplica('c'), snap, {
      judge: { appId: APP, dataSet: SET, keys: keySource, ownDevice: 'c' },
      trustProducer: () => true,
    });
    if (!got.ok) throw new Error(got.reason);
    const c = got.replica;
    expect(c.base?.['a']).toBe(3);
    let b = emptyReplica('b');
    b = merge(b, a.log.slice(0, 2)).replica;
    expect(b.vector['a']).toBe(2);
    expect(needsSnapshot(c, b.vector)).toEqual([]);
    expect(names(missingFor(c, b.vector))).toContain('a3');
    // a judged session brings b to 3
    let me = startSession(await signed(c));
    let you = startSession(await signed(b));
    let cR = me.replica;
    let bR = you.replica;
    let cS = me.session;
    let bS = you.session;
    const inbox = {
      c: you.send.map((m) => JSON.parse(JSON.stringify(m))),
      b: me.send.map((m) => JSON.parse(JSON.stringify(m))),
    };
    for (let round = 0; round < 20 && (inbox.c.length > 0 || inbox.b.length > 0); round += 1) {
      for (const m of inbox.c.splice(0)) {
        const s = await receiveJudged(cS, cR, m, {
          appId: APP,
          dataSet: SET,
          keys: keySource,
          ownDevice: 'c',
        });
        cS = s.session;
        cR = s.replica;
        inbox.b.push(...s.send.map((x) => JSON.parse(JSON.stringify(x))));
      }
      for (const m of inbox.b.splice(0)) {
        const s = await receiveJudged(bS, bR, m, {
          appId: APP,
          dataSet: SET,
          keys: keySource,
          ownDevice: 'b',
        });
        bS = s.session;
        bR = s.replica;
        inbox.c.push(...s.send.map((x) => JSON.parse(JSON.stringify(x))));
      }
    }
    expect(bR.vector['a']).toBe(3);
  });
});
