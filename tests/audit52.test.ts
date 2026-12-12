// Audit 52: inherited member names in stored state, known-list entries the reader would drop, fractional
// clocks, grant audiences, the ring request's subject code.
import { beforeAll, describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../src/core/index.ts';
import {
  catchUp,
  emptyReplica,
  insertSignatures,
  mergeApproved,
  pendingApproval,
  readReplica,
  replicaToStored,
  signOwnChanges,
  snapshot,
  write,
  type Replica,
  type Snapshot,
} from '../src/log/index.ts';
import { createInvitation, rememberDevice, signMeetingCode } from '../src/trust/index.ts';
import { issueGrants, needsRotation, rotateGroup } from '../src/group/index.ts';
import { COL } from './log/helpers.ts';
import { deliver, fresh, seeded, world, APP as GAPP } from './group/helpers.ts';
import { dev, enter, opts } from './trust/helpers.ts';

const APP = 'syncdemo';
const SET = 'main';

describe('audit 52 item 1: base lookup with an inherited member name', () => {
  const pairs: Record<string, CryptoKeyPair> = {};
  beforeAll(async () => {
    for (const id of ['toString', 'zzz', 'b']) pairs[id] = (await generateDeviceKeys()).signing;
  });
  for (const author of ['zzz', 'toString']) {
    it(`a held change of "${author}" survives store and read after a catch-up`, async () => {
      let a: Replica = emptyReplica(author);
      for (const id of ['r1', 'r2']) {
        const r = write(a, COL, id, { v: id });
        if (!r.ok) throw new Error(r.reason);
        a = r.replica;
      }
      const key = (pairs[author] as CryptoKeyPair).privateKey;
      a = insertSignatures(a, await signOwnChanges(APP, key, a, SET));
      const m = await snapshot(a, { appId: APP, dataSet: SET, signingKey: key });
      if (!m.ok) throw new Error(m.reason);
      const made = JSON.parse(JSON.stringify(m.snapshot)) as Snapshot;
      const other = author === 'zzz' ? 'toString' : 'zzz';
      const caught = await catchUp(emptyReplica('b'), made, {
        judge: {
          appId: APP,
          dataSet: SET,
          keys: { keyFor: (d) => pairs[d]?.publicKey },
          ownDevice: 'b',
        },
        trustProducer: () => true,
      });
      if (!caught.ok) throw new Error(caught.reason);
      // a held change of the OTHER device (above the base of this one)
      let o: Replica = emptyReplica(other);
      const w = write(o, COL, 'x', { v: 1 });
      if (!w.ok) throw new Error(w.reason);
      o = w.replica;
      const held = mergeApproved(caught.replica, [o.log[0]!], { hook: () => 'hold' }).replica;
      expect(pendingApproval(held)).toHaveLength(1);
      const back = readReplica(JSON.parse(JSON.stringify(replicaToStored(held))), { device: 'b' });
      expect(back.ok).toBe(true);
      if (back.ok) expect(pendingApproval(back.replica)).toHaveLength(1);
    });
  }
});

describe('audit 52 item 2: rememberDevice refuses what the list reader would drop', () => {
  const A = 'device-' + 'a'.repeat(32);
  it('refuses a bad date and a bad check code for a new entry', async () => {
    const b = await dev('B');
    const good = '1111 2222 3333 4444 5555';
    expect(rememberDevice([], A, b.intro, 'member', '2026-1-9', good)).toEqual({
      ok: false,
      reason: 'bad-since',
    });
    expect(rememberDevice([], A, b.intro, 'member', '2026-11-09', '1111 2222')).toEqual({
      ok: false,
      reason: 'bad-check-code',
    });
    expect(rememberDevice([], A, b.intro, 'member', '2026-11-09', good).ok).toBe(true);
  });
});

describe('audit 52 item 3: fractional clock', () => {
  it('createInvitation floors a fractional clock and answers bad-time for an invalid one', async () => {
    const inviter = await enter0();
    const o = opts();
    const whole = createInvitation(o, inviter, 'member', new Uint8Array(16), 1_700_000_000_000);
    const frac = createInvitation(o, inviter, 'member', new Uint8Array(16), 1_700_000_000_000.5);
    expect(frac.ok).toBe(true);
    expect(frac).toEqual(whole);
    for (const bad of [NaN, Infinity, -1, '1' as never]) {
      expect(createInvitation(o, inviter, 'member', new Uint8Array(16), bad)).toEqual({
        ok: false,
        reason: 'bad-time',
      });
    }
    expect(createInvitation(o, inviter, 'member', new Uint8Array(3), 5)).toEqual({
      ok: false,
      reason: 'bad-random',
    });
  });
  it('signMeetingCode floors a fractional time and still throws for an invalid one', async () => {
    const d = await dev('M');
    const o = opts();
    const a = await signMeetingCode(
      o,
      d.intro,
      'member',
      1_700_000_000_000.5,
      d.keys.signing.privateKey,
    );
    expect(a.length).toBeGreaterThan(0);
    await expect(
      signMeetingCode(o, d.intro, 'member', NaN, d.keys.signing.privateKey),
    ).rejects.toThrow('invalid time');
  });
});

async function enter0() {
  const d = await dev('Inviter');
  return { ...d.intro, role: 'admin' } as never;
}

describe('audit 52 item 4: a recipient whose grant cannot be sealed is not in the audience', () => {
  it('is skipped, missing stays listed, the others share one audience', async () => {
    const w = await world(['A', 'B']);
    const a = w.devs[0]!;
    const r = await rotateGroup({
      appId: GAPP,
      own: w.own(a),
      trust: await w.trustOf(a),
      state: fresh(),
      random: seeded(1),
    });
    if (!r.ok) throw new Error(r.reason);
    const c = (await world(['C'])).devs[0]!;
    const d = (await world(['D'])).devs[0]!;
    const e = (await world(['E'])).devs[0]!;
    for (const x of [c, d, e]) w.replica = await enter(w.admin, w.replica, x, 'member', opts());
    const trust = await w.trustOf(a);
    const broken = {
      ...trust,
      trusted: trust.trusted.map((t) => (t.device === c.id ? { ...t, dh: 'garbage' } : t)),
    };
    const issued = await issueGrants({
      appId: GAPP,
      own: w.own(a),
      trust: broken,
      state: r.state,
      to: [c.id, d.id, e.id],
      which: 'current',
      random: seeded(2),
    });
    if (!issued.ok) throw new Error(issued.reason);
    expect(issued.skipped).toEqual([c.id]);
    expect(issued.grants.map((g) => g.to).sort()).toEqual([d.id, e.id].sort());
    const audience = issued.state.keys.flatMap((k) => k.audience);
    expect(audience).not.toContain(c.id);
    expect(needsRotation(issued.state, trust).missing).toContain(c.id);
    const states = new Map();
    await deliver({ ...w, devs: [...w.devs, d, e] } as typeof w, states, issued.grants);
    for (const x of [d, e]) {
      const st = states.get(x.id);
      const aud = st.keys.flatMap((k: { audience: string[] }) => k.audience);
      expect(aud).toContain(d.id);
      expect(aud).toContain(e.id);
      expect(aud).not.toContain(c.id);
    }
  });
});
