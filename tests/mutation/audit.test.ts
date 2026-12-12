// Gaps found by a second round of hand-rolled mutation sampling: each test pins a check that could be
// weakened or dropped while every other test still passed.
import { beforeAll, describe, expect, it, vi } from 'vitest';

// Counts every merge of the log layer (the wrapper hands the call on), for the erasure fixpoint test.
const merges = vi.hoisted(() => ({ n: 0 }));
vi.mock('../../src/log/merge.ts', async (importOriginal) => {
  const m = await importOriginal<typeof import('../../src/log/merge.ts')>();
  return {
    ...m,
    merge: (...a: Parameters<typeof m.merge>) => {
      merges.n += 1;
      return m.merge(...a);
    },
  };
});

import { generateDeviceKeys, publicKeys, sealFile } from '../../src/core/index.ts';
import {
  decryptGroup,
  encryptGroup,
  rotateGroup,
  sealRotationRequest,
} from '../../src/group/index.ts';
import { MAX_ORDER_CHARS, readLockOrder, signLockOrder } from '../../src/lock/index.ts';
import {
  FRAMING_LIMITS,
  FrameAssembler,
  splitPayload,
  type FramingLimits,
} from '../../src/relay/index.ts';
import { decryptPushMessage, encryptPushMessage } from '../../src/push/index.ts';
import {
  emptyReplica,
  insertSignatures,
  remove,
  signOwnChanges,
  write,
  type JudgeOptions,
  type KeySource,
  type Replica,
} from '../../src/log/index.ts';
import { admit, emptyJudging, settle } from '../../src/log/signing.ts';
import { noticeTargetsOf } from '../../src/sync/notice.ts';
import { newSyncState } from '../../src/sync/state.ts';
import { totals } from '../../src/sync/index.ts';
import type { Roster } from '../../src/sync/roster.ts';
import { judgeRemovalNotice, type Trust } from '../../src/trust/index.ts';
import * as sw from '../sync/helpers.ts';
import { COL, ok as okWrite } from '../log/helpers.ts';
import { known } from '../trust/helpers.ts';
import { vapidAudience } from '../../src/push/index.ts';
import { PUSH_LIMITS } from '../../src/push/limits.ts';
import { readProcedures } from '../../src/relay/admission.ts';
import { leaderConfigProblem } from '../../src/browser/leader.ts';
import { RelayClient } from '../../src/relay/index.ts';
import { merge, type Change } from '../../src/log/index.ts';
import { removalNotice, renameDevice, vouchRoles } from '../../src/trust/index.ts';
import { APP, fresh, seeded, world } from '../group/helpers.ts';
import { dev, drop, emptyOf, enter, opts, signed, type Dev } from '../trust/helpers.ts';
import { ALPHA, BASE, serverFor } from '../relay/helpers.ts';

const plainStore = () => {
  const s = {
    value: undefined as string | undefined,
    get: () => s.value,
    set: (t: string) => {
      s.value = t;
    },
    remove: () => {
      s.value = undefined;
    },
  };
  return s;
};
function newClient(
  server: ReturnType<typeof serverFor>,
  store: ReturnType<typeof plainStore>,
  fetch: (url: string, init?: RequestInit) => Promise<Response>,
  over: Partial<ConstructorParameters<typeof RelayClient>[0]> = {},
): RelayClient {
  return new RelayClient({
    baseUrl: BASE,
    appId: ALPHA.app,
    origin: ALPHA.origin,
    fetch,
    store,
    clock: server.now,
    random: () => 0.5,
    sleep: () => Promise.resolve(),
    ...over,
  });
}

describe('push endpoint: one spelling, exact bounds', () => {
  it('host digits 2-9 are allowed (the host class is 0-9)', () => {
    expect(vapidAudience('https://push2.h9.example.net/x')).toBe('https://push2.h9.example.net');
  });
  it('the endpoint length limit is inclusive', () => {
    const base = 'https://a.example.net/';
    const ok = base + 'a'.repeat(PUSH_LIMITS.endpointMax - base.length);
    expect(ok).toHaveLength(PUSH_LIMITS.endpointMax);
    expect(vapidAudience(ok)).toBe('https://a.example.net');
    expect(vapidAudience(ok + 'a')).toBeUndefined();
  });
  it('port 65535 is a port, 65536 is not', () => {
    expect(vapidAudience('https://a.example.net:65535/x')).toBe('https://a.example.net:65535');
    expect(vapidAudience('https://a.example.net:65536/x')).toBeUndefined();
  });
});

describe('relay admission reader: every word must be a short word', () => {
  it('a procedures object with a non-string word is refused', () => {
    const good = { angeboten: ['zertifikat'], bevorzugt: 'zertifikat', einschreiben: ['nachweis'] };
    expect(readProcedures(good)).toBeDefined();
    expect(readProcedures({ ...good, angeboten: [5] })).toBeUndefined();
    expect(readProcedures({ ...good, einschreiben: ['ok', 7] })).toBeUndefined();
    expect(readProcedures({ ...good, einschreiben: ['UPPER'] })).toBeUndefined();
  });
});

describe('leader config: lateMs is validated', () => {
  it('a missing, fractional or negative lateMs is a bad config', () => {
    const c = { id: 'x', heartbeatMs: 100, delayMs: 100, lateMs: 100, timeoutMs: 1000 };
    expect(leaderConfigProblem(c)).toBeUndefined();
    expect(leaderConfigProblem({ ...c, lateMs: undefined as never })).toBe('bad-config');
    expect(leaderConfigProblem({ ...c, lateMs: 1.5 })).toBe('bad-config');
    expect(leaderConfigProblem({ ...c, lateMs: -1 })).toBe('bad-config');
  });
});

describe('relay client: a gateway page without a protocol body', () => {
  const run = async (status: number) => {
    const server = serverFor();
    const client = newClient(
      server,
      plainStore(),
      () => Promise.resolve(new Response('<html>', { status })),
      {
        maxAttempts: 1,
      },
    );
    const r = await client.health();
    if (r.ok) throw new Error('ok');
    return r.kind;
  };
  it('408, 429 and 5xx up to 599 are "unavailable"; everything else is "malformed"', async () => {
    for (const s of [408, 429, 500, 503, 599]) expect(await run(s), String(s)).toBe('unavailable');
    for (const s of [400, 404]) expect(await run(s), String(s)).toBe('malformed');
  });
  it('an unknown protocol word: 599 is still unavailable', async () => {
    const server = serverFor();
    const body = JSON.stringify({ fehler: 'x', art: 'unbekanntes-wort-xyz' });
    const mk = (status: number) =>
      newClient(
        server,
        plainStore(),
        () =>
          Promise.resolve(
            new Response(body, { status, headers: { 'content-type': 'application/json' } }),
          ),
        { maxAttempts: 1 },
      ).health();
    const r = await mk(599);
    expect(!r.ok && r.kind).toBe('unavailable');
  });
});
void RelayClient;

describe('group: rotateGroup and decryptGroup refuse bad input as codes', () => {
  it('rotateGroup needs BOTH a device text and a data-set text', async () => {
    const w = await world(['A', 'B']);
    const a = w.devs[0] as Dev;
    const trust = await w.trustOf(a);
    const args = { appId: APP, trust, state: fresh(), random: seeded(1) };
    const own = w.own(a);
    expect(await rotateGroup({ ...args, own: { ...own, device: '' } })).toEqual({
      ok: false,
      reason: 'bad-input',
    });
    expect(await rotateGroup({ ...args, own, state: { ...fresh(), dataSet: '' } })).toEqual({
      ok: false,
      reason: 'bad-input',
    });
  });
  it('decryptGroup with a missing state is bad-input, not an exception', async () => {
    const w = await world(['A', 'B']);
    const a = w.devs[0] as Dev;
    const r = await rotateGroup({
      appId: APP,
      own: w.own(a),
      trust: await w.trustOf(a),
      state: fresh(),
      random: seeded(2),
    });
    if (!r.ok) throw new Error(r.reason);
    const enc = await encryptGroup({
      appId: APP,
      state: r.state,
      plaintext: new TextEncoder().encode('x'),
      random: seeded(3),
    });
    if (!enc.ok) throw new Error(enc.reason);
    expect(await decryptGroup({ appId: APP, state: null as never, text: enc.text })).toEqual({
      ok: false,
      reason: 'bad-input',
    });
  });
});

describe('removal notice never carries the removed device’s own writes', () => {
  const O = opts(vouchRoles(['admin']));
  it('a write of C into its own entry stays out of the notice', async () => {
    const [a, b, c] = [await dev('A'), await dev('B'), await dev('C')];
    let ra = await enter(a, emptyOf(a), b, 'admin', O);
    ra = await enter(a, ra, c, 'member', O);
    let rc = merge(emptyOf(c), ra.log).replica;
    const r = renameDevice(rc, O, c.id, 'Mine', { time: 99 });
    if (!r.ok) throw new Error(r.reason);
    rc = await signed(r.replica, c);
    const rb = await drop(b, merge(emptyOf(b), ra.log).replica, c, O);
    const atA = merge(merge(ra, rc.log).replica, rb.log).replica;
    expect(atA.log.some((x: Change) => x.device === c.id && x.collection === 'device')).toBe(true);
    const out = removalNotice(atA, c.id, { ...O, direct: [] });
    if (!out.ok) throw new Error(out.reason);
    expect(out.changes.some((x) => x.device === c.id)).toBe(false);
  });
});

describe('removal notice targets: never our own relay id, never a current peer', () => {
  const relay = (i: number): string => `geraet-${i.toString(16).padStart(32, '0')}`;
  const ids = ['d00', 'd01', 'd02'];
  const trust = {
    removed: new Set(ids),
    checkableById: new Map(ids.map((id, i) => [id, { relayId: relay(i), dh: {} }])),
  } as unknown as Trust;
  const rosterWith = (...relays: string[]): Roster =>
    ({ byRelay: new Map(relays.map((r) => [r, 'someone'])) }) as unknown as Roster;
  const targets = (own: string, roster: Roster): string[] =>
    [...noticeTargetsOf(trust, roster, newSyncState('alpha'), own, 10, 1000, 60_000).keys()].sort();

  it('our own relay id is skipped, the others stay', () => {
    expect(targets(relay(0), rosterWith())).toEqual(['d01', 'd02']);
  });
  it('the relay id of a current peer is skipped, the others stay', () => {
    expect(targets('geraet-own', rosterWith(relay(1)))).toEqual(['d00', 'd02']);
  });
  it('both rules apply at once; with neither every removed device is a target', () => {
    expect(targets(relay(0), rosterWith(relay(1)))).toEqual(['d02']);
    expect(targets('geraet-own', rosterWith())).toEqual(['d00', 'd01', 'd02']);
  });
});

describe('sync step: queued frames of a device that is not a peer are forgotten', () => {
  it('an outbox entry for an untrusted device is dropped with one note per message', async () => {
    const w = await sw.world(['A', 'B']);
    const a = w.members[0] as sw.Member;
    const frame = { frames: [new Uint8Array(4)], queuedMs: w.now(), next: 0 };
    a.state.outbox.set('ghost', [{ ...frame }, { ...frame }]);
    await sw.step(w, a);
    expect(a.state.outbox.has('ghost')).toBe(false);
    expect(totals(a.state)['recipient-not-trusted']).toBe(2);
  });
});

/** A hostile trusted peer: seals one packet text for `to` and puts it on the relay. */
async function inject(from: sw.Member, to: sw.Member, text: string): Promise<void> {
  const sealed = await sealFile({
    appId: sw.APP,
    own: { device: from.id, agreement: from.keys.agreement },
    to: { device: to.id, dh: to.intro.dh },
    payload: new TextEncoder().encode(text),
    random: crypto.getRandomValues(new Uint8Array(12)),
  });
  if (!sealed.ok) throw new Error(sealed.reason);
  const id = Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) =>
    b.toString(16).padStart(2, '0'),
  ).join('');
  const split = splitPayload(sw.APP, sealed.file, id, FRAMING_LIMITS);
  if (!split.ok) throw new Error(split.reason);
  for (const frame of split.frames) {
    const out = await from.client.drop([{ device: to.relayId, content: frame }]);
    if (!out.ok) throw new Error(out.kind);
  }
}

describe('sync step: a stand over the vector limit', () => {
  it('is answered with stand-too-large and nothing else', async () => {
    const w = await sw.world(['A', 'B']);
    const [a, b] = w.members as [sw.Member, sw.Member];
    a.config = { ...a.config, log: { maxStandDevices: 1 } };
    const stand = `{"t":"stand","vector":{"${a.id}":1,"${b.id}":1},"tips":{}}`;
    await inject(
      b,
      a,
      `{"m":"${sw.APP}-sync:2","r":"0123456789abcdef","s":"${sw.SET}","msg":${stand}}`,
    );
    const report = await sw.step(w, a);
    expect(totals(a.state)['stand-too-large']).toBe(1);
    expect(totals(a.state)['ignored-message'] ?? 0).toBe(0);
    expect(totals(a.state)['bad-packet'] ?? 0).toBe(0);
    expect(report.events.filter((e) => e.code === 'stand-too-large').map((e) => e.device)).toEqual([
      b.id,
    ]);
  });
});

describe('sync post exchange: mayCarry is asked on both sides', () => {
  /** What A sends in its first step when C is present, for a given post configuration. */
  async function firstStep(post: sw.Member['config']['post']): Promise<number> {
    const w = await sw.world(['A', 'C']);
    const [a, c] = w.members as [sw.Member, sw.Member];
    a.config = { ...a.config, ...(post ? { post } : {}) };
    c.config = { ...c.config, post: {} };
    await sw.step(w, c); // C announces itself as present
    w.advance(1000);
    return (await sw.step(w, a)).messagesSent;
  }
  it('a peer that may not carry is not asked for an exchange', async () => {
    const without = await firstStep(undefined);
    expect(await firstStep({ mayCarry: () => false })).toBe(without);
    expect(await firstStep({})).toBeGreaterThan(without);
  });
  it('an exchange asked by a peer that may not carry is refused', async () => {
    const w = await sw.world(['A', 'C']);
    const [a, c] = w.members as [sw.Member, sw.Member];
    a.config = { ...a.config, post: { mayCarry: () => false } };
    c.config = { ...c.config, post: {} };
    await sw.rounds(w, 6);
    expect(totals(a.state)['set-not-allowed'] ?? 0).toBeGreaterThan(0);
    expect(totals(c.state)['set-not-allowed'] ?? 0).toBe(0);
  });
});

describe('framing: the clock step-back tolerance is exact', () => {
  const small: FramingLimits = { ...FRAMING_LIMITS, partBytes: 10, holdMs: 1000 }; // tolerance 250
  const start = (): { a: FrameAssembler } => {
    const sender = `geraet-${'ab12'.repeat(8)}`;
    const r = splitPayload('alpha', new Uint8Array(25).fill(7), '0123456789abcdef', small);
    if (!r.ok) throw new Error(r.reason);
    const a = new FrameAssembler('alpha', small);
    expect(a.accept(sender, r.frames[0] as Uint8Array, 5000).kind).toBe('pending');
    return { a };
  };
  it('a step back of exactly the tolerance keeps the transfer, one millisecond more drops it', () => {
    const exact = start().a;
    expect(exact.sweep(5000 - 250)).toEqual([]);
    expect(exact.transferCount).toBe(1);
    const over = start().a;
    expect(over.sweep(5000 - 251)).toHaveLength(1);
    expect(over.transferCount).toBe(0);
  });
});

describe('push: the smallest record size is 18', () => {
  it('18 is accepted (empty message), 17 is refused, on both sides', async () => {
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, [
      'deriveBits',
    ]);
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    const b64 = (u: Uint8Array): string => Buffer.from(u).toString('base64url');
    const common = {
      receiverPublic: b64(raw),
      authSecret: b64(new Uint8Array(16).fill(3)),
      salt: new Uint8Array(16).fill(5),
    };
    const sealed = await encryptPushMessage({
      ...common,
      plaintext: new Uint8Array(0),
      recordSize: 18,
    });
    if (!sealed.ok) throw new Error(sealed.reason);
    const back = await decryptPushMessage({
      body: sealed.value,
      receiverPrivate: pair.privateKey,
      receiverPublic: common.receiverPublic,
      authSecret: common.authSecret,
    });
    expect(back.ok && back.value.plaintext.length).toBe(0);
    const small = await encryptPushMessage({
      ...common,
      plaintext: new Uint8Array(0),
      recordSize: 17,
    });
    expect(small).toMatchObject({ ok: false, reason: 'record-size' });
    // a received body that declares record size 17 (header bytes 16..19) is refused as well
    const patched = new Uint8Array(sealed.value);
    new DataView(patched.buffer).setUint32(16, 17);
    const refused = await decryptPushMessage({
      body: patched,
      receiverPrivate: pair.privateKey,
      receiverPublic: common.receiverPublic,
      authSecret: common.authSecret,
    });
    expect(refused).toMatchObject({ ok: false, reason: 'record-size' });
  });
});

describe('group: a request or grant to oneself or to the same key is a bad recipient', () => {
  it('sealRotationRequest maps same-device, same-key and a bad key to bad-recipient', async () => {
    const w = await world(['A', 'B']);
    const [a, b] = w.devs as [Dev, Dev];
    const args = { appId: APP, own: w.own(a), state: fresh(), random: seeded(5) };
    const dhOf = async (d: Dev): Promise<string> => (await publicKeys(d.keys)).dh;
    const good = await sealRotationRequest({ ...args, to: { device: b.id, dh: await dhOf(b) } });
    expect(good.ok).toBe(true);
    const bad = { ok: false, reason: 'bad-recipient' };
    expect(await sealRotationRequest({ ...args, to: { device: a.id, dh: await dhOf(b) } })).toEqual(
      bad,
    );
    expect(await sealRotationRequest({ ...args, to: { device: b.id, dh: await dhOf(a) } })).toEqual(
      bad,
    );
    expect(await sealRotationRequest({ ...args, to: { device: b.id, dh: 'AAAA' } })).toEqual(bad);
  });
});

describe('erasure fixpoint: unrelated plain writes do not keep erased changes alive', () => {
  const pairs: Record<string, CryptoKeyPair> = {};
  beforeAll(async () => {
    for (const id of ['x', 'm', 'n']) pairs[id] = (await generateDeviceKeys()).signing;
  }, 60_000);
  const keys: KeySource = { keyFor: (d) => pairs[d]?.publicKey };
  const judge: JudgeOptions = {
    appId: 'syncdemo',
    dataSet: 'main',
    keys,
    ownDevice: 'n',
    allowFinalDelete: () => true,
  };
  const signedBy = async (r: Replica) =>
    insertSignatures(
      r,
      await signOwnChanges('syncdemo', (pairs[r.device] as CryptoKeyPair).privateKey, r, 'main'),
    );

  /** A cut chain of erased writes that each wait for the next deletion, plus plain writes of another device on the same records. */
  async function mergesFor(n: number): Promise<{ merges: number; accepted: number }> {
    let x = emptyReplica('x');
    for (let k = 1; k <= n; k += 1) {
      x = okWrite(write(x, COL, `r${k + 1}`, { t: k }));
      x = okWrite(remove(x, COL, `r${k}`));
    }
    let m = emptyReplica('m');
    for (let k = 2; k <= n; k += 1) m = okWrite(write(m, COL, `r${k}`, { z: k }));
    const changes = [...(await signedBy(x)).log.slice(0, 2 * n - 2), ...(await signedBy(m)).log];
    const state = emptyReplica('n');
    const admission = await admit(state, emptyJudging(), changes, judge);
    if (!admission.ok) throw new Error('refused');
    merges.n = 0;
    const read = await settle(state, admission.judging, judge, { more: true });
    return { merges: merges.n, accepted: read.accepted.length };
  }
  it('the number of merges does not grow with the chain', async () => {
    const small = await mergesFor(20);
    const large = await mergesFor(60);
    expect(large.accepted).toBeGreaterThan(small.accepted);
    expect(small.merges).toBeLessThanOrEqual(5);
    expect(large.merges).toBeLessThanOrEqual(5);
  });
});

describe('lock order reader: the length bound is checked before the text is parsed', () => {
  it('a text of exactly MAX_ORDER_CHARS is read (and refused as no order), one more is not even parsed', () => {
    const parse = vi.spyOn(JSON, 'parse');
    try {
      expect(readLockOrder(' '.repeat(MAX_ORDER_CHARS), 'lockdemo')).toBeUndefined();
      expect(parse).toHaveBeenCalledTimes(1);
      parse.mockClear();
      expect(readLockOrder(' '.repeat(MAX_ORDER_CHARS + 1), 'lockdemo')).toBeUndefined();
      expect(parse).not.toHaveBeenCalled();
    } finally {
      parse.mockRestore();
    }
  });
  it('the longest possible order is far below the bound', async () => {
    const keys = await generateDeviceKeys();
    const id = '"'.repeat(200); // every unit is escaped in the text
    const r = await signLockOrder({
      appId: 'lockdemo',
      from: id,
      to: id,
      op: 'unlock',
      n: Number.MAX_SAFE_INTEGER,
      privateKey: keys.signing.privateKey,
    });
    if (!r.ok) throw new Error(r.reason);
    expect(r.text.length).toBeLessThan(MAX_ORDER_CHARS);
  });
});

describe('removal notice: a refused verdict carries the reason of the failed change', () => {
  const O = opts(vouchRoles(['admin']));
  it('a changed write is refused with detail', async () => {
    const [a, c] = [await dev('A'), await dev('C')];
    const ra = await enter(a, emptyOf(a), c, 'member', O);
    const rb = await drop(a, ra, c, O);
    const out = removalNotice(rb, c.id, { ...O, direct: [] });
    if (!out.ok) throw new Error(out.reason);
    const last = out.changes.length - 1;
    const changed = out.changes.map((x, i) =>
      i === last ? { ...x, fields: { ...x.fields, name: 'Other' } } : x,
    ) as Change[];
    const v = await judgeRemovalNotice(emptyOf(c), [known(a, 'admin')], changed, O);
    expect(v.reason).toBe('refused');
    expect(v.detail).toBe('bad-check');
    // a verdict without a failed change has no detail member at all
    const fine = await judgeRemovalNotice(
      emptyOf(c),
      [known(a, 'admin')],
      out.changes as Change[],
      O,
    );
    expect(fine.reason).toBe('removed');
    expect('detail' in fine).toBe(false);
  });
});
