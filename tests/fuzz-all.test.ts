// One shared, seeded harness (tests/fuzz-all-helpers.ts) over the strict readers that no other test
// fuzzes with 1000 or more seeded inputs. About 1500 inputs per reader: mutations of a valid sample
// (character and bit changes, truncation, duplication, key reordering, duplicate and prototype keys,
// lone surrogates, huge numbers, deep nesting, strings around the limits) and random garbage.
// Asserted per input: no throw, answer within a generous time budget, documented answer shape, input
// unchanged, no prototype pollution, and what is accepted reads again from its own re-spelling (exactly
// the same text where the reader allows one spelling only).
//
// Readers fuzzed by name elsewhere (seeded inputs, count in brackets), so not repeated here:
//   parseChange/parseVector/parseSyncMessage(Text)   tests/log/parse.test.ts (6000, 1000, 2000)
//   parseHello/parseSealedMessage                    tests/core/session.test.ts (3000, 3200)
//   readFileHeader/openFile                          tests/core/file.test.ts (3200)
//   readEnvelope                                     tests/core/envelope.test.ts (3500)
//   readPostMessage, readMailbox, readReceipts       tests/post/exchange.test.ts (3500), mailbox.test.ts (3500)
//   parseIntroduction/parseInvitation/parseReply/parseMeetingCode/parseOpenInvitation/parseKnownList
//                                                    tests/trust/fuzz.test.ts (3500)
//   parseGrant/parseRequest/readGroupState/readGroupDataHeader
//                                                    tests/group/fuzz.test.ts (3000)
//   readLockState/readLockOrder                      tests/lock/state.test.ts, order.test.ts (3000)
//   relay readers (readers.ts, admission.ts)         tests/relay/readers.test.ts (3500), admission.test.ts (3000)
//   readFrame/FrameAssembler, readInviteReply        tests/relay/framing.test.ts (4000), inviteReply.test.ts (3000)
//   parseFrame (fountain)                            tests/transfer/fountain.test.ts (2000)
//   readSdp/readDirectText                           tests/transfer/direct-parts.test.ts (2000, 1500)
//   readSubscription/isRingRequest, checkVapid       tests/push/ring.test.ts (2000), vapid.test.ts (1000), round5.test.ts (3000)
//   readPacket, readStandMemory/readExchangePayload  tests/sync/units.test.ts (3000), file.test.ts (3000)
import { beforeAll, describe, expect, it } from 'vitest';
import {
  exportDeviceKeys,
  generateExportableDeviceKeys,
  importDeviceKeys,
  isDay,
  isPoint,
  generateDeviceKeys,
  publicKeys,
} from '../src/core/index.ts';
import {
  emptyReplica,
  insertSignatures,
  parseSnapshot,
  parseSnapshotText,
  readApprovalState,
  readReplica,
  readReplicaText,
  replicaToStored,
  signOwnChanges,
  snapshot,
  write,
  type Change,
  type Replica,
} from '../src/log/index.ts';
import { readChannelBody, writeChannelBody } from '../src/channel/index.ts';
import { merge } from '../src/log/index.ts';
import {
  readRemovalNotice,
  removalNotice,
  vouchRoles,
  writeRemovalNotice,
} from '../src/trust/index.ts';
import { readSealedState } from '../src/group/rest.ts';
import { readReceipts } from '../src/post/index.ts';
import { readBlockPlan } from '../src/relay/blockplan.ts';
import { isRingEndpoint, isRingVapid, splitVapidHeader } from '../src/push/index.ts';
import { readLeaderMessage } from '../src/browser/leader.ts';
import { readRecord } from '../src/browser/keystore.ts';
import { readCameraFrame, readSamples } from '../src/browser/media.ts';
import { parseCandidate } from '../src/transfer/direct-network.ts';
import { readChunk } from '../src/transfer/chunks.ts';
import {
  TONE_PLANS,
  decodeToneMessage,
  decodeTones,
  encodeToneMessage,
} from '../src/transfer/tone.ts';
import { APP as TAPP, dev, drop, emptyOf, enter, opts } from './trust/helpers.ts';
import {
  fuzzReader,
  garbage,
  mutateBytes,
  prng,
  seedOf,
  type FuzzSpec,
} from './fuzz-all-helpers.ts';

const APP = 'fuzzdemo';
const SET = 'main';
const COL = 'items';

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null;
/** `{ ok, reason | value }` answers. */
const okShape = (r: unknown): boolean =>
  isObj(r) &&
  typeof r['ok'] === 'boolean' &&
  (r['ok'] === true ? true : typeof r['reason'] === 'string' && r['reason'].length > 0);
const isOk = (r: unknown): boolean => isObj(r) && r['ok'] === true;
const isDefined = (r: unknown): boolean => r !== undefined;
const undef = (r: unknown): boolean => r === undefined || isObj(r) || typeof r === 'string';

async function run<I, R>(spec: FuzzSpec<I, R>): Promise<void> {
  const report = await fuzzReader(spec);
  if (process.env['FUZZ_REPORT'])
    process.stderr.write(
      `${spec.name}: accepted ${report.accepted}/${report.cases}, slowest ${Math.round(report.slowest)} ms\n`,
    );
  expect(report.problems).toEqual([]);
  expect(report.cases).toBeGreaterThanOrEqual(1000);
}

// ---- samples -----------------------------------------------------------------------------------

let ownReplica: Replica;
let otherChanges: Change[];
let snapshotObj: unknown;
let storedObj: unknown;
let removalBytes: Uint8Array;
let keysText: string;

beforeAll(async () => {
  const pair = (await generateDeviceKeys()).signing;
  let a = emptyReplica('a');
  for (let i = 0; i < 6; i += 1) {
    const w = write(a, COL, `r${i}`, { v: i, tags: ['x', String(i)], note: 'hello' }, { time: 1 });
    if (!w.ok) throw new Error(w.reason);
    a = w.replica;
  }
  ownReplica = insertSignatures(a, await signOwnChanges(APP, pair.privateKey, a, SET));
  const made = await snapshot(ownReplica, {
    appId: APP,
    dataSet: SET,
    signingKey: pair.privateKey,
  });
  if (!made.ok) throw new Error(made.reason);
  snapshotObj = JSON.parse(JSON.stringify(made.snapshot));
  storedObj = JSON.parse(JSON.stringify(replicaToStored(ownReplica)));
  let b = emptyReplica('b');
  for (let i = 0; i < 3; i += 1) {
    const w = write(b, COL, `s${i}`, { v: i }, { time: 2 });
    if (!w.ok) throw new Error(w.reason);
    b = w.replica;
  }
  otherChanges = JSON.parse(JSON.stringify(b.log)) as Change[];

  const O = opts(vouchRoles(['admin']));
  const [da, db, dc] = [await dev('A'), await dev('B'), await dev('C')];
  let ra = await enter(da, emptyOf(da), db, 'admin', O);
  ra = await enter(da, ra, dc, 'member', O);
  const rb = await drop(db, merge(emptyOf(db), ra.log).replica, dc, O);
  const notice = removalNotice(merge(ra, rb.log).replica, dc.id, { ...O, direct: [] });
  if (!notice.ok) throw new Error(notice.reason);
  removalBytes = writeRemovalNotice(TAPP, notice.changes);

  const exported = await exportDeviceKeys(await generateExportableDeviceKeys());
  if (!exported.ok) throw new Error(exported.reason);
  keysText = exported.text;
}, 60_000);

// ---- log: snapshot, stored replica, approval state ----------------------------------------------

describe('log readers', () => {
  it('parseSnapshot (values)', () =>
    run({
      name: 'parseSnapshot',
      kind: 'value',
      samples: [snapshotObj],
      call: (x) => parseSnapshot(x),
      accepted: isDefined,
      shape: undef,
      respell: (r) => JSON.parse(JSON.stringify(r)) as unknown,
    }));

  it('parseSnapshotText', () =>
    run({
      name: 'parseSnapshotText',
      kind: 'text',
      samples: [JSON.stringify(snapshotObj)],
      call: (x) => parseSnapshotText(x),
      accepted: isDefined,
      shape: undef,
      respell: (r) => JSON.stringify(r),
    }));

  it('readReplica (values)', () =>
    run({
      name: 'readReplica',
      kind: 'value',
      samples: [storedObj],
      call: (x) => readReplica(x, { device: 'a' }),
      accepted: isOk,
      shape: okShape,
      respell: (r) =>
        JSON.parse(JSON.stringify(replicaToStored((r as { replica: Replica }).replica))) as unknown,
    }));

  it('readReplicaText', () =>
    run({
      name: 'readReplicaText',
      kind: 'text',
      samples: [JSON.stringify(storedObj)],
      call: (x) => readReplicaText(x, { device: 'a' }),
      accepted: isOk,
      shape: okShape,
      respell: (r) => JSON.stringify(replicaToStored((r as { replica: Replica }).replica)),
    }));

  it('readApprovalState', () =>
    run({
      name: 'readApprovalState',
      kind: 'value',
      samples: [
        {
          entries: otherChanges.map((change, i) => ({
            change,
            decision: ['hold', 'approved', 'rejected'][i % 3],
          })),
        },
      ],
      call: (x) => readApprovalState(x),
      accepted: isOk,
      shape: okShape,
      respell: (r) => JSON.parse(JSON.stringify((r as { state: unknown }).state)) as unknown,
    }));
});

// ---- trust, channel, core ----------------------------------------------------------------------

describe('notice, channel body, key import', () => {
  it('readRemovalNotice (bytes)', () =>
    run({
      name: 'readRemovalNotice',
      kind: 'bytes',
      samples: [removalBytes],
      call: (x) => readRemovalNotice(TAPP, x),
      accepted: isDefined,
      shape: (r) => r === undefined || Array.isArray(r),
      respell: (r) => writeRemovalNotice(TAPP, r as Change[]),
      same: (a, b) => JSON.stringify(a) === JSON.stringify(b),
    }));

  it('readChannelBody (bytes)', () =>
    run({
      name: 'readChannelBody',
      kind: 'bytes',
      samples: [writeChannelBody({ a: 6, b: 3 }, [...ownReplica.log.slice(0, 3), ...otherChanges])],
      call: (x) => readChannelBody(x),
      accepted: isDefined,
      shape: undef,
      respell: (r) =>
        writeChannelBody(
          (r as { stand: Record<string, number> }).stand,
          (r as unknown as { changes: Change[] }).changes,
        ),
    }));

  it('importDeviceKeys (text, WebCrypto only after the text is accepted)', () =>
    run({
      name: 'importDeviceKeys',
      kind: 'text',
      samples: [keysText],
      call: (x) => importDeviceKeys(x),
      accepted: isOk,
      shape: okShape,
      count: 1200,
      budgetMs: 3000,
    }));

  it('isDay and isPoint', async () => {
    await run({
      name: 'isDay',
      kind: 'value',
      samples: ['2026-11-21', '2027-02-28'],
      call: (x) => isDay(x),
      accepted: (r) => r === true,
      shape: (r) => typeof r === 'boolean',
    });
    const pub = await publicKeys(await generateDeviceKeys());
    await run({
      name: 'isPoint',
      kind: 'value',
      samples: [pub.sig, pub.dh],
      call: (x) => isPoint(x),
      accepted: (r) => r === true,
      shape: (r) => typeof r === 'boolean',
    });
  });
});

// ---- group, post, relay helpers ---------------------------------------------------------------

describe('group, post, relay, push helpers', () => {
  const b64 = (n: number): string => Buffer.alloc(n, 7).toString('base64url');
  const sealed = `{"m":"${APP}-grest:1","set":"main","iv":"${b64(12)}","ct":"${b64(40)}"}`;

  it('readSealedState (text, one spelling)', () =>
    run({
      name: 'readSealedState',
      kind: 'text',
      samples: [sealed],
      call: (x) => readSealedState(APP, x),
      accepted: isOk,
      shape: okShape,
      respell: (r) => {
        const s = (r as { sealed: { set: string; iv: Uint8Array; ct: Uint8Array } }).sealed;
        const e = (u: Uint8Array): string => Buffer.from(u).toString('base64url');
        return `{"m":"${APP}-grest:1","set":${JSON.stringify(s.set)},"iv":"${e(s.iv)}","ct":"${e(s.ct)}"}`;
      },
      exact: true,
    }));

  it('readReceipts', () =>
    run({
      name: 'readReceipts',
      kind: 'value',
      samples: [
        [
          { by: 'device-a', ids: [b64(16), Buffer.alloc(16, 9).toString('base64url')] },
          { by: 'device-b', ids: [] },
        ],
      ],
      call: (x) => readReceipts(x),
      accepted: isDefined,
      shape: (r) => r === undefined || Array.isArray(r),
      respell: (r) => JSON.parse(JSON.stringify(r)) as unknown,
    }));

  it('readBlockPlan (never throws, always a list)', () =>
    run({
      name: 'readBlockPlan',
      kind: 'value',
      samples: [
        [
          {
            device: `geraet-${'a'.repeat(32)}`,
            since: '2026-11-01',
            until: '2026-12-01',
            last: '2026-11-20',
          },
          { device: `geraet-${'b'.repeat(32)}`, since: '2026-11-02', until: '2026-12-02' },
        ],
      ],
      call: (x) => readBlockPlan(x),
      accepted: (r) => Array.isArray(r) && r.length > 0,
      shape: Array.isArray,
      respell: (r) => JSON.parse(JSON.stringify(r)) as unknown,
    }));

  const ep = 'https://fcm.googleapis.com/fcm/send/abcDEF123-_';
  it('isRingEndpoint, isRingVapid, splitVapidHeader', async () => {
    await run({
      name: 'isRingEndpoint',
      kind: 'value',
      samples: [ep],
      call: (x) => isRingEndpoint(x),
      accepted: (r) => r === true,
      shape: (r) => typeof r === 'boolean',
      lengths: [255, 256, 257, 512, 513, 2000, 4097],
    });
    const hdr = `vapid t=${b64(20)}.${b64(30)}.${b64(64)}, k=${b64(65)}`;
    expect(isRingVapid(hdr)).toBe(true);
    await run({
      name: 'splitVapidHeader',
      kind: 'value',
      samples: [hdr],
      call: (x) => splitVapidHeader(x),
      accepted: isDefined,
      shape: undef,
      lengths: [255, 256, 257, 512, 513, 2000, 4097],
    });
    await run({
      name: 'isRingVapid',
      kind: 'value',
      samples: [hdr],
      call: (x) => isRingVapid(x),
      accepted: (r) => r === true,
      shape: (r) => typeof r === 'boolean',
    });
  });
});

// ---- browser, transfer --------------------------------------------------------------------------

describe('browser and transfer readers', () => {
  it('readLeaderMessage (one spelling of each message)', () =>
    run({
      name: 'readLeaderMessage',
      kind: 'value',
      samples: [
        { v: 1, t: 'claim', id: 'tab-1', at: 5 },
        { v: 1, t: 'beat', id: 'tab-1' },
        { v: 1, t: 'bye', id: 'tab-2' },
      ],
      call: (x) => readLeaderMessage(x),
      accepted: isDefined,
      shape: undef,
      respell: (r) => ({ v: 1, ...(r as object) }) as never,
    }));

  it('readRecord (stored values of the key store)', async () => {
    const plain = { v: 1, kind: 'text', text: 'abc' };
    await run({
      name: 'readRecord',
      kind: 'value',
      samples: [plain],
      call: (x) => readRecord(x, 'text'),
      accepted: isOk,
      shape: okShape,
    });
  });

  it('readChunk (bytes)', () =>
    run({
      name: 'readChunk',
      kind: 'bytes',
      samples: [Uint8Array.from([1, 0, 0, 0, 7, 0, 0, 0, 1, 1, 2, 3])],
      call: (x) => readChunk(x),
      accepted: isOk,
      shape: okShape,
    }));

  it('parseCandidate (text)', () =>
    run({
      name: 'parseCandidate',
      kind: 'text',
      samples: [
        'a=candidate:1 1 UDP 2122 203.0.113.9 54321 typ srflx raddr 10.0.0.1 rport 1',
        'candidate:1 1 tcp 1 10.0.0.1 9 typ host tcptype active',
        'a=candidate:2 1 udp 99 fe80::1 5000 typ host',
      ],
      call: (x) => parseCandidate(x as string),
      accepted: isDefined,
      shape: undef,
      lengths: [100, 1000, 1001, 4097, 65_537],
    }));

  it('readCameraFrame and readSamples (typed arrays, sizes at the limit)', () => {
    const r = prng(seedOf('media'));
    const pick = <T>(list: readonly T[]): T => list[Math.floor(r() * list.length)] as T;
    const sides = [0, 1, 2, 3, 4095, 4096, 4097, -1, 1.5, NaN, Infinity, '2', null, 2 ** 31];
    for (let i = 0; i < 1500; i += 1) {
      const width = pick(sides);
      const height = pick(sides);
      const small =
        typeof width === 'number' &&
        typeof height === 'number' &&
        width * height * 4 < 1e6 &&
        width >= 0 &&
        height >= 0;
      const frame = {
        width,
        height,
        data: pick([
          small ? new Uint8ClampedArray(Math.floor(width * height * 4)) : new Uint8ClampedArray(8),
          new Uint8Array(8),
          new Uint8ClampedArray(0),
          [1, 2],
          null,
        ]),
      };
      const out = readCameraFrame(r() < 0.2 ? garbage(r, 'value') : frame);
      expect(out === undefined || isObj(out)).toBe(true);
      const s = new Float32Array(pick([0, 1, 2, 100]));
      for (let k = 0; k < s.length; k += 1)
        s[k] = pick([0, 0.5, -1, 1, 1.0001, NaN, Infinity, -Infinity, 1e30]);
      const rate = pick([8000, 7999, 44100, 192000, 192001, NaN, 0.5, '44100', null, undefined]);
      const got = readSamples(r() < 0.1 ? garbage(r, 'value') : s, rate);
      expect(got === undefined || got instanceof Float32Array).toBe(true);
    }
    expect(readCameraFrame({ width: 2, height: 2, data: new Uint8ClampedArray(16) })).toBeDefined();
    expect(readSamples(new Float32Array(4), 44100)).toBeDefined();
  });

  it('decodeToneMessage and decodeTones (damaged recordings, never throw, bounded time)', () => {
    const plan = TONE_PLANS[0];
    if (!plan) throw new Error('no plan');
    const rate = 48_000;
    const msg = encodeToneMessage(APP, Uint8Array.from([1, 2, 3, 4]), plan, rate);
    if (!msg.ok) throw new Error(msg.reason);
    const good = msg.value;
    expect(decodeToneMessage(APP, good, plan, rate).ok).toBe(true);
    const r = prng(seedOf('tone'));
    let accepted = 0;
    let slowest = 0;
    const cases = 300;
    for (let i = 0; i < cases; i += 1) {
      const s = good.slice(Math.floor(r() * 40_000), good.length - Math.floor(r() * 40_000));
      const roll = r();
      for (let k = 0; k < s.length; k += 1) {
        if (roll < 0.3) s[k] = (s[k] as number) + (r() - 0.5) * 2 * r();
        else if (roll < 0.5) s[k] = Math.max(-1, Math.min(1, (s[k] as number) * 8));
      }
      if (roll > 0.8)
        for (let k = 0; k < 20; k += 1)
          s[Math.floor(r() * s.length)] = [NaN, Infinity, -Infinity, 1e30][k % 4] as number;
      if (roll > 0.9) s.fill(0, Math.floor(r() * s.length));
      const input = roll > 0.95 ? new Float32Array(Math.floor(r() * 50)) : s;
      const t0 = performance.now();
      const got = decodeToneMessage(APP, input, plan, r() < 0.1 ? 100 : rate);
      slowest = Math.max(slowest, performance.now() - t0);
      expect(okShape(got)).toBe(true);
      if (got.ok) accepted += 1;
      const symbols = Array.from({ length: Math.floor(r() * 300) }, () =>
        r() < 0.2 ? null : Math.floor(r() * 25) - 3,
      );
      expect(() => decodeTones(symbols, r() < 0.3 ? 0 : 2)).not.toThrow();
    }
    expect(slowest).toBeLessThan(5000);
    expect(accepted).toBeGreaterThan(0);
    // non-array inputs for the reader's other parameters
    for (const bad of [null, undefined, 'x', {}, [], new Float64Array(10), new Uint8Array(10)]) {
      expect(() => decodeToneMessage(APP, bad as never, plan, rate)).not.toThrow();
    }
    // a byte mutation of the raw recording is a plain damage too
    const raw = new Uint8Array(good.buffer);
    const r2 = prng(5);
    for (let i = 0; i < 20; i += 1) {
      const m = mutateBytes(r2, raw.slice(0, 4000));
      const f = new Float32Array(m.buffer, 0, Math.floor(m.length / 4));
      expect(() => decodeToneMessage(APP, f, plan, rate)).not.toThrow();
    }
  });
});
