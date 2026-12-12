// Audit 53: a device's clock rises with its number; local writing refuses what the parser would; a
// peer-claimed time is no clock reading; rotateGroup/issueGrants audiences and whole-call refusals;
// framing first part bound; direct gather wait default; microphone handler contained.
import { beforeAll, describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../src/core/index.ts';
import {
  catchUp,
  emptyReplica,
  insertSignatures,
  judgeDetailed,
  merge,
  parseSnapshot,
  pieces,
  parseSyncMessage,
  readReplica,
  replicaToStored,
  signChange,
  signOwnChanges,
  snapshot,
  write,
  type Change,
  type Replica,
} from '../src/log/index.ts';
import { recordLockContact, lockStart } from '../src/lock/index.ts';
import { FrameAssembler, splitPayload } from '../src/relay/index.ts';
import { createDirect } from '../src/transfer/index.ts';
import { FakePeer } from './transfer/direct-fakes.ts';
import { VirtualTime } from './browser/fakes.ts';
import { microphoneSource } from '../src/browser/index.ts';

const APP = 'audit53';
const SET = 'main';
let pair: CryptoKeyPair;
beforeAll(async () => {
  pair = (await generateDeviceKeys()).signing;
});
const keys = { keyFor: () => pair.publicKey };
const ctx = (state: Replica, own = 'obs') => ({
  appId: APP,
  dataSet: SET,
  keys,
  ownDevice: own,
  state,
});
const okw = (r: ReturnType<typeof write>): Replica => {
  if (!r.ok) throw new Error(r.reason);
  return r.replica;
};
async function signedLog(r: Replica): Promise<Replica> {
  return insertSignatures(r, await signOwnChanges(APP, pair.privateKey, r, SET));
}

describe('audit 53 item 1: clocks rise with numbers', () => {
  async function pairOfChanges(): Promise<[Change, Change, Change]> {
    let h = emptyReplica('h');
    h = okw(write(h, 'items', 'r', { x: 1 }));
    h = okw(write(h, 'items', 'r', { x: 2 }));
    h = await signedLog(h);
    const [c1, c2] = h.log as [Change, Change];
    const flat = await signChange(APP, pair.privateKey, { ...c2, clock: c1.clock }, SET);
    const back = await signChange(APP, pair.privateKey, { ...c2, clock: c1.clock - 1 }, SET);
    return [c1, flat, back];
  }
  it('refuses an equal or lower clock against the held predecessor', async () => {
    const [c1, flat, back] = await pairOfChanges();
    const state = merge(emptyReplica('obs'), [c1]).replica;
    for (const bad of [flat, back]) {
      const [j] = await judgeDetailed(ctx(state), [bad]);
      expect(j).toMatchObject({ verdict: 'false', reason: 'bad-clock' });
    }
  });
  it('refuses it within one batch, in either order', async () => {
    const [c1, flat] = await pairOfChanges();
    const state = emptyReplica('obs');
    const [a, b] = await judgeDetailed(ctx(state), [c1, flat]);
    expect(a?.verdict).toBe('checked');
    expect(b).toMatchObject({ verdict: 'false', reason: 'bad-clock' });
    const [d, e] = await judgeDetailed(ctx(state), [flat, c1]);
    expect(d?.verdict).toBe('checked');
    expect(e).toMatchObject({ verdict: 'false', reason: 'bad-clock' });
  });
  it('a stored replica with a non-rising clock is not read; a snapshot neither', async () => {
    const [c1, flat] = await pairOfChanges();
    const bad = merge(emptyReplica('obs'), [c1, flat]).replica;
    const r = readReplica(JSON.parse(JSON.stringify(replicaToStored(bad))), {
      device: 'obs',
    } as never);
    expect(r.ok).toBe(false);
    // snapshot: two retained changes of one device (two records) with the second clock lowered
    let h = emptyReplica('h');
    h = okw(write(h, 'items', 'r', { x: 1 }));
    h = okw(write(h, 'items', 's', { y: 1 }));
    h = await signedLog(h);
    const made = await snapshot(h, { appId: APP, dataSet: SET, signingKey: pair.privateKey });
    if (!made.ok) throw new Error(made.reason);
    const raw = JSON.parse(JSON.stringify(made.snapshot)) as { changes: { clock: number }[] };
    expect(parseSnapshot(raw)).toBeDefined();
    const [first, second] = raw.changes as [{ clock: number }, { clock: number }];
    second.clock = first.clock;
    expect(parseSnapshot(raw)).toBeUndefined();
    void catchUp;
  });
});

describe('audit 53 item 2: local writing measures the signed size', () => {
  const limits = { maxText: 200_000, maxValueChars: 2_000_000, maxMessageChars: 100_000 };
  const w = (k: number) =>
    write(emptyReplica('h'), 'items', 'r', { t: 'a'.repeat(k) }, {}, { limits });
  it('whatever a write takes, the signed change fits maxMessageChars and its piece parses', async () => {
    let taken = 0;
    let refused = 0;
    for (let n = 99_000; n <= 99_900; n += 5) {
      const r = w(n);
      if (!r.ok) {
        refused++;
        continue;
      }
      taken++;
      const h = await signedLog(r.replica);
      expect(JSON.stringify(h.log[0]).length).toBeLessThanOrEqual(100_000);
      for (const piece of pieces(h.log, { limits })) {
        expect(parseSyncMessage(piece, { limits })).toBeDefined();
      }
    }
    expect(taken).toBeGreaterThan(0);
    expect(refused).toBeGreaterThan(0);
  });
});

describe('audit 53 item 3: a peer-claimed time is no clock reading', () => {
  it('does not move the guard of a remote lock without an explicit local reading', () => {
    const DAY = 86_400_000;
    const start = lockStart(
      { kind: 'remote', source: 'server', maxDays: 30, warnDays: 5 },
      1_000_000,
      1_000_000,
    );
    if (!start.ok) throw new Error(start.reason);
    const r = recordLockContact(start.state, 'peer', 50 * DAY);
    if (!r.ok) throw new Error(r.reason);
    expect(r.state.high).toBe(start.state.high);
    const withLocal = recordLockContact(start.state, 'peer', 50 * DAY, 2_000_000);
    if (!withLocal.ok) throw new Error(withLocal.reason);
    expect(withLocal.state.high).toBeGreaterThanOrEqual(2_000_000);
  });
});

describe('audit 53 item 5: the first part of a new transfer is bound too', () => {
  it('refuses a first part over maxPayloadBytes', () => {
    const limits = { partBytes: 1000, maxPayloadBytes: 100 };
    const a = new FrameAssembler('audit53', limits);
    const frames = splitPayload('audit53', new Uint8Array(2000).fill(7), 'aaaaaaaaaaaaaaaa', {
      ...limits,
      maxPayloadBytes: 100_000,
    });
    if (!frames.ok) throw new Error(frames.reason);
    const r = a.accept(`geraet-${'0'.repeat(32)}`, frames.frames[0] as Uint8Array, 0);
    expect(r).toMatchObject({ kind: 'refused', reason: 'too-large' });
  });
});

describe('audit 53 item 7: a throwing onSamples is contained', () => {
  it('reports handler-failed', async () => {
    const problems: string[] = [];
    let emit: ((v: { samples: Float32Array; sampleRate: number }) => void) | undefined;
    const stream = { getTracks: () => [{ stop() {} }] };
    const src = microphoneSource({
      mediaDevices: { getUserMedia: () => Promise.resolve(stream) } as never,
      attach: (_s, e) => {
        emit = e;
        return () => {};
      },
      onProblem: (c) => problems.push(c),
    });
    const started = await src.start(() => {
      throw new Error('boom');
    });
    expect(started.ok).toBe(true);
    expect(() => emit?.({ samples: new Float32Array(10), sampleRate: 48_000 })).not.toThrow();
    expect(problems).toEqual(['handler-failed']);
  });
});

describe('audit 53 item 6: a short setupMs keeps the default gather wait usable', () => {
  const make = (setupMs: number, gatherWaitMs?: number) => {
    const time = new VirtualTime();
    return createDirect({
      appId: 'audit53',
      role: 'caller',
      session: '0123456789abcdef',
      createPeer: () => new FakePeer(),
      timers: time,
      clock: time.clock,
      handshake: { setupMs },
      ...(gatherWaitMs === undefined ? {} : { gatherWaitMs }),
    });
  };
  it('clamps the default, still refuses an explicit one that is too long', () => {
    expect(make(5_000).ok).toBe(true);
    expect(make(2_000).ok).toBe(true);
    expect(make(5_000, 5_000)).toEqual({ ok: false, reason: 'bad-config' });
  });
});
