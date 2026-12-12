// Round 6 regression tests: unusable clock readings and ordering fail closed, never throw, never loop.
import { describe, expect, it } from 'vitest';
import {
  createSingleListener,
  leaderMessage,
  leaderStart,
  leaderTick,
} from '../src/browser/index.ts';
import { sealEnvelope } from '../src/core/index.ts';
import { APP, DAY, bytes, member, seededRandom } from './core/envelope-helpers.ts';
import { emptyReplica } from '../src/log/replica.ts';
import { checkRights } from '../src/log/rights.ts';
import type { Change } from '../src/log/types.ts';
import { lockCheck, lockObserve, lockStatus } from '../src/lock/index.ts';
import { keepNewest } from '../src/post/index.ts';
import { RelayClient, type CredentialStore, type FetchLike } from '../src/relay/index.ts';
import { nextReplyAction, startReply, stepReply } from '../src/relay/inviteReply.ts';
import { elapsed } from '../src/sync/notice.ts';
import { directStep, initialState } from '../src/transfer/direct-handshake.ts';
import { checkMeetingCode } from '../src/trust/meeting.ts';
import { FakeNetwork, VirtualTime } from './browser/fakes.ts';
import { fake, mailboxOf } from './post/helpers.ts';
import { ALPHA, BASE, mintProof, mulberry32, serverFor } from './relay/helpers.ts';
import { PEER, start } from './lock/helpers.ts';

const BAD = [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY];

describe('1. rights hooks that return undefined refuse', () => {
  const change = {
    device: 'd1',
    seq: 1,
    kind: 'set',
    collection: 'c',
    id: 'r',
    field: 'f',
  } as unknown as Change;
  const base = emptyReplica('d0');
  const run = (hook: 'mayWrite' | 'allowFinalDelete', answer: unknown, kind = 'set') =>
    checkRights(
      base,
      [{ ...change, kind } as unknown as Change],
      { view: () => ({}), [hook]: () => answer as boolean } as never,
      true,
    );
  it('undefined is invalid-rule-answer, true allows', () => {
    expect(run('mayWrite', undefined)).toMatchObject([
      { reason: 'not-allowed', detail: 'invalid-rule-answer' },
    ]);
    expect(run('mayWrite', true)).toEqual([]);
    expect(run('allowFinalDelete', undefined, 'delete')).toMatchObject([
      { reason: 'delete-not-allowed', detail: 'invalid-rule-answer' },
    ]);
  });
});

describe('2. meeting code with a non-finite now', () => {
  it('is refused as expired', async () => {
    const code = { time: 1000 } as never;
    for (const now of BAD)
      expect(await checkMeetingCode({ appId: 'x' } as never, code, now)).toEqual({
        ok: false,
        reason: 'expired',
      });
  });
});

describe('3. lock with an unusable now', () => {
  it('is locked, never hands out a wipe, and lockObserve leaves the state', () => {
    const s = start({ ...PEER, wipeOn: 'locked' });
    for (const now of [...BAD, -1, 2 ** 53, undefined as never]) {
      expect(lockStatus(s, now).status).toBe('locked');
      const r = lockCheck(s, now, { onLocked: () => 'wipe' }, true);
      expect(r.status.status).toBe('locked');
      expect(r.wipe).toBeUndefined();
      expect(r.state).toBe(s);
      expect(lockObserve(s, now)).toBe(s);
    }
    expect(lockStatus(s, 1).status).toBe('ok');
  });
});

describe('4. relay client with an unusable clock', () => {
  const make = (clock: () => number, onBlocked?: (i: { device: string; day: string }) => void) => {
    const server = serverFor();
    let text: string | undefined;
    const store: CredentialStore = {
      get: () => text,
      set: (t) => {
        text = t;
      },
      remove: () => {
        text = undefined;
      },
    };
    let block = false;
    const fetchFn: FetchLike = (url, init) =>
      block && url.endsWith('/v1/ping')
        ? Promise.resolve(
            new Response(JSON.stringify({ fehler: 'blocked', art: 'gesperrt' }), {
              status: 403,
              headers: {
                'content-type': 'application/json; charset=utf-8',
                'access-control-allow-origin': ALPHA.origin,
              },
            }),
          )
        : server.fetch(url, init);
    const client = new RelayClient({
      baseUrl: BASE,
      appId: ALPHA.app,
      origin: ALPHA.origin,
      fetch: fetchFn,
      store,
      clock: () => clock(),
      random: () => 0.5,
      sleep: () => Promise.resolve(),
      ...(onBlocked ? { onBlocked } : {}),
    });
    return { server, client, text: () => text, block: () => (block = true) };
  };
  it('renewIfDue returns a result for any clock', async () => {
    let now = 0;
    const h = make(() => now);
    now = h.server.now();
    await h.client.enrol({ proof: await mintProof('alpha', h.server.now()) });
    for (const bad of [...BAD, 1e300, -5]) {
      now = bad;
      const r = await h.client.renewIfDue();
      expect(r).toMatchObject({ ok: true, value: { renewed: false } });
    }
  });
  it('a blocked mark and the hook survive a clock that throws or gives no day', async () => {
    for (const bad of [Number.NaN, 1e300]) {
      let now = 0;
      const told: string[] = [];
      const h = make(
        () => now,
        (i) => void told.push(i.day),
      );
      now = h.server.now();
      await h.client.enrol({ proof: await mintProof('alpha', h.server.now()) });
      h.block();
      now = bad;
      await h.client.ping();
      expect(told).toEqual(['1970-01-01']);
      expect(h.text()).toContain('blocked');
    }
  });
});

describe('5. invitation reply with a non-safe-integer time', () => {
  it('stops instead of sending or waiting NaN', async () => {
    const s = {
      ...startReply('alpha', { to: `device-${'a'.repeat(32)}`, text: 'abc', until: 100_000 }, 0)!,
      sends: 1,
      lastSendMs: 10,
    };
    for (const now of [...BAD, 1.5]) {
      expect(nextReplyAction(s, now)).toEqual({ do: 'stop', reason: 'expired' });
      const r = await stepReply(
        { drop: () => Promise.reject(new Error('no')) } as never,
        'alpha',
        s,
        now,
      );
      expect(r).toMatchObject({ done: true, reason: 'expired' });
    }
    expect(nextReplyAction(s, 20_000, Number.NaN)).toEqual({ do: 'stop', reason: 'expired' });
  });
});

describe('6. handshake and notice with non-finite time', () => {
  it('an event with a bad now is refused and no deadline becomes NaN', () => {
    const C = { setupMs: 100, offerMs: 100, answerMs: 100, connectMs: 100 } as never;
    const s0 = initialState('callee');
    for (const now of BAD) {
      const r = directStep(s0, { t: 'begin', now }, C);
      expect(r.refusal).toBe('bad-time');
      expect(r.state).toBe(s0);
    }
    const s1 = directStep(s0, { t: 'begin', now: 0 }, C).state;
    expect(directStep(s1, { t: 'tick', now: Number.NaN }, C).refusal).toBe('bad-time');
    expect(directStep(s1, { t: 'tick', now: 100 }, C).state.phase).toBe('failed');
  });
  it('elapsed counts a non-finite time as over', () => {
    for (const bad of BAD) {
      expect(elapsed(bad, 0, 10)).toBe(true);
      expect(elapsed(5, bad, 10)).toBe(true);
    }
    expect(elapsed(5, 0, 10)).toBe(false);
  });
});

describe('7. leader and listener with an unusable clock', () => {
  const cfg = { id: 'b', heartbeatMs: 1000, delayMs: 500, lateMs: 500, timeoutMs: 2500 };
  it('the machine never claims on a bad reading', () => {
    for (const bad of BAD) {
      const st = leaderStart(cfg, bad);
      expect(st.wake).toBeUndefined();
      expect(leaderTick(cfg, st.state, bad).send).toEqual([]);
      expect(leaderMessage(cfg, st.state, { t: 'beat', id: 'a' }, bad).send).toEqual([]);
    }
    // a start on a bad reading still waits a full timeout from the first usable one
    const st = leaderStart(cfg, Number.NaN).state;
    expect(leaderTick(cfg, st, 10_000).send).toEqual([]);
    expect(leaderTick(cfg, leaderTick(cfg, st, 10_000).state, 10_000 + 2500).send).toMatchObject([
      { t: 'claim' },
    ]);
  });
  it('timer delays stay in [1, 2^31-1] for any clock', () => {
    const delays: number[] = [];
    const t = new VirtualTime();
    const net = new FakeNetwork(t);
    let now: number = 0;
    const timers = {
      set: (fn: () => void, ms: number) => (delays.push(ms), t.set(fn, ms)),
      clear: (h: unknown) => t.clear(h),
    };
    const r = createSingleListener({
      name: 'x',
      channel: net.channel(),
      id: 'a',
      clock: () => now,
      timers,
      onGain: () => undefined,
      onLose: () => undefined,
    });
    expect(r.ok).toBe(true);
    for (const bad of [Number.NaN, 1e300, -1e300, Number.POSITIVE_INFINITY]) {
      now = bad;
      // fire the pending timer a bounded number of times: it must not loop
      for (let i = 0; i < 5; i += 1) t.advanceTo(t.now + 10_000);
    }
    expect(delays.length).toBeLessThan(200);
    for (const d of delays) {
      expect(Number.isFinite(d)).toBe(true);
      expect(d).toBeGreaterThanOrEqual(1);
      expect(d).toBeLessThanOrEqual(2_147_483_647);
    }
  });
});

describe('8. keepNewest', () => {
  it('Infinity keeps all, NaN and negative keep none', () => {
    const m = mailboxOf(fake(), fake(), fake());
    expect(keepNewest(m, Number.POSITIVE_INFINITY).items.length).toBe(3);
    expect(keepNewest(m, Number.NaN).items.length).toBe(0);
    expect(keepNewest(m, -4).items.length).toBe(0);
    expect(keepNewest(m, 2).items.length).toBe(2);
  });
});

describe('9. credential store ordering', () => {
  it('600 seeds: a store that applies writes out of order is empty after forget', async () => {
    for (let seed = 1; seed <= 600; seed += 1) {
      const rng = mulberry32(seed);
      const server = serverFor();
      let text: string | undefined;
      const ticks = async (max: number): Promise<void> => {
        const n = Math.floor(rng() * max);
        for (let i = 0; i < n; i += 1) await Promise.resolve();
      };
      // The write takes effect at some moment inside its own call: calls that overlap can land in any order.
      const store: CredentialStore = {
        get: () => text,
        set: async (t) => {
          await ticks(8);
          text = t;
          await ticks(8);
        },
        remove: async () => {
          await ticks(8);
          text = undefined;
          await ticks(8);
        },
      };
      const client = new RelayClient({
        baseUrl: BASE,
        appId: ALPHA.app,
        origin: ALPHA.origin,
        fetch: server.fetch,
        store,
        clock: server.now,
        random: () => 0.5,
        sleep: () => Promise.resolve(),
      });
      const proof = await mintProof('alpha', server.now());
      const enrolling = client.enrol({ proof });
      await ticks(120);
      const forgot = await client.forget();
      expect(forgot.ok, `seed ${seed}`).toBe(true);
      await enrolling;
      expect(text, `seed ${seed}`).toBeUndefined();
    }
  }, 120_000);
});

describe('10. sealEnvelope: a repeated recipient is one slot, but counts in the list length', () => {
  it('12 copies of one reader with maxFans 8 are refused; 8 copies seal into one reader', async () => {
    const author = await member('device-aaaa');
    const reader = await member('device-bbb1');
    const seal = (n: number) =>
      sealEnvelope({
        appId: APP,
        author: { device: author.device, signing: author.keys.signing.privateKey },
        recipients: Array.from({ length: n }, () => reader.dh),
        channel: 'chan',
        day: DAY,
        body: bytes('x'),
        random: seededRandom(3),
        limits: { maxFans: 8 },
      } as never);
    expect(await seal(12)).toEqual({ ok: false, reason: 'too-many-recipients' });
    expect(await seal(8)).toMatchObject({ ok: true });
  });
});
