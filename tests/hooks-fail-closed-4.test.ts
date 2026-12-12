// Wave 28: hooks of the sync driver, the relay client and the listener never escape, never leave an
// unhandled rejection and fail closed.
import { describe, expect, it } from 'vitest';
import type { SyncRelay } from '../src/index.ts';
import { RelayClient } from '../src/relay/index.ts';
import { createSingleListener } from '../src/browser/index.ts';
import { syncOnce, currentRoster } from '../src/sync/index.ts';
import { makeExchangeFile, takeExchangeFile } from '../src/sync/file.ts';
import { REFUSING as ALL_REFUSING, boom, rejected, unhandled } from './hook-matrix.ts';
import { FakeLocks, FakeNetwork, VirtualTime } from './browser/fakes.ts';
import { rounds, world, type Member } from './sync/helpers.ts';
import { BASE, serverFor } from './relay/helpers.ts';

// A thenable that never settles (`thenable true`, a `then` that only returns a rejected Promise) cannot be told from a slow answer: a hang is the app's.
const REFUSING = ALL_REFUSING.filter(
  ([name]) => name !== 'thenable true' && name !== 'thenable whose then returns a rejected promise',
);
const ok = (value: unknown) => Promise.resolve({ ok: true, value } as never);
const flush = (): Promise<void> => new Promise((r) => setTimeout(r, 5));

describe('sync driver', () => {
  it('F2: more messages than maxMessagesPerStep are all processed, none dropped', async () => {
    const w = await world(['A']);
    const a = w.members[0] as Member;
    const messages = Array.from({ length: 100 }, (_, i) => ({
      from: 'geraet-' + String(i).padStart(32, '0'),
      content: new Uint8Array(4),
      ageMs: 0,
    }));
    const relay: SyncRelay = {
      deviceId: () => Promise.resolve('geraet-' + 'f'.repeat(32)),
      collectAll: () => ok({ messages, present: [], more: false }),
      drop: () => ok({ results: [], byDevice: {} }),
    };
    const run = async (limits: object) => {
      const w2 = await world(['A']);
      const m = w2.members[0] as Member;
      const res = await syncOnce(
        { ...m.config, relay, limits } as never,
        m.state,
        m.replica,
        w2.now(),
      );
      if (!res.ok) throw new Error(res.reason);
      return Object.values(m.state.counters).reduce((x, y) => x + y, 0);
    };
    void a;
    const small = await run({ maxMessagesPerStep: 50 });
    const big = await run({ maxMessagesPerStep: 500 });
    expect(small).toBe(big);
    expect(small).toBeGreaterThanOrEqual(100);
  });

  it('F3: a longer or cross-realm random answer is accepted (first n bytes), a shorter one refused', async () => {
    // returns the refusal reason of the first step that has one, else undefined
    const mk = async (random: (n: number) => unknown): Promise<string | undefined> => {
      const w = await world(['A', 'B']);
      const a = w.members[0] as Member;
      const b = w.members[1] as Member;
      const cfg = { ...a.config, random: random as never };
      for (let i = 0; i < 6; i += 1) {
        const res = await syncOnce(cfg, a.state, a.replica, w.now());
        if (!res.ok) return res.reason;
        await syncOnce(b.config, b.state, b.replica, w.now());
        w.advance(1000);
      }
      return undefined;
    };
    expect(await mk((n) => new Uint8Array(n + 8).fill(3))).toBeUndefined();
    expect(await mk((n) => Buffer.alloc(n + 1, 3))).toBeUndefined();
    for (const r of [boom, () => new Uint8Array(1), () => 'x', () => new Uint16Array(64)]) {
      expect(await mk(r)).toBe('bad-input');
    }
  });

  it('F4: currentRoster and exchange files refuse a bad direct/random as bad-input', async () => {
    const w = await world(['A', 'B']);
    const a = w.members[0] as Member;
    const b = w.members[1] as Member;
    const seen = await unhandled(async () => {
      for (const [, direct] of REFUSING) {
        const r = await currentRoster(
          { ...a.config, direct: direct as never },
          a.replica,
          'geraet-' + 'f'.repeat(32),
        );
        expect(r).toEqual({ ok: false, reason: 'bad-input' });
        const f = await makeExchangeFile(
          { ...a.config, direct: direct as never } as never,
          { to: b.id, replica: a.replica, nowMs: w.now() } as never,
        );
        expect(f).toMatchObject({ ok: false, reason: 'bad-input' });
        const t = await takeExchangeFile(
          { ...a.config, direct: direct as never } as never,
          { file: new Uint8Array(3), replica: a.replica, nowMs: w.now() } as never,
        );
        expect(t.ok).toBe(false);
      }
      const good = await currentRoster(a.config, a.replica, 'geraet-' + 'f'.repeat(32));
      expect(good.ok).toBe(true);
      for (const random of [boom, () => new Uint8Array(1), () => 'x']) {
        const f = await makeExchangeFile(
          { ...a.config, random: random as never } as never,
          { to: b.id, replica: a.replica, nowMs: w.now() } as never,
        );
        expect(f.ok).toBe(false);
      }
      await rounds(w, 1, [a]);
    });
    expect(seen).toEqual([]);
  });
});

describe('relay client hooks', () => {
  const make = (extra: Record<string, unknown> = {}) => {
    const server = serverFor({ now: () => 1_800_000_000_000 });
    let v: string | undefined;
    return new RelayClient({
      baseUrl: BASE,
      appId: 'alpha',
      origin: 'https://alpha.example',
      fetch: (url: string, init: never) => server.fetch(url, init),
      store: {
        get: () => v,
        set: (t: string) => {
          v = t;
        },
        remove: () => {
          v = undefined;
        },
      },
      clock: () => 1_800_000_000_000,
      random: () => 0.5,
      sleep: () => Promise.resolve(),
      ...extra,
    } as never);
  };

  it('F5: bad arguments are bad-argument results', async () => {
    const c = make();
    expect(await c.collect({ ask: 'x' as never })).toMatchObject({
      ok: false,
      kind: 'bad-argument',
    });
    expect(await c.collect({ ask: 5 as never })).toMatchObject({ ok: false, kind: 'bad-argument' });
    expect(await c.collect(null as never)).toMatchObject({ ok: false, kind: 'bad-argument' });
    expect(await c.collectAll({ ask: 'x' as never })).toMatchObject({
      ok: false,
      kind: 'bad-argument',
    });
    expect(await c.collectAll(null as never)).toMatchObject({ ok: false, kind: 'bad-argument' });
    expect((await c.devices(null as never)).ok).toBe(false);
  });

  it('F5: poll survives a throwing or invalid ask and busy', async () => {
    const c = make();
    for (const ask of [boom, () => 'x', () => 5, rejected, () => undefined]) {
      for (const busy of [boom, () => 'yes', rejected]) {
        const ac = new AbortController();
        const seen = await unhandled(async () => {
          const p = c.poll(() => ac.abort(), {
            signal: ac.signal,
            ask: ask as never,
            busy: busy as never,
          });
          await expect(p).resolves.toBeDefined();
        });
        expect(seen).toEqual([]);
      }
    }
  });

  it('F6: a reenrol hook answering a non-object or throwing means no enrolment', async () => {
    for (const [, hook] of [
      ...REFUSING,
      ['true', () => true] as const,
      ['str', () => 'yes'] as const,
    ]) {
      const c = make({ reenrol: hook });
      const seen = await unhandled(async () => {
        const r = await c.ping();
        expect(r.ok).toBe(false);
      });
      expect(seen).toEqual([]);
    }
  });

  it('M2: thenable-returning busy/clock/fetch/store.get never leave unhandled rejections', async () => {
    const seen = await unhandled(async () => {
      for (const [, hook] of REFUSING) {
        const bad = make({ clock: hook });
        expect((await bad.ping()).ok).toBe(false);
        const badFetch = make({ fetch: hook });
        const r1 = await badFetch.health();
        expect(r1.ok).toBe(false);
        if (!r1.ok) expect(typeof r1.kind).toBe('string');
        const badStore = make({
          store: { get: hook, set: () => undefined, remove: () => undefined },
        });
        const r2 = await badStore.ping();
        expect(r2.ok).toBe(false);
      }
    });
    expect(seen).toEqual([]);
  });
});

describe('listener hooks', () => {
  const callbacks: readonly (readonly [string, () => unknown])[] = [
    ['throws', boom],
    ['rejects', rejected],
    ['thenable then-rejects', () => ({ then: () => rejected() })],
  ];

  it('F7: onGain/onLose/onError that throw or reject never escape (locks)', async () => {
    for (const [name, cb] of callbacks) {
      const seen = await unhandled(async () => {
        const locks = new FakeLocks();
        const r = createSingleListener({
          name: 'x',
          locks: locks.tab('a'),
          onGain: cb as never,
          onLose: cb as never,
          onError: cb as never,
        });
        if (!r.ok) throw new Error(r.reason);
        await flush();
        expect(r.value.isLeader(), name).toBe(true);
        expect(() => r.value.release()).not.toThrow();
        r.value.release();
      });
      expect(seen, name).toEqual([]);
    }
  });

  it('F7: a rejected lock request with a throwing onError retries without escaping', async () => {
    const seen = await unhandled(async () => {
      const locks = new FakeLocks();
      locks.rejectWith = new Error('no');
      const time = new VirtualTime();
      const r = createSingleListener({
        name: 'x',
        locks: locks.tab('a'),
        timers: time,
        onGain: () => undefined,
        onLose: () => undefined,
        onError: boom as never,
      });
      if (!r.ok) throw new Error(r.reason);
      await flush();
      time.advanceTo(5_000);
      await flush();
      r.value.release();
    });
    expect(seen).toEqual([]);
  });

  it('F7: a throwing or thenable clock never escapes from the channel path; isLeader is false', async () => {
    for (const clockHook of [boom, rejected, () => 'x']) {
      const seen = await unhandled(async () => {
        const time = new VirtualTime();
        let broken = false;
        const clock = (): number => (broken ? (clockHook() as unknown as number) : time.now);
        const channel = new FakeNetwork(time).channel();
        const r = createSingleListener({
          name: 'x',
          channel,
          id: 'a',
          clock,
          timers: time,
          onGain: boom as never,
          onLose: rejected as never,
          onError: boom as never,
        });
        if (!r.ok) throw new Error(r.reason);
        broken = true;
        expect(r.value.isLeader()).toBe(false);
        time.advanceTo(20_000);
        channel.onmessage?.({ data: { v: 1, t: 'hb', id: 'b' } });
        expect(() => r.value.release()).not.toThrow();
        await flush();
      });
      expect(seen).toEqual([]);
    }
  });
});
