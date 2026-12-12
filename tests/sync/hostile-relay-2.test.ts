// More hostile relay objects and hooks: sparse arrays, flipping getters, Proxies, a non-boolean
// `interrupted`, a throwing `direct()`, a throwing or short `random`: never an exception out of
// `syncOnce`, a stable code instead (`relay.kind: malformed`, `bad-input`, `drop-refused`).
import { describe, expect, it } from 'vitest';
import type { SyncRelay } from '../../src/index.ts';
import { syncOnce } from '../../src/sync/index.ts';
import { rounds, world, type Member } from './helpers.ts';

const ok = (value: unknown) => Promise.resolve({ ok: true, value } as never);
const content = new Uint8Array(4);
const thrower = (): never => {
  throw new Error('boom');
};
const throwingProxy = new Proxy([], {
  get() {
    throw new Error('proxy');
  },
  has() {
    throw new Error('proxy');
  },
});
const flipping = (): unknown => {
  let n = 0;
  return {
    get ok() {
      n += 1;
      return n === 1;
    },
    get value() {
      return { messages: [], present: [] };
    },
  };
};
const sparse = (n: number): unknown[] => new Array<unknown>(n);

const COLLECT: readonly (readonly [string, () => unknown])[] = [
  ['sparse messages', () => ok({ messages: sparse(3), present: [] })],
  ['sparse present', () => ok({ messages: [], present: sparse(2) })],
  ['huge sparse messages', () => ok({ messages: sparse(2 ** 31), present: [] })],
  ['proxy messages', () => ok({ messages: throwingProxy, present: [] })],
  ['proxy present', () => ok({ messages: [], present: throwingProxy })],
  [
    'throwing value getter',
    () => ({
      ok: true,
      get value(): never {
        throw new Error('get');
      },
    }),
  ],
  ['interrupted true', () => ok({ messages: [], present: [], interrupted: true })],
  ['interrupted string', () => ok({ messages: [], present: [], interrupted: 'yes' })],
  ['interrupted without kind', () => ok({ messages: [], present: [], interrupted: {} })],
  [
    'message with a throwing getter',
    () =>
      ok({
        messages: [
          {
            get from(): never {
              throw new Error('g');
            },
            content,
          },
        ],
        present: [],
      }),
  ],
];

const FLIPPING: readonly (readonly [string, () => unknown])[] = [
  ['flipping ok', flipping],
  [
    'message with a flipping from',
    () => {
      let n = 0;
      return ok({
        messages: [
          {
            get from() {
              n += 1;
              return n === 1 ? 'x' : 5;
            },
            content,
          },
        ],
        present: [],
      });
    },
  ],
];

describe('a hostile collectAll answer', () => {
  for (const [name, collect] of FLIPPING) {
    it(`${name}: read once, no throw, not busy`, async () => {
      const w = await world(['A']);
      const a = w.members[0] as Member;
      const relay: SyncRelay = {
        deviceId: () => Promise.resolve('geraet-' + 'f'.repeat(32)),
        collectAll: collect as never,
        drop: () => ok({ results: [], byDevice: {} }),
      };
      const res = await syncOnce({ ...a.config, relay }, a.state, a.replica, w.now());
      expect(res.ok).toBe(true);
      expect(a.state.busy).toBe(false);
    });
  }
  for (const [name, collect] of COLLECT) {
    it(`${name}: relay malformed, no throw, not busy`, async () => {
      const w = await world(['A']);
      const a = w.members[0] as Member;
      const relay: SyncRelay = {
        deviceId: () => Promise.resolve('geraet-' + 'f'.repeat(32)),
        collectAll: collect as never,
        drop: () => ok({ results: [], byDevice: {} }),
      };
      const res = await syncOnce({ ...a.config, relay }, a.state, a.replica, w.now());
      if (!res.ok) throw new Error(res.reason);
      expect(res.report.relay, name).toEqual({ kind: 'malformed', class: 'fatal' });
      expect(a.state.busy).toBe(false);
    });
  }
  it('a well-formed answer with an interrupted failure is still reported', async () => {
    const w = await world(['A']);
    const a = w.members[0] as Member;
    const relay: SyncRelay = {
      deviceId: () => Promise.resolve('geraet-' + 'f'.repeat(32)),
      collectAll: () =>
        ok({ messages: [], present: [], interrupted: { kind: 'rate-limited', class: 'retry' } }),
      drop: () => ok({ results: [], byDevice: {} }),
    };
    const res = await syncOnce({ ...a.config, relay }, a.state, a.replica, w.now());
    if (!res.ok) throw new Error(res.reason);
    expect(res.report.relay).toEqual({ kind: 'rate-limited', class: 'retry' });
  });
});

describe('a hostile drop answer', () => {
  for (const [name, results] of [
    ['sparse', () => sparse(60)],
    ['null entries', () => Array.from({ length: 60 }, () => null)],
    ['proxy', () => throwingProxy],
  ] as const) {
    it(`${name} results: refusals, no throw`, async () => {
      const w = await world(['A', 'B'], {
        relayWrap: (m, i) =>
          i !== 0
            ? m
            : {
                deviceId: () => m.deviceId(),
                collectAll: async (opts) => {
                  const got = await m.collectAll(opts);
                  return got.ok
                    ? { ok: true, value: { ...got.value, present: opts?.ask ?? [] } }
                    : got;
                },
                drop: () => ok({ results: results() }),
              },
      });
      const a = w.members[0] as Member;
      await expect(rounds(w, 3, [a])).resolves.not.toThrow();
      expect(a.state.busy).toBe(false);
      const c = a.state.counters;
      expect((c['drop-refused'] ?? 0) + (c['drop-failed'] ?? 0)).toBeGreaterThan(0);
    });
  }
});

describe('a hostile config', () => {
  it('direct() that throws or gives no list is bad-input, not an exception', async () => {
    for (const direct of [thrower, () => 5, () => undefined, () => 'abc', () => null]) {
      const w = await world(['A']);
      const a = w.members[0] as Member;
      const res = await syncOnce(
        { ...a.config, direct: direct as never },
        a.state,
        a.replica,
        w.now(),
      );
      expect(res).toEqual({ ok: false, reason: 'bad-input' });
      expect(a.state.busy).toBe(false);
    }
  });
  it('direct as an iterable that is not an array is copied once', async () => {
    const w = await world(['A']);
    const a = w.members[0] as Member;
    const list = typeof a.config.direct === 'function' ? a.config.direct() : a.config.direct;
    const res = await syncOnce(
      { ...a.config, direct: () => new Set(list) as never },
      a.state,
      a.replica,
      w.now(),
    );
    expect(res.ok).toBe(true);
  });
  it('a throwing or short random is bad-input, state not stuck busy', async () => {
    for (const random of [thrower, () => new Uint8Array(1), () => 'x', () => undefined]) {
      const w = await world(['A', 'B']);
      const a = w.members[0] as Member;
      const b = w.members[1] as Member;
      const cfg = { ...a.config, random: random as never };
      let reason: string | undefined;
      for (let i = 0; i < 6 && reason === undefined; i += 1) {
        const res = await syncOnce(cfg, a.state, a.replica, w.now());
        if (!res.ok) reason = res.reason;
        await syncOnce(b.config, b.state, b.replica, w.now());
        w.advance?.(1000);
      }
      expect(a.state.busy).toBe(false);
      expect(reason === undefined || reason === 'bad-input').toBe(true);
    }
  });
  it('a throwing post.receipts hook does not escape', async () => {
    const w = await world(['A']);
    const a = w.members[0] as Member;
    const cfg = {
      ...a.config,
      post: { receipts: thrower, mayAcknowledge: () => true },
    } as never;
    const res = await syncOnce(cfg, a.state, a.replica, w.now());
    expect(res.ok).toBe(true);
  });
  it('a bad `special` in the log hooks never accepts an unsigned change at the receiver', async () => {
    // the judge path is the same as readChanges (tests/hooks-fail-closed-3.test.ts); here the config is only accepted
    const w = await world(['A']);
    const a = w.members[0] as Member;
    for (const special of [
      () => true,
      () => 'yes',
      thrower,
      () => Promise.reject(new Error('x')),
    ]) {
      const cfg = { ...a.config, judge: { ...a.config.judge, special } } as never;
      const res = await syncOnce(cfg, a.state, a.replica, w.now());
      expect(res.ok).toBe(true);
    }
  });
});
