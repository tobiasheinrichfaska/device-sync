// `syncOnce` never throws on what the relay object does: a throwing or rejecting call, a result that is no
// result and a success with the wrong shape each end as a code in the report, and `state.busy` is reset.
import { describe, expect, it } from 'vitest';
import type { SyncRelay } from '../../src/index.ts';
import { syncOnce } from '../../src/sync/index.ts';
import { rounds, world, type Member } from './helpers.ts';

const ok = (value: unknown) => Promise.resolve({ ok: true, value } as never);
const good = { messages: [], present: [], interrupted: undefined };

const COLLECT: readonly (readonly [string, () => unknown])[] = [
  [
    'throws',
    () => {
      throw new Error('boom');
    },
  ],
  ['rejects', () => Promise.reject(new Error('late'))],
  ['undefined', () => undefined],
  ['null', () => null],
  ['messages not an array', () => ok({ messages: 5, present: [] })],
  ['present not an array', () => ok({ messages: [], present: 7 })],
  ['present a string', () => ok({ messages: [], present: 'x' })],
  ['value missing', () => ok(undefined)],
  ['message without content', () => ok({ messages: [{ from: 'x' }], present: [] })],
  ['message not an object', () => ok({ messages: [3], present: [] })],
  ['ok but not a boolean result', () => Promise.resolve({ ok: 'yes', value: good })],
];

describe('a hostile relay object', () => {
  for (const [name, collect] of COLLECT) {
    it(`collectAll ${name}: a code in the report, no throw, not busy`, async () => {
      const w = await world(['A']);
      const a = w.members[0] as Member;
      const relay: SyncRelay = {
        deviceId: () => Promise.resolve('geraet-' + 'f'.repeat(32)),
        collectAll: collect as never,
        drop: () => ok({ results: [], byDevice: {} }),
      };
      const res = await syncOnce({ ...a.config, relay }, a.state, a.replica, w.now());
      if (!res.ok) throw new Error(res.reason);
      expect(res.report.relay).toEqual({ kind: 'malformed', class: 'fatal' });
      expect(a.state.busy).toBe(false);
      // and the state is usable for the next step
      const again = await syncOnce({ ...a.config, relay }, a.state, a.replica, w.now());
      expect(again.ok).toBe(true);
    });
  }

  it('deviceId that throws is "not enrolled", not an exception', async () => {
    const w = await world(['A']);
    const a = w.members[0] as Member;
    const relay: SyncRelay = {
      deviceId: () => {
        throw new Error('boom');
      },
      collectAll: () => ok(good),
      drop: () => ok({ results: [], byDevice: {} }),
    };
    const res = await syncOnce({ ...a.config, relay }, a.state, a.replica, w.now());
    expect(res).toEqual({ ok: false, reason: 'not-enrolled' });
    expect(a.state.busy).toBe(false);
  });

  it('a drop that throws or answers without results is a failure code, never an exception', async () => {
    for (const bad of [
      () => {
        throw new Error('boom');
      },
      () => Promise.reject(new Error('late')),
      () => ok({}),
      () => ok({ results: 3 }),
    ]) {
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
                drop: bad as never,
              },
      });
      const a = w.members[0] as Member;
      await expect(rounds(w, 3, [a])).resolves.not.toThrow();
      expect(a.state.busy).toBe(false);
      expect(a.state.counters['drop-failed']).toBeGreaterThan(0);
    }
  });
});
