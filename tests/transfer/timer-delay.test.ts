import { describe, expect, it } from 'vitest';
import { createDirect } from '../../src/transfer/index.ts';
import { VirtualTime } from '../browser/fakes.ts';
import { FakePeer } from './direct-fakes.ts';
import { APP } from './helpers.ts';

// `receive(ms)` arms a timer with the delay clamped to what a runtime can honour.
describe('direct receive delay', () => {
  it('Infinity clamps to 2^31-1, -Infinity to 1, NaN and non-numbers to 1000', () => {
    const time = new VirtualTime();
    const delays: number[] = [];
    const r = createDirect({
      appId: APP,
      role: 'caller',
      session: '0123456789abcdef',
      createPeer: () => new FakePeer({}),
      timers: {
        set: (fn: () => void, ms: number) => (delays.push(ms), time.set(fn, ms)),
        clear: (h: unknown) => time.clear(h),
      },
      clock: time.clock,
    } as never);
    if (!r.ok) throw new Error(r.reason);
    for (const ms of [Infinity, -Infinity, NaN, 'x' as unknown as number, 5]) {
      void r.value.receive(ms);
    }
    expect(delays.slice(-5)).toEqual([2_147_483_647, 1, 1000, 1000, 5]);
  });
});
