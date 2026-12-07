// Timer delays of the camera poll and of the direct connection are clamped like the listener's: a clock
// step-back of 30 days must not give a delay over 2^31-1 ms (which a runtime fires after ~1 ms: a spin).
import { describe, expect, it } from 'vitest';
import { cameraSource, type MediaDevicesLike } from '../../src/browser/index.ts';
import { createDirect } from '../../src/transfer/index.ts';
import { FakePeer } from '../transfer/direct-fakes.ts';
import { APP } from '../transfer/helpers.ts';
import { VirtualTime } from './fakes.ts';

const MAX = 2_147_483_647;
const DAY = 86_400_000;

class Recording extends VirtualTime {
  delays: number[] = [];
  override set(fn: () => void, ms: number): unknown {
    this.delays.push(ms);
    return super.set(fn, ms);
  }
}

describe('timer delays are clamped', () => {
  it('direct connection: deadline after a 30-day clock step-back', () => {
    const time = new Recording();
    let skew = 0;
    const r = createDirect({
      appId: APP,
      role: 'callee',
      session: undefined,
      createPeer: () => new FakePeer({}),
      timers: time,
      clock: () => time.now + skew,
    });
    if (!r.ok) throw new Error(r.reason);
    r.value.wait();
    skew = -30 * DAY;
    time.advanceTo(1);
    // re-arm after the step-back: any tick sets a new deadline timer
    time.advanceTo(3_600_000);
    for (const d of time.delays) expect(d).toBeLessThanOrEqual(MAX);
    for (const d of time.delays) expect(d).toBeGreaterThanOrEqual(1);
  });

  it('direct connection: receive(ms) with a huge or NaN timeout', () => {
    const time = new Recording();
    const r = createDirect({
      appId: APP,
      role: 'callee',
      session: undefined,
      createPeer: () => new FakePeer({}),
      timers: time,
      clock: time.clock,
    });
    if (!r.ok) throw new Error(r.reason);
    void r.value.receive(1e12);
    void r.value.receive(Number.NaN);
    void r.value.receive(-5);
    const last = time.delays.slice(-3);
    expect(last[0]).toBe(MAX);
    expect(last[1]).toBeGreaterThanOrEqual(1);
    expect(last[2]).toBe(1);
  });

  it('camera interval: huge, NaN and tiny values', async () => {
    for (const [given, ok] of [
      [1e15, (d: number) => d === MAX],
      [Number.NaN, (d: number) => d === 100],
      [Number.POSITIVE_INFINITY, (d: number) => d === 100],
    ] as const) {
      const time = new Recording();
      const stream = { getTracks: () => [{ stop: () => undefined }] };
      const md = { getUserMedia: async () => stream } as unknown as MediaDevicesLike;
      const cam = cameraSource({
        mediaDevices: md,
        frameReader: () => ({ read: () => undefined, close: () => undefined }),
        timers: time,
        intervalMs: given,
      });
      await cam.start(() => undefined);
      expect(time.delays.length).toBeGreaterThan(0);
      expect(ok(time.delays[0] as number)).toBe(true);
    }
  });
});
