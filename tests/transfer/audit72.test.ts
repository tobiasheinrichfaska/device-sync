// Audit round 72: analyze with a frame under 2 samples, acceptAnswer after a failure.
import { describe, expect, it } from 'vitest';
import { TONE_PLANS, analyze, createDirect } from '../../src/transfer/index.ts';
import { VirtualTime } from '../browser/fakes.ts';
import { FakePeer } from './direct-fakes.ts';
import { APP } from './helpers.ts';

describe('analyze', () => {
  it('returns for a frame size of 0 or 1 (no endless loop) and for bad numbers', () => {
    const samples = new Float32Array(100);
    for (const size of [0, 1, -3, 2.5, Number.NaN]) {
      const r = analyze(samples, 44100, TONE_PLANS[0]!, size);
      expect(r).toEqual([]);
    }
    expect(analyze(samples, 44100, TONE_PLANS[0]!, 8, 0)).toEqual([]);
    expect(analyze(samples, 44100, TONE_PLANS[0]!, 8).length).toBeGreaterThan(0);
  });
});

describe('acceptAnswer', () => {
  it('fails when the connection failed while the answer was applied', async () => {
    const time = new VirtualTime();
    let peer!: FakePeer;
    const r = createDirect({
      appId: APP,
      role: 'caller',
      session: '0123456789abcdef',
      createPeer: () => (peer = new FakePeer({})),
      timers: time,
      clock: time.clock,
      handshake: { connectMs: 700 },
    });
    if (!r.ok) throw new Error(r.reason);
    const caller = r.value;
    const calleeR = createDirect({
      appId: APP,
      role: 'callee',
      createPeer: () => new FakePeer({}),
      timers: time,
      clock: time.clock,
    });
    if (!calleeR.ok) throw new Error(calleeR.reason);
    const offer = await caller.makeOffer();
    if (!offer.ok) throw new Error(offer.reason);
    const answer = await calleeR.value.acceptOffer(offer.value);
    if (!answer.ok) throw new Error(answer.reason);
    let release!: () => void;
    peer.setRemoteDescription = () => new Promise<void>((res) => (release = res));
    const pending = caller.acceptAnswer(answer.value);
    await Promise.resolve();
    time.advanceTo(time.now + 700);
    expect(caller.status().phase).toBe('failed');
    release();
    expect(await pending).toEqual({ ok: false, reason: 'connect-timeout' });
  });
});
