// Audit round 74: buffers of another realm in the direct connection and the tone decoder.
import { runInNewContext } from 'node:vm';
import { describe, expect, it } from 'vitest';
import {
  chunkMessage,
  createDirect,
  createToneListener,
  decodeToneMessage,
  encodeToneMessage,
  planById,
  type TonePlan,
} from '../../src/transfer/index.ts';
import { APP } from './helpers.ts';
import { VirtualTime } from '../browser/fakes.ts';
import { FakePeer } from './direct-fakes.ts';

const foreignFloats = (src: Float32Array): Float32Array =>
  runInNewContext('new Float32Array(a)', { a: Array.from(src) }) as Float32Array;

describe('audit 74: cross-realm', () => {
  const plan = planById('audible') as TonePlan;

  it('decodeToneMessage and the listener take foreign Float32Array', () => {
    const enc = encodeToneMessage(APP, Uint8Array.of(1, 2), plan, 48000);
    if (!enc.ok) throw new Error(enc.reason);
    const f = foreignFloats(enc.value);
    expect(f instanceof Float32Array).toBe(false);
    const r = decodeToneMessage(APP, f, plan, 48000);
    expect(r).toEqual({ ok: true, value: Uint8Array.of(1, 2) });
    const l = createToneListener(APP, plan, 48000);
    if (!l.ok) throw new Error(l.reason);
    expect(l.value.push(f)).toEqual({ ok: true, value: Uint8Array.of(1, 2) });
  });

  it('the direct connection reads a foreign ArrayBuffer message', async () => {
    const time = new VirtualTime();
    const sides = (['caller', 'callee'] as const).map((role) => {
      let peer!: FakePeer;
      const r = createDirect({
        appId: APP,
        role,
        session: role === 'caller' ? '0123456789abcdef' : undefined,
        createPeer: () => (peer = new FakePeer()),
        timers: time,
        clock: time.clock,
      });
      if (!r.ok) throw new Error(r.reason);
      return { c: r.value, peer };
    });
    const [caller, callee] = sides as [(typeof sides)[0], (typeof sides)[0]];
    const offer = await caller.c.makeOffer();
    if (!offer.ok) throw new Error('offer');
    const answer = await callee.c.acceptOffer(offer.value);
    if (!answer.ok) throw new Error('answer');
    await caller.c.acceptAnswer(answer.value);
    await caller.c.opened();
    await callee.c.opened();
    const chunks = chunkMessage(1, Uint8Array.of(7, 8, 9));
    if (!chunks.ok) throw new Error('chunks');
    const first = chunks.value[0] as Uint8Array;
    const ab = runInNewContext('new Uint8Array(a).buffer', { a: Array.from(first) }) as ArrayBuffer;
    expect(ab instanceof ArrayBuffer).toBe(false);
    caller.peer.channel!.peerChannel!.emit('message', { data: ab });
    expect(await callee.c.receive(1000)).toEqual({ ok: true, value: Uint8Array.of(7, 8, 9) });
  });
});
