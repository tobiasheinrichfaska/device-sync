// audit 67: `send` copies the caller's buffer at call time.
import { describe, expect, it } from 'vitest';
import { createDirect } from '../../src/transfer/index.ts';
import { VirtualTime } from '../browser/fakes.ts';
import { FakePeer } from './direct-fakes.ts';

describe('transfer audit 67', () => {
  it('a buffer overwritten right after send() is still sent as it was', async () => {
    const time = new VirtualTime();
    const mk = (role: 'caller' | 'callee') => {
      const r = createDirect({
        appId: 'alpha',
        role,
        session: role === 'caller' ? '0123456789abcdef' : undefined,
        createPeer: () => new FakePeer({}),
        timers: time,
        clock: time.clock,
      });
      if (!r.ok) throw new Error(r.reason);
      return r.value;
    };
    const caller = mk('caller');
    const callee = mk('callee');
    const offer = await caller.makeOffer();
    if (!offer.ok) throw new Error(offer.reason);
    const answer = await callee.acceptOffer(offer.value);
    if (!answer.ok) throw new Error(answer.reason);
    await caller.acceptAnswer(answer.value);
    await caller.opened();
    await callee.opened();
    const buf = Uint8Array.of(1, 2, 3, 4);
    const p = caller.send(buf);
    buf.fill(0);
    expect(await p).toEqual({ ok: true, value: null });
    expect(await callee.receive(1000)).toEqual({ ok: true, value: Uint8Array.of(1, 2, 3, 4) });
  });
});
