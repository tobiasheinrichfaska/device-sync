// Audit 50: accepting a text after close() or a failure answers the reason, before the peer is touched.
import { describe, expect, it } from 'vitest';
import { createDirect } from '../../src/transfer/index.ts';
import { VirtualTime } from '../browser/fakes.ts';
import { FakePeer } from './direct-fakes.ts';
import { APP } from './helpers.ts';

const SESSION = '0123456789abcdef';

describe('audit 50: acceptOffer and acceptAnswer on a dead connection', () => {
  it('answer closed like makeOffer, without touching the peer', async () => {
    for (const role of ['caller', 'callee'] as const) {
      const time = new VirtualTime();
      let peer!: FakePeer;
      const r = createDirect({
        appId: APP,
        role,
        session: role === 'caller' ? SESSION : undefined,
        createPeer: () => (peer = new FakePeer({})),
        timers: time,
        clock: time.clock,
      });
      if (!r.ok) throw new Error(r.reason);
      r.value.close();
      const calls: string[] = [];
      peer.setRemoteDescription = () => {
        calls.push('setRemote');
        return Promise.reject(new Error('dead'));
      };
      const out =
        role === 'caller' ? await r.value.acceptAnswer('x') : await r.value.acceptOffer('x');
      expect(out).toEqual({ ok: false, reason: 'closed' });
      expect(calls).toEqual([]);
    }
  });
});
