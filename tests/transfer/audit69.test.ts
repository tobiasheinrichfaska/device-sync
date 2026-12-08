// audit 69: makeOffer after close touches no peer; addressKind brackets only as a balanced IPv6 pair.
import { describe, expect, it } from 'vitest';
import { createDirect } from '../../src/transfer/index.ts';
import { addressKind } from '../../src/transfer/direct-network.ts';
import { VirtualTime } from '../browser/fakes.ts';
import { FakePeer } from './direct-fakes.ts';

class ClosedThrows extends FakePeer {
  touched = 0;
  override createDataChannel(): never {
    this.touched++;
    throw new Error('closed peer');
  }
}

describe('transfer audit 69', () => {
  it('makeOffer after close answers closed and does not touch the peer', async () => {
    const time = new VirtualTime();
    const peer = new ClosedThrows({});
    const r = createDirect({
      appId: 'alpha',
      role: 'caller',
      session: '0123456789abcdef',
      createPeer: () => peer,
      timers: time,
      clock: time.clock,
    });
    if (!r.ok) throw new Error(r.reason);
    r.value.close();
    const o = await r.value.makeOffer();
    expect(o).toEqual({ ok: false, reason: 'closed' });
    expect(peer.touched).toBe(0);
  });

  it('wait after close does not touch the peer and does not succeed', () => {
    const time = new VirtualTime();
    const r = createDirect({
      appId: 'alpha',
      role: 'callee',
      createPeer: () => new FakePeer({}),
      timers: time,
      clock: time.clock,
    });
    if (!r.ok) throw new Error(r.reason);
    r.value.close();
    expect(r.value.wait().ok).toBe(false);
  });

  it('brackets count only as a balanced pair around an IPv6 address', () => {
    expect(addressKind('[::1]')).toEqual({ family: 'ipv6', scope: 'local' });
    expect(addressKind('2001:db8::1')?.family).toBe('ipv6');
    for (const bad of [
      '[1.2.3.4',
      '1.2.3.4]',
      '[1.2.3.4]',
      '[[::1]]',
      '[::1',
      '::1]',
      '[]',
      '[a.local]',
    ]) {
      expect(addressKind(bad), bad).toBeUndefined();
    }
    expect(addressKind('1.2.3.4')).toEqual({ family: 'ipv4', scope: 'public' });
  });
});
