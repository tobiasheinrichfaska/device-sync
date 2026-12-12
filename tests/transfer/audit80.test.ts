import { describe, expect, it } from 'vitest';
import { createDirect, type DirectOptions } from '../../src/transfer/index.ts';
import { VirtualTime } from '../browser/fakes.ts';
import { FakePeer } from './direct-fakes.ts';
import { APP } from './helpers.ts';

const make = (stunUrls: string[], peer = new FakePeer({})) => {
  const time = new VirtualTime();
  const o: DirectOptions = {
    appId: APP,
    role: 'callee',
    createPeer: () => peer,
    timers: time,
    clock: time.clock,
    stunUrls,
  };
  return createDirect(o);
};

describe('audit 80: path() with a long report, STUN port range', () => {
  it('reads the first 500 entries of a 600-entry report', async () => {
    const peer = new FakePeer({});
    const r = make([], peer);
    if (!r.ok) throw new Error('create');
    const entries: Record<string, unknown>[] = [
      { id: 'T', type: 'transport', selectedCandidatePairId: 'P' },
      {
        id: 'P',
        type: 'candidate-pair',
        localCandidateId: 'L',
        remoteCandidateId: 'R',
        currentRoundTripTime: 0.012,
      },
      {
        id: 'L',
        type: 'local-candidate',
        candidateType: 'host',
        address: '192.168.1.20',
        protocol: 'udp',
      },
      { id: 'R', type: 'remote-candidate', candidateType: 'host', address: '192.168.1.30' },
    ];
    for (let i = 0; i < 596; i++) entries.push({ id: `x${i}`, type: 'other' });
    peer.getStats = () =>
      Promise.resolve({
        forEach: (cb: (e: Record<string, unknown>) => void) => entries.forEach(cb),
      });
    expect(await r.value.path()).toMatchObject({ protocol: 'udp', rttMs: 12 });
  });
  it('refuses a STUN port above 65535', () => {
    expect(make(['stun:example.org:99999'])).toEqual({ ok: false, reason: 'bad-stun' });
    expect(make(['stun:example.org:65536'])).toEqual({ ok: false, reason: 'bad-stun' });
    expect(make(['stun:example.org:65535']).ok).toBe(true);
    expect(make(['stuns:example.org']).ok).toBe(true);
  });
});
