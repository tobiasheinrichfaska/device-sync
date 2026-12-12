// audit 54: setupMs 1 is refused consistently (the candidate wait must stay below it).
import { describe, expect, it } from 'vitest';
import {
  createDirect,
  handshakeConfigProblem,
  HANDSHAKE_DEFAULTS,
} from '../../src/transfer/index.ts';
import { VirtualTime } from '../browser/fakes.ts';
import { FakePeer } from './direct-fakes.ts';

describe('transfer audit 54', () => {
  it('handshakeConfigProblem needs setupMs of at least 2', () => {
    expect(handshakeConfigProblem({ ...HANDSHAKE_DEFAULTS, setupMs: 1 })).toBe('bad-config');
    expect(handshakeConfigProblem({ ...HANDSHAKE_DEFAULTS, setupMs: 2 })).toBeUndefined();
  });

  it('createDirect refuses setupMs 1 and accepts 2 with the default candidate wait', () => {
    const make = (setupMs: number) => {
      const time = new VirtualTime();
      return createDirect({
        appId: 'alpha',
        role: 'callee',
        createPeer: () => new FakePeer({}),
        timers: time,
        clock: time.clock,
        handshake: { setupMs },
      });
    };
    expect(make(1)).toEqual({ ok: false, reason: 'bad-config' });
    expect(make(2).ok).toBe(true);
  });
});
