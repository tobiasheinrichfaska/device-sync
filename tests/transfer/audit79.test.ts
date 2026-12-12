import { describe, expect, it } from 'vitest';
import {
  createDirect,
  type DirectOptions,
  type HandshakeConfig,
} from '../../src/transfer/index.ts';
import { VirtualTime } from '../browser/fakes.ts';
import { FakePeer } from './direct-fakes.ts';
import { APP } from './helpers.ts';

// `undefined` members are not valid under exactOptionalPropertyTypes; plain JS callers can still pass them.
const opts = (handshake: Record<string, number | undefined>): DirectOptions => {
  const time = new VirtualTime();
  return {
    appId: APP,
    role: 'callee',
    createPeer: () => new FakePeer({}),
    timers: time,
    clock: time.clock,
    handshake: handshake as Partial<HandshakeConfig>,
  };
};

describe('audit 79: an undefined handshake member means "not given"', () => {
  it('keeps the default for a member given as undefined', () => {
    expect(createDirect(opts({ offerMs: undefined })).ok).toBe(true);
    expect(createDirect(opts({ offerMs: undefined, connectMs: 700 })).ok).toBe(true);
    expect(
      createDirect(
        opts({ offerMs: undefined, answerMs: undefined, connectMs: undefined, setupMs: undefined }),
      ).ok,
    ).toBe(true);
  });
  it('still refuses a bad given value', () => {
    expect(createDirect(opts({ connectMs: 0 }))).toEqual({ ok: false, reason: 'bad-config' });
    expect(createDirect(opts({ offerMs: undefined, connectMs: 0 }))).toEqual({
      ok: false,
      reason: 'bad-config',
    });
  });
});
