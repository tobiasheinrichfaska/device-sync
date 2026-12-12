// Audit 45: the grant functions answer `bad-input` for an invalid app id, never a rejection.
import { describe, expect, it } from 'vitest';
import {
  acceptGrant,
  emptyGroupState,
  issueGrants,
  openRotationRequest,
  sealRotationRequest,
} from '../../src/group/index.ts';

const own = { device: `device-${'a'.repeat(32)}` } as never;
const trust = { trusted: [], removed: [] } as never;
const random = (n: number) => new Uint8Array(n).fill(7);

describe('audit 45: invalid app id answers bad-input', () => {
  it.each(['', 'A', 'x'.repeat(300), '1abc'])('app id %j', async (appId) => {
    const state = emptyGroupState('plan');
    const bad = { ok: false, reason: 'bad-input' };
    expect(
      await acceptGrant({ appId, own, trust, state, file: new Uint8Array(4) } as never),
    ).toEqual(bad);
    expect(
      await openRotationRequest({ appId, own, trust, state, file: new Uint8Array(4) } as never),
    ).toEqual(bad);
    expect(
      await sealRotationRequest({
        appId,
        own,
        to: { device: `device-${'b'.repeat(32)}`, dh: 'x' },
        state,
        random,
      } as never),
    ).toEqual(bad);
    expect(
      await issueGrants({ appId, own, trust, state, random, to: [], which: 'current' } as never),
    ).toEqual(bad);
  });
});
