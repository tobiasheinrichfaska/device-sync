import { describe, expect, it } from 'vitest';
import { rotateGroup, emptyGroupState } from '../../src/group/index.ts';

describe('rotateGroup answers a code for an invalid app id', () => {
  it.each(['', 'A', 'x'.repeat(300), '1abc'])('app id %j', async (appId) => {
    const r = await rotateGroup({
      appId,
      own: { device: `device-${'a'.repeat(32)}` } as never,
      trust: { trusted: [], removed: [] } as never,
      state: emptyGroupState('plan'),
      random: (n: number) => new Uint8Array(n).fill(7),
    });
    expect(r).toEqual({ ok: false, reason: 'bad-input' });
  });
});
