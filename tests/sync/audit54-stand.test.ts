// audit 54: `rememberStand` with no room for a peer leaves the memory as it is.
import { describe, expect, it } from 'vitest';
import { readStandMemory, rememberStand } from '../../src/sync/index.ts';

describe('rememberStand audit 54', () => {
  it('maxPeers 0 returns the memory unchanged and the reader accepts it', () => {
    const empty = readStandMemory({}, { maxPeers: 0 });
    expect(empty).toEqual({});
    const out = rememberStand(empty ?? {}, `device-${'a'.repeat(32)}`, 'main', { x: 1 }, 0);
    expect(out).toEqual({});
    expect(readStandMemory(out, { maxPeers: 0 })).toEqual({});
    const one = rememberStand({}, `device-${'a'.repeat(32)}`, 'main', { x: 1 }, 1);
    expect(Object.keys(one)).toHaveLength(1);
  });
});
