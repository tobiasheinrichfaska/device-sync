// Audit round 73: the writers refuse what the strict readers refuse (a vector over `maxStandDevices`).
import { describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  LIMITS,
  emptyReplica,
  merge,
  parseSnapshot,
  readReplicaText,
  snapshot,
  storeReplica,
  type Change,
  type Replica,
} from '../../src/log/index.ts';

const many = (n: number): Replica => {
  const log: Change[] = [];
  for (let i = 0; i < n; i += 1) {
    log.push({
      device: `d${i}`,
      seq: 1,
      clock: 1,
      collection: 'items',
      id: `r${i}`,
      kind: 'set',
      fields: { v: 1 },
      knew: {},
      check: 'c'.repeat(16),
      sig: 's'.repeat(8),
    } as Change);
  }
  return merge(emptyReplica('z'), log).replica;
};

describe('writers and the vector limit', () => {
  it('storeReplica answers too-large when the reader would refuse the vector', async () => {
    const big = many(LIMITS.maxStandDevices + 1);
    expect(Object.keys(big.vector).length).toBe(LIMITS.maxStandDevices + 1);
    let written = false;
    const r = await storeReplica(() => {
      written = true;
    }, big);
    expect(r).toMatchObject({ ok: false, reason: 'too-large' });
    expect(written).toBe(false);
  });

  it('a vector at the limit is stored and not refused as bad-vector', async () => {
    const edge = many(LIMITS.maxStandDevices);
    let text = '';
    const r = await storeReplica((t) => {
      text = t;
    }, edge);
    expect(r.ok).toBe(true);
    // the fake logs may fail other checks; the vector itself is not the reason
    expect(readReplicaText(text, { device: 'z' })).not.toMatchObject({ reason: 'bad-vector' });
  });

  it('snapshot answers too-large for a vector parseSnapshot can never read', async () => {
    const big = many(LIMITS.maxStandDevices + 1);
    const key = await generateDeviceKeys();
    const r = await snapshot(big, {
      appId: 'syncdemo',
      dataSet: 'main',
      signingKey: key.signing.privateKey,
    });
    expect(r).toEqual({ ok: false, reason: 'too-large' });
    expect(parseSnapshot).toBeTypeOf('function');
  });
});

describe('audit 76: storeReplica and the change count', () => {
  it('answers too-large over the reader maxChanges, writes nothing', async () => {
    const r5 = many(5);
    let written = false;
    const r = await storeReplica(
      () => {
        written = true;
      },
      r5,
      { maxChanges: 4 },
    );
    expect(r).toMatchObject({ ok: false, reason: 'too-large' });
    expect(written).toBe(false);
    const ok = await storeReplica(() => undefined, r5, { maxChanges: 5 });
    expect(ok.ok).toBe(true);
  });
});
