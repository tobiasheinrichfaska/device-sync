import { beforeAll, describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  catchUp,
  emptyReplica,
  parseSnapshot,
  snapshot,
  type CatchUpOptions,
} from '../../src/log/index.ts';

// `snapshot()` answers a code for a bad app id or data set name; it never rejects.
describe('snapshot input checks', () => {
  let key: CryptoKey;
  beforeAll(async () => {
    key = (await generateDeviceKeys()).signing.privateKey;
  });
  const replica = emptyReplica('a');
  const bad: unknown[] = ['', 'Bad', 'x', 'a'.repeat(17), 5, null, undefined, '\ud800'];
  it.each(bad)('app id %j gives bad-input', async (appId) => {
    const r = await snapshot(replica, { appId: appId as string, dataSet: 'main', signingKey: key });
    expect(r).toEqual({ ok: false, reason: 'bad-input' });
  });
  it.each(['', '\ud800', 'a\udc00', 5, null, undefined, 'x'.repeat(5000)] as unknown[])(
    'data set %j gives bad-input',
    async (dataSet) => {
      const r = await snapshot(replica, {
        appId: 'syncdemo',
        dataSet: dataSet as string,
        signingKey: key,
      });
      expect(r).toEqual({ ok: false, reason: 'bad-input' });
    },
  );
  it('a good one still works', async () => {
    const r = await snapshot(replica, { appId: 'syncdemo', dataSet: 'main', signingKey: key });
    expect(r.ok).toBe(true);
  });
  it('catchUp with a bad app id or set does not reject', async () => {
    const good = await snapshot(replica, { appId: 'syncdemo', dataSet: 'main', signingKey: key });
    if (!good.ok) throw new Error('setup');
    for (const [appId, dataSet] of [
      ['Bad', 'main'],
      ['syncdemo', ''],
      ['syncdemo', '\ud800'],
    ]) {
      const options = {
        judge: { appId, dataSet, keys: { keyFor: () => undefined }, ownDevice: 'b' },
        trustProducer: () => true,
      } as unknown as CatchUpOptions;
      const r = await catchUp(emptyReplica('b'), good.snapshot, options);
      expect(r.ok).toBe(false);
    }
  });
  it.each(['constructor', '__proto__', 'prototype'])(
    'a producer named %s is refused by the reader',
    async (name) => {
      const good = await snapshot(replica, { appId: 'syncdemo', dataSet: 'main', signingKey: key });
      if (!good.ok) throw new Error('setup');
      expect(parseSnapshot(good.snapshot)).toBeDefined();
      expect(parseSnapshot({ ...good.snapshot, producer: name })).toBeUndefined();
    },
  );
});
