// Audit 45: `snapshot()` answers a code for an unusable signing key, never a rejection.
import { describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import { emptyReplica, snapshot } from '../../src/log/index.ts';

describe('audit 45: snapshot with an unusable signing key', () => {
  it('answers bad-input', async () => {
    const keys = await generateDeviceKeys();
    const replica = emptyReplica('a');
    for (const signingKey of [
      undefined,
      null,
      {},
      keys.signing.publicKey,
      keys.agreement.privateKey,
    ]) {
      const r = await snapshot(replica, {
        appId: 'syncdemo',
        dataSet: 'main',
        signingKey,
      } as never);
      expect(r).toEqual({ ok: false, reason: 'bad-input' });
    }
    const ok = await snapshot(replica, {
      appId: 'syncdemo',
      dataSet: 'main',
      signingKey: keys.signing.privateKey,
    });
    expect(ok.ok).toBe(true);
  });
});
