// sealChannel answers `bad-author` for a signing key that is no ECDSA private key, before anything is
// signed, instead of letting WebCrypto throw out of the call.
import { describe, expect, it } from 'vitest';
import { generateDeviceKeys, publicKeys } from '../../src/core/index.ts';
import { sealChannel } from '../../src/channel/index.ts';
import { emptyReplica, write } from '../../src/log/index.ts';

const DAY = '2027-01-15';
const rand = (n: number): Uint8Array => crypto.getRandomValues(new Uint8Array(n));

describe('sealChannel author key', () => {
  it('refuses a key that cannot sign with bad-author, never throws', async () => {
    const keys = await generateDeviceKeys();
    const reader = (await publicKeys(await generateDeviceKeys())).dh;
    const out = write(emptyReplica('dev-a'), 'times', 't1', { text: 'x' }, { time: 1 });
    if (!out.ok) throw new Error(out.reason);
    const bad: unknown[] = [
      keys.signing.publicKey,
      keys.agreement.privateKey,
      {},
      undefined,
      null,
      'key',
    ];
    for (const signing of bad) {
      const r = await sealChannel({
        appId: 'times',
        author: { device: 'dev-a', signing: signing as CryptoKey },
        channel: 'times:c',
        replica: out.replica,
        readers: [reader],
        day: DAY,
        random: rand,
      });
      expect(r, String(signing)).toMatchObject({ ok: false, reason: 'bad-author' });
      expect(r.replica.log.every((c) => c.sig === undefined)).toBe(true);
    }
  });
});
