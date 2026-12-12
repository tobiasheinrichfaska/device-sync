// audit 74: signing keys on another curve than P-256 are refused where an answer code exists.
import { describe, expect, it } from 'vitest';
import { sealEnvelope, signText } from '../../src/core/index.ts';
import { signLockOrder } from '../../src/lock/index.ts';

const p384 = () =>
  crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, false, ['sign', 'verify']);

describe('audit 74: curve of the signing key', () => {
  it('sealEnvelope answers bad-author for a P-384 key', async () => {
    const k = await p384();
    const r = await sealEnvelope({
      appId: 'syncdemo',
      author: { device: 'device-' + 'a'.repeat(32), signing: k.privateKey },
      recipients: [],
      channel: 'c',
      day: '2026-12-08',
      body: new Uint8Array([1]),
      random: (n: number) => new Uint8Array(n),
    });
    expect(r).toEqual({ ok: false, reason: 'bad-author' });
  });

  it('signLockOrder answers bad-input and signText throws for a P-384 key', async () => {
    const k = await p384();
    const o = await signLockOrder({
      appId: 'syncdemo',
      from: 'op',
      to: 'dev',
      op: 'lock',
      n: 1,
      privateKey: k.privateKey,
    });
    expect(o).toEqual({ ok: false, reason: 'bad-input' });
    await expect(signText(k.privateKey, 'x')).rejects.toThrow(TypeError);
  });
});
