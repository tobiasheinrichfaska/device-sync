// audit 80: buffers of another realm (vm context, iframe) are accepted like local ones by the push layer.
import vm from 'node:vm';
import { describe, expect, it } from 'vitest';
import {
  buildRingRequest,
  decryptPushMessage,
  encryptPushMessage,
  generateVapidKeys,
  isRingRequest,
  type RingParams,
} from '../../src/push/index.ts';
import { b64, mulberry32, pairFromScalar, seededBytes, seededScalar } from './reference.ts';

const foreign = (b: Uint8Array): Uint8Array =>
  vm.runInNewContext('new Uint8Array(a)', { a: Array.from(b) }) as Uint8Array;

describe('audit 80: foreign-realm buffers (push)', () => {
  it('the helper really makes a buffer of another realm', () => {
    expect(foreign(new Uint8Array(2)) instanceof Uint8Array).toBe(false);
  });

  it('encryptPushMessage and decryptPushMessage give the same result as with local buffers', async () => {
    const receiver = await pairFromScalar(seededScalar(mulberry32(1)));
    const sender = await pairFromScalar(seededScalar(mulberry32(2)));
    const auth = b64(seededBytes(mulberry32(3), 16));
    const salt = new Uint8Array(seededBytes(mulberry32(4), 16));
    const plaintext = new TextEncoder().encode('hello push');
    const mk = (pl: Uint8Array, s: Uint8Array) =>
      encryptPushMessage({
        plaintext: pl,
        receiverPublic: receiver.point,
        authSecret: auth,
        salt: s,
        ephemeral: sender.pair,
      });
    const local = await mk(plaintext, salt);
    const other = await mk(foreign(plaintext), foreign(salt));
    expect(local.ok).toBe(true);
    expect(other).toEqual(local);
    if (!local.ok) return;
    const open = (body: Uint8Array) =>
      decryptPushMessage({
        body,
        receiverPrivate: receiver.pair.privateKey,
        receiverPublic: receiver.point,
        authSecret: auth,
      });
    const a = await open(local.value);
    const b = await open(foreign(local.value));
    expect(a.ok && new TextDecoder().decode(a.value.plaintext)).toBe('hello push');
    expect(b).toEqual(a);
  });

  it('buildRingRequest takes a random() of another realm and isRingRequest takes foreign content', async () => {
    const receiver = await pairFromScalar(seededScalar(mulberry32(1)));
    const vapid = await generateVapidKeys();
    const mk = (wrap: (b: Uint8Array) => Uint8Array): RingParams => {
      const rand = mulberry32(3);
      return {
        subscription: {
          endpoint: 'https://fcm.googleapis.com/fcm/send/abc:def-123',
          expirationTime: null,
          keys: { p256dh: receiver.point, auth: b64(seededBytes(mulberry32(2), 16)) },
        },
        vapid: { ...vapid, subject: 'mailto:ops@example.org' },
        nowS: 1_800_000_000,
        ttl: 900,
        urgency: 'high',
        random: (n) => wrap(new Uint8Array(seededBytes(rand, n))),
      };
    };
    const ephemeral = (await pairFromScalar(seededScalar(mulberry32(9)))).pair;
    const local = await buildRingRequest({ ...mk((b) => b), ephemeral });
    const other = await buildRingRequest({ ...mk(foreign), ephemeral });
    expect(local.ok).toBe(true);
    if (!local.ok || !other.ok) throw new Error('refused');
    expect(other.value.content).toEqual(local.value.content);
    expect(isRingRequest({ ...local.value, content: foreign(local.value.content) })).toBe(true);
  });
});
