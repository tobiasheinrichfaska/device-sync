// Device keys that can leave the key store: for an identity that lives INSIDE an encrypted store of the
// app (for example a separate identity that signs and seals for a channel and is kept in an encrypted
// archive), not for ordinary devices, whose private keys are never extractable (`generateDeviceKeys`).
//
// Decision: this layer does NOT encrypt. The export is one plain JSON text holding the PRIVATE keys;
// wrapping it (a passphrase, the archive's own key) is the app's job, because only the app knows what
// the store around it protects, and a second, weaker wrapper here would be a false comfort. Whoever reads
// the text owns the identity: treat it like a password. The import makes non-extractable keys again.
import { fromBase64url } from './encoding.ts';
import { hasDuplicateKeys } from './json.ts';
import { publicKeys, type DeviceKeys, type PublicKeys } from './keys.ts';
import { hasMembers, isPlain, parseJson } from './secure.ts';

const SIGNING = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const AGREEMENT = { name: 'ECDH', namedCurve: 'P-256' } as const;
const COORDINATE = /^[A-Za-z0-9_-]{43}$/;

export interface KeyJwk {
  readonly kty: 'EC';
  readonly crv: 'P-256';
  readonly x: string;
  readonly y: string;
  readonly d: string;
}

export interface ExportedKeys {
  readonly v: 1;
  readonly sig: KeyJwk;
  readonly dh: KeyJwk;
}

/**
 * New keys whose private halves CAN be exported. Only for an identity the app keeps inside an
 * encrypted store (see above); a device's own keys come from `generateDeviceKeys`.
 */
export async function generateExportableDeviceKeys(): Promise<DeviceKeys> {
  return {
    signing: await crypto.subtle.generateKey(SIGNING, true, ['sign', 'verify']),
    agreement: await crypto.subtle.generateKey(AGREEMENT, true, ['deriveBits']),
  };
}

const jwkOf = async (privateKey: CryptoKey): Promise<KeyJwk> => {
  const { kty, crv, x, y, d } = await crypto.subtle.exportKey('jwk', privateKey);
  return { kty, crv, x, y, d } as KeyJwk;
};

export type ExportKeysResult =
  | { readonly ok: true; readonly text: string }
  | { readonly ok: false; readonly reason: 'not-extractable' };

/**
 * The private keys as one JSON text (members in this order: `v`, `sig`, `dh`, each a JWK of exactly
 * `kty`, `crv`, `x`, `y`, `d`). PLAIN TEXT HOLDING SECRETS: the app encrypts it before it is stored
 * or handed on. `not-extractable` for keys made by `generateDeviceKeys`.
 */
export async function exportDeviceKeys(keys: DeviceKeys): Promise<ExportKeysResult> {
  try {
    const exported: ExportedKeys = {
      v: 1,
      sig: await jwkOf(keys.signing.privateKey),
      dh: await jwkOf(keys.agreement.privateKey),
    };
    return { ok: true, text: JSON.stringify(exported) };
  } catch {
    return { ok: false, reason: 'not-extractable' };
  }
}

export type ImportKeysFailure = 'unreadable' | 'bad-key' | 'inconsistent' | 'wrong-keys';

export type ImportKeysResult =
  | { readonly ok: true; readonly keys: DeviceKeys; readonly public: PublicKeys }
  | { readonly ok: false; readonly reason: ImportKeysFailure };

const readJwk = (value: unknown): KeyJwk | undefined => {
  if (!isPlain(value) || !hasMembers(value, ['kty', 'crv', 'x', 'y', 'd'])) return undefined;
  const { kty, crv, x, y, d } = value;
  if (kty !== 'EC' || crv !== 'P-256') return undefined;
  for (const part of [x, y, d]) {
    if (typeof part !== 'string' || !COORDINATE.test(part)) return undefined;
    // one spelling: the spare bits of the last character are zero (the decoder throws otherwise)
    try {
      fromBase64url(part);
    } catch {
      return undefined;
    }
  }
  return { kty, crv, x: x as string, y: y as string, d: d as string };
};

/**
 * Keys from the text `exportDeviceKeys` made, as NON-extractable keys. The text must be EXACTLY what
 * `exportDeviceKeys` writes (the compact canonical form, members in order, no whitespace, `"v":1`);
 * anything else that merely parses as JSON (pretty printing, `1.0`, `1e0`, a trailing newline, another
 * member order, a duplicate key) is `unreadable`. A private half that does not belong to its public
 * half (`d` against `x`, `y`) is refused by the platform's key import as `bad-key`; the signature and
 * key-agreement probe afterwards is a second guard (`inconsistent`, not reachable with a conforming
 * platform). The import does NOT tell the signing slot from the agreement slot: a text with the two
 * keys swapped imports fine (each is an ordinary P-256 key made usable for its slot), so `expect` is
 * the check that the right identity came back. `expect` (the public keys the identity is known by, for
 * example from the device list) must match, else `wrong-keys`; an `expect` that is passed but is not a
 * pair of strings (`null`, `undefined`, a wrong shape) fails closed as `wrong-keys` instead of
 * skipping the check. Never throws.
 */
export async function importDeviceKeys(
  text: unknown,
  options: { readonly expect?: PublicKeys } = {},
): Promise<ImportKeysResult> {
  const fail = (reason: ImportKeysFailure): ImportKeysResult => ({ ok: false, reason });
  let expect: PublicKeys | undefined;
  try {
    if (typeof options !== 'object' || options === null) return fail('wrong-keys');
    if (Object.hasOwn(options, 'expect')) {
      const e: unknown = options.expect;
      if (
        typeof e !== 'object' ||
        e === null ||
        typeof (e as PublicKeys).sig !== 'string' ||
        typeof (e as PublicKeys).dh !== 'string'
      )
        return fail('wrong-keys');
      expect = e as PublicKeys;
    }
  } catch {
    return fail('wrong-keys');
  }
  if (typeof text !== 'string' || text.length > 4000) return fail('unreadable');
  // read first: the duplicate-key scan assumes well-formed JSON and may throw on anything else
  const raw = parseJson(text);
  if (raw === undefined) return fail('unreadable');
  let duplicates: boolean;
  try {
    duplicates = hasDuplicateKeys(text);
  } catch {
    return fail('unreadable');
  }
  if (duplicates) return fail('unreadable');
  if (!isPlain(raw) || !hasMembers(raw, ['v', 'sig', 'dh']) || raw.v !== 1) {
    return fail('unreadable');
  }
  const sig = readJwk(raw.sig);
  const dh = readJwk(raw.dh);
  if (!sig || !dh) return fail('unreadable');
  // one scalar for both signing and agreement is cross-protocol key reuse (every other entry point
  // refuses `sig === dh` too)
  if (sig.d === dh.d || (sig.x === dh.x && sig.y === dh.y)) return fail('inconsistent');
  // exactly the text the writer makes: no other spelling of the same keys
  if (text !== JSON.stringify({ v: 1, sig, dh })) return fail('unreadable');
  try {
    const publicOf = ({ kty, crv, x, y }: KeyJwk): JsonWebKey => ({ kty, crv, x, y });
    const signing: CryptoKeyPair = {
      privateKey: await crypto.subtle.importKey('jwk', sig, SIGNING, false, ['sign']),
      publicKey: await crypto.subtle.importKey('jwk', publicOf(sig), SIGNING, true, ['verify']),
    };
    const agreement: CryptoKeyPair = {
      privateKey: await crypto.subtle.importKey('jwk', dh, AGREEMENT, false, ['deriveBits']),
      publicKey: await crypto.subtle.importKey('jwk', publicOf(dh), AGREEMENT, true, []),
    };
    // the halves belong together
    const probe = new Uint8Array([1, 2, 3]);
    const signature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      signing.privateKey,
      probe,
    );
    const signed = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      signing.publicKey,
      signature,
      probe,
    );
    const ephemeral = await crypto.subtle.generateKey(AGREEMENT, false, ['deriveBits']);
    const a = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: 'ECDH', public: ephemeral.publicKey },
        agreement.privateKey,
        256,
      ),
    );
    const b = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: 'ECDH', public: agreement.publicKey },
        ephemeral.privateKey,
        256,
      ),
    );
    if (!signed || a.length !== b.length || a.some((v, i) => v !== b[i])) {
      return fail('inconsistent');
    }
    const keys: DeviceKeys = { signing, agreement };
    const pub = await publicKeys(keys);
    if (expect && (expect.sig !== pub.sig || expect.dh !== pub.dh)) {
      return fail('wrong-keys');
    }
    return { ok: true, keys, public: pub };
  } catch {
    return fail('bad-key');
  }
}
