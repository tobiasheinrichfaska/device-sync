import { sha256 } from '@noble/hashes/sha2.js';

const utf8 = new TextEncoder();

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const DECODE = new Int16Array(128).fill(-1);
for (let i = 0; i < 64; i += 1) DECODE[ALPHABET.charCodeAt(i)] = i;
const CHUNK = 0x6000; // multiple of 3 and of 4, well below the argument limit of `String.fromCharCode`

/** A `Uint8Array` of any realm (iframe, vm context); typed arrays of other kinds, arrays and strings are not. */
function isUint8Array(value: unknown): value is Uint8Array {
  return (
    ArrayBuffer.isView(value) && Object.prototype.toString.call(value) === '[object Uint8Array]'
  );
}

/** Unpadded base64url (RFC 4648 section 5). Table driven, linear, no `btoa`: fast for tens of megabytes. */
export function base64url(bytes: Uint8Array): string {
  if (!isUint8Array(bytes)) throw new TypeError('base64url: a Uint8Array is required');
  const parts: string[] = [];
  const codes = new Array<number>(Math.min(bytes.length, CHUNK) * 2);
  for (let start = 0; start < bytes.length; start += CHUNK) {
    const end = Math.min(start + CHUNK, bytes.length);
    let n = 0;
    let i = start;
    for (; i + 3 <= end; i += 3) {
      const v = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
      codes[n++] = ALPHABET.charCodeAt(v >> 18);
      codes[n++] = ALPHABET.charCodeAt((v >> 12) & 63);
      codes[n++] = ALPHABET.charCodeAt((v >> 6) & 63);
      codes[n++] = ALPHABET.charCodeAt(v & 63);
    }
    if (end - i === 1) {
      const v = bytes[i]! << 16;
      codes[n++] = ALPHABET.charCodeAt(v >> 18);
      codes[n++] = ALPHABET.charCodeAt((v >> 12) & 63);
    } else if (end - i === 2) {
      const v = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
      codes[n++] = ALPHABET.charCodeAt(v >> 18);
      codes[n++] = ALPHABET.charCodeAt((v >> 12) & 63);
      codes[n++] = ALPHABET.charCodeAt((v >> 6) & 63);
    }
    codes.length = n;
    parts.push(String.fromCharCode.apply(null, codes));
  }
  return parts.join('');
}

/**
 * Strict inverse of `base64url`: only [A-Za-z0-9_-]; anything else (padding, spaces) throws, and so does
 * a text whose spare bits (the last character's unused low bits) are not zero: one spelling per byte string.
 * A length of 1 modulo 4 cannot be the encoding of any byte string and throws. A value that is not a
 * string throws a `TypeError`.
 */
export function fromBase64url(text: string): Uint8Array {
  if (typeof text !== 'string') throw new TypeError('not base64url: a string is required');
  const len = text.length;
  const rest = len % 4;
  if (rest === 1) throw new Error('not base64url');
  const out = new Uint8Array(Math.floor(len / 4) * 3 + (rest === 0 ? 0 : rest - 1));
  let o = 0;
  const full = len - rest;
  for (let i = 0; i < full; i += 4) {
    const a = digit(text, i);
    const b = digit(text, i + 1);
    const c = digit(text, i + 2);
    const d = digit(text, i + 3);
    const v = (a << 18) | (b << 12) | (c << 6) | d;
    out[o++] = v >> 16;
    out[o++] = (v >> 8) & 255;
    out[o++] = v & 255;
  }
  if (rest === 2) {
    const v = (digit(text, full) << 18) | (digit(text, full + 1) << 12);
    if ((v >> 12) & 15) throw new Error('not canonical base64url');
    out[o++] = v >> 16;
  } else if (rest === 3) {
    const v =
      (digit(text, full) << 18) | (digit(text, full + 1) << 12) | (digit(text, full + 2) << 6);
    if ((v >> 6) & 3) throw new Error('not canonical base64url');
    out[o++] = v >> 16;
    out[o++] = (v >> 8) & 255;
  }
  return out;
}

function digit(text: string, i: number): number {
  const c = text.charCodeAt(i);
  const d = c < 128 ? DECODE[c]! : -1;
  if (d < 0) throw new Error('not base64url');
  return d;
}

/** SHA-256 of the UTF-8 encoding of a text. */
export function sha256Text(text: string): Uint8Array {
  return sha256(utf8.encode(text));
}
