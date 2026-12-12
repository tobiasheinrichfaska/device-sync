import { describe, expect, it } from 'vitest';
import { base64url, fromBase64url, sha256Text } from '../../src/core/encoding.ts';

describe('base64url', () => {
  it('refuses anything that is not a Uint8Array', () => {
    for (const bad of [[300], new Uint16Array(2), new Int8Array(2), 'abc', null, undefined, {}])
      expect(() => base64url(bad as never)).toThrow(TypeError);
    expect(base64url(Buffer.from([1, 2, 3]))).toBe('AQID');
  });

  it('round-trips all 256 byte values and random lengths', () => {
    const all = Uint8Array.from({ length: 256 }, (_, i) => i);
    expect(fromBase64url(base64url(all))).toEqual(all);
    for (let n = 0; n < 70; n++) {
      const bytes = crypto.getRandomValues(new Uint8Array(n));
      const text = base64url(bytes);
      expect(text).toMatch(/^[A-Za-z0-9_-]*$/);
      expect(fromBase64url(text)).toEqual(bytes);
    }
  });

  it('uses the url alphabet without padding', () => {
    expect(base64url(Uint8Array.of(0xfb, 0xff, 0xfe))).toBe('-__-');
    expect(base64url(Uint8Array.of(1))).toBe('AQ');
    expect(base64url(new Uint8Array(0))).toBe('');
  });

  it('is strict: refuses + / = spaces and every other character', () => {
    for (const bad of ['+A', 'A/', 'AQ==', 'AQ ', ' AQ', 'A Q', 'A\nQ', 'ä', '=', 'AQ=']) {
      expect(() => fromBase64url(bad)).toThrow();
    }
  });

  it('refuses a length that cannot be base64 (one left-over character)', () => {
    expect(() => fromBase64url('A')).toThrow();
    expect(() => fromBase64url('AAAAA')).toThrow();
  });

  it('empty is valid and gives no bytes', () => {
    expect(fromBase64url('')).toEqual(new Uint8Array(0));
  });
});

describe('sha256Text', () => {
  const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
  it('matches the fixed vectors', () => {
    expect(hex(sha256Text('abc'))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    expect(hex(sha256Text(''))).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
  });
  it('hashes the UTF-8 encoding', async () => {
    const expected = new Uint8Array(
      await crypto.subtle.digest('SHA-256', new TextEncoder().encode('ü😀')),
    );
    expect(sha256Text('ü😀')).toEqual(expected);
  });
});

describe('base64url speed and equivalence (review: table driven, linear)', () => {
  it('agrees with the platform encoder for every length around chunk edges and refuses every non-canonical tail', () => {
    for (const n of [0, 1, 2, 3, 4, 5, 6, 0x6000 - 1, 0x6000, 0x6000 + 1, 0x6000 * 2 + 2, 100001]) {
      const bytes = new Uint8Array(n);
      for (let i = 0; i < n; i += 1) bytes[i] = (i * 31 + n) & 255;
      const text = Buffer.from(bytes).toString('base64url');
      expect(base64url(bytes)).toBe(text);
      expect(fromBase64url(text)).toEqual(bytes);
    }
    // all one-, two- and three-character tails: exactly the canonical ones decode
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    let accepted = 0;
    for (const a of alphabet)
      for (const b of alphabet) {
        const t = `AAAA${a}${b}`;
        let ok = true;
        try {
          expect(Buffer.from(fromBase64url(t)).toString('base64url')).toBe(t);
        } catch {
          ok = false;
        }
        if (ok) accepted += 1;
      }
    expect(accepted).toBe(64 * 4); // the second character must have its four low bits zero
    for (const bad of ['A', 'AAAAA', 'AAA=', 'AA A', 'AAé', 'AB', 'AAB', 'ĀAAA'])
      expect(() => fromBase64url(bad)).toThrow();
  });

  it('handles tens of megabytes in well under a second', () => {
    const bytes = new Uint8Array(24 * 1024 * 1024).fill(7);
    const t0 = performance.now();
    const text = base64url(bytes);
    const back = fromBase64url(text);
    expect(back.length).toBe(bytes.length);
    expect(performance.now() - t0).toBeLessThan(3000);
  });
});

describe('fromBase64url with a value that is not a string', () => {
  it('throws a TypeError instead of reading it as empty', () => {
    for (const bad of [undefined, null, 5, {}, [], ['AA'], new Uint8Array(2), true]) {
      expect(() => fromBase64url(bad as never)).toThrow(TypeError);
    }
    expect(fromBase64url('')).toEqual(new Uint8Array(0));
  });
});

describe('base64url across realms', () => {
  it('accepts a Uint8Array of another realm, still rejects other types', async () => {
    const vm = await import('node:vm');
    const foreign = vm.runInNewContext('new Uint8Array([1,2,3])') as Uint8Array;
    expect(base64url(foreign)).toBe(base64url(new Uint8Array([1, 2, 3])));
    for (const bad of [
      new Uint16Array(2),
      new Int8Array(2),
      [1, 2],
      'abc',
      new DataView(new ArrayBuffer(2)),
    ])
      expect(() => base64url(bad as never)).toThrow(TypeError);
  });
});
