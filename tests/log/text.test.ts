import { describe, expect, it } from 'vitest';
import { LIMITS, parseSyncMessageText } from '../../src/log/index.ts';

const stand = JSON.stringify({ t: 'stand', vector: { a: 3 }, tips: {} });

describe('parseSyncMessageText', () => {
  it('reads a message from text', () => {
    expect(parseSyncMessageText(stand)).toEqual({ t: 'stand', vector: { a: 3 }, tips: {} });
    // one spelling: white space around the message is refused
    expect(parseSyncMessageText(` \n${stand}\n `)).toBeUndefined();
  });

  it('refuses what is not text, not JSON, or not a message; never throws', () => {
    for (const bad of [undefined, null, 5, {}, [], '', 'nope', '{', '[]', 'null', '{"t":"x"}']) {
      expect(parseSyncMessageText(bad), String(bad)).toBeUndefined();
    }
  });

  it('refuses text longer than twice maxMessageChars before reading it (limit from Limits)', () => {
    const limits = { maxMessageChars: 100 };
    // compact text of exact length: filler device ids of at most 60 characters each
    const pad = (n: number): string => {
      const f = (k: number): string => 'x'.repeat(Math.min(60, k));
      const keys = [n, n - 60, n - 120].filter((k) => k > 0).map((k, i) => `,"${i}${f(k)}":1`);
      return `{"t":"stand","vector":{"a":3${keys.join('')}},"tips":{}}`;
    };
    const ofLength = (len: number): string => {
      for (let n = 0; n < 400; n += 1) if (pad(n).length === len) return pad(n);
      throw new Error('no text of that length');
    };
    expect(parseSyncMessageText(ofLength(200), { limits })).toBeDefined(); // exactly 200 chars
    expect(parseSyncMessageText(ofLength(201), { limits })).toBeUndefined(); // one over
  });

  it('a huge text is refused without being parsed (a text that JSON.parse would take long on)', () => {
    const bomb = '['.repeat(LIMITS.maxMessageChars * 2 + 1);
    const started = Date.now();
    expect(parseSyncMessageText(bomb)).toBeUndefined();
    expect(Date.now() - started).toBeLessThan(500);
  });

  it('a depth bomb within the size limit is refused and does not throw', () => {
    expect(parseSyncMessageText('['.repeat(100_000) + ']'.repeat(100_000))).toBeUndefined();
  });

  it('applies the same strictness as parseSyncMessage (unknown member)', () => {
    expect(parseSyncMessageText('{"t":"stand","vector":{"a":1},"extra":1}')).toBeUndefined();
  });
});
