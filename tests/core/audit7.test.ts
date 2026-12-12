// Audit regression: a failing encrypt must not burn the send counter.
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { A, B, connect, party, text, type Party } from './secure-helpers.ts';

let PA: Party;
let PB: Party;
beforeAll(async () => {
  [PA, PB] = [await party(A), await party(B)];
});
afterEach(() => vi.restoreAllMocks());

describe('seal failure', () => {
  it('answers seal-failed and the next message still opens in order', async () => {
    const { a, b } = await connect(PA, PB);
    const spy = vi.spyOn(crypto.subtle, 'encrypt').mockRejectedValueOnce(new Error('boom'));
    const bad = await a.seal(text('x'));
    expect(bad).toMatchObject({ ok: false, reason: 'seal-failed' });
    expect(spy).toHaveBeenCalled();
    expect(a.sent).toBe(0);
    const ok = await a.seal(text('y'));
    if (!ok.ok) throw new Error(ok.reason);
    expect(await b.open(ok.text)).toMatchObject({ ok: true });
  });
});

describe('seal failure while other seals are in flight', () => {
  it('never reuses a number: only the newest counter is given back', async () => {
    const { a } = await connect(PA, PB);
    const real = crypto.subtle.encrypt.bind(crypto.subtle);
    let failA!: (e: Error) => void;
    let calls = 0;
    vi.spyOn(crypto.subtle, 'encrypt').mockImplementation(((...args: Parameters<typeof real>) => {
      calls += 1;
      if (calls === 1) {
        return new Promise<ArrayBuffer>((_, reject) => {
          failA = reject;
        });
      }
      return real(...args);
    }) as typeof crypto.subtle.encrypt);
    const pa = a.seal(text('A')); // number 0, stays in flight
    const pb = a.seal(text('B')); // number 1
    const rb = await pb;
    expect(a.sent).toBe(2);
    failA(new Error('boom'));
    expect(await pa).toMatchObject({ ok: false, reason: 'seal-failed' });
    const rc = await a.seal(text('C'));
    const rd = await a.seal(text('D'));
    const texts: string[] = [];
    for (const r of [rb, rc, rd]) {
      if (!r.ok) throw new Error(r.reason);
      texts.push(r.text);
    }
    expect(new Set(texts.map((t) => (JSON.parse(t) as { n: number }).n)).size).toBe(3);
    expect(a.sent).toBe(4);
  });
});
