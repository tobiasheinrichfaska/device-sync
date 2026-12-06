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
