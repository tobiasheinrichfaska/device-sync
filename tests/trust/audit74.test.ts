// audit 74: the derivation does not depend on the order of `direct`; the known list refuses an
// impossible day; a default name has no space at either end (so rename and add agree).
import { describe, expect, it } from 'vitest';
import {
  addDevice,
  computeTrustSync,
  parseKnownList,
  rememberDevice,
} from '../../src/trust/index.ts';
import { DEVICE_NAME } from '../../src/trust/ids.ts';
import { dev, emptyOf, known, opts } from './helpers.ts';

describe('audit 74: trust', () => {
  it('the order of direct does not matter for one id with two key sets', async () => {
    const a = await dev('A');
    const x = await dev('X');
    const y = await dev('Y');
    const x1 = known(x, 'member');
    const x2 = { ...known(y, 'member'), device: x.id, name: 'X' };
    const r = emptyOf(a);
    const t1 = computeTrustSync(r, [known(a, 'admin'), x1, x2], opts());
    const t2 = computeTrustSync(r, [known(a, 'admin'), x2, x1], opts());
    const ids = (t: typeof t1) => t.trusted.map((d) => d.device + d.sig);
    expect(ids(t1)).toEqual(ids(t2));
    expect(t1.trusted.some((d) => d.device === x.id)).toBe(false);
  });

  it('rememberDevice and the list reader refuse a day that does not exist', async () => {
    const a = await dev('A');
    const c = await dev('C');
    const code = '1111 2222 3333 4444 5555';
    expect(rememberDevice([], a.id, c.intro, 'member', '9999-99-99', code)).toEqual({
      ok: false,
      reason: 'bad-since',
    });
    expect(rememberDevice([], a.id, c.intro, 'member', '2026-02-30', code).ok).toBe(false);
    expect(rememberDevice([], a.id, c.intro, 'member', '2026-11-10', code).ok).toBe(true);
    const entry = { ...known(c, 'member'), since: '2026-13-01' };
    expect(parseKnownList([entry])).toEqual([]);
  });

  it('the default name refuses a space at either end', async () => {
    expect(DEVICE_NAME.test(' Bob')).toBe(false);
    expect(DEVICE_NAME.test('Bob ')).toBe(false);
    expect(DEVICE_NAME.test('Bob B')).toBe(true);
    const a = await dev('A');
    const c = await dev('C');
    const r = addDevice(emptyOf(a), opts(), { ...c.intro, name: ' Bob ' }, 'member', {});
    expect(r).toEqual({ ok: false, reason: 'bad-name' });
  });
});
