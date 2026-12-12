// audit 58: rememberDevice and renameKnown refuse what parseKnownList would drop.
import { describe, expect, it } from 'vitest';
import { parseKnownList, renameKnown, rememberDevice } from '../../src/trust/index.ts';

const DEV = `device-${'a'.repeat(32)}`;
const OWN = `device-${'b'.repeat(32)}`;
const pt = (c: string) => {
  const b = Buffer.alloc(65, c.charCodeAt(0));
  b[0] = 4;
  return b.toString('base64url');
};
const met = { device: DEV, name: 'Anna', sig: pt('s'), dh: pt('d') };
const CODE = '1111 2222 3333 4444 5555';

describe('rememberDevice validates the met introduction', () => {
  it('accepts a good one and the list reader keeps it', () => {
    const r = rememberDevice([], OWN, met, undefined, '2026-01-01', CODE);
    if (!r.ok) throw new Error(r.reason);
    expect(parseKnownList(r.list)).toHaveLength(1);
  });
  it('refuses a bad name, a bad id and equal keys', () => {
    expect(
      rememberDevice([], OWN, { ...met, name: 'bad|name' }, undefined, '2026-01-01', CODE),
    ).toEqual({
      ok: false,
      reason: 'bad-name',
    });
    expect(rememberDevice([], OWN, { ...met, device: 'x' }, undefined, '2026-01-01', CODE)).toEqual(
      {
        ok: false,
        reason: 'bad-introduction',
      },
    );
    expect(rememberDevice([], OWN, { ...met, dh: met.sig }, undefined, '2026-01-01', CODE)).toEqual(
      {
        ok: false,
        reason: 'bad-introduction',
      },
    );
  });
  it('renameKnown leaves the list unchanged for a bad name', () => {
    const r = rememberDevice([], OWN, met, undefined, '2026-01-01', CODE);
    if (!r.ok) throw new Error(r.reason);
    expect(renameKnown(r.list, DEV, 'bad|name')).toEqual(r.list);
    expect(renameKnown(r.list, DEV, 'Berta')[0]!.name).toBe('Berta');
  });
});
