// audit 71: addDevice/renameDevice answer bad-name / bad-role for texts the log would refuse,
// not an opaque write-refused, when a permissive app predicate accepted them.
import { describe, expect, it } from 'vitest';
import { addDevice, renameDevice } from '../../src/trust/index.ts';
import { dev, emptyOf, ok, opts } from './helpers.ts';

const lax = opts(undefined, { valid: { name: () => true, role: () => true } });
const bad = ['x\ud800', 'y\udc00z', 'n'.repeat(5000)];

describe('audit 71: texts the log refuses', () => {
  it('addDevice: name', async () => {
    const [a, c] = [await dev('A'), await dev('C')];
    for (const name of bad) {
      const intro = { ...c.intro, name };
      expect(addDevice(emptyOf(a), lax, intro, 'member', {})).toEqual({
        ok: false,
        reason: 'bad-name',
      });
    }
  });
  it('addDevice: role', async () => {
    const [a, c] = [await dev('A'), await dev('C')];
    for (const role of bad) {
      expect(addDevice(emptyOf(a), lax, c.intro, role, {})).toEqual({
        ok: false,
        reason: 'bad-role',
      });
    }
  });
  it('renameDevice: new name', async () => {
    const [a, c] = [await dev('A'), await dev('C')];
    const r = ok(addDevice(emptyOf(a), lax, c.intro, 'member', {}));
    for (const name of bad) {
      expect(renameDevice(r, lax, c.id, name, {})).toEqual({ ok: false, reason: 'bad-name' });
    }
    expect(renameDevice(r, lax, c.id, 'Fine', {}).ok).toBe(true);
  });
});
