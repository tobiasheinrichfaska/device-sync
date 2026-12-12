// audit 65: a hidden entry no longer blocks removeDevice; relay ids the log would refuse are refused
// by the default predicate and by addDevice with `bad-relay-id`.
import { describe, expect, it } from 'vitest';
import { merge, softDelete } from '../../src/log/index.ts';
import {
  addDevice,
  computeTrust,
  DEVICE_COLLECTION,
  removeDevice,
  renameDevice,
  resolveValidators,
  setDevicePrivate,
} from '../../src/trust/index.ts';
import { dev, emptyOf, known, names, ok, opts } from './helpers.ts';

const O = opts();

describe('audit 65: removeDevice on a hidden entry', () => {
  it('writes the removal, the derivation drops the device, the entry stays hidden', async () => {
    const [a, c] = [await dev('A'), await dev('C')];
    let r = ok(addDevice(emptyOf(a), O, c.intro, 'member', {}));
    const hid = softDelete(r, DEVICE_COLLECTION, c.id, { time: 5 });
    if (!hid.ok) throw new Error(hid.reason);
    r = hid.replica;
    expect(names((await computeTrust(r, [known(a, 'admin')], O)).trusted)).toEqual(['A', 'C']);
    expect(renameDevice(r, O, c.id, 'Other', {})).toEqual({ ok: false, reason: 'not-entered' });
    expect(setDevicePrivate(r, O, c.id, true, {})).toEqual({ ok: false, reason: 'not-entered' });
    const removed = ok(removeDevice(r, O, c.id, {}));
    expect(names((await computeTrust(removed, [known(a, 'admin')], O)).trusted)).toEqual(['A']);
    expect(removeDevice(removed, O, c.id, {})).toEqual({ ok: true, replica: removed });
    expect(merge(r, removed.log).replica.collections.device?.[c.id]?.fields.deleted?.value).toBe(
      true,
    );
  });
});

describe('audit 65: relay ids', () => {
  it('the default predicate refuses a lone surrogate', () => {
    const v = resolveValidators();
    expect(v.relayId('relay-1')).toBe(true);
    expect(v.relayId('bad\ud800id')).toBe(false);
    expect(v.relayId('ok \u{1F600}')).toBe(true);
  });
  it('addDevice answers bad-relay-id when the log would refuse the value', async () => {
    const [a, c] = [await dev('A'), await dev('C')];
    const lax = opts(undefined, { valid: { relayId: () => true } });
    for (const relayId of ['x\udc00y', 'r'.repeat(2001)]) {
      expect(addDevice(emptyOf(a), lax, c.intro, 'member', {}, { relayId })).toEqual({
        ok: false,
        reason: 'bad-relay-id',
      });
    }
  });
});
