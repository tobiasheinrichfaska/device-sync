// Audit 75 (trust): F2, the removal notice takes per writer and field only the writes the derivation
// can count, so a device that writes the target's entry again and again cannot make the notice
// `too-large`; F3, `addDevice` of this device itself decides `removed` from the derivation, so a
// `removed: true` written into its entry by a device that does not vouch does not lock it out.
import { describe, expect, it } from 'vitest';
import { merge } from '../../src/log/index.ts';
import {
  REMOVAL_LIMITS,
  addDevice,
  computeTrust,
  judgeRemovalNotice,
  removalNotice,
  renameDevice,
  vouchRoles,
} from '../../src/trust/index.ts';
import { dev, drop, emptyOf, enter, known, opts, signed, writeRaw } from './helpers.ts';

const O = opts(vouchRoles(['admin']));

describe('F2: junk writes into the target entry do not make the notice too large', () => {
  it('a plain member writing 2100 renames of the removed device: the notice is still sent and proves the removal', async () => {
    const [a, b, c, d] = [await dev('A'), await dev('B'), await dev('C'), await dev('D')];
    let ra = await enter(a, emptyOf(a), b, 'admin', O);
    ra = await enter(a, ra, c, 'member', O);
    ra = await enter(a, ra, d, 'member', O);
    // D (a member, not a voucher) renames C's entry again and again; its writes are signed and accepted
    let rd = merge(emptyOf(d), ra.log).replica;
    for (let i = 0; i < REMOVAL_LIMITS.maxChanges + 100; i += 1) {
      const r = renameDevice(rd, O, c.id, `junk ${i}`, { time: 10 + i });
      if (!r.ok) throw new Error(r.reason);
      rd = r.replica;
    }
    rd = await signed(rd, d);
    const rb = await drop(b, merge(emptyOf(b), ra.log).replica, c, O);
    const atA = merge(merge(ra, rb.log).replica, rd.log).replica;
    expect((await computeTrust(atA, [], O)).removed).toEqual([c.id]);
    const out = removalNotice(atA, c.id, O);
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    expect(out.changes.length).toBeLessThan(20);
    const v = await judgeRemovalNotice(emptyOf(c), [known(a, 'admin')], out.changes, O);
    expect(v).toEqual({ selfRemoved: true, reason: 'removed' });
  }, 60_000);
});

describe("F3: a non-voucher's `removed: true` does not lock a device out of its own entry", () => {
  it('B keeps writing its own entry; a genuine removal still refuses', async () => {
    const [a, b, m] = [await dev('A'), await dev('B'), await dev('M')];
    let ra = await enter(a, emptyOf(a), b, 'member', O);
    ra = await enter(a, ra, m, 'member', O);
    // M (a member) writes `removed: true` into B's entry
    const rm = await signed(
      writeRaw(merge(emptyOf(m), ra.log).replica, 'device', b.id, { removed: true }),
      m,
    );
    const atA = merge(ra, rm.log).replica;
    expect((await computeTrust(atA, [], O)).removed).toEqual([]);
    const atB = merge(merge(emptyOf(b), ra.log).replica, rm.log).replica;
    const direct = [known(a, 'admin')];
    expect((await computeTrust(atB, direct, O)).selfRemoved).toBe(false);
    const own = addDevice(atB, { ...O, direct }, b.intro, 'member', {}, { relayId: 'relay-b' });
    expect(own.ok).toBe(true);
    // a removal by the voucher A still counts: B's own entry is refused for good
    const gone = await drop(a, ra, b, O);
    const atB2 = merge(atB, gone.log).replica;
    expect((await computeTrust(atB2, direct, O)).selfRemoved).toBe(true);
    expect(
      addDevice(atB2, { ...O, direct }, b.intro, 'member', {}, { relayId: 'relay-b' }),
    ).toEqual({ ok: false, reason: 'removed' });
    // without anybody met in person the derivation cannot place A: its removal still refuses (fail safe)
    expect(addDevice(atB2, O, b.intro, 'member', {})).toEqual({ ok: false, reason: 'removed' });
  });
});
