// Written after hand-rolled mutation testing of the trust layer.
import { describe, expect, it } from 'vitest';
import { merge, type Change } from '../../src/log/index.ts';
import {
  DEVICE_COLLECTION,
  REMOVAL_LIMITS,
  computeTrust,
  judgeRemovalNotice,
  removalNotice,
  vouchRoles,
} from '../../src/trust/index.ts';
import { dev, drop, emptyOf, enter, holding, known, opts, writeRaw } from '../trust/helpers.ts';

const O = opts(vouchRoles(['admin']));

describe('a write that does not verify counts for no key conflict', () => {
  it('a voucher "writing" another key into an entry, without a valid signature, changes nothing', async () => {
    const [a, b, c, other] = [await dev('A'), await dev('B'), await dev('C'), await dev('X')];
    const signedLog = await enter(a, emptyOf(a), b, 'member', O);
    const viewer = holding(c, signedLog);
    const direct = [known(a, 'admin')];
    const before = await computeTrust(viewer, direct, O);
    expect(before.trusted.map((d) => d.device)).toContain(b.id);
    // the same log plus a write nobody signed (what a forwarder could invent): B's signing key
    // replaced by another device's key
    const forged = writeRaw(signedLog, DEVICE_COLLECTION, b.id, { sig: other.intro.sig });
    const after = await computeTrust(holding(c, forged), direct, O);
    expect(after.trusted.map((d) => d.device)).toContain(b.id);
    expect(after.trusted.find((d) => d.device === b.id)?.sig).toBe(b.intro.sig);
  });
});

describe('the removal notice is read strictly by the judge too', () => {
  async function world() {
    const [a, b, c] = [await dev('A'), await dev('B'), await dev('C')];
    let ra = await enter(a, emptyOf(a), b, 'admin', O);
    ra = await enter(a, ra, c, 'member', O);
    const rb = await drop(b, merge(emptyOf(b), ra.log).replica, c, O);
    const atA = merge(ra, rb.log).replica;
    const out = removalNotice(atA, c.id, { ...O, direct: [] });
    if (!out.ok) throw new Error(out.reason);
    return { a, c, changes: [...out.changes] as Change[] };
  }

  it('the notice as made is accepted (so the refusals below are about their one defect)', async () => {
    const { a, c, changes } = await world();
    expect(await judgeRemovalNotice(emptyOf(c), [known(a, 'admin')], changes, O)).toEqual({
      selfRemoved: true,
      reason: 'removed',
    });
  });

  it('a change repeated in the notice is malformed, not judged twice', async () => {
    const { a, c, changes } = await world();
    const last = changes[changes.length - 1] as Change;
    const v = await judgeRemovalNotice(emptyOf(c), [known(a, 'admin')], [...changes, last], O);
    expect(v).toEqual({ selfRemoved: false, reason: 'malformed' });
  });

  it('more changes than the limit are refused before any of them is looked at', async () => {
    const { a, c, changes } = await world();
    const many = Array.from({ length: REMOVAL_LIMITS.maxChanges + 1 }, () => changes[0] as Change);
    expect(await judgeRemovalNotice(emptyOf(c), [known(a, 'admin')], many, O)).toEqual({
      selfRemoved: false,
      reason: 'too-large',
    });
  });
});
