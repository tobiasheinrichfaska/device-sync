// Audit 54: a final delete names the heads of ALL fields of the record, so devices holding the last
// writes of different, non-conflicting fields all count toward `maxDevices` (documented bound).
import { describe, expect, it } from 'vitest';
import { emptyReplica, merge, remove, write, type Replica } from '../../src/log/index.ts';

const COL = 'notes';

function ok(r: ReturnType<typeof write>): Replica {
  if (!r.ok) throw new Error(r.reason);
  return r.replica;
}

describe('audit 54: final delete and maxDevices', () => {
  it('counts the heads of every field, not only of one field', () => {
    const base = ok(write(emptyReplica('base'), COL, 'r', { start: 0 }));
    const writers = ['w1', 'w2', 'w3'].map((d, i) =>
      ok(write(merge(emptyReplica(d), base.log).replica, COL, 'r', { [`f${i}`]: i })),
    );
    let join = emptyReplica('join');
    for (const w of writers) join = merge(join, w.log).replica;
    // a write to one field names only that field's heads: fine with a bound of 2
    expect(write(join, COL, 'r', { f0: 'x' }, {}, { limits: { maxDevices: 2 } }).ok).toBe(true);
    // the final delete names the heads over all fields: base, w1, w2, w3
    expect(remove(join, COL, 'r', {}, { limits: { maxDevices: 2 } })).toEqual({
      ok: false,
      reason: 'too-many-devices',
    });
    expect(remove(join, COL, 'r', {}, { limits: { maxDevices: 4 } }).ok).toBe(true);
  });
});
