// Audit findings of the mailbox turned into tests: an acknowledgement outlives the envelope it
// covers, and a clock step does not hand out a second quota.
import { describe, expect, it } from 'vitest';
import {
  EMPTY_MAILBOX,
  POST_LIMITS,
  addEnvelopes,
  applyReceipts,
  deliveredToday,
  readMailbox,
} from '../../src/index.ts';
import { A, APP, B, TODAY, fake } from './helpers.ts';

const plus = (day: string, n: number): string =>
  new Date(Date.parse(`${day}T00:00:00Z`) + n * 86_400_000).toISOString().slice(0, 10);
const office = (by: string): boolean => by === 'office';

describe('an acknowledgement lives as long as the envelope can be accepted', () => {
  it('a receipt that arrived before an envelope of day today+2 is still there when it expires', () => {
    const e = fake(plus(TODAY, 2));
    const r = applyReceipts(APP, EMPTY_MAILBOX, [{ by: 'office', ids: [e.id] }], office, TODAY);
    if (!r.ok) throw new Error('receipt');
    // the envelope is still "current" until its own day + postDays; the receipt must outlive it
    for (let n = 0; n <= POST_LIMITS.postDays + 2; n += 1) {
      const day = plus(TODAY, n);
      const add = addEnvelopes(APP, r.mailbox, [e], day, { from: A });
      if (!add.ok) throw new Error('add');
      expect(add.added, `day +${n}`).toEqual([]);
    }
  });

  it('a held envelope of a future day keeps its receipt until it could be accepted no more', () => {
    const e = fake(plus(TODAY, 2));
    const held = addEnvelopes(APP, EMPTY_MAILBOX, [e], TODAY);
    if (!held.ok) throw new Error('add');
    expect(held.mailbox.items).toHaveLength(1);
    const r = applyReceipts(APP, held.mailbox, [{ by: 'office', ids: [e.id] }], office, TODAY);
    if (!r.ok) throw new Error('receipt');
    expect(r.dropped).toBe(1);
    for (let n = 0; n <= POST_LIMITS.postDays + 2; n += 1) {
      const add = addEnvelopes(APP, r.mailbox, [e], plus(TODAY, n), { from: A });
      if (!add.ok) throw new Error('add');
      expect(add.added, `day +${n}`).toEqual([]);
    }
  });

  it('the memory still ends (an old receipt is forgotten, the envelope is then too old)', () => {
    const e = fake(TODAY);
    const r = applyReceipts(APP, EMPTY_MAILBOX, [{ by: 'office', ids: [e.id] }], office, TODAY);
    if (!r.ok) throw new Error('receipt');
    const late = addEnvelopes(APP, r.mailbox, [], plus(TODAY, POST_LIMITS.postDays + 3));
    if (!late.ok) throw new Error('add');
    expect(late.mailbox.acknowledged ?? []).toEqual([]);
  });
});

describe('a clock step does not give a second quota', () => {
  const fill = (n: number) => Array.from({ length: n }, () => fake());
  it('stepping the clock back a day keeps the quota record of the latest day', () => {
    const first = addEnvelopes(APP, EMPTY_MAILBOX, fill(POST_LIMITS.maxPerSupplier), TODAY, {
      from: A,
    });
    if (!first.ok) throw new Error('add');
    expect(first.added).toHaveLength(POST_LIMITS.maxPerSupplier);
    const back = plus(TODAY, -1);
    const again = addEnvelopes(APP, first.mailbox, [fake(back)], back, { from: A });
    if (!again.ok) throw new Error('add');
    expect(again.added).toEqual([]);
    expect(again.rejected).toBe(1);
    expect(deliveredToday(first.mailbox, back)[A]).toBe(POST_LIMITS.maxPerSupplier);
  });

  it('forward and back again does not reset the count of the later day', () => {
    const next = plus(TODAY, 1);
    const a = addEnvelopes(APP, EMPTY_MAILBOX, fill(POST_LIMITS.maxPerSupplier), TODAY, {
      from: A,
    });
    if (!a.ok) throw new Error('add');
    const b = addEnvelopes(APP, a.mailbox, [fake(next)], next, { from: A });
    if (!b.ok) throw new Error('add');
    expect(b.added).toHaveLength(1); // a new day, a new record
    const c = addEnvelopes(APP, b.mailbox, fill(POST_LIMITS.maxPerSupplier), TODAY, { from: A });
    if (!c.ok) throw new Error('add');
    expect(c.added).toHaveLength(POST_LIMITS.maxPerSupplier - 1);
    expect(deliveredToday(c.mailbox, TODAY)[A]).toBe(POST_LIMITS.maxPerSupplier);
  });

  it('a later day still starts a fresh record, and the record survives storage', () => {
    const a = addEnvelopes(APP, EMPTY_MAILBOX, fill(3), TODAY, { from: B });
    if (!a.ok) throw new Error('add');
    expect(deliveredToday(a.mailbox, plus(TODAY, 1))).toEqual({});
    const back = readMailbox(APP, JSON.parse(JSON.stringify(a.mailbox)));
    expect(back && deliveredToday(back, TODAY)[B]).toBe(3);
  });
});
