// Round 7: held items dated ahead are bounded (they expire at HELD_AHEAD_DAYS) and never evict current mail.
import { describe, expect, it } from 'vitest';
import {
  EMPTY_MAILBOX,
  HELD_AHEAD_DAYS,
  addEnvelopes,
  pruneMailbox,
  type Mailbox,
} from '../../src/index.ts';
import { APP, A, TODAY, fake } from './helpers.ts';

const day = (n: number): string =>
  new Date(Date.UTC(2026, 10, 10) + n * 86_400_000).toISOString().slice(0, 10);
const ok = <T extends { ok: boolean }>(r: T): Extract<T, { ok: true }> => {
  if (!r.ok) throw new Error('refused');
  return r as Extract<T, { ok: true }>;
};

describe('held items dated ahead', () => {
  it('a clock wrong once at 2099 does not keep items for ever, nor outrank real mail', () => {
    let m: Mailbox = EMPTY_MAILBOX;
    for (let i = 0; i < 5; i++)
      m = ok(addEnvelopes(APP, m, [fake('2099-01-01')], '2099-01-01')).mailbox;
    expect(m.items).toHaveLength(5);
    const back = pruneMailbox(APP, m, TODAY) as Mailbox; // clock restored
    expect(back.items).toHaveLength(0);
  });

  it('an ordinary skew (a few days to a few weeks) survives a restored clock', () => {
    const m = ok(addEnvelopes(APP, EMPTY_MAILBOX, [fake(day(20)), fake(day(5))], day(20))).mailbox;
    const back = pruneMailbox(APP, m, day(0)) as Mailbox;
    expect(back.items).toHaveLength(2);
    const edge = ok(
      addEnvelopes(APP, EMPTY_MAILBOX, [fake(day(HELD_AHEAD_DAYS))], day(HELD_AHEAD_DAYS)),
    ).mailbox;
    expect(pruneMailbox(APP, edge, day(0))?.items).toHaveLength(1);
    expect(pruneMailbox(APP, edge, day(-1))?.items).toHaveLength(0);
  });

  it('a future-dated item never evicts items dated today or earlier when trimming', () => {
    const lim = { maxEnvelopes: 5 };
    const ahead = ok(addEnvelopes(APP, EMPTY_MAILBOX, [fake(day(30))], day(30))).mailbox;
    const real = Array.from({ length: 5 }, () => fake(TODAY));
    const r = ok(addEnvelopes(APP, ahead, real, TODAY, { from: A, limits: lim }));
    expect(r.mailbox.items).toHaveLength(5);
    expect(r.mailbox.items.every((e) => e.day === TODAY)).toBe(true);
    expect(r.added).toHaveLength(5);
  });

  it('with room left the future-dated item stays; among future items the nearest stay', () => {
    const lim = { maxEnvelopes: 3 };
    const a = [fake(day(25)), fake(day(10)), fake(day(20))];
    const m = ok(addEnvelopes(APP, EMPTY_MAILBOX, a, day(25))).mailbox;
    const r = ok(addEnvelopes(APP, m, [fake(day(0))], day(0), { from: A, limits: lim }));
    expect(r.mailbox.items.map((e) => e.day).sort()).toEqual([day(0), day(10), day(20)]);
  });

  it('items up to FUTURE_DAYS ahead (a peer in a timezone ahead) are current and beat old mail', () => {
    const lim = { maxEnvelopes: 10 };
    const old = Array.from({ length: 10 }, () => fake(day(-20)));
    const m = ok(addEnvelopes(APP, EMPTY_MAILBOX, old, day(-20), { limits: lim })).mailbox;
    const r = ok(
      addEnvelopes(APP, m, [fake(day(1)), fake(day(1))], day(0), { from: A, limits: lim }),
    );
    expect(r.added).toHaveLength(2);
    expect(r.mailbox.items.filter((e) => e.day === day(1))).toHaveLength(2);
    expect(r.mailbox.items).toHaveLength(10);
  });

  it('items beyond FUTURE_DAYS still sort last', () => {
    const lim = { maxEnvelopes: 3 };
    const m = ok(
      addEnvelopes(APP, EMPTY_MAILBOX, [fake(day(10)), fake(day(10)), fake(day(10))], day(10), {
        limits: lim,
      }),
    ).mailbox;
    const r = ok(addEnvelopes(APP, m, [fake(day(0))], day(0), { from: A, limits: lim }));
    expect(r.mailbox.items.map((e) => e.day).sort()).toEqual([day(0), day(10), day(10)]);
  });
});
