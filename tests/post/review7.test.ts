// Round 7 (revised wave 37): held items dated ahead are never dropped for being ahead and never evict current mail.
import { describe, expect, it } from 'vitest';
import {
  EMPTY_MAILBOX,
  addEnvelopes,
  applyReceipts,
  keepNewest,
  postStart,
  postStep,
  pruneMailbox,
  readPostMessage,
  storeMailbox,
  writePostMessage,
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
  it('a clock wrong once at 2099 keeps items, which never outrank real mail', () => {
    let m: Mailbox = EMPTY_MAILBOX;
    for (let i = 0; i < 5; i++)
      m = ok(addEnvelopes(APP, m, [fake('2099-01-01')], '2099-01-01')).mailbox;
    expect(m.items).toHaveLength(5);
    const back = pruneMailbox(APP, m, TODAY) as Mailbox; // clock restored: nothing destroyed
    expect(back.items).toHaveLength(5);
    const lim = { maxEnvelopes: 5 };
    const real = Array.from({ length: 5 }, () => fake(TODAY));
    const r = ok(addEnvelopes(APP, back, real, TODAY, { from: A, limits: lim }));
    expect(r.mailbox.items.every((e) => e.day === TODAY)).toBe(true);
  });

  it('an ordinary skew (a few days to a few weeks) survives a restored clock', () => {
    const m = ok(addEnvelopes(APP, EMPTY_MAILBOX, [fake(day(20)), fake(day(5))], day(20))).mailbox;
    const back = pruneMailbox(APP, m, day(0)) as Mailbox;
    expect(back.items).toHaveLength(2);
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

describe('wave 37: clock steps and ordering', () => {
  it('a clock reset to 1970 loses neither items nor acknowledgements', () => {
    const e = fake(day(0));
    const m = ok(addEnvelopes(APP, EMPTY_MAILBOX, [e], day(0))).mailbox;
    expect(pruneMailbox(APP, m, '1970-01-01')?.items).toHaveLength(1);
    const acked: Mailbox = { items: [], acknowledged: [{ id: e.id, day: e.day }] };
    expect(pruneMailbox(APP, acked, '2000-01-01')?.acknowledged).toHaveLength(1);
  });

  it('a mailbox with 80 distinct days still starts an exchange the peer can read', () => {
    const big: Mailbox = { items: Array.from({ length: 80 }, (_, i) => fake(day(-i))) };
    const start = postStart({ appId: APP, mailbox: big, today: day(0), limits: { postDays: 100 } });
    if (!start.ok) throw new Error('refused');
    const msg = readPostMessage(APP, start.send[0] as string);
    const days = msg?.t === 'days' ? Object.keys(msg.days) : [];
    expect(days).toHaveLength(64);
    expect(days).toContain(day(0));
    expect(days).not.toContain(day(-79));
  });

  it('keepNewest and storeMailbox keep current envelopes over bogus-future ones given today', async () => {
    const m: Mailbox = { items: [fake('2099-01-01'), fake(day(0)), fake(day(-1))] };
    expect(keepNewest(m, 2).items.map((e) => e.day)).toContain('2099-01-01');
    expect(
      keepNewest(m, 2, day(0))
        .items.map((e) => e.day)
        .sort(),
    ).toEqual([day(-1), day(0)]);
    let calls = 0;
    const r = await storeMailbox(
      (x) => {
        if (calls++ === 0 || x.items.length > 2) throw new Error('full');
      },
      m,
      day(0),
    );
    expect(r.ok && r.mailbox.items.every((e) => e.day !== '2099-01-01')).toBe(true);
  });

  it('postStep maxSend sends current days before bogus-future ones', () => {
    const mine: Mailbox = { items: [fake('2099-01-01'), fake(day(0))] };
    const s = postStart({ appId: APP, mailbox: mine, today: day(0) });
    if (!s.ok) throw new Error('refused');
    const empty = postStart({ appId: APP, mailbox: EMPTY_MAILBOX, today: day(0) });
    if (!empty.ok) throw new Error('refused');
    const base = { appId: APP, today: day(0), from: A, maxSend: 1 };
    const a = postStep({
      ...base,
      session: s.session,
      mailbox: mine,
      message: empty.send[0] as string,
    });
    if (!a.ok) throw new Error('refused');
    const b = postStep({
      ...base,
      session: a.session,
      mailbox: mine,
      message: writePostMessage(APP, { t: 'ids', ids: [], last: true }),
    });
    if (!b.ok) throw new Error('refused');
    const sent = readPostMessage(APP, b.send[0] as string);
    expect(sent?.t === 'envelopes' && sent.envelopes.map((e) => e.day)).toEqual([day(0)]);
  });
});

describe('wave 38: a quota record dated far ahead', () => {
  it('a delivered record from a clock at 2099 does not make the quota permanent', () => {
    const full = Array.from({ length: 400 }, () => fake('2099-01-01'));
    const a = ok(addEnvelopes(APP, EMPTY_MAILBOX, full, '2099-01-01', { from: A }));
    expect(a.mailbox.delivered?.day).toBe('2099-01-01');
    // the clock is right again: today starts a fresh count, the glitch record does not count
    const b = ok(addEnvelopes(APP, a.mailbox, [fake(TODAY)], TODAY, { from: A }));
    expect(b.added).toHaveLength(1);
    expect(b.mailbox.delivered?.day).toBe(TODAY);
  });

  it('a far-future acknowledgement does not outlast real ones when the list is trimmed', () => {
    const lim = { maxAcknowledged: 3 };
    const office = (by: string): boolean => by === 'office';
    const future = fake('2099-01-01');
    const real = [fake(TODAY), fake(TODAY), fake(TODAY)];
    let m: Mailbox = ok(addEnvelopes(APP, EMPTY_MAILBOX, [future], '2099-01-01')).mailbox;
    m = ok(
      applyReceipts(APP, m, [{ by: 'office', ids: [future.id] }], office, '2099-01-01', lim),
    ).mailbox;
    const r = ok(
      applyReceipts(APP, m, [{ by: 'office', ids: real.map((e) => e.id) }], office, TODAY, lim),
    );
    expect((r.mailbox.acknowledged ?? []).map((x) => x.id).sort()).toEqual(
      real.map((e) => e.id).sort(),
    );
  });
});
