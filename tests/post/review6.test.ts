// Round 6 regression tests for the post layer: acknowledgement cap keeps the fresh end, held items
// dated ahead survive a wrong clock, acknowledgements near year 9999, an unusable `maxSend`.
import { describe, expect, it } from 'vitest';
import {
  EMPTY_MAILBOX,
  POST_LIMITS,
  addEnvelopes,
  applyReceipts,
  base64url,
  postStart,
  postStep,
  pruneMailbox,
  readMailbox,
  readPostMessage,
  writePostMessage,
  type Mailbox,
} from '../../src/index.ts';
import { APP, B, TODAY, fake, mailboxOf } from './helpers.ts';

const id = (i: number): string =>
  base64url(Uint8Array.from({ length: 16 }, (_, k) => (k < 4 ? (i >> (8 * k)) & 255 : 0)));
const day = (n: number): string =>
  new Date(Date.UTC(2026, 10, 10) + n * 86_400_000).toISOString().slice(0, 10);
const ok = <T extends { ok: boolean }>(r: T): Extract<T, { ok: true }> => {
  if (!r.ok) throw new Error('refused');
  return r as Extract<T, { ok: true }>;
};

describe('the acknowledgement cap forgets the oldest, never the freshest', () => {
  it('existing acknowledgements of the same day are dropped before the fresh ones', () => {
    const lim = { maxAcknowledged: 50 };
    let mb: Mailbox = ok(addEnvelopes(APP, EMPTY_MAILBOX, [], TODAY)).mailbox;
    const apply = (ids: string[]) => {
      mb = ok(applyReceipts(APP, mb, [{ by: 'office', ids }], () => true, TODAY, lim)).mailbox;
    };
    apply(Array.from({ length: 50 }, (_, i) => id(i + 1)));
    apply([id(900_001)]);
    apply(Array.from({ length: 10 }, (_, i) => id(800_000 + i)));
    const have = new Set((mb.acknowledged ?? []).map((a) => a.id));
    expect(have.size).toBe(50);
    expect(have.has(id(900_001))).toBe(true);
    for (let i = 0; i < 10; i += 1) expect(have.has(id(800_000 + i))).toBe(true);
    expect(have.has(id(1))).toBe(false); // the oldest went
  });

  it('a mailbox that holds real envelopes keeps their acknowledgements over a flood of junk of the same day', () => {
    const real = Array.from({ length: 3 }, () => fake(TODAY));
    let mb = ok(addEnvelopes(APP, EMPTY_MAILBOX, real, TODAY)).mailbox;
    mb = ok(
      applyReceipts(APP, mb, [{ by: 'o', ids: real.map((e) => e.id) }], () => true, TODAY),
    ).mailbox;
    const junk = Array.from({ length: 4000 }, (_, i) => id(i + 1));
    const chunks = Array.from({ length: 10 }, (_, c) => ({
      by: 'o',
      ids: junk.slice(c * 400, c * 400 + 400),
    }));
    mb = ok(applyReceipts(APP, mb, chunks, () => true, TODAY)).mailbox;
    expect((mb.acknowledged ?? []).length).toBe(POST_LIMITS.maxAcknowledged);
    const fresh = ok(
      applyReceipts(APP, mb, [{ by: 'o', ids: [id(900_001)] }], () => true, TODAY),
    ).mailbox;
    expect(fresh.acknowledged?.some((a) => a.id === id(900_001))).toBe(true);
  });
});

describe('a wrong clock does not destroy held envelopes', () => {
  it('pruning with a clock stepped back keeps items dated ahead; correcting the clock keeps them too', () => {
    const items = [0, -1, -2, -3, -10].map((d) => fake(day(d)));
    const m1 = ok(addEnvelopes(APP, EMPTY_MAILBOX, items, day(0))).mailbox;
    const m2 = pruneMailbox(APP, m1, day(-5)) as Mailbox;
    expect(m2.items).toHaveLength(5);
    expect(m2).toBe(m1); // nothing changed at all
    expect(pruneMailbox(APP, m2, day(0))?.items).toHaveLength(5);
    const started = postStart({ appId: APP, mailbox: m1, today: day(-5) });
    expect(started.ok && started.mailbox.items).toHaveLength(5);
  });

  it('what is dated ahead is still refused on intake, and a held item still expires', () => {
    const far = fake(day(3));
    expect(ok(addEnvelopes(APP, EMPTY_MAILBOX, [far], day(0))).added).toHaveLength(0);
    const near = fake(day(2));
    expect(ok(addEnvelopes(APP, EMPTY_MAILBOX, [near], day(0))).added).toHaveLength(1);
    const held = ok(addEnvelopes(APP, EMPTY_MAILBOX, [fake(day(0))], day(0))).mailbox;
    expect(pruneMailbox(APP, held, day(POST_LIMITS.postDays))?.items).toHaveLength(0);
  });
});

describe('acknowledgements near the last day', () => {
  it('an acknowledgement of an unheld id on 9999-12-31 stays readable (no day beyond 9999)', () => {
    const e = fake('9999-12-30');
    const mb = ok(addEnvelopes(APP, EMPTY_MAILBOX, [e], '9999-12-31')).mailbox;
    const r = ok(applyReceipts(APP, mb, [{ by: 'o', ids: [id(7)] }], () => true, '9999-12-31'));
    expect(r.mailbox.acknowledged?.[0]?.day).toBe('9999-12-31');
    expect(readMailbox(APP, JSON.parse(JSON.stringify(r.mailbox)))).toBeDefined();
    const dec = ok(applyReceipts(APP, mb, [{ by: 'o', ids: [id(8)] }], () => true, '9999-12-30'));
    expect(dec.mailbox.acknowledged?.[0]?.day).toBe('9999-12-31');
    expect(readMailbox(APP, JSON.parse(JSON.stringify(dec.mailbox)))).toBeDefined();
  });
});

describe('an unusable maxSend sends nothing (fails closed)', () => {
  const run = (maxSend: unknown): number => {
    const box = mailboxOf(fake(TODAY), fake(TODAY), fake('2026-11-08'));
    const peer = postStart({ appId: APP, mailbox: mailboxOf(), today: TODAY });
    const mine = postStart({ appId: APP, mailbox: box, today: TODAY });
    if (!peer.ok || !mine.ok) throw new Error('start');
    const days = postStep({
      appId: APP,
      session: mine.session,
      mailbox: box,
      message: peer.send[0] as string,
      today: TODAY,
      from: B,
    });
    if (!days.ok) throw new Error(days.reason);
    const last = postStep({
      appId: APP,
      session: days.session,
      mailbox: box,
      message: writePostMessage(APP, { t: 'ids', ids: [], last: true }),
      today: TODAY,
      from: B,
      maxSend: maxSend as number,
    });
    if (!last.ok) throw new Error(last.reason);
    return last.send.flatMap((m) => {
      const r = readPostMessage(APP, m);
      return r?.t === 'envelopes' ? r.envelopes : [];
    }).length;
  };
  it('NaN, negative, fractional, Infinity, a string and null send nothing; 0 and a good cap behave', () => {
    for (const bad of [
      Number.NaN,
      -1,
      1.5,
      Number.POSITIVE_INFINITY,
      Number.MAX_SAFE_INTEGER + 2,
      '2',
      null,
      {},
    ]) {
      expect(run(bad), String(bad)).toBe(0);
    }
    expect(run(0)).toBe(0);
    expect(run(2)).toBe(2);
    expect(run(undefined)).toBe(3);
    expect(run(100)).toBe(3);
  });
});
