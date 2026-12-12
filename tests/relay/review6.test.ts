// Review 6 of the relay layer: the invitation inbox and a clock reading from the future, the signer failure
// counter and a concurrent burst, a renewal after `forget()`.
import { describe, expect, it } from 'vitest';
import {
  encodeInviteReply,
  INVITE_REPLY_LIMITS,
  takeInviteReplies,
} from '../../src/relay/index.ts';
import { mintProof } from './helpers.ts';
import { newSigner, r2Harness, DEV, DEV2 } from './helpers-r2.ts';

const TEXT = 'abcdefghijklmnop';
const msg = (from: string, n: number) =>
  ({ from, content: encodeInviteReply('alpha', `${TEXT}${n}`) as Uint8Array }) as never;
const batch = (from: string, k: number) => Array.from({ length: k }, (_, i) => msg(from, i));
const NOW = 1_800_000_000_000;
const FUTURE = Date.UTC(2100, 0, 1);

describe('takeInviteReplies and a clock reading from the future', () => {
  it('entries from the future count as taken now: the sender is not locked out for years', () => {
    const a = takeInviteReplies('alpha', batch(DEV, 5), FUTURE);
    expect(a.replies).toHaveLength(5);
    const w = INVITE_REPLY_LIMITS.windowMs;
    // real time: still within one window of the entry as clamped, so the limit holds ...
    const b = takeInviteReplies('alpha', [msg(DEV, 50)], NOW, a.inbox);
    expect(b.replies).toEqual([]);
    expect(b.inbox.taken.every((t) => t.atMs <= NOW)).toBe(true);
    // ... and one window later the sender is taken again.
    const c = takeInviteReplies('alpha', [msg(DEV, 50)], NOW + w + 1, b.inbox);
    expect(c.replies).toHaveLength(1);
  });

  it('a far-forward reading does not erase the per-sender memory at once', () => {
    const a = takeInviteReplies('alpha', batch(DEV, 5), NOW);
    const b = takeInviteReplies('alpha', [msg(DEV, 50)], 1e15, a.inbox);
    expect(b.replies).toEqual([]);
    expect(b.inbox.taken.length).toBe(5);
    // a normal clock afterwards still sees the memory (it was not rewritten into the far future)
    const c = takeInviteReplies('alpha', [msg(DEV, 51)], NOW + 1000, b.inbox);
    expect(c.replies).toEqual([]);
    // and it ages out one window after the clock came back
    const d = takeInviteReplies(
      'alpha',
      [msg(DEV, 52)],
      NOW + 1000 + INVITE_REPLY_LIMITS.windowMs + 1,
      c.inbox,
    );
    expect(d.replies).toHaveLength(1);
  });

  it('after a gap of more than two windows the memory ages out with repeated calls', () => {
    const w = INVITE_REPLY_LIMITS.windowMs;
    let inbox = takeInviteReplies('alpha', batch(DEV, 5), NOW).inbox;
    let t = NOW + 3 * w;
    // the first call after the gap still counts the memory (a wild reading does not erase it) ...
    const first = takeInviteReplies('alpha', [msg(DEV, 50)], t, inbox);
    expect(first.replies).toEqual([]);
    inbox = first.inbox;
    // ... but later calls with a clock still ahead (two windows apart) forget it
    t += 2 * w;
    const second = takeInviteReplies('alpha', [msg(DEV, 51)], t, inbox);
    expect(second.replies).toHaveLength(1);
    expect(second.inbox.taken.every((e) => e.atMs === t)).toBe(true);
    expect(second.inbox.slid).toBeUndefined();
    // seeded burst/gap schedules: no sender is refused for ever once calls move on by a window
    let seed = 7;
    const rnd = (): number => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
    for (let run = 0; run < 20; run += 1) {
      let box = takeInviteReplies('alpha', batch(DEV, 5), NOW).inbox;
      let clock = NOW;
      for (let i = 0; i < 6; i += 1) {
        clock += rnd() < 0.5 ? 3 * w : Math.floor(rnd() * w);
        box = takeInviteReplies('alpha', [], clock, box).inbox;
      }
      clock += 3 * w;
      box = takeInviteReplies('alpha', [], clock, box).inbox;
      clock += 3 * w;
      expect(
        takeInviteReplies('alpha', [msg(DEV, 99)], clock, box).replies,
        `run ${run}`,
      ).toHaveLength(1);
    }
  });

  it('normal use is unchanged', () => {
    const a = takeInviteReplies('alpha', batch(DEV2, 5), NOW);
    expect(takeInviteReplies('alpha', [msg(DEV2, 9)], NOW + 5000, a.inbox).replies).toEqual([]);
    expect(
      takeInviteReplies('alpha', [msg(DEV2, 9)], NOW + INVITE_REPLY_LIMITS.windowMs + 1, a.inbox)
        .replies,
    ).toHaveLength(1);
  });
});

async function enrolled(over: Record<string, unknown> = {}) {
  const h = await r2Harness(over);
  const r = await h.client.enrol({ proof: await mintProof('alpha', h.server.now()) });
  if (!r.ok) throw new Error('enrol');
  return h;
}

describe('the signer failure counter counts a burst once', () => {
  const broken = async () => {
    const base = await newSigner();
    let fail = false;
    const signer = {
      publicKey: base.signer.publicKey,
      sign: (d: Uint8Array): unknown =>
        fail ? Promise.reject(new Error('lost')) : base.signer.sign(d),
    };
    const h = await enrolled({ signer, maxAttempts: 1, sleep: () => Promise.resolve() });
    return { h, set: (v: boolean) => (fail = v) };
  };

  it('6 concurrent pings are one failure, none fatal', async () => {
    const b = await broken();
    b.set(true);
    const rs = await Promise.all(Array.from({ length: 6 }, () => b.h.client.ping()));
    for (const r of rs)
      expect(r).toMatchObject({ ok: false, kind: 'signer-failed', class: 'retry' });
  });

  it('sequential calls: the 5th is fatal, a success resets', async () => {
    const b = await broken();
    b.set(true);
    const cls: string[] = [];
    for (let i = 0; i < 5; i++) {
      const r = await b.h.client.ping();
      cls.push(r.ok ? 'ok' : r.class);
    }
    expect(cls).toEqual(['retry', 'retry', 'retry', 'retry', 'fatal']);
    b.set(false);
    expect((await b.h.client.ping()).ok).toBe(true);
    b.set(true);
    expect((await b.h.client.ping()).ok ? 'ok' : 'x').toBe('x');
    const r = await b.h.client.ping();
    expect(r.ok ? 'ok' : r.class).toBe('retry');
  });
});

describe('renew after forget()', () => {
  it('starts its own flight and answers no-credentials', async () => {
    const h = await enrolled();
    const p1 = h.client.renew();
    await h.client.forget();
    const p2 = h.client.renew();
    const [, r2] = await Promise.all([p1, p2]);
    expect(r2.ok).toBe(false);
    if (!r2.ok) expect(r2.kind).toBe('no-credentials');
    const ping = await h.client.ping();
    expect(ping.ok ? 'ok' : ping.kind).toBe('no-credentials');
  });
});
