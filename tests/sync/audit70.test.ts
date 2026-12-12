// Audit 70 (F1): a mailbox backlog of large envelopes moves over the relay driver. Every message of the
// exchange is sealed as its own file (at least one frame), so 61 or more envelopes of over half a piece
// each needed more than `maxFramesPerAnswer` (60) frames and the reply was never sent (`answer-too-large`,
// every retry hit the same wall). The answer now halves its envelope cap until the reply fits.
import { describe, expect, it } from 'vitest';
import type { Envelope } from '../../src/core/index.ts';
import { EMPTY_MAILBOX, addEnvelopes, type Mailbox } from '../../src/post/index.ts';
import { syncOnce, totals, type SyncReport } from '../../src/sync/index.ts';
import { fake as fakeEnvelope } from '../post/helpers.ts';
import { APP, world, type Member, type World } from './helpers.ts';

interface Node {
  readonly m: Member;
  mailbox: Mailbox;
  reports: SyncReport[];
}

const day = (w: World): string => new Date(w.now()).toISOString().slice(0, 10);

async function stepNode(w: World, n: Node): Promise<void> {
  const res = await syncOnce(n.m.config, n.m.state, n.m.replica, w.now(), {
    mailbox: n.mailbox,
  });
  if (!res.ok) throw new Error(res.reason);
  n.m.replica = res.replica;
  n.mailbox = res.mailbox;
  n.reports.push(res.report);
}

/** A holds `count` envelopes of `extra` content bytes, B none; both step until B holds all or `max`. */
async function backlog(
  count: number,
  extra: number,
  max: number,
): Promise<{ held: Envelope[]; a: Node; b: Node; steps: number }> {
  const w = await world(['A', 'B']);
  const [a, b] = w.members.map((m) => {
    m.config = { ...m.config, post: { mayAcknowledge: () => false } };
    return { m, mailbox: EMPTY_MAILBOX, reports: [] } as Node;
  }) as [Node, Node];
  const held = Array.from({ length: count }, () => fakeEnvelope(day(w), extra, APP));
  const added = addEnvelopes(APP, a.mailbox, held, day(w));
  if (!added.ok) throw new Error(added.reason);
  a.mailbox = added.mailbox;
  let steps = 0;
  while (b.mailbox.items.length < count && steps < max) {
    await stepNode(w, a);
    await stepNode(w, b);
    w.advance(1000);
    steps += 1;
  }
  return { held, a, b, steps };
}

const ids = (list: readonly Envelope[]): string[] => list.map((e) => e.id).sort();

describe('audit 70: a backlog of large envelopes over the relay', () => {
  it('envelopes of about 8800 characters: 61 reach the other device', async () => {
    const { held, a, b, steps } = await backlog(61, 6000, 40);
    expect(held[0]?.text.length).toBeGreaterThan(8800);
    expect(ids(b.mailbox.items)).toEqual(ids(held));
    expect(steps).toBeLessThanOrEqual(40);
    expect(totals(a.m.state)['answer-too-large'] ?? 0).toBe(0);
  }, 60_000);

  it('envelopes of about 8800 characters: 100 reach the other device', async () => {
    const { held, a, b, steps } = await backlog(100, 6000, 60);
    expect(ids(b.mailbox.items)).toEqual(ids(held));
    expect(steps).toBeLessThanOrEqual(60);
    expect(totals(a.m.state)['answer-too-large'] ?? 0).toBe(0);
  }, 60_000);

  it('envelopes near maxEnvelopeBytes (11000): 100 reach the other device', async () => {
    const { held, a, b, steps } = await backlog(100, 7600, 60);
    expect(held[0]?.text.length).toBeGreaterThan(10_900);
    expect(held[0]?.text.length).toBeLessThanOrEqual(11_000);
    expect(ids(b.mailbox.items)).toEqual(ids(held));
    expect(steps).toBeLessThanOrEqual(60);
    expect(totals(a.m.state)['answer-too-large'] ?? 0).toBe(0);
  }, 60_000);
});
