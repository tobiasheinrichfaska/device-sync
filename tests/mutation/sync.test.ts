// Written after hand-rolled mutation testing of the sync driver: the per-peer read rule
// (`mayExchange`) was only tested with a peer that also applies the rule to itself. A peer that
// ignores it (or a hostile one) must still get nothing, and must not be asked either.
import { describe, expect, it } from 'vitest';
import { emptyReplica, write, type Replica } from '../../src/log/index.ts';
import { EMPTY_MAILBOX, type Mailbox } from '../../src/post/index.ts';
import { syncOnce, type SetConfig, type SyncReport } from '../../src/sync/index.ts';
import { world, type Member, type World } from '../sync/helpers.ts';

interface Node {
  readonly m: Member;
  sets: Record<string, Replica>;
  mailbox: Mailbox;
  reports: SyncReport[];
}

const nodeOf = (m: Member, sets: Record<string, SetConfig>): Node => {
  m.config = { ...m.config, sets };
  return { m, sets: {}, mailbox: EMPTY_MAILBOX, reports: [] };
};

async function stepNode(w: World, n: Node): Promise<SyncReport> {
  const res = await syncOnce(n.m.config, n.m.state, n.m.replica, w.now(), {
    sets: n.sets,
    mailbox: n.mailbox,
  });
  if (!res.ok) throw new Error(res.reason);
  n.m.replica = res.replica;
  n.sets = { ...res.sets };
  n.mailbox = res.mailbox;
  n.reports.push(res.report);
  return res.report;
}

async function run(w: World, list: readonly Node[], times: number): Promise<void> {
  for (let i = 0; i < times; i += 1) {
    for (const n of list) await stepNode(w, n);
    w.advance(1000);
  }
}

function put(n: Node, set: string, id: string, v: string): void {
  const r = write(n.sets[set] ?? emptyReplica(n.m.id), 'rows', id, { v }, { time: 1 });
  if (!r.ok) throw new Error(r.reason);
  n.sets = { ...n.sets, [set]: r.replica };
}
const val = (n: Node, set: string, id: string): unknown =>
  n.sets[set]?.collections.rows?.[id]?.fields.v?.value;

describe('mayExchange holds against a peer that does not apply it to itself', () => {
  it('a set the others deny a peer is not sent to it, answered to it or taken from it', async () => {
    const w = await world(['A', 'B', 'C']);
    const [ma, mb, mc] = w.members as [Member, Member, Member];
    const denyC = { mayExchange: (peer: { device: string }) => peer.device !== mc.id };
    const a = nodeOf(ma, { plan: {}, secret: denyC });
    const b = nodeOf(mb, { plan: {}, secret: denyC });
    // C has no rule of its own: it asks for the set and answers for it like any other
    const c = nodeOf(mc, { plan: {}, secret: {} });
    put(a, 'secret', 's1', 'for A and B');
    put(c, 'secret', 's2', 'from C');
    await run(w, [a, b, c], 12);
    // A and B do exchange the set (the rule is not simply refusing everything)
    expect(val(b, 'secret', 's1')).toBe('for A and B');
    // but C never gets their rows ...
    expect(val(c, 'secret', 's1')).toBeUndefined();
    // ... and they never take C's
    expect(val(a, 'secret', 's2')).toBeUndefined();
    expect(val(b, 'secret', 's2')).toBeUndefined();
  });

  it('a device is not even asked for a set it may not exchange', async () => {
    // The same two devices twice: once A registers a set that denies C, once it does not register it.
    // The first step of A must send the same number of messages (nothing for that set goes to C).
    async function firstStep(register: boolean): Promise<number> {
      const w = await world(['A', 'C']);
      const [ma, mc] = w.members as [Member, Member];
      const a = nodeOf(ma, {
        plan: {},
        ...(register ? { secret: { mayExchange: () => false } } : {}),
      });
      const c = nodeOf(mc, { plan: {}, secret: {} });
      if (register) put(a, 'secret', 's1', 'x');
      await stepNode(w, c); // C announces itself as present
      w.advance(1000);
      const report = await stepNode(w, a);
      return report.messagesSent;
    }
    const without = await firstStep(false);
    expect(without).toBeGreaterThan(0);
    expect(await firstStep(true)).toBe(without);
  });
});
