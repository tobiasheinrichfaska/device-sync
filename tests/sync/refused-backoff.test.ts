// A peer whose answers are refused as forged again and again is not asked at every step: the asks back off
// (docs/sync.md, "Peer whose answers are refused"). Honest convergence is unaffected and a good round resets it.
import { describe, expect, it, vi } from 'vitest';
import { SYNC_LIMITS } from '../../src/sync/index.ts';
import { note, notesOf, step, world, type Member } from './helpers.ts';

const verifySpy = () => vi.spyOn(crypto.subtle, 'verify');

describe('a peer whose rounds are refused', () => {
  it('is asked less and less, honest peers converge, and a good round resets', async () => {
    // B and H never talk (a relay that drops what passes between them), so B does not carry H's changes to A.
    let members: Member[] = [];
    const w = await world(['A', 'B', 'H'], {
      relayWrap: (inner, i) =>
        i !== 1
          ? inner
          : ({
              deviceId: () => inner.deviceId(),
              collectAll: async (o: Parameters<typeof inner.collectAll>[0]) => {
                const got = await inner.collectAll(o);
                if (!got.ok) return got;
                const hid = members[2]!.relayId;
                return {
                  ok: true,
                  value: {
                    ...got.value,
                    messages: got.value.messages.filter((m) => m.from !== hid),
                    present: got.value.present.filter((p) => p !== hid),
                  },
                };
              },
              drop: inner.drop.bind(inner),
            } as typeof inner),
    });
    members = w.members;
    const [a, b, h] = w.members as [Member, Member, Member];
    let hostile = true;
    // A refuses everything H signed (`not-allowed`, a forged refusal of the round), B accepts it
    for (const m of [a, b]) {
      m.config = {
        ...m.config,
        judge: { mayWrite: (author: string) => (m === a && hostile ? author !== h.id : true) },
      };
    }
    for (let i = 0; i < 3; i += 1) for (const m of w.members) await step(w, m);
    note(h, 'h1', 'from h');
    note(b, 'b1', 'from b');
    const spy = verifySpy();
    const perStep: number[] = [];
    const refusedAt: number[] = [];
    for (let i = 0; i < 120; i += 1) {
      let used = 0;
      for (const m of w.members) {
        spy.mockClear();
        const r = await step(w, m);
        if (m === a) {
          used = spy.mock.calls.length;
          if (r.events.some((e) => e.code === 'round-refused' && e.device === h.id))
            refusedAt.push(i);
        }
      }
      perStep.push(used);
      w.advance(1000);
    }
    // honest convergence: A got B's note while it kept refusing H's
    expect(a.replica.collections.notes?.b1).toBeDefined();
    expect(a.replica.collections.notes?.h1).toBeUndefined();
    // the refusals are spread out after the free rounds: the gaps grow
    expect(refusedAt.length).toBeGreaterThan(SYNC_LIMITS.refusedFreeRounds);
    expect(refusedAt.length).toBeLessThanOrEqual(12);
    const gaps = refusedAt.slice(1).map((t, i) => t - refusedAt[i]!);
    expect(gaps.at(-1)!).toBeGreaterThan(gaps[0]! * 2);
    // verifications per step: later steps cost less than the first ones
    const early = perStep.slice(0, 10).reduce((x, y) => x + y, 0);
    const late = perStep.slice(-60).reduce((x, y) => x + y, 0);
    expect(late).toBeLessThan(early);
    const back = a.state.peers.get(h.id)?.sets.get('main')?.refusedBack;
    expect(back?.strikes).toBeGreaterThan(SYNC_LIMITS.refusedFreeRounds);
    // the hook now allows H: the next ask (after at most the current wait) is a good round and clears it
    hostile = false;
    for (let i = 0; i < 400 && a.replica.collections.notes?.h1 === undefined; i += 1) {
      for (const m of w.members) await step(w, m);
      w.advance(1000);
    }
    expect(a.replica.collections.notes?.h1).toBeDefined();
    for (let i = 0; i < 5; i += 1) {
      for (const m of w.members) await step(w, m);
      w.advance(1000);
    }
    expect(a.state.peers.get(h.id)?.sets.get('main')?.refusedBack).toBeUndefined();
    expect(notesOf(a)).toBe(notesOf(b));
    spy.mockRestore();
  }, 120000);

  it('the first refusals cost no wait', async () => {
    const w = await world(['A', 'H']);
    const [a, h] = w.members as [Member, Member];
    a.config = { ...a.config, judge: { mayWrite: (author: string) => author !== h.id } };
    for (let i = 0; i < 3; i += 1) for (const m of w.members) await step(w, m);
    note(h, 'x', 'y');
    const seen: number[] = [];
    for (let i = 0; i < 60; i += 1) {
      for (const m of w.members) {
        const r = await step(w, m);
        if (m === a && r.events.some((e) => e.code === 'round-refused')) seen.push(i);
      }
      w.advance(1000);
    }
    expect(seen.length).toBeGreaterThanOrEqual(SYNC_LIMITS.refusedFreeRounds);
    const lim = a.state.peers.get(h.id)?.sets.get('main')?.refusedBack;
    expect(lim?.strikes).toBe(seen.length);
  }, 60000);

  it("an honest relayer of a third device's refused change gets no strike and recovers at once", async () => {
    const w = await world(['A', 'B', 'H']);
    const [a, b, h] = w.members as [Member, Member, Member];
    let hostile = true;
    for (const m of [a, b]) {
      m.config = {
        ...m.config,
        judge: { mayWrite: (author: string) => (m === a && hostile ? author !== h.id : true) },
      };
    }
    for (let i = 0; i < 3; i += 1) for (const m of w.members) await step(w, m);
    note(h, 'h1', 'from h');
    for (let i = 0; i < 40; i += 1) {
      for (const m of w.members) await step(w, m);
      w.advance(1000);
    }
    expect(a.replica.collections.notes?.h1).toBeUndefined();
    // B carries H's change, A refuses it, but the culprit is H: H has strikes, B has none
    expect(a.state.peers.get(h.id)?.sets.get('main')?.refusedBack?.strikes).toBeGreaterThan(0);
    expect(a.state.peers.get(b.id)?.sets.get('main')?.refusedBack).toBeUndefined();
    hostile = false;
    note(b, 'b1', 'from b');
    // B was never delayed: within a few steps (not minutes) A has what B holds, H's change included
    for (let i = 0; i < 6; i += 1) {
      for (const m of w.members) await step(w, m);
      w.advance(1000);
    }
    expect(a.replica.collections.notes?.b1).toBeDefined();
    expect(a.replica.collections.notes?.h1).toBeDefined();
  }, 60000);

  it("a peer that tampers with a third device's signed change is struck although the culprit is the third device", async () => {
    // A never talks to B directly; H relays B's change but alters its content (signature kept)
    let members: Member[] = [];
    const w = await world(['A', 'B', 'H'], {
      relayWrap: (inner, i) =>
        i !== 0
          ? inner
          : ({
              deviceId: () => inner.deviceId(),
              collectAll: async (o: Parameters<typeof inner.collectAll>[0]) => {
                const got = await inner.collectAll(o);
                if (!got.ok) return got;
                const bid = members[1]!.relayId;
                return {
                  ok: true,
                  value: {
                    ...got.value,
                    messages: got.value.messages.filter((m) => m.from !== bid),
                    present: got.value.present.filter((p) => p !== bid),
                  },
                };
              },
              drop: inner.drop.bind(inner),
            } as typeof inner),
    });
    members = w.members;
    const [a, b, h] = w.members as [Member, Member, Member];
    for (let i = 0; i < 3; i += 1) for (const m of w.members) await step(w, m);
    note(b, 'b1', 'genuine');
    for (let i = 0; i < 4; i += 1) {
      await step(w, b);
      await step(w, h);
      w.advance(1000);
    }
    expect(h.replica.collections.notes?.b1).toBeDefined();
    // H alters the content, keeps the signature
    h.replica = {
      ...h.replica,
      log: h.replica.log.map((c) =>
        c.device === b.id && c.collection === 'notes' ? { ...c, fields: { text: 'tampered' } } : c,
      ),
    };
    let refused = 0;
    for (let i = 0; i < 300; i += 1) {
      for (const m of [a, h]) {
        const r = await step(w, m);
        if (m === a && r.events.some((e) => e.code === 'round-refused' && e.device === h.id))
          refused += 1;
      }
      w.advance(20_000);
    }
    expect(a.replica.collections.notes?.b1).toBeUndefined();
    const back = a.state.peers.get(h.id)?.sets.get('main')?.refusedBack;
    expect(back?.strikes).toBeGreaterThan(SYNC_LIMITS.refusedFreeRounds);
    // bounded: far fewer refused rounds than the 300 steps
    expect(refused).toBeLessThan(60);
  }, 120000);
});
