// Snapshot catch-up through `syncOnce` (docs/sync.md, "Snapshot catch-up"). A and B write and agree; C
// started from a snapshot of A (it holds a pruned log, `Replica.base`); A and B go offline; D joins with
// nothing and can only talk to C, which cannot serve it from its log: D asks for a snapshot. Real keys,
// signatures and trust; the reference relay; a virtual clock; no timers.
import { describe, expect, it, vi } from 'vitest';
import { sealFile } from '../../src/core/index.ts';
import { needsSnapshot, snapshot, type Replica, type Snapshot } from '../../src/log/index.ts';
import { queueFile, totals, writeSnapshotPacket, writeWantPacket } from '../../src/sync/index.ts';
import { readPacket } from '../../src/sync/wire.ts';
import {
  APP,
  SET,
  chaotic,
  freshRandom,
  note,
  notesOf,
  prng,
  rounds,
  step,
  text,
  world,
  type Member,
} from './helpers.ts';
import { scenario, trustC, type Scenario } from './helpers-snapshot.ts';
import type { SetPeerState } from '../../src/sync/state.ts';
import { setPeer } from '../../src/sync/state.ts';

const vk = (r: Replica): string => JSON.stringify(Object.entries(r.vector).sort());

/** C's packet to D, sealed by C's real keys, queued as if C had made it (a forgery of what C could send). */
async function craft(s: Scenario, snap: Snapshot, round: string): Promise<void> {
  const sealed = await sealFile({
    appId: APP,
    own: { device: s.c.id, agreement: s.c.keys.agreement },
    to: { device: s.d.id, dh: s.d.intro.dh },
    payload: writeSnapshotPacket(APP, round, SET, snap),
    random: freshRandom(99)(12),
  });
  if (!sealed.ok) throw new Error(sealed.reason);
  const q = queueFile(s.c.config, s.c.state, s.d.id, sealed.file, s.w.now());
  if (!q.ok) throw new Error(q.reason);
}

/** Pretend D asked C for a snapshot with this round id. */
function waiting(s: Scenario, id: string): SetPeerState {
  const ps = setPeer(s.d.state, s.c.id, SET);
  ps.snapWait = { id, startedMs: s.w.now() };
  return ps;
}

const cSnapshot = async (s: Scenario): Promise<Snapshot> => {
  const made = await snapshot(s.c.replica, {
    appId: APP,
    dataSet: SET,
    signingKey: s.c.keys.signing.privateKey,
  });
  if (!made.ok) throw new Error(made.reason);
  return made.snapshot;
};

const ROUND = '0123456789abcdef';

describe('snapshot catch-up through the driver', () => {
  it('a fresh device catches up from a peer whose log below the base is pruned', async () => {
    const s = await scenario();
    expect(needsSnapshot(s.c.replica, s.d.replica.vector).length).toBeGreaterThan(0);
    expect(s.d.replica.collections.notes).toBeUndefined();
    await rounds(s.w, 14, [s.c, s.d]);
    expect(notesOf(s.d)).toBe(s.expected);
    expect(text(s.d, 'n1')).toBe('a3');
    expect(text(s.d, 'n2')).toBe('b3');
    expect(vk(s.d.replica)).toBe(vk(s.c.replica));
    expect(s.d.replica.base).toBeDefined();
    const taken = s.d.reports.flatMap((r) => r.caughtUp);
    expect(taken).toHaveLength(1);
    expect(taken[0]).toMatchObject({ set: SET, from: s.c.id });
    expect(taken[0]!.added).toBeGreaterThan(0);
    expect(totals(s.d.state)['snapshot-refused'] ?? 0).toBe(0);
    // C saw nothing it had to refuse and made exactly one
    expect(s.c.reports.flatMap((r) => r.caughtUp)).toEqual([]);
    expect(totals(s.c.state)['snapshot-rate-limited'] ?? 0).toBe(0);
  });

  it('is off without the hook: no want, no snapshot, the replica stays as it was', async () => {
    const s = await scenario({ snapshotD: null });
    await rounds(s.w, 14, [s.c, s.d]);
    expect(s.d.replica.collections.notes).toBeUndefined();
    expect(s.d.reports.flatMap((r) => r.caughtUp)).toEqual([]);
    expect(totals(s.c.state)['snapshot-disabled'] ?? 0).toBe(0);
    expect(totals(s.d.state)['snapshot-disabled'] ?? 0).toBeGreaterThan(0);
  });

  it('a producer the hook does not accept is refused and nothing changes', async () => {
    const s = await scenario({ snapshotD: { trustProducer: () => false } });
    const before = vk(s.d.replica);
    await rounds(s.w, 14, [s.c, s.d]);
    expect(s.d.replica.collections.notes).toBeUndefined();
    expect(s.d.replica.base).toBeUndefined();
    expect(vk(s.d.replica)).toBe(before);
    const ev = s.d.reports.flatMap((r) => r.events).filter((e) => e.code === 'snapshot-refused');
    expect(ev).toHaveLength(1);
    expect(ev[0]).toMatchObject({ device: s.c.id, detail: 'untrusted-producer' });
    // not asked again inside the window
    expect(totals(s.c.state)['snapshot-rate-limited'] ?? 0).toBe(0);
    expect(totals(s.d.state)['snapshot-refused']).toBe(1);
  });

  it('a hook that throws counts as a refusal', async () => {
    const s = await scenario({
      snapshotD: {
        trustProducer: () => {
          throw new Error('boom');
        },
      },
    });
    await rounds(s.w, 14, [s.c, s.d]);
    expect(s.d.replica.collections.notes).toBeUndefined();
    expect(totals(s.d.state)['snapshot-refused']).toBe(1);
  });

  it('a tampered snapshot is refused as a whole and the replica is unchanged', async () => {
    const s = await scenario();
    const snap = await cSnapshot(s);
    const changes = snap.changes.map((c) =>
      c.collection === 'notes' && c.id === 'n1' && c.fields
        ? { ...c, fields: { ...c.fields, text: 'evil' } }
        : c,
    );
    expect(changes.some((c, i) => c !== snap.changes[i])).toBe(true);
    waiting(s, ROUND);
    await craft(s, { ...snap, changes }, ROUND);
    const before = vk(s.d.replica);
    await step(s.w, s.c);
    await step(s.w, s.d);
    await step(s.w, s.d);
    expect(s.d.replica.collections.notes).toBeUndefined();
    expect(vk(s.d.replica)).toBe(before);
    expect(totals(s.d.state)['snapshot-refused']).toBe(1);
    expect(s.d.reports.flatMap((r) => r.caughtUp)).toEqual([]);
  });

  it('a snapshot made by another device than the sender is refused', async () => {
    const s = await scenario();
    const made = await snapshot(s.a.replica, {
      appId: APP,
      dataSet: SET,
      signingKey: s.a.keys.signing.privateKey,
    });
    if (!made.ok) throw new Error(made.reason);
    waiting(s, ROUND);
    await craft(s, made.snapshot, ROUND);
    await step(s.w, s.c);
    await step(s.w, s.d);
    await step(s.w, s.d);
    expect(s.d.replica.collections.notes).toBeUndefined();
    const ev = s.d.reports.flatMap((r) => r.events).filter((e) => e.code === 'snapshot-refused');
    expect(ev[0]).toMatchObject({ detail: 'wrong-producer' });
  });

  it('a snapshot nobody asked for, or for another round, is dropped', async () => {
    const s = await scenario();
    const snap = await cSnapshot(s);
    await craft(s, snap, ROUND);
    await step(s.w, s.c);
    await step(s.w, s.d);
    expect(s.d.replica.collections.notes).toBeUndefined();
    expect(totals(s.d.state)['stale-round'] ?? 0).toBeGreaterThan(0);
    // a want in the right peer state but another round id
    waiting(s, 'fedcba9876543210');
    await craft(s, snap, ROUND);
    await step(s.w, s.c);
    await step(s.w, s.d);
    expect(s.d.replica.collections.notes).toBeUndefined();
  });

  it('a snapshot from a device that is no peer is dropped before anything is read', async () => {
    const w = await world(['A', 'B', 'E'], { outsiders: 1, seed: 33 });
    const [a, b, e] = w.members as [Member, Member, Member];
    note(a, 'n1', 'x');
    await rounds(w, 6, [a, b]);
    e.config = { ...e.config, snapshot: trustC };
    b.config = { ...b.config, snapshot: trustC };
    // E (enrolled at the relay, not in the device list) sends B a frame
    const sealed = await sealFile({
      appId: APP,
      own: { device: e.id, agreement: e.keys.agreement },
      to: { device: b.id, dh: b.intro.dh },
      payload: new TextEncoder().encode('{}'),
      random: freshRandom(5)(12),
    });
    if (!sealed.ok) throw new Error(sealed.reason);
    queueFile(e.config, e.state, b.id, sealed.file, w.now());
    const before = vk(b.replica);
    await rounds(w, 3, [e, b]);
    expect(vk(b.replica)).toBe(before);
    expect(b.reports.flatMap((r) => r.caughtUp)).toEqual([]);
  });

  it('an oversized snapshot is not taken (receiver limit) and not made (producer limit)', async () => {
    const small = await scenario();
    small.d.config = { ...small.d.config, limits: { maxSnapshotChars: 300 } };
    await rounds(small.w, 14, [small.c, small.d]);
    expect(small.d.replica.collections.notes).toBeUndefined();
    expect(small.d.reports.flatMap((r) => r.caughtUp)).toEqual([]);

    const s = await scenario();
    s.c.config = { ...s.c.config, limits: { maxSnapshotChars: 300 } };
    await rounds(s.w, 14, [s.c, s.d]);
    expect(s.d.replica.collections.notes).toBeUndefined();
    expect(totals(s.c.state)['snapshot-too-large']).toBe(1);
  });

  it('the approval hook decides: not-approved refuses it, a later apply takes it', async () => {
    const s = await scenario();
    let answer: 'apply' | 'hold' = 'hold';
    s.d.config = { ...s.d.config, approval: { hook: () => answer } };
    await rounds(s.w, 14, [s.c, s.d]);
    expect(s.d.replica.collections.notes).toBeUndefined();
    const ev = s.d.reports.flatMap((r) => r.events).filter((e) => e.code === 'snapshot-refused');
    expect(ev[0]).toMatchObject({ detail: 'not-approved' });
    expect(s.d.replica.approval?.entries ?? []).toEqual([]);
    // the app changes its mind; a new snapshot is asked for and made once the windows have passed
    answer = 'apply';
    s.w.advance(301_000);
    await rounds(s.w, 14, [s.c, s.d]);
    expect(notesOf(s.d)).toBe(s.expected);
    expect(s.d.reports.flatMap((r) => r.caughtUp)).toHaveLength(1);
  });

  it('a repeat adds nothing and a second want inside the window is rate-limited', async () => {
    const s = await scenario();
    await rounds(s.w, 14, [s.c, s.d]);
    expect(notesOf(s.d)).toBe(s.expected);
    const vector = vk(s.d.replica);
    const snap = await cSnapshot(s);
    waiting(s, ROUND);
    await craft(s, snap, ROUND);
    await rounds(s.w, 3, [s.c, s.d]);
    expect(vk(s.d.replica)).toBe(vector);
    expect(notesOf(s.d)).toBe(s.expected);
    const taken = s.d.reports.flatMap((r) => r.caughtUp);
    expect(taken.map((t) => t.added).slice(1)).toEqual([0]);
    // C refuses to make a second one inside the window, whatever D's stand says
    const ps = setPeer(s.c.state, s.d.id, SET);
    expect(ps.snapMadeMs).toBeDefined();
  });

  it('at most maxSnapshotsPerStep snapshots are judged per step', async () => {
    const s = await scenario();
    s.d.config = { ...s.d.config, limits: { maxSnapshotsPerStep: 0 } };
    await rounds(s.w, 14, [s.c, s.d]);
    expect(s.d.replica.collections.notes).toBeUndefined();
    expect(totals(s.d.state)['snapshot-rate-limited']).toBe(1);
  });
});

describe('seeded schedules with a chaotic relay', () => {
  const SEEDS = 12;
  it('a caught-up device is either untouched or exactly right, and it gets there', async () => {
    for (let seed = 0; seed < SEEDS; seed += 1) {
      const r = prng(seed * 104729 + 3);
      const chaos = {
        loseDrop: r() * 0.2,
        duplicate: r() * 0.3,
        reorder: r() * 0.5,
        loseCollect: r() * 0.2,
        forgeFrom: r() * 0.05,
      };
      const rnd = prng(seed + 500);
      let ids: string[] = [];
      let chaotics = true;
      const s = await scenario({
        seed: seed + 40,
        relayWrap: (m) => (chaotics ? chaotic(m, rnd, chaos, () => ids) : m),
      });
      ids = s.w.members.map((m) => m.relayId);
      for (let i = 0; i < 90; i += 1) {
        await step(s.w, s.c);
        await step(s.w, s.d);
        s.w.advance(i % 7 === 0 ? 40_000 : 3000);
        const here = notesOf(s.d);
        // never a partial state: nothing, or all of it
        expect(['[]', s.expected], `seed ${seed} round ${i}`).toContain(here);
        if (here === s.expected && vk(s.d.replica) === vk(s.c.replica)) break;
      }
      // calm phase: an honest relay finishes what the chaos delayed
      chaotics = false;
      for (const m of [s.c, s.d]) m.config = { ...m.config, relay: m.client };
      for (let i = 0; i < 120 && notesOf(s.d) !== s.expected; i += 1) {
        await step(s.w, s.c);
        await step(s.w, s.d);
        s.w.advance(10_000);
      }
      expect(notesOf(s.d), `seed ${seed}`).toBe(s.expected);
      expect(vk(s.d.replica), `seed ${seed}`).toBe(vk(s.c.replica));
    }
  });
});

describe('snapshot audit findings', () => {
  const BULK = { count: 200, chars: 1_800 };
  const slow = { maxDropsPerStep: 4 };

  it('a large snapshot completes at a 10 s step cadence', async () => {
    const s = await scenario({ bulk: BULK });
    for (const m of [s.c, s.d]) m.config = { ...m.config, limits: slow };
    for (let i = 0; i < 60 && notesOf(s.d) !== s.expected; i += 1) {
      await step(s.w, s.c);
      await step(s.w, s.d);
      s.w.advance(10_000);
    }
    if (notesOf(s.d) !== s.expected) {
      throw new Error(JSON.stringify([totals(s.c.state), totals(s.d.state)]));
    }
    const sent = s.c.reports.reduce((n, r) => n + r.framesSent, 0);
    expect(sent).toBeGreaterThan(12); // more than the old 25 s outbox could carry at this cadence
  });

  it('a snapshot that cannot finish at the cadence before the framing holds it is refused early', async () => {
    const s = await scenario({ bulk: BULK });
    for (const m of [s.c, s.d]) m.config = { ...m.config, limits: { maxDropsPerStep: 1 } };
    await rounds(s.w, 14, [s.c, s.d]);
    expect(totals(s.c.state)['answer-too-large'] ?? 0).toBeGreaterThan(0);
    expect(s.d.replica.collections.notes).toBeUndefined();
  });

  it('a snapshot that was not queued does not use up the window', async () => {
    const s = await scenario();
    s.c.config = { ...s.c.config, limits: { maxSnapshotFrames: 0 } };
    await rounds(s.w, 14, [s.c, s.d]);
    expect(totals(s.c.state)['answer-too-large'] ?? 0).toBeGreaterThan(0);
    expect(s.c.state.peers.get(s.d.id)?.sets.get(SET)?.snapMadeMs).toBeUndefined();
  });

  it('a snapshot over the per-step cap does not consume the wait', async () => {
    const s = await scenario();
    s.d.config = { ...s.d.config, limits: { maxSnapshotsPerStep: 0 } };
    await rounds(s.w, 14, [s.c, s.d]);
    expect(totals(s.d.state)['snapshot-rate-limited']).toBe(1);
    expect(setPeer(s.d.state, s.c.id, SET).snapWait).toBeDefined();
  });

  it('an unsolicited snapshot packet is dropped as stale before the strict reading', async () => {
    const s = await scenario();
    const bytes = new TextEncoder().encode(
      `{"m":"${APP}-sync:2","r":"${ROUND}","s":"${SET}","snap":{"bogus":1}}`,
    );
    expect(readPacket(APP, bytes)).toBeUndefined();
    expect(readPacket(APP, bytes, {}, undefined, () => false)).toEqual({
      kind: 'stale-snapshot',
      round: ROUND,
      set: SET,
    });
    await craft(s, {} as Snapshot, ROUND);
    await rounds(s.w, 3, [s.c, s.d]);
    expect(totals(s.d.state)['stale-round'] ?? 0).toBe(1);
    expect(totals(s.d.state)['bad-packet'] ?? 0).toBe(0);
  });
});

describe('snapshot audit findings: approval backoff and queue priority', () => {
  it('a snapshot refused for approval is not asked for again every window, and says so', async () => {
    const s = await scenario();
    s.d.config = { ...s.d.config, approval: { hook: () => 'hold' } };
    let refused = 0;
    let blocked = 0;
    for (let i = 0; i < 240; i += 1) {
      await step(s.w, s.c);
      await step(s.w, s.d);
      s.w.advance(10_000);
      const ev = s.d.reports.at(-1)!.events;
      refused += ev.filter((e) => e.code === 'snapshot-refused').length;
      blocked += ev.filter((e) => e.code === 'snapshot-blocked').length;
    }
    // 2400 s: one refusal per 300 s window before the fix (about 8), now 300, 600, 1200 ... apart
    expect(refused).toBeGreaterThan(0);
    expect(refused).toBeLessThanOrEqual(4);
    expect(blocked).toBeGreaterThan(refused);
    expect(s.d.replica.collections.notes).toBeUndefined();
  });

  it('a changed approval state, or the passing delay, allows a new ask', async () => {
    const s = await scenario();
    s.d.config = { ...s.d.config, approval: { hook: () => 'hold' } };
    await rounds(s.w, 14, [s.c, s.d]);
    const ps = setPeer(s.d.state, s.c.id, SET);
    expect(ps.snapBlock).toBeDefined();
    delete (ps as { snapAskedMs?: number }).snapAskedMs;
    ps.wantSnapshot = true;
    await step(s.w, s.d);
    expect(ps.snapWait).toBeUndefined();
    ps.snapBlock = { ...ps.snapBlock!, key: 'changed' };
    ps.wantSnapshot = true;
    await step(s.w, s.d);
    expect(ps.snapWait).toBeDefined();
  });

  it('a small answer overtakes a snapshot in flight and keeps its own deadline', async () => {
    const s = await scenario({ bulk: { count: 200, chars: 1_800 } });
    for (const m of [s.c, s.d]) m.config = { ...m.config, limits: { maxDropsPerStep: 4 } };
    const queue = () => s.c.state.outbox.get(s.d.id) ?? [];
    for (let i = 0; i < 30; i += 1) {
      await step(s.w, s.c);
      await step(s.w, s.d);
      s.w.advance(10_000);
      const q = queue()[0];
      if (q && q.next > 0 && q.next < q.frames.length) break;
    }
    const big = queue()[0]!;
    expect(big.next).toBeGreaterThan(0);
    const mid = big.next;
    await craft(s, {} as Snapshot, ROUND);
    const small = queue()[1]!;
    expect(small.bulk).toBeUndefined();
    await step(s.w, s.c);
    // the small message went out at once; the snapshot only used the rest and stays in order
    expect(queue()).not.toContain(small);
    expect(queue()[0]).toBe(big);
    expect(big.next).toBeGreaterThanOrEqual(mid);
    // the snapshot still completes
    for (let i = 0; i < 60 && notesOf(s.d) !== s.expected; i += 1) {
      await step(s.w, s.c);
      await step(s.w, s.d);
      s.w.advance(10_000);
    }
    expect(notesOf(s.d)).toBe(s.expected);
  });
});

describe('snapshot audit findings: livelock, charging, exact drain', () => {
  // four frames a step, two of them kept for the snapshot: 22 frames take 11 steps = 110 s of the 120 s hold
  const tight = { maxDropsPerStep: 4, maxSnapshotFrames: 24 };

  it('a max-size snapshot completes at the cadence under steady small traffic', async () => {
    const s = await scenario({ bulk: { count: 300, chars: 1_800 } });
    for (const m of [s.c, s.d]) m.config = { ...m.config, limits: tight };
    for (let i = 0; i < 40 && notesOf(s.d) !== s.expected; i += 1) {
      // three small messages for D in every step: before the fix they left the snapshot one frame a step
      for (let k = 0; k < 3; k += 1) await craft(s, {} as Snapshot, ROUND);
      await step(s.w, s.c);
      await step(s.w, s.d);
      s.w.advance(10_000);
    }
    expect(notesOf(s.d)).toBe(s.expected);
  });

  it('a snapshot is queued for the span the reserved budget needs, or refused early', async () => {
    const s = await scenario({ bulk: { count: 300, chars: 1_800 } });
    // one frame a step is guaranteed (max 2): 22 frames need 220 s, more than the framing holds a transfer
    for (const m of [s.c, s.d]) m.config = { ...m.config, limits: { maxDropsPerStep: 2 } };
    await rounds(s.w, 14, [s.c, s.d]);
    expect(totals(s.c.state)['answer-too-large'] ?? 0).toBeGreaterThan(0);
    expect(s.d.replica.collections.notes).toBeUndefined();
  });

  it('a want that cannot be queued does not make us sign again at every step', async () => {
    const s = await scenario();
    s.c.config = { ...s.c.config, limits: { maxSnapshotFrames: 0 } };
    const sign = vi.spyOn(crypto.subtle, 'sign');
    try {
      for (let i = 0; i < 6; i += 1) {
        const id = `00000000000000${i}0`;
        const sealed = await sealFile({
          appId: APP,
          own: { device: s.d.id, agreement: s.d.keys.agreement },
          to: { device: s.c.id, dh: s.c.intro.dh },
          payload: writeWantPacket(APP, id, SET, {}),
          random: freshRandom(70 + i)(12),
        });
        if (!sealed.ok) throw new Error(sealed.reason);
        queueFile(s.d.config, s.d.state, s.c.id, sealed.file, s.w.now());
        await step(s.w, s.d);
        sign.mockClear();
        await step(s.w, s.c);
        s.w.advance(1_000);
        // the first want signs once; the wants of the next seconds are refused before any signing
        if (i > 0) expect(sign).not.toHaveBeenCalled();
      }
    } finally {
      sign.mockRestore();
    }
    expect(totals(s.c.state)['answer-too-large']).toBe(1);
    expect(totals(s.c.state)['snapshot-rate-limited'] ?? 0).toBeGreaterThan(0);
    expect(setPeer(s.c.state, s.d.id, SET).snapMadeMs).toBeUndefined();
  });

  it('a failed small send does not count towards the snapshot and removes exactly its message', async () => {
    const s = await scenario({ bulk: { count: 300, chars: 1_800 } });
    for (const m of [s.c, s.d]) m.config = { ...m.config, limits: tight };
    for (let i = 0; i < 4; i += 1) {
      await step(s.w, s.c);
      await step(s.w, s.d);
      s.w.advance(10_000);
    }
    const queue = () => s.c.state.outbox.get(s.d.id) ?? [];
    const big = queue()[0]!;
    expect(big.bulk).toBe(true);
    const inner = s.c.config.relay;
    let failed = 0;
    s.c.config = {
      ...s.c.config,
      relay: Object.assign(Object.create(inner as object), {
        drop: async (...args: Parameters<typeof inner.drop>) =>
          failed++ === 0 ? { ok: false, kind: 'x', class: 'retry' } : inner.drop(...args),
      }) as never,
    };
    await craft(s, {} as Snapshot, ROUND);
    const small = queue().find((q) => !q.bulk)!;
    const next = big.next;
    await step(s.w, s.c);
    expect(queue()).not.toContain(small);
    expect(queue()).toContain(big);
    expect(big.next - next).toBeLessThanOrEqual(tight.maxDropsPerStep - 1);
    expect(big.next - next).toBeGreaterThan(0);
  });
});

describe('snapshot audit findings: queue time of bulk and small messages', () => {
  /** D asks C (a real want of D); C queues its snapshot for D. */
  async function firstSnapshot(s: Scenario): Promise<void> {
    for (let i = 0; i < 4 && (s.c.state.outbox.get(s.d.id) ?? []).length === 0; i += 1) {
      await step(s.w, s.d);
      await step(s.w, s.c);
    }
    expect((s.c.state.outbox.get(s.d.id) ?? []).some((q) => q.bulk)).toBe(true);
  }

  /** A second want of D with a new round id (the window is 0, so C makes a second snapshot for D). */
  async function queueWant(s: Scenario, id: string, seed: number): Promise<void> {
    const sealed = await sealFile({
      appId: APP,
      own: { device: s.d.id, agreement: s.d.keys.agreement },
      to: { device: s.c.id, dh: s.c.intro.dh },
      payload: writeWantPacket(APP, id, SET, {}),
      random: freshRandom(seed)(12),
    });
    if (!sealed.ok) throw new Error(sealed.reason);
    expect(queueFile(s.d.config, s.d.state, s.c.id, sealed.file, s.w.now()).ok).toBe(true);
  }

  it('a snapshot queued behind another one lives long enough for both', async () => {
    const s = await scenario({ bulk: { count: 300, chars: 1_800 } });
    s.c.config = { ...s.c.config, limits: { snapshotWindowMs: 0, askWindowMs: 0 } };
    // two wants of D reach C in one step: two snapshots of 22 frames for one peer
    await queueWant(s, 'abcdef0123456789', 91);
    await queueWant(s, '0123abcdef456789', 92);
    await step(s.w, s.d);
    await step(s.w, s.c);
    const queue = () => s.c.state.outbox.get(s.d.id) ?? [];
    expect(queue().filter((q) => q.bulk)).toHaveLength(2);
    // steady small traffic holds the snapshots to their guaranteed 6 frames a step: 44 frames, 8 steps
    for (let i = 0; i < 14 && queue().some((q) => q.bulk); i += 1) {
      for (let k = 0; k < 6; k += 1) await craft(s, {} as Snapshot, ROUND);
      s.w.advance(10_000);
      await step(s.w, s.c);
    }
    expect(totals(s.c.state)['outbox-expired'] ?? 0).toBe(0);
    expect(queue().some((q) => q.bulk)).toBe(false);
  });

  it('a long small message queued next to a snapshot lives as long as its share needs', async () => {
    const s = await scenario({ bulk: { count: 300, chars: 1_800 } });
    await firstSnapshot(s);
    // 30 frames at the small share of 6 a step need 5 steps = 50 s, more than the 25 s outbox time
    const file = new Uint8Array(30 * 40_000).map((_, i) => (i * 7 + 3) & 255);
    expect(queueFile(s.c.config, s.c.state, s.d.id, file, s.w.now()).ok).toBe(true);
    const small = (s.c.state.outbox.get(s.d.id) ?? []).find((q) => !q.bulk)!;
    expect(small.frames.length).toBeGreaterThanOrEqual(25);
    const frames = small.frames.length;
    for (let i = 0; i < 12 && (s.c.state.outbox.get(s.d.id) ?? []).includes(small); i += 1) {
      s.w.advance(10_000);
      await step(s.w, s.c);
    }
    expect(small.next).toBe(frames);
    expect(totals(s.c.state)['outbox-expired'] ?? 0).toBe(0);
  });

  it('a snapshot whose span plus one cadence of jitter reaches the framing hold is not made', async () => {
    const probe = await scenario({ bulk: { count: 300, chars: 1_800 } });
    await firstSnapshot(probe);
    const frames = (probe.c.state.outbox.get(probe.d.id) ?? []).find((q) => q.bulk)!.frames.length;
    const steps = Math.ceil(frames / 6);
    expect(120_000 % steps).toBe(0);
    // the span is exactly the hold: the receiver drops the transfer at the first jitter
    const s = await scenario({ bulk: { count: 300, chars: 1_800 } });
    const limits = { snapshotCadenceMs: 120_000 / steps };
    for (const m of [s.c, s.d]) m.config = { ...m.config, limits };
    for (let i = 0; i < 4; i += 1) {
      await step(s.w, s.d);
      await step(s.w, s.c);
      s.w.advance(1_000);
    }
    expect(totals(s.c.state)['answer-too-large'] ?? 0).toBeGreaterThan(0);
    expect((s.c.state.outbox.get(s.d.id) ?? []).some((q) => q.bulk)).toBe(false);
  });
});
