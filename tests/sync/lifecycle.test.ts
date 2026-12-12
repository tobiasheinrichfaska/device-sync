// A whole life of a small group on the repository's reference relay: A (founder), B and C are in the
// device list, write, converge, write against each other, a device is offline while content for it is
// carried by another, B is removed, hears of it and is locked, the group key is rotated without B.
// Real keys, signatures, trust layer, relay client; fixed seeds and the world's virtual clock, no timers.
// Steps depend on each other, so the cases run in order and share one world.
//
// Not covered with a comment why: the meeting code and the invitation are not driven here (`world`
// enters the devices into the list as a founder who met them in person; `tests/trust/invitation` and
// `fullstack` cover the invitation), and the offline step uses the
// mailbox; the snapshot catch-up of a fresh device has its own small world in the last step.
import { beforeAll, describe, expect, it } from 'vitest';
import { channelKeys, openChannel, sealChannel } from '../../src/channel/index.ts';
import {
  acceptGrant,
  decryptGroup,
  emptyGroupState,
  encryptGroup,
  rotateGroup,
  type GroupState,
} from '../../src/group/index.ts';
import { emptyReplica, write } from '../../src/log/index.ts';
import { lockRemovedBy, lockStatus } from '../../src/lock/index.ts';
import { EMPTY_MAILBOX, addEnvelopes, type Mailbox } from '../../src/post/index.ts';
import {
  groupTrustOf,
  queueFile,
  rotateAfterRemoval,
  syncOnce,
  type PostConfig,
  type SyncReport,
} from '../../src/sync/index.ts';
import { start } from '../lock/helpers.ts';
import { scenario } from './helpers-snapshot.ts';
import {
  APP,
  SET,
  freshRandom,
  note,
  notesOf,
  removeFrom,
  text,
  world,
  type Member,
  type World,
} from './helpers.ts';

const CH = 'times:c';
const POST: PostConfig = { mayAcknowledge: () => false };
const vk = (m: Member): string => JSON.stringify(Object.entries(m.replica.vector).sort());
const day = (w: World): string => new Date(w.now()).toISOString().slice(0, 10);

describe('three devices, a whole life', () => {
  let w: World;
  let a: Member, b: Member, c: Member;
  const mailbox = new Map<string, Mailbox>();
  const last = (m: Member): SyncReport => m.reports[m.reports.length - 1]!;
  const ownOf = (m: Member) => ({
    device: m.id,
    agreement: m.keys.agreement,
    signing: m.keys.signing,
  });
  const random = freshRandom(4242);

  /** One step of a member carrying its mailbox. */
  async function go(m: Member): Promise<SyncReport> {
    const res = await syncOnce(m.config, m.state, m.replica, w.now(), {
      mailbox: mailbox.get(m.id) ?? EMPTY_MAILBOX,
    });
    if (!res.ok) throw new Error(`step refused: ${res.reason}`);
    m.replica = res.replica;
    mailbox.set(m.id, res.mailbox);
    m.reports.push(res.report);
    return res.report;
  }
  async function run(who: readonly Member[], n: number): Promise<void> {
    for (let i = 0; i < n; i += 1) {
      for (const m of who) await go(m);
      w.advance(1000);
    }
  }

  beforeAll(async () => {
    w = await world(['A', 'B', 'C'], { seed: 11 });
    [a, b, c] = w.members as [Member, Member, Member];
    for (const m of w.members) m.config = { ...m.config, post: POST };
  });

  it('1. the device list derives trust: every device trusts the other two', async () => {
    await run([a, b, c], 6);
    for (const m of [a, b, c]) {
      const ids = last(m).trust.trusted.map((d) => d.device);
      for (const x of [a, b, c].filter((y) => y !== m)) expect(ids).toContain(x.id);
      expect(last(m).trust.removed).toEqual([]);
    }
    expect([...last(a).peers].sort()).toEqual([b.id, c.id].sort());
  });

  it('2. writes on all three converge to identical replicas', async () => {
    note(a, 'n1', 'from a');
    note(b, 'n2', 'from b');
    note(c, 'n3', 'from c');
    await run([a, b, c], 10);
    for (const m of [b, c]) {
      expect(notesOf(m)).toBe(notesOf(a));
      expect(vk(m)).toBe(vk(a));
    }
    expect(text(a, 'n3')).toBe('from c');
    expect(text(c, 'n2')).toBe('from b');
    expect(last(a).dropped).toEqual({});
  });

  it('3. a concurrent write to one field resolves identically everywhere', async () => {
    note(b, 'shared', 'b says');
    note(c, 'shared', 'c says');
    // neither saw the other's write: the winner is decided by the merge rule, not by order of arrival
    await run([a, b, c], 12);
    const winner = text(a, 'shared');
    expect(['b says', 'c says']).toContain(winner);
    expect(text(b, 'shared')).toBe(winner);
    expect(text(c, 'shared')).toBe(winner);
    for (const m of [b, c]) expect(vk(m)).toBe(vk(a));
    // a later write by a third device supersedes both, everywhere
    note(a, 'shared', 'a decides');
    await run([a, b, c], 8);
    for (const m of [a, b, c]) expect(text(m, 'shared')).toBe('a decides');
  });

  let groupA: GroupState;
  let groupB: GroupState;
  let groupC: GroupState;

  it('4. the group key is issued to the trusted devices and accepted by them', async () => {
    const trust = groupTrustOf(last(a).trust);
    const made = await rotateGroup({
      appId: APP,
      own: ownOf(a),
      trust,
      state: emptyGroupState(SET),
      random,
    });
    if (!made.ok) throw new Error(made.reason);
    groupA = made.state;
    expect(made.grants.map((g) => g.to).sort()).toEqual([b.id, c.id].sort());
    const accept = async (m: Member): Promise<GroupState> => {
      const grant = made.grants.find((g) => g.to === m.id)!;
      const got = await acceptGrant({
        appId: APP,
        own: ownOf(m),
        trust: groupTrustOf(last(m).trust),
        state: emptyGroupState(SET),
        file: grant.file,
      });
      if (!got.ok) throw new Error(got.reason);
      return got.state;
    };
    groupB = await accept(b);
    groupC = await accept(c);
    const sealed = await encryptGroup({
      appId: APP,
      state: groupA,
      plaintext: new TextEncoder().encode('epoch one'),
      random,
    });
    if (!sealed.ok) throw new Error(sealed.reason);
    for (const g of [groupB, groupC]) {
      const opened = await decryptGroup({ appId: APP, state: g, text: sealed.text });
      expect(opened.ok && new TextDecoder().decode(opened.plaintext)).toBe('epoch one');
    }
  });

  it('5. content for an offline device is carried by another one (mailbox) and opened there', async () => {
    // C is offline; A seals a channel for C, B carries it
    let ch = emptyReplica(a.id);
    const r = write(ch, 'times', 't1', { text: 'monday 8-16' }, { time: 1 });
    if (!r.ok) throw new Error(r.reason);
    ch = r.replica;
    const sealed = await sealChannel({
      appId: APP,
      author: { device: a.id, signing: a.keys.signing.privateKey },
      channel: CH,
      replica: ch,
      readers: [c.intro.dh],
      day: day(w),
      random: freshRandom(77),
    });
    if (!sealed.ok) throw new Error(sealed.reason);
    const added = addEnvelopes(APP, mailbox.get(a.id) ?? EMPTY_MAILBOX, sealed.envelopes, day(w));
    if (!added.ok) throw new Error(added.reason);
    mailbox.set(a.id, added.mailbox);
    await run([a, b], 10);
    expect(mailbox.get(b.id)!.items.map((e) => e.id)).toEqual(sealed.envelopes.map((e) => e.id));
    expect(mailbox.get(c.id)?.items.length ?? 0).toBe(0);

    // the relay forgets after 30 s; A leaves, C comes back and meets B only
    w.advance(60_000);
    await run([b, c], 10);
    expect(mailbox.get(c.id)!.items.length).toBe(1);
    const keys = channelKeys(last(c).trust, { device: c.id, publicKey: c.keys.signing.publicKey });
    const opened = await openChannel({
      appId: APP,
      own: { device: c.id, agreements: [c.keys.agreement] },
      envelopes: mailbox.get(c.id)!.items,
      authorKey: keys.authorKey,
      keys: keys.keys,
      mayWrite: (d, chan) => d === a.id && chan === CH,
    });
    expect(opened.rejected).toEqual([]);
    expect(opened.replicas[CH]?.collections.times?.t1?.fields.text?.value).toBe('monday 8-16');
    // everybody is back and still identical
    await run([a, b, c], 8);
    for (const m of [b, c]) expect(notesOf(m)).toBe(notesOf(a));
  });

  it('6. A removes B: B is cut off at the transport, gets the removal notice and is locked', async () => {
    removeFrom(a, b);
    const before = b.replica;
    await run([a, b, c], 10);
    expect(a.reports.some((r) => r.newlyRemoved.includes(b.id))).toBe(true);
    expect(last(a).peers).toEqual([c.id]);
    expect(last(c).trust.removed).toEqual([b.id]);
    // B was told: one verdict, from a notice judged apart from its replica
    const proofs = b.reports.filter((r) => r.notice?.selfRemoved === true);
    expect(proofs).toHaveLength(1);
    expect(b.state.removedProof).toBe(true);
    expect(b.replica.log).toEqual(before.log);
    expect(last(b).selfRemoved).toBe(true);
    const locked = lockRemovedBy(
      start({ source: 'peer', kind: 'device', maxDays: 10, warnDays: 7 }),
      proofs[0]!.notice,
    );
    expect(lockStatus(locked, 0)).toMatchObject({ status: 'locked', reason: 'removed' });

    // data written afterwards reaches C but not B; what B writes reaches nobody
    note(a, 'n4', 'after removal');
    note(b, 'n5', 'from the removed');
    await run([a, b, c], 10);
    expect(text(c, 'n4')).toBe('after removal');
    expect(text(b, 'n4')).toBeUndefined();
    expect(text(a, 'n5')).toBeUndefined();
    expect(text(c, 'n5')).toBeUndefined();
  });

  it('7. the group key is rotated without B: C can read the new epoch, B cannot', async () => {
    const out = await rotateAfterRemoval({
      appId: APP,
      own: ownOf(a),
      trust: last(a).trust,
      state: groupA,
      random,
    });
    if (!out.ok) throw new Error(out.reason);
    groupA = out.state;
    expect(out.grants.map((g) => g.to)).toEqual([c.id]);
    for (const g of out.grants)
      expect(queueFile(a.config, a.state, g.to, g.file, w.now()).ok).toBe(true);
    await run([a, c], 8);
    const passed = c.reports.flatMap((r) => r.passed);
    expect(passed).toHaveLength(1);
    const got = await acceptGrant({
      appId: APP,
      own: ownOf(c),
      trust: groupTrustOf(last(c).trust),
      state: groupC,
      file: passed[0]!.file,
    });
    if (!got.ok) throw new Error(got.reason);
    groupC = got.state;

    const sealed = await encryptGroup({
      appId: APP,
      state: groupA,
      plaintext: new TextEncoder().encode('epoch two'),
      random,
    });
    if (!sealed.ok) throw new Error(sealed.reason);
    const mine = await decryptGroup({ appId: APP, state: groupC, text: sealed.text });
    expect(mine.ok && new TextDecoder().decode(mine.plaintext)).toBe('epoch two');
    const theirs = await decryptGroup({ appId: APP, state: groupB, text: sealed.text });
    expect(theirs).toMatchObject({ ok: false, reason: 'unknown-key' });
    // and the final state of the two remaining devices is identical
    expect(notesOf(c)).toBe(notesOf(a));
    expect(vk(c)).toBe(vk(a));
  });

  it('8. a fresh device catches up through the driver from a peer that pruned its log', async () => {
    // A small second world (the one above has lost B and has no spare device): A and B write, C starts
    // from a snapshot of A, D is fresh and can only reach C. Details: tests/sync/snapshot.test.ts.
    const s = await scenario();
    expect(s.c.replica.base).toBeDefined();
    expect(s.d.replica.collections.notes).toBeUndefined();
    for (let i = 0; i < 14; i += 1) {
      for (const m of [s.c, s.d]) {
        const res = await syncOnce(m.config, m.state, m.replica, s.w.now());
        if (!res.ok) throw new Error(res.reason);
        m.replica = res.replica;
        m.reports.push(res.report);
      }
      s.w.advance(1000);
    }
    expect(notesOf(s.d)).toBe(s.expected);
    expect(vk(s.d)).toBe(vk(s.c));
    expect(s.d.reports.flatMap((r) => r.caughtUp)).toMatchObject([{ set: SET, from: s.c.id }]);
  });
});
