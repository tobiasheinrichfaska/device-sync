// Cross-layer lifecycle audit findings pinned at the trust level (real keys and signatures):
//   F1  removing a MIDDLE voucher of a chain leaves the remover with no peers downstream; recovery
//   F2  concurrent mutual removal of two equal-rank admins: full exchange versus transport cut-off
//   F3  removeDevice of the own id is refused (`self`), never a silent ok
//   F4  checkReply with the derived status refuses an inviter that is not trusted
import { beforeAll, describe, expect, it } from 'vitest';
import {
  emptyGroupState,
  rotateGroup,
  needsRotation,
  type GroupOwn,
} from '../../src/group/index.ts';
import { groupTrustOf } from '../../src/sync/index.ts';
import {
  addDevice,
  checkReply,
  computeTrust,
  createInvitation,
  deviceStatus,
  invitationLink,
  invitationProof,
  judgeRemovalNotice,
  parseInvitation,
  parseReply,
  removalNotice,
  removeDevice,
  replyText,
  vouchRoles,
  type DeviceEntry,
} from '../../src/trust/index.ts';
import {
  dev,
  drop,
  emptyOf,
  enter,
  holding,
  known,
  names,
  opts,
  signed,
  type Dev,
} from './helpers.ts';
import { merge } from '../../src/log/index.ts';

const O = opts(vouchRoles(['admin']));
const ownOf = (d: Dev): GroupOwn => ({
  device: d.id,
  agreement: d.keys.agreement,
  signing: d.keys.signing,
});
const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));

describe('F1: removing a middle voucher of a chain', () => {
  let a: Dev, b: Dev, c: Dev, d: Dev;
  beforeAll(async () => {
    [a, b, c, d] = [await dev('A'), await dev('B'), await dev('C'), await dev('D')];
  }, 60_000);

  it('A removes B: A trusts nobody downstream, C and D never see the removal, no one gets a grant; re-vouching recovers', async () => {
    // A entered B, B entered C, C entered D (all admins so they may vouch)
    const ab = await enter(a, emptyOf(a), b, 'admin', O);
    const bc = await enter(b, holding(b, ab), c, 'admin', O);
    const cd = await enter(c, holding(c, ab, bc), d, 'admin', O);
    const all = holding(a, ab, bc, cd);
    const directA = [known(a, 'admin')];

    const before = await computeTrust(all, directA, O);
    expect(names(before.trusted).sort()).toEqual(['A', 'B', 'C', 'D']);
    const issued = await rotateGroup({
      appId: O.appId,
      own: ownOf(a),
      trust: groupTrustOf(before),
      state: emptyGroupState(O.dataSet),
      random: rnd,
    });
    if (!issued.ok) throw new Error(issued.reason);
    expect(issued.grants).toHaveLength(3);

    // A removes B
    const removed = await drop(a, all, b, O);
    const atA = await computeTrust(removed, directA, O);
    expect(atA.removed).toEqual([b.id]);
    expect(atA.trusted.map((t) => t.device)).toEqual([a.id]); // nobody downstream: 0 peers
    const need = needsRotation(issued.state, groupTrustOf(atA));
    expect(need.needed).toBe(true);
    const rot = await rotateGroup({
      appId: O.appId,
      own: ownOf(a),
      trust: groupTrustOf(atA),
      state: issued.state,
      random: rnd,
    });
    if (!rot.ok) throw new Error(rot.reason);
    expect(rot.grants).toHaveLength(0); // the key is rotated for nobody

    // C and D, which hold their own logs only, still trust B and never saw the removal
    const atC = await computeTrust(holding(c, ab, bc, cd), [known(b, 'admin')], O);
    expect(names(atC.trusted)).toContain('B');
    expect(atC.removed).toEqual([]);

    // Recovery: A enters C and D itself
    let fixed = removed;
    fixed = await signed(
      (() => {
        const r = addDevice(fixed, O, c.intro, 'admin', { time: 3, by: 'A' });
        if (!r.ok) throw new Error(r.reason);
        return r.replica;
      })(),
      a,
    );
    fixed = await signed(
      (() => {
        const r = addDevice(fixed, O, d.intro, 'admin', { time: 3, by: 'A' });
        if (!r.ok) throw new Error(r.reason);
        return r.replica;
      })(),
      a,
    );
    const healed = await computeTrust(fixed, directA, O);
    expect(names(healed.trusted).sort()).toEqual(['A', 'C', 'D']);
    expect(healed.removed).toEqual([b.id]);
    // C and D, now holding A's entries and removal, see B removed (A is their device met in person)
    const atC2 = await computeTrust(holding(c, fixed), [known(a, 'admin')], O);
    expect(atC2.removed).toEqual([b.id]);
    expect(names(atC2.trusted)).not.toContain('B');
    const again = await rotateGroup({
      appId: O.appId,
      own: ownOf(a),
      trust: groupTrustOf(healed),
      state: issued.state,
      random: rnd,
    });
    if (!again.ok) throw new Error(again.reason);
    expect(again.grants.map((g) => g.to).sort()).toEqual([c.id, d.id].sort());
  });
});

describe('F2: concurrent mutual removal of two equal-rank admins', () => {
  let a: Dev, b: Dev, c: Dev, d: Dev;
  beforeAll(async () => {
    [a, b, c, d] = [await dev('A'), await dev('B'), await dev('C'), await dev('D')];
  }, 60_000);

  it('full exchange: both removed everywhere; with a transport cut-off the outcome depends on which removal arrives first and the loser is not told it was removed', async () => {
    let base = await enter(a, emptyOf(a), b, 'admin', O);
    base = await enter(a, base, c, 'admin', O);
    base = await enter(a, base, d, 'member', O);
    const byB = await drop(b, holding(b, base), c, O); // B removes C offline
    const byC = await drop(c, holding(c, base), b, O); // C removes B offline
    const directA = [known(a, 'admin')];

    // full exchange: A and D hold everything
    const full = await computeTrust(holding(a, base, byB, byC), directA, O);
    expect(names(full.trusted).sort()).toEqual(['A', 'D']);
    expect(full.removed).toEqual([b.id, c.id].sort());

    // cut-off: A learned B's removal of C first, and now sends nothing to C, so C's removal
    // of B never reaches A. A, B, D trust each other with C removed ...
    const atA = await computeTrust(holding(a, base, byB), directA, O);
    expect(names(atA.trusted).sort()).toEqual(['A', 'B', 'D']);
    expect(atA.removed).toEqual([c.id]);
    // ... while C, which removed B and was told nothing else, trusts A and D with B removed
    const atC = await computeTrust(holding(c, base, byC), directA, O);
    expect(names(atC.trusted).sort()).toEqual(['A', 'D']); // C itself is not listed as its own peer
    expect(atC.removed).toEqual([b.id]);

    // C is sent the removal notice for itself: it is judged on a copy of C's own replica plus the
    // notice; the notice's proof is B's signed removal, but C itself removed B, so there is no proof
    const notice = removalNotice(holding(a, base, byB), c.id, { ...O, direct: directA });
    if (!notice.ok) throw new Error(notice.reason);
    const verdict = await judgeRemovalNotice(
      holding(c, base, byC),
      directA,
      [...notice.changes],
      O,
    );
    expect(verdict).toEqual({ selfRemoved: false, reason: 'no-proof' });
    // after the exchange the split heals into 'both removed' once both removals are held
    const merged = merge(holding(a, base, byB), byC.log).replica;
    expect(names((await computeTrust(merged, directA, O)).trusted).sort()).toEqual(['A', 'D']);
  });
});

describe('F3: a device cannot remove itself', () => {
  it('removeDevice of the own id answers `self` and writes nothing', async () => {
    const a = await dev('A');
    const b = await dev('B');
    const r = await enter(a, emptyOf(a), b, 'admin', O);
    const own = merge(emptyOf(b), r.log).replica;
    expect(removeDevice(own, O, b.id, {})).toEqual({ ok: false, reason: 'self' });
    expect(removeDevice(r, O, a.id, {})).toEqual({ ok: false, reason: 'self' });
    expect(removeDevice(r, O, b.id, {}).ok).toBe(true);
  });
});

describe('F4: checkReply and the standing of the inviter', () => {
  it('a removed inviter passes with the raw entry, and is refused when the derived status is passed', async () => {
    const a = await dev('A');
    const b = await dev('B');
    const x = await dev('X');
    const base = await enter(a, emptyOf(a), b, 'admin', O);
    const removed = await drop(a, base, b, O);
    const statusB = await deviceStatus(removed, b.id, { ...O, direct: [known(a, 'admin')] });
    expect(statusB.removed).toBe(true);

    const raw: DeviceEntry = { ...b.intro, role: 'admin', removed: false, private: false };
    const now = 1_800_000_000_000;
    const made = createInvitation(O, raw, 'member', rnd(16), now);
    if (!made.ok) throw new Error(made.reason);
    const inv = parseInvitation(
      { appId: O.appId },
      invitationLink(O.appId, 'https://e.org/a', made.invitation),
    );
    if (!inv) throw new Error('invitation');
    const proof = await invitationProof(O.appId, inv, x.intro);
    const reply = parseReply(O, replyText(O.appId, { to: b.id, introduction: x.intro, proof }));
    if (!reply) throw new Error('reply');
    const args = [{ ...O, voucher: O.voucher }, made.open, b.id, reply, now + 1000, raw] as const;
    // old behaviour: the raw record looks fine
    expect(await checkReply(...args)).toEqual({ ok: true });
    // with the derived status: refused
    expect(await checkReply(...args, undefined, statusB)).toEqual({
      ok: false,
      reason: 'inviter-not-trusted',
    });
    const okStatus = await deviceStatus(base, b.id, { ...O, direct: [known(a, 'admin')] });
    expect(await checkReply(...args, undefined, okStatus)).toEqual({ ok: true });
  });
});
