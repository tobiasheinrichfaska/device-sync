// The way into the group, the real way: A founds, shows a meeting code that B scans, invites B with a link,
// B answers through the relay, A checks the proof and enters B; B then invites C the same way and vouches for
// A. Nothing is entered into the device list directly (as `world` does for the other lifecycle test): the
// list is written by `addDevice` only after `checkReply` said yes. Then trust is compared on all three
// devices and a write on C reaches A and B. Real keys and signatures, the reference relay, fixed seeds and
// the world's virtual clock, no timers. The cases run in order and share one world.
//
// Not covered: the relay's own invitation (`relayInvitation`, revision 2) needs the admission server of
// `tests/relay/helpers.ts` (`serverForR2`), a different relay than the one the sync driver runs on in this
// directory; `tests/relay/invitation-flow.test.ts` covers it. The ledger of used invitations is the app's.
import { beforeAll, describe, expect, it } from 'vitest';
import { base64url, checkCode, fromBase64url } from '../../src/core/index.ts';
import {
  encodeInviteReply,
  startReply,
  stepReply,
  takeInviteReplies,
  type ReplyInbox,
} from '../../src/relay/index.ts';
import {
  INVITATION_MS,
  MEETING_AHEAD_MS,
  MEETING_VALID_MS,
  addDevice,
  checkMeetingCode,
  checkReply,
  createInvitation,
  invitationLink,
  invitationProof,
  listDevices,
  noteRelayId,
  parseInvitation,
  parseMeetingCode,
  parseOpenInvitation,
  parseReply,
  rememberDevice,
  replyText,
  signMeetingCode,
  type DeviceEntry,
  type Invitation,
  type KnownDevice,
  type OpenInvitation,
  type Reply,
} from '../../src/trust/index.ts';
import { dev, type Dev } from '../trust/helpers.ts';
import {
  APP,
  TRUST,
  freshRandom,
  note,
  notesOf,
  rounds,
  step,
  text,
  world,
  type Member,
  type World,
} from './helpers.ts';

const P = { appId: APP };
const PV = { ...TRUST };
const PAGE = 'https://alpha.example/app/index.html';
const SINCE = '2026-12-06';
const decodeLink = (link: string) =>
  JSON.parse(new TextDecoder().decode(fromBase64url(link.split('#join=')[1] as string)));
const linkOf = (o: unknown) =>
  `${PAGE}#join=${base64url(new TextEncoder().encode(JSON.stringify(o)))}`;

describe('three devices come into trust the real way', () => {
  let w: World;
  let a: Member, b: Member, c: Member;
  const INVITER = () => ({ ...a.intro, role: 'admin', removed: false, private: false });
  let intruder: Dev;
  const random = freshRandom(31);
  const last = (m: Member) => m.reports[m.reports.length - 1]!;
  const entryOf = (m: Member): DeviceEntry => {
    const e = listDevices(m.replica, TRUST).find((d) => d.device === m.id);
    if (!e) throw new Error(`no entry of ${m.name} in its own list`);
    return e;
  };
  const known = async (
    m: Member,
    met: { device: string; name: string; sig: string; dh: string },
    role: string,
    relayId?: string,
  ): Promise<KnownDevice[]> => {
    const code = await checkCode(APP, met.device, met);
    const r = rememberDevice([], m.id, met, role, SINCE, code);
    if (!r.ok) throw new Error(r.reason);
    return relayId ? [...noteRelayId(r.list, met.device, relayId)] : [...r.list];
  };
  /** The inviter takes what is in its relay mailbox and reads the invitation replies out of it. */
  const collectReplies = async (m: Member, inbox?: ReplyInbox, now = w.now()) => {
    const got = await m.client.collectAll();
    if (!got.ok) throw new Error(got.kind);
    return takeInviteReplies(APP, got.value.messages, now, inbox);
  };
  const directOf = (m: Member): readonly KnownDevice[] => {
    const d = m.config.direct;
    return typeof d === 'function' ? d() : d;
  };
  const trustedOf = (m: Member) =>
    last(m)
      .trust.trusted.map((d) => `${d.device}:${d.role ?? ''}`)
      .sort();
  const listOf = (m: Member) =>
    JSON.stringify(
      listDevices(m.replica, TRUST)
        .map((d) => [d.device, d.name, d.sig, d.dh, d.role ?? null, d.relayId ?? null])
        .sort(),
    );

  // shared between the cases
  let meeting: Uint8Array;
  let meetingTime: number;
  let inviteB: Invitation;
  let openB: OpenInvitation;
  let linkB: string;
  let replyB: Reply;
  let replyBText: string;
  let inbox: ReplyInbox;

  beforeAll(async () => {
    w = await world(['A', 'B', 'C'], { seed: 21, outsiders: 2 });
    [a, b, c] = w.members as [Member, Member, Member];
    for (const m of w.members) m.config = { ...m.config, direct: [] };
    intruder = await dev('Intruder');
  });

  it('1. A founds: its list is empty, B and C are enrolled at the relay but trusted by nobody', async () => {
    expect(listDevices(a.replica, TRUST)).toEqual([]);
    for (const m of [a, b, c]) {
      await step(w, m);
      expect(last(m).trust.trusted).toEqual([]);
      expect(last(m).peers).toEqual([]);
    }
  });

  it('2. the meeting code: signed, valid 120 s at the boundary, 60 s ahead at the boundary', async () => {
    meetingTime = w.now();
    meeting = await signMeetingCode(P, a.intro, 'admin', meetingTime, a.keys.signing.privateKey);
    const code = parseMeetingCode(P, meeting);
    expect(code).toMatchObject({ role: 'admin', time: meetingTime, introduction: a.intro });
    if (!code) throw new Error('code does not read');
    expect(MEETING_VALID_MS).toBe(120_000);
    const at = (dt: number) => checkMeetingCode(P, code, meetingTime + dt);
    expect(await at(0)).toEqual({ ok: true });
    expect(await at(MEETING_VALID_MS)).toEqual({ ok: true });
    expect(await at(MEETING_VALID_MS + 1)).toEqual({ ok: false, reason: 'expired' });
    // a device whose clock is behind sees a code from the future: allowed up to a minute
    expect(await at(-MEETING_AHEAD_MS)).toEqual({ ok: true });
    expect(await at(-MEETING_AHEAD_MS - 1)).toEqual({ ok: false, reason: 'ahead' });
  });

  it('3. a replayed, changed or foreign meeting code is refused', async () => {
    const code = parseMeetingCode(P, meeting)!;
    // a photo of the code, used after the window
    w.advance(MEETING_VALID_MS + 1);
    expect(await checkMeetingCode(P, code, w.now())).toEqual({ ok: false, reason: 'expired' });
    // changed after signing: another role, another time, the introduction of another device
    const fresh = w.now();
    const again = await signMeetingCode(P, a.intro, 'admin', fresh, a.keys.signing.privateKey);
    const good = parseMeetingCode(P, again)!;
    expect(await checkMeetingCode(P, good, w.now())).toEqual({ ok: true });
    for (const bad of [
      { ...good, role: 'member' },
      { ...good, time: fresh + 1 },
      { ...good, introduction: { ...good.introduction, name: 'A2' } },
      { ...good, introduction: { ...good.introduction, dh: b.intro.dh } },
      { ...good, proof: code.proof },
      // the introduction of the intruder, the signature of A
      { ...good, introduction: intruder.intro },
    ]) {
      expect(await checkMeetingCode(P, bad, w.now())).toEqual({ ok: false, reason: 'changed' });
    }
    // the bytes: another app, one flipped character, another spelling
    expect(parseMeetingCode({ appId: 'beta' }, again)).toBeUndefined();
    const spelled = new TextDecoder().decode(again);
    expect(
      parseMeetingCode(P, new TextEncoder().encode(spelled.replace('"role"', '"role" '))),
    ).toBe(undefined);
    expect(parseMeetingCode(P, again.slice(0, again.length - 3))).toBeUndefined();
    // documented: inside its 120 s the code can be passed on, so a second device holding it is not refused
    w.advance(5_000);
    expect(await checkMeetingCode(P, good, w.now())).toEqual({ ok: true });
    meeting = again;
    meetingTime = fresh;
  });

  it('4. B scans the code and remembers A with the role the code names and the check code', async () => {
    const scanned = parseMeetingCode(P, meeting)!;
    expect(await checkMeetingCode(P, scanned, w.now())).toEqual({ ok: true });
    b.config = {
      ...b.config,
      direct: await known(b, scanned.introduction, scanned.role),
    };
    expect(directOf(b)[0]).toMatchObject({
      device: a.id,
      role: 'admin',
      checkCode: await checkCode(APP, a.id, a.intro),
    });
    // the same keys with the code of another device are refused when met again
    const other = rememberDevice(
      directOf(b),
      b.id,
      { ...a.intro, dh: intruder.intro.dh },
      'admin',
      SINCE,
      '0000 0000 0000 0000 0000',
    );
    expect(other).toEqual({ ok: false, reason: 'other-keys' });
  });

  it('5. A invites B: the link carries inviter, role, one-time code and A relay id; a link is read strictly', async () => {
    const made = createInvitation(
      { ...PV, voucher: TRUST.voucher },
      { ...a.intro, role: 'admin', removed: false, private: false, relayId: a.relayId },
      'admin',
      random(16),
      w.now(),
      { newName: 'B' },
    );
    if (!made.ok) throw new Error(made.reason);
    inviteB = made.invitation;
    openB = made.open;
    linkB = invitationLink(APP, PAGE, inviteB);
    expect(inviteB).toMatchObject({ from: a.intro, role: 'admin', relayId: a.relayId });
    expect(inviteB.until).toBe(w.now() + INVITATION_MS);
    expect(parseInvitation(P, linkB)).toEqual(inviteB);
    // A keeps only the open record (no inviter keys); it reads strictly and ends at `until`
    expect(parseOpenInvitation(P, JSON.parse(JSON.stringify(openB)), w.now())).toEqual(openB);
    expect(parseOpenInvitation(P, openB, inviteB.until)).toBeUndefined();
    // a member may not invite
    expect(
      createInvitation(
        { ...PV, voucher: TRUST.voucher },
        { ...b.intro, role: 'member', removed: false, private: false },
        'member',
        random(16),
        w.now(),
      ),
    ).toEqual({ ok: false, reason: 'not-allowed' });
  });

  it('6. B answers through the relay (proof by the one-time code), A takes the reply out and checks it', async () => {
    const parsed = parseInvitation(P, linkB)!;
    // B reads A relay id from the link (the meeting code does not carry it)
    b.config = { ...b.config, direct: [...noteRelayId(directOf(b), a.id, parsed.relayId!)] };
    replyB = {
      to: parsed.from.device,
      introduction: b.intro,
      proof: await invitationProof(APP, parsed, b.intro),
    };
    replyBText = replyText(APP, replyB);
    const state = startReply(
      APP,
      { to: parsed.relayId!, text: replyBText, until: parsed.until },
      w.now(),
    )!;
    const sent = await stepReply(b.client, APP, state, w.now());
    expect(sent).toMatchObject({ done: false, outcome: 'sent' });
    // the pace: asked again at once it waits
    expect(await stepReply(b.client, APP, sent.state, w.now())).toMatchObject({
      outcome: 'waited',
    });

    const taken = await collectReplies(a);
    inbox = taken.inbox;
    expect(taken.rest).toEqual([]);
    expect(taken.replies).toEqual([{ from: b.relayId, text: replyBText }]);
    const reply = parseReply(P, taken.replies[0]!.text)!;
    expect(reply).toEqual(replyB);
    const verdict = await checkReply(
      { ...PV, voucher: TRUST.voucher },
      openB,
      a.id,
      reply,
      w.now(),
      { ...a.intro, role: 'admin', removed: false, private: false },
    );
    expect(verdict).toEqual({ ok: true });
  });

  it('7. tampered invitations and replies are refused: role, code, inviter, proof, spelling', async () => {
    const raw = decodeLink(linkB);
    const checker = (reply: Reply, now = w.now()) =>
      checkReply({ ...PV, voucher: TRUST.voucher }, openB, a.id, reply, now, INVITER());
    const answer = async (inv: Invitation, who = b): Promise<Reply> => ({
      to: inv.from.device,
      introduction: who.intro,
      proof: await invitationProof(APP, inv, who.intro),
    });

    // the link has no signature: a changed role reads fine, the proof is what catches it
    const asMember = parseInvitation(P, linkOf({ ...raw, role: 'member' }))!;
    expect(asMember.role).toBe('member');
    expect(await checker(await answer(asMember))).toEqual({ ok: false, reason: 'bad-proof' });
    const asOwner = parseInvitation(P, linkOf({ ...raw, role: 'owner' }))!;
    expect(await checker(await answer(asOwner))).toEqual({ ok: false, reason: 'bad-proof' });
    // another one-time code: the proof is made with a code A does not hold
    const otherCode = parseInvitation(P, linkOf({ ...raw, code: base64url(random(16)) }))!;
    expect(await checker(await answer(otherCode))).toEqual({ ok: false, reason: 'bad-proof' });
    // an inviter replaced by the intruder (a changed link): the reply goes to someone else, A refuses it,
    // and the check code B would compare against A differs
    const swapped = parseInvitation(
      P,
      linkOf({
        ...raw,
        device: intruder.intro.device,
        name: intruder.intro.name,
        sig: intruder.intro.sig,
        dh: intruder.intro.dh,
      }),
    )!;
    expect(await checker(await answer(swapped))).toEqual({ ok: false, reason: 'wrong-inviter' });
    expect(await checkCode(APP, swapped.from.device, swapped.from)).not.toBe(
      await checkCode(APP, a.id, a.intro),
    );
    // damaged links
    expect(parseInvitation(P, linkOf({ ...raw, extra: 1 }))).toBeUndefined();
    expect(parseInvitation(P, linkOf({ ...raw, code: 'short' }))).toBeUndefined();
    expect(parseInvitation(P, linkOf({ ...raw, until: -1 }))).toBeUndefined();
    expect(parseInvitation({ appId: 'beta' }, linkB)).toBeUndefined();
    expect(parseInvitation(P, linkB.slice(0, -4))).toBeUndefined();
    expect(parseInvitation(P, `${linkB}A`)).toBeUndefined();
    expect(parseInvitation(P, linkOf({ ...raw }).replace('#join=', '#x='))).toBeUndefined();
    // a changed reply: name, keys, proof, the inviter it names
    const name = { ...replyB, introduction: { ...replyB.introduction, name: 'B2' } };
    const keys = { ...replyB, introduction: { ...replyB.introduction, dh: intruder.intro.dh } };
    const zero = { ...replyB, proof: base64url(new Uint8Array(32)) };
    for (const bad of [name, keys, zero]) {
      expect(await checker(bad)).toEqual({ ok: false, reason: 'bad-proof' });
    }
    expect(await checker({ ...replyB, to: b.id })).toEqual({ ok: false, reason: 'wrong-inviter' });
    expect(await checker({ ...replyB, introduction: a.intro })).toEqual({
      ok: false,
      reason: 'own-device',
    });
    // a proof of another introduction does not carry over to the intruder
    expect(await checker({ ...replyB, introduction: intruder.intro })).toEqual({
      ok: false,
      reason: 'bad-proof',
    });
    // a reply text that is damaged is no reply, and a reply text that cannot travel is not sent
    expect(parseReply(P, replyBText.slice(1))).toBeUndefined();
    expect(parseReply(P, `${replyBText}=`)).toBeUndefined();
    expect(parseReply({ appId: 'beta' }, replyBText)).toBeUndefined();
    expect(encodeInviteReply(APP, 'not base64url!')).toBeUndefined();
    // the invitation ends at `until`, a day after it was made
    expect(await checker(replyB, inviteB.until - 1)).toEqual({ ok: true });
    expect(await checker(replyB, inviteB.until)).toEqual({ ok: false, reason: 'expired' });
    expect(
      await checkReply(
        { ...PV, voucher: TRUST.voucher },
        undefined,
        a.id,
        replyB,
        w.now(),
        INVITER(),
      ),
    ).toEqual({ ok: false, reason: 'no-invitation' });
    // the inviter lost the right to invite meanwhile
    expect(
      await checkReply({ ...PV, voucher: TRUST.voucher }, openB, a.id, replyB, w.now(), {
        ...a.intro,
        role: 'member',
        removed: false,
        private: false,
      }),
    ).toEqual({ ok: false, reason: 'not-allowed' });
  });

  it('8. A enters B (relay id from the relay itself) and both sync: B holds the log and trusts A', async () => {
    const added = addDevice(
      a.replica,
      TRUST,
      replyB.introduction,
      openB.role,
      { time: 1, by: a.name },
      { relayId: b.relayId },
    );
    if (!added.ok) throw new Error(added.reason);
    a.replica = added.replica;
    await rounds(w, 8, [a, b]);
    expect(trustedOf(a)).toEqual([`${b.id}:admin`]);
    expect(trustedOf(b)).toEqual([`${a.id}:admin`]);
    expect([...last(a).peers]).toEqual([b.id]);
    expect([...last(b).peers]).toEqual([a.id]);
    expect(listOf(b)).toBe(listOf(a));
    // B holds A's signed entry of B: the log is the same on both
    expect(JSON.stringify(Object.entries(b.replica.vector).sort())).toBe(
      JSON.stringify(Object.entries(a.replica.vector).sort()),
    );
  });

  let inviteC: Invitation;
  let openC: OpenInvitation;
  let replyC: Reply;

  it('9. B vouches: it invites C as a member, enters A for C and takes C in after the proof', async () => {
    const made = createInvitation(
      { ...PV, voucher: TRUST.voucher },
      entryOf(b),
      'member',
      random(16),
      w.now(),
      { newName: 'C' },
    );
    if (!made.ok) throw new Error(made.reason);
    inviteC = made.invitation;
    openC = made.open;
    expect(inviteC.relayId).toBe(b.relayId);
    const parsed = parseInvitation(P, invitationLink(APP, PAGE, inviteC))!;
    // C met B only through the link; the app names the inviter's role (the link carries only C's role)
    c.config = { ...c.config, direct: await known(c, parsed.from, 'admin', parsed.relayId) };
    replyC = {
      to: parsed.from.device,
      introduction: c.intro,
      proof: await invitationProof(APP, parsed, c.intro),
    };
    const state = startReply(
      APP,
      { to: parsed.relayId!, text: replyText(APP, replyC), until: parsed.until },
      w.now(),
    )!;
    expect(await stepReply(c.client, APP, state, w.now())).toMatchObject({ outcome: 'sent' });
    const taken = await collectReplies(b);
    expect(taken.replies.map((r) => r.from)).toEqual([c.relayId]);
    const reply = parseReply(P, taken.replies[0]!.text)!;
    expect(
      await checkReply({ ...PV, voucher: TRUST.voucher }, openC, b.id, reply, w.now(), entryOf(b)),
    ).toEqual({ ok: true });
    // C is a member: its role does not vouch
    const withC = addDevice(
      b.replica,
      TRUST,
      reply.introduction,
      openC.role,
      { time: 1, by: b.name },
      { relayId: c.relayId },
    );
    if (!withC.ok) throw new Error(withC.reason);
    // and B enters A for the newcomer: C met only B, so A is trusted only through B's entry
    const withA = addDevice(
      withC.replica,
      TRUST,
      a.intro,
      'admin',
      { time: 1, by: b.name },
      { relayId: a.relayId },
    );
    if (!withA.ok) throw new Error(withA.reason);
    b.replica = withA.replica;
  });

  it('10. trust is derived identically on all three devices, and so is the device list', async () => {
    await rounds(w, 14);
    const wanted = [a.id, b.id, c.id].sort();
    for (const m of [a, b, c]) {
      const ids = last(m)
        .trust.trusted.map((d) => d.device)
        .concat(m.id)
        .sort();
      expect(ids).toEqual(wanted);
      expect(last(m).trust.removed).toEqual([]);
      expect(last(m).dropped).toEqual({});
    }
    // everybody sees the same roles for the same devices (a device does not list itself)
    const role = (m: Member, d: Member) =>
      last(m).trust.trusted.find((t) => t.device === d.id)?.role;
    for (const m of [a, b, c]) {
      for (const d of [a, b, c].filter((x) => x !== m)) {
        expect(role(m, d)).toBe(d === c ? 'member' : 'admin');
      }
    }
    expect([...last(a).peers].sort()).toEqual([b.id, c.id].sort());
    expect([...last(c).peers].sort()).toEqual([a.id, b.id].sort());
    expect(listOf(b)).toBe(listOf(a));
    expect(listOf(c)).toBe(listOf(a));
    expect(trustedOf(a).length).toBe(2);
  });

  it('11. a used code: the package keeps no ledger, the entry and the relay inbox are what protect', async () => {
    const pv = { ...PV, voucher: TRUST.voucher };
    // the same reply again is still a valid proof (the app marks the invitation as used)
    expect(await checkReply(pv, openB, a.id, replyB, w.now(), INVITER())).toEqual({ ok: true });
    // entering the same device again changes nothing
    const again = addDevice(
      a.replica,
      TRUST,
      replyB.introduction,
      openB.role,
      { time: 1, by: a.name },
      { relayId: b.relayId },
    );
    expect(again).toEqual({ ok: true, replica: a.replica });
    // the same id with other keys is refused by the entry
    const sameId = { ...replyB.introduction, dh: intruder.intro.dh };
    expect(
      addDevice(a.replica, TRUST, sameId, 'admin', { time: 1, by: a.name }, { relayId: b.relayId }),
    ).toEqual({ ok: false, reason: 'other-keys' });
    // the inbox: this exact text from this sender is not taken twice in the window
    const resend = encodeInviteReply(APP, replyBText)!;
    const sentAgain = await b.client.drop([{ device: a.relayId, content: resend }]);
    expect(sentAgain.ok).toBe(true);
    const second = await collectReplies(a, inbox);
    expect(second.replies).toEqual([]);
    expect(second.rest).toEqual([]);
    // a device that got hold of the link has the code: its proof passes, and the package says ok.
    // The damage is one more device of that role, which the app's ledger (one use per code) prevents.
    const stolen = {
      to: a.id,
      introduction: intruder.intro,
      proof: await invitationProof(APP, inviteB, intruder.intro),
    };
    expect(await checkReply(pv, openB, a.id, stolen, w.now(), INVITER())).toEqual({ ok: true });
    // other limits of the inbox: five different texts per sender and window are taken, the sixth is not
    let box: ReplyInbox = { taken: [] };
    const texts: string[] = [];
    for (let i = 0; i < 6; i += 1) {
      const d = await dev(`Extra ${i}`);
      texts.push(
        replyText(APP, {
          to: a.id,
          introduction: d.intro,
          proof: await invitationProof(APP, inviteB, d.intro),
        }),
      );
    }
    for (const t of texts) {
      const dropped = await c.client.drop([
        { device: a.relayId, content: encodeInviteReply(APP, t)! },
      ]);
      expect(dropped.ok).toBe(true);
      const got = await collectReplies(a, box);
      box = got.inbox;
      expect(got.replies.length).toBe(texts.indexOf(t) < 5 ? 1 : 0);
      w.advance(1000);
    }
    // and nothing came into the log: the list is still the three devices (A entered by B)
    expect(
      listDevices(a.replica, TRUST)
        .map((d) => d.device)
        .sort(),
    ).toEqual([a.id, b.id, c.id].sort());
  });

  it('12. sync works end to end: a write on C reaches A and B, and a write on A reaches C', async () => {
    note(c, 'n1', 'from c');
    note(a, 'n2', 'from a');
    note(b, 'n3', 'from b');
    await rounds(w, 12);
    for (const m of [a, b, c]) {
      expect(text(m, 'n1')).toBe('from c');
      expect(text(m, 'n2')).toBe('from a');
      expect(text(m, 'n3')).toBe('from b');
      expect(notesOf(m)).toBe(notesOf(a));
      expect(last(m).dropped).toEqual({});
    }
    expect(JSON.stringify(Object.entries(c.replica.vector).sort())).toBe(
      JSON.stringify(Object.entries(a.replica.vector).sort()),
    );
  });

  it.skip('13. the relay part of the invitation (`relayInvitation`) inside the link', () => {
    // The sync driver runs on the version 1 reference relay (`serverFor`); the `e2` needs the admission
    // server (`serverForR2`) and a signer in every client. Covered by tests/relay/invitation-flow.test.ts.
  });
});
