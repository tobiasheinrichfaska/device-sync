import { isUint8Array } from '../core/bytes.ts';
import { isAppId } from '../core/appid.ts';
import { allowsOnly, guarded, swallowThenable } from '../core/hook.ts';
import { FORMAT_VERSION, base64url, fromBase64url, marker } from '../core/index.ts';
import { resolveValidators } from './ids.ts';
import type { DeviceEntry, Introduction, ProtocolOptions, Voucher } from './types.ts';
import {
  decodeUtf8,
  isCode,
  isCount,
  isPlain,
  isProof,
  parseIntroduction,
  parseJson,
} from './wire.ts';

/** An invitation lives 24 hours. */
export const INVITATION_MS = 24 * 60 * 60 * 1000;
const FRAGMENT = '#join=';
const MAX_PAYLOAD = 2000;
const MAX_TEXT = 4000;
const utf8 = new TextEncoder();

/** The invitation as the new device sees it (after `#join=` in a link, a pasted text or a scanned code). */
export interface Invitation {
  /** The inviting device. */
  readonly from: Introduction;
  readonly role: string;
  /** One-time code: 16 random bytes, base64url. Only the inviter keeps it besides the link. */
  readonly code: string;
  /** Valid until (ms since 1970); at this instant it is over. */
  readonly until: number;
  /** The name the inviter suggests for the new device. */
  readonly newName?: string;
  /** The inviter's relay id, so the answer can go there. */
  readonly relayId?: string;
  /**
   * The relay's own invitation (`e2`, 10 minutes, once): the new device takes it in at the relay as its
   * access. It must satisfy the app's `relayInvitation` validator for this role and inviter, else the
   * whole invitation is refused.
   */
  readonly relayInvitation?: string;
  readonly private?: true;
}

/** What the inviting device keeps until the new device answers (never leaves it). */
export interface OpenInvitation {
  readonly role: string;
  readonly code: string;
  readonly until: number;
  readonly private?: true;
}

/** The answer of the new device. */
export interface Reply {
  /** The inviting device the answer is for. */
  readonly to: string;
  readonly introduction: Introduction;
  readonly proof: string;
}

export type InviteError =
  | 'not-allowed'
  | 'bad-inviter'
  | 'bad-random'
  | 'bad-time'
  | 'bad-role'
  | 'bad-name'
  | 'private-role'
  | 'bad-relay-invitation'
  | 'too-large';

export type Creation =
  | { readonly ok: true; readonly invitation: Invitation; readonly open: OpenInvitation }
  | { readonly ok: false; readonly reason: InviteError };

/**
 * A new invitation from `inviter` (its entry with its role) for a device of `role`. Only an inviter
 * the voucher's `mayInvite` allows may invite that role (without `mayInvite`: only one that can
 * vouch). `random` = 16 random bytes (the one-time code). A private device must have a role
 * `privateRoles` allows.
 */
export function createInvitation(
  o: ProtocolOptions & { readonly voucher: Voucher },
  inviter: DeviceEntry,
  role: string,
  random: Uint8Array,
  now: number,
  extra: {
    readonly newName?: string;
    readonly private?: boolean;
    readonly relayInvitation?: string;
  } = {},
): Creation {
  const valid = resolveValidators(o.valid);
  if (!parseIntroduction(inviter, valid)) return { ok: false, reason: 'bad-inviter' };
  const allowed = allowsOnly(() =>
    o.voucher.mayInvite
      ? o.voucher.mayInvite(inviter, role)
      : o.voucher.canVouch(inviter, [inviter]),
  );
  if (!allowed) return { ok: false, reason: 'not-allowed' };
  if (!isUint8Array(random) || random.length !== 16) {
    return { ok: false, reason: 'bad-random' };
  }
  // A finite fractional clock reading is floored (as everywhere in this layer); anything else is `bad-time`.
  if (typeof now !== 'number' || !Number.isFinite(now) || now < 0) {
    return { ok: false, reason: 'bad-time' };
  }
  now = Math.floor(now);
  // the end of the invitation (`now` + 24 h) must itself be a count the readers accept
  if (!isCount(now) || !isCount(now + INVITATION_MS)) return { ok: false, reason: 'bad-time' };
  if (!valid.role(role)) return { ok: false, reason: 'bad-role' };
  if (extra.newName !== undefined && !valid.name(extra.newName)) {
    return { ok: false, reason: 'bad-name' };
  }
  const isPrivate = extra.private === true;
  if (isPrivate && !valid.privateRoles(role)) return { ok: false, reason: 'private-role' };
  const relayId =
    inviter.relayId !== undefined && valid.relayId(inviter.relayId) ? inviter.relayId : undefined;
  if (
    extra.relayInvitation !== undefined &&
    !valid.relayInvitation(extra.relayInvitation, { role, inviterRelayId: relayId })
  ) {
    return { ok: false, reason: 'bad-relay-invitation' };
  }
  const code = base64url(random);
  const until = now + INVITATION_MS;
  const invitation: Invitation = {
    from: { device: inviter.device, name: inviter.name, sig: inviter.sig, dh: inviter.dh },
    role,
    code,
    until,
    ...(extra.newName !== undefined ? { newName: extra.newName } : {}),
    ...(relayId !== undefined ? { relayId } : {}),
    ...(extra.relayInvitation !== undefined ? { relayInvitation: extra.relayInvitation } : {}),
    ...(isPrivate ? { private: true as const } : {}),
  };
  const open: OpenInvitation = {
    role,
    code,
    until,
    ...(isPrivate ? { private: true as const } : {}),
  };
  // The link must be readable again: its payload may not pass what `parseInvitation` accepts.
  if (encodedLength(invitationJson(o.appId, invitation)) > MAX_PAYLOAD) {
    return { ok: false, reason: 'too-large' };
  }
  return { ok: true, invitation, open };
}

const encodedLength = (json: string): number => base64url(utf8.encode(json)).length;

const MEMBERS = [
  'm',
  'device',
  'name',
  'sig',
  'dh',
  'role',
  'code',
  'until',
  'newName',
  'relayId',
  'relayInvitation',
  'private',
];

function invitationJson(appId: string, e: Invitation): string {
  return JSON.stringify({
    m: marker(appId, 'invite', FORMAT_VERSION),
    device: e.from.device,
    name: e.from.name,
    sig: e.from.sig,
    dh: e.from.dh,
    role: e.role,
    code: e.code,
    until: e.until,
    ...(e.newName !== undefined ? { newName: e.newName } : {}),
    ...(e.relayId !== undefined ? { relayId: e.relayId } : {}),
    ...(e.relayInvitation !== undefined ? { relayInvitation: e.relayInvitation } : {}),
    ...(e.private === true ? { private: true } : {}),
  });
}

/** The link: the page without its fragment, then `#join=` and the invitation as base64url JSON. */
export function invitationLink(appId: string, page: string, e: Invitation): string {
  const base = page.split('#')[0] ?? page;
  if (encodedLength(invitationJson(appId, e)) > MAX_PAYLOAD)
    throw new Error('invitation too large');
  const link = `${base}${FRAGMENT}${base64url(utf8.encode(invitationJson(appId, e)))}`;
  // `parseInvitation` refuses a whole text over MAX_TEXT, the page part included.
  if (link.length > MAX_TEXT) throw new Error('invitation too large');
  return link;
}

/** An invitation from a link or pasted text: strictly read, else undefined. Never throws. */
export function parseInvitation(o: ProtocolOptions, text: string): Invitation | undefined {
  try {
    if (typeof text !== 'string' || text.length > MAX_TEXT) return undefined;
    const at = text.lastIndexOf(FRAGMENT);
    if (at < 0) return undefined;
    // A pasted link may end in a line break or spaces (carrier, not content): only these four
    // ASCII characters are cut, never a byte order mark or a Unicode space.
    const payload = text.slice(at + FRAGMENT.length).replace(/[ \t\r\n]+$/, '');
    if (payload.length === 0 || payload.length > MAX_PAYLOAD) return undefined;
    if (!/^[A-Za-z0-9_-]+$/.test(payload)) return undefined;
    const json = decodeUtf8(fromBase64url(payload));
    if (json === undefined) return undefined;
    const raw = parseJson(json);
    if (!isPlain(raw) || !Object.keys(raw).every((k) => MEMBERS.includes(k))) return undefined;
    if (raw.m !== marker(o.appId, 'invite', FORMAT_VERSION)) return undefined;
    const valid = resolveValidators(o.valid);
    const from = parseIntroduction(raw, valid);
    const { role, code, until, newName, relayId, relayInvitation } = raw;
    if (!from || typeof role !== 'string' || !valid.role(role)) return undefined;
    if (!isCode(code) || !isCount(until)) return undefined;
    if (newName !== undefined && !(typeof newName === 'string' && valid.name(newName))) {
      return undefined;
    }
    if (relayId !== undefined && !(typeof relayId === 'string' && valid.relayId(relayId))) {
      return undefined;
    }
    // The relay's own invitation must fit this invitation's role and inviter: else the WHOLE invitation is refused.
    if (
      relayInvitation !== undefined &&
      !(
        typeof relayInvitation === 'string' &&
        valid.relayInvitation(relayInvitation, {
          role,
          inviterRelayId: typeof relayId === 'string' ? relayId : undefined,
        })
      )
    ) {
      return undefined;
    }
    if (raw.private !== undefined && raw.private !== true) return undefined;
    if (raw.private === true && !valid.privateRoles(role)) return undefined;
    const e: Invitation = {
      from,
      role,
      code,
      until,
      ...(typeof newName === 'string' ? { newName } : {}),
      ...(typeof relayId === 'string' ? { relayId } : {}),
      ...(typeof relayInvitation === 'string' ? { relayInvitation } : {}),
      ...(raw.private === true ? { private: true as const } : {}),
    };
    // One spelling only (no duplicate members, other order, escapes, a re-encoded payload).
    return invitationJson(o.appId, e) === json && base64url(utf8.encode(json)) === payload
      ? e
      : undefined;
  } catch {
    return undefined;
  }
}

/** What the inviter keeps, strictly read and still valid at `now` (it ends at `until`). */
export function parseOpenInvitation(
  o: ProtocolOptions,
  raw: unknown,
  now: number,
): OpenInvitation | undefined {
  return guarded(() => openInvitationOf(o, raw, now));
}

function openInvitationOf(
  o: ProtocolOptions,
  raw: unknown,
  now: number,
): OpenInvitation | undefined {
  if (!isPlain(raw)) return undefined;
  if (!Object.keys(raw).every((k) => ['role', 'code', 'until', 'private'].includes(k))) {
    return undefined;
  }
  const { role, code, until } = raw;
  const valid = resolveValidators(o.valid);
  if (typeof role !== 'string' || !valid.role(role) || !isCode(code)) return undefined;
  if (!isCount(until) || !(now < until)) return undefined;
  if (raw.private !== undefined && raw.private !== true) return undefined;
  if (raw.private === true && !valid.privateRoles(role)) return undefined;
  return { role, code, until, ...(raw.private === true ? { private: true as const } : {}) };
}

/** What the proof covers: marker, inviter, role and the new device's whole introduction. */
export function proofText(appId: string, inviter: string, role: string, neu: Introduction): string {
  const head = marker(appId, 'invite', FORMAT_VERSION);
  return `${head}|${inviter}|${role}|${neu.device}|${neu.name}|${neu.sig}|${neu.dh}`;
}

const hmacKey = (code: string, usage: KeyUsage) =>
  crypto.subtle.importKey(
    'raw',
    new Uint8Array(fromBase64url(code)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    [usage],
  );

/** The new device's proof that it holds the one-time code (HMAC-SHA-256 keyed by the code, base64url). */
export async function invitationProof(
  appId: string,
  invitation: Pick<Invitation, 'from' | 'role' | 'code'>,
  neu: Introduction,
): Promise<string> {
  const text = proofText(appId, invitation.from.device, invitation.role, neu);
  const mac = await crypto.subtle.sign(
    'HMAC',
    await hmacKey(invitation.code, 'sign'),
    utf8.encode(text),
  );
  return base64url(new Uint8Array(mac));
}

function replyJson(appId: string, r: Reply): string {
  return JSON.stringify({
    m: marker(appId, 'reply', FORMAT_VERSION),
    to: r.to,
    device: r.introduction.device,
    name: r.introduction.name,
    sig: r.introduction.sig,
    dh: r.introduction.dh,
    proof: r.proof,
  });
}

/** The answer as text (base64url JSON): the new device's introduction and its proof, for the inviter named. */
export function replyText(appId: string, r: Reply): string {
  const text = base64url(utf8.encode(replyJson(appId, r)));
  if (text.length > MAX_PAYLOAD) throw new Error('reply too large');
  return text;
}

/** An answer from a pasted text, strictly read, else undefined. Never throws. */
export function parseReply(o: ProtocolOptions, text: string): Reply | undefined {
  try {
    if (typeof text !== 'string') return undefined;
    // One spelling: the text is exactly the base64url of the reply (no white space, no byte order mark).
    const payload = text;
    if (payload.length === 0 || payload.length > MAX_PAYLOAD) return undefined;
    if (!/^[A-Za-z0-9_-]+$/.test(payload)) return undefined;
    const json = decodeUtf8(fromBase64url(payload));
    if (json === undefined) return undefined;
    const raw = parseJson(json);
    const members = ['m', 'to', 'device', 'name', 'sig', 'dh', 'proof'];
    if (!isPlain(raw) || !Object.keys(raw).every((k) => members.includes(k))) return undefined;
    if (raw.m !== marker(o.appId, 'reply', FORMAT_VERSION)) return undefined;
    const valid = resolveValidators(o.valid);
    const introduction = parseIntroduction(raw, valid);
    const { to, proof } = raw;
    if (!introduction || typeof to !== 'string' || !valid.deviceId(to) || !isProof(proof)) {
      return undefined;
    }
    const reply: Reply = { to, introduction, proof };
    return replyJson(o.appId, reply) === json && base64url(utf8.encode(json)) === payload
      ? reply
      : undefined;
  } catch {
    return undefined;
  }
}

export type ReplyCheck =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly reason:
        | 'no-invitation'
        | 'no-inviter'
        | 'inviter-not-trusted'
        | 'expired'
        | 'wrong-inviter'
        | 'own-device'
        | 'bad-introduction'
        | 'not-allowed'
        | 'already-used'
        | 'bad-proof';
    };

/** The app's record of invitations that were already taken. The app persists it; the package keeps none. */
export interface InvitationLedger {
  has(id: string): boolean;
}

/**
 * A stable id of an invitation (SHA-256 over its secret code, base64url; the code itself is not
 * stored). After `checkReply` said yes and the device was added, the app stores this id and passes its
 * ledger to the next `checkReply`, so a second device proving the same code is refused (`already-used`).
 */
export async function invitationId(open: OpenInvitation): Promise<string> {
  const text = utf8.encode(`device-sync-invitation-id\n${open.code}`);
  return base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', text)));
}

/**
 * The inviting device checks an answer against the invitation it keeps. The inviter's current entry and
 * a voucher are REQUIRED: `mayInvite` is asked again (the inviter may have lost the right meanwhile);
 * without them the answer is refused as `no-inviter` (never silently skipped). The function keeps no
 * state: pass `used` (the app's ledger, see `invitationId`) so one invitation is taken once; without it
 * a second reply with the same code also passes.
 *
 * WARNING: `inviter` is normally an entry from `listDevices`, which is the RAW record (`removed` is
 * what some device wrote last, never the derived verdict). The inviter is this device itself, and
 * `deviceStatus` of the own id is never trusted (the own id is skipped in the derivation), so it
 * cannot be used here. Pass `own` instead: the derived `Trust` (or anything with its `selfRemoved`),
 * or the verdict of the removal notice / the lock. A device that a trusted device removed is refused
 * as `inviter-not-trusted` (its `mayInvite` would still answer yes on the raw entry, and the device
 * it admits would be trusted by nobody). Without `own` nothing is checked about the inviter's standing.
 */
export async function checkReply(
  o: ProtocolOptions & { readonly voucher: Voucher },
  open: OpenInvitation | undefined,
  ownDevice: string,
  reply: Reply,
  now: number,
  inviter: DeviceEntry,
  used?: InvitationLedger,
  own?: { readonly selfRemoved: boolean },
): Promise<ReplyCheck> {
  // An invalid app id is answered as a code before any hook or ledger is asked (`proofText` would throw).
  if (!isAppId(o?.appId)) return { ok: false, reason: 'bad-proof' };
  if (!open) return { ok: false, reason: 'no-invitation' };
  if (!inviter || !o.voucher) return { ok: false, reason: 'no-inviter' };
  // `own` given but not `{ selfRemoved: boolean }` (an untyped caller still passing the old status):
  // the inviter's standing was not checked, so refuse instead of skipping the check.
  if (own !== undefined && (own === null || typeof own.selfRemoved !== 'boolean')) {
    return { ok: false, reason: 'inviter-not-trusted' };
  }
  if (own?.selfRemoved === true) {
    return { ok: false, reason: 'inviter-not-trusted' };
  }
  if (!(now < open.until)) return { ok: false, reason: 'expired' };
  if (reply.to !== ownDevice) return { ok: false, reason: 'wrong-inviter' };
  const valid = resolveValidators(o.valid);
  if (!parseIntroduction(reply.introduction, valid))
    return { ok: false, reason: 'bad-introduction' };
  if (reply.introduction.device === ownDevice) return { ok: false, reason: 'own-device' };
  const allowed = allowsOnly(() =>
    o.voucher.mayInvite
      ? o.voucher.mayInvite(inviter, open.role)
      : o.voucher.canVouch(inviter, [inviter]),
  );
  if (!allowed) return { ok: false, reason: 'not-allowed' };
  if (!isProof(reply.proof) || !isCode(open.code)) return { ok: false, reason: 'bad-proof' };
  if (used) {
    // Fail closed: only an answer of exactly `false` lets the invitation through; a throw, a thenable
    // (its rejection is swallowed) or any other answer is `already-used`.
    let seen: unknown = true;
    try {
      seen = used.has(await invitationId(open));
    } catch {
      seen = true;
    }
    if (seen !== false) {
      swallowThenable(seen);
      return { ok: false, reason: 'already-used' };
    }
  }
  const text = proofText(o.appId, ownDevice, open.role, reply.introduction);
  let good = false;
  try {
    good = await crypto.subtle.verify(
      'HMAC',
      await hmacKey(open.code, 'verify'),
      new Uint8Array(fromBase64url(reply.proof)),
      utf8.encode(text),
    );
  } catch {
    good = false;
  }
  return good ? { ok: true } : { ok: false, reason: 'bad-proof' };
}
