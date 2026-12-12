// Making, distributing and accepting keys. A grant is an encrypted file (core layer) for ONE named
// device whose payload is signed by the issuing device's signing key (core `signText`), so a grant
// is authenticated by the signature and not only by the static agreement keys of the file. Who may
// send a grant is the trust layer's decision (`GroupTrust`). Randomness is a parameter; no clock.
import { isUint8Array } from '../core/bytes.ts';
import { base64url, fromBase64url } from '../core/encoding.ts';
import { openFile, readFileHeader, sealFile } from '../core/file.ts';
import { importPublicKey } from '../core/keys.ts';
import { marker } from '../core/markers.ts';
import { signText, verifyText } from '../core/signature.ts';
import { compareUtf8, isDeviceText } from '../core/secure.ts';
import { KEY_BYTES, deriveKeyId } from './derive.ts';
import { MAX_EPOCH, maxGrantChars, resolveGroupLimits, type GroupLimits } from './limits.ts';
import {
  addKey,
  dropRemovedSigners,
  highestEpoch,
  preferredKeyFor,
  type AddRefusal,
} from './state.ts';
import {
  grantSigText,
  grantText,
  isSetText,
  parseGrant,
  parseRequest,
  requestSigText,
  requestText,
  type GroupKey,
  type GroupState,
} from './wire.ts';

const utf8 = new TextEncoder();

/**
 * The part of the trust layer's `Trust` this layer needs: who is trusted (with the agreement key
 * and the signing key) and who is removed.
 */
export interface GroupTrust {
  readonly trusted: readonly {
    readonly device: string;
    readonly dh: string;
    readonly sig: string;
  }[];
  readonly removed: readonly string[];
  readonly selfRemoved?: boolean;
}

export interface GroupOwn {
  readonly device: string;
  readonly agreement: CryptoKeyPair;
  /** The device's signing pair: grants and rotation requests are signed with the private half. */
  readonly signing: CryptoKeyPair;
}

/** Random bytes, as a parameter (a test passes a seeded one). Must return exactly `n` bytes. */
export type RandomBytes = (n: number) => Uint8Array;

export type GroupRefusal =
  | 'bad-input'
  | 'bad-own'
  | 'bad-random'
  | 'self-removed'
  | 'epoch-exhausted'
  | 'too-many-devices'
  | 'not-a-grant'
  | 'not-a-request'
  | 'wrong-recipient'
  | 'sender-not-trusted'
  | 'cannot-open'
  | 'bad-payload'
  | 'bad-signature'
  | 'wrong-data-set'
  | 'author-removed'
  | 'not-in-audience'
  | 'bad-recipient'
  | 'too-large'
  | 'no-key'
  | 'prune-first'
  | AddRefusal;

export interface IssuedGrant {
  readonly to: string;
  /** The bytes of the encrypted file: any transport (a session message, an envelope payload) carries them. */
  readonly file: Uint8Array;
}

const filePayloadBytes = (lim: GroupLimits): number => maxGrantChars(lim) * 3;

async function sealPayload(
  appId: string,
  own: GroupOwn,
  to: { device: string; dh: string },
  text: string,
  random: RandomBytes,
  lim: GroupLimits,
): Promise<{ ok: true; file: Uint8Array } | { ok: false; reason: GroupRefusal }> {
  let iv: Uint8Array;
  try {
    iv = random(12);
  } catch {
    return { ok: false, reason: 'bad-random' };
  }
  const sealed = await sealFile({
    appId,
    own,
    to,
    payload: utf8.encode(text),
    random: iv,
    limits: { maxPlaintextBytes: filePayloadBytes(lim) },
  });
  if (sealed.ok) return sealed;
  const reason = sealed.reason;
  if (reason === 'bad-recipient' || reason === 'same-key' || reason === 'same-device') {
    return { ok: false, reason: 'bad-recipient' };
  }
  if (reason === 'bad-random' || reason === 'too-large') return { ok: false, reason };
  return { ok: false, reason: 'bad-own' };
}

/** Opens a file for this device from a device the trust layer trusts; the payload is bytes. */
async function openPayload(
  appId: string,
  own: GroupOwn,
  trust: GroupTrust,
  file: Uint8Array,
  lim: GroupLimits,
  notAFile: GroupRefusal,
): Promise<
  { ok: true; from: string; sigKey: string; text: string } | { ok: false; reason: GroupRefusal }
> {
  const limits = { maxPlaintextBytes: filePayloadBytes(lim) };
  const header = readFileHeader(appId, file, limits);
  if (!header) return { ok: false, reason: notAFile };
  if (header.to !== own.device) return { ok: false, reason: 'wrong-recipient' };
  // Before any key agreement: the sender must be a trusted, not removed device.
  const sender = trust.trusted.find((d) => d.device === header.from);
  if (!sender || trust.removed.includes(header.from)) {
    return { ok: false, reason: 'sender-not-trusted' };
  }
  const opened = await openFile({
    appId,
    own,
    from: { device: sender.device, dh: sender.dh },
    file,
    limits,
  });
  if (!opened.ok)
    return { ok: false, reason: opened.reason === 'bad-own' ? 'bad-own' : 'cannot-open' };
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(opened.payload);
  } catch {
    return { ok: false, reason: 'bad-payload' };
  }
  return { ok: true, from: header.from, sigKey: sender.sig, text };
}

/** True only for a signature of the sender's trusted signing key over exactly this text. */
async function signedBy(sigKey: string, text: string, sig: string): Promise<boolean> {
  const key = await importPublicKey(sigKey, 'sig');
  return key !== undefined && (await verifyText(key, text, sig));
}

/** Signs a grant for `to` as this device; undefined when the signing key is unusable. */
async function signedGrant(
  appId: string,
  own: GroupOwn,
  to: string,
  held: GroupKey & { readonly set: string },
): Promise<string | undefined> {
  const head = {
    set: held.set,
    epoch: held.epoch,
    author: held.author,
    from: own.device,
    to,
    kid: held.kid,
    audience: held.audience,
  };
  try {
    const sig = await signText(own.signing.privateKey, grantSigText(appId, head));
    return grantText(appId, { ...head, key: held.key, sig });
  } catch {
    return undefined;
  }
}

const sortedIds = (ids: Iterable<string>): string[] => [...new Set(ids)].sort(compareUtf8);

export type IssueResult =
  | {
      readonly ok: true;
      readonly state: GroupState;
      readonly grants: readonly IssuedGrant[];
      /** Recipients a grant could not be made for (their key is unusable). */
      readonly skipped: readonly string[];
    }
  | { readonly ok: false; readonly reason: GroupRefusal };

export interface RotateParams {
  readonly appId: string;
  readonly own: GroupOwn;
  readonly trust: GroupTrust;
  readonly state: GroupState;
  readonly random: RandomBytes;
  readonly limits?: Partial<GroupLimits>;
}

/** An app id the markers accept; checked first so `rotateGroup` answers a code, never throws. */
const appIdOk = (appId: unknown): boolean => {
  try {
    marker(appId as string, 'gkey');
    return true;
  } catch {
    return false;
  }
};

const FULL: readonly string[] = ['too-many-keys', 'epoch-full', 'epoch-jump'];

export interface RotateResult {
  readonly epoch: number;
  readonly kid: string;
}

/**
 * Makes the key of the next epoch (the highest held plus one; epoch 1 for an empty state) and one
 * grant for every trusted device. The removed devices are not in `trust.trusted`, so they get no
 * grant and are not in the audience. Use it to start a group, after a removal and on request.
 */
export async function rotateGroup(
  params: RotateParams,
): Promise<
  (IssueResult & { readonly rotated?: RotateResult }) | { ok: false; reason: GroupRefusal }
> {
  const { appId, own, trust, random } = params;
  let { state } = params;
  const lim = resolveGroupLimits(params.limits);
  if (!isDeviceText(own?.device) || !isSetText(state?.dataSet) || !appIdOk(appId))
    return { ok: false, reason: 'bad-input' };
  if (trust.selfRemoved === true || trust.removed.includes(own.device)) {
    return { ok: false, reason: 'self-removed' };
  }
  // The next epoch continues from the preferred key (keys only removed devices delivered do not count), so
  // planted high epochs neither shadow it nor push the rotation towards the epoch cap.
  const epoch = (preferredKeyFor(state, trust)?.epoch ?? highestEpoch(state)) + 1;
  if (epoch > MAX_EPOCH) return { ok: false, reason: 'epoch-exhausted' };
  let active = trust.trusted.filter(
    (d) => d.device !== own.device && !trust.removed.includes(d.device),
  );
  if (active.length + 1 > lim.maxAudience) return { ok: false, reason: 'too-many-devices' };
  let key: Uint8Array;
  try {
    key = random(KEY_BYTES);
  } catch {
    return { ok: false, reason: 'bad-random' };
  }
  if (!isUint8Array(key) || key.length !== KEY_BYTES) {
    return { ok: false, reason: 'bad-random' };
  }
  const kid = await deriveKeyId(appId, state.dataSet, epoch, key);
  // A recipient whose grant cannot be sealed (an unusable key of its own) is skipped and NOT named in the
  // audience (`needsRotation` keeps listing it as missing); the grants are then made again for the audience
  // of the remaining recipients. An unusable key of THIS device (`bad-own`) or a grant over the size bound
  // (`too-large`) refuses the whole call: no recipient is to blame.
  const skipped: string[] = [];
  let record: GroupKey;
  let grants: IssuedGrant[];
  for (;;) {
    record = {
      epoch,
      author: own.device,
      kid,
      key: base64url(key),
      audience: sortedIds([own.device, ...active.map((d) => d.device)]),
      signers: [own.device],
    };
    grants = [];
    const failed = new Set<string>();
    for (const to of active) {
      const text = await signedGrant(appId, own, to.device, { ...record, set: state.dataSet });
      if (text === undefined) return { ok: false, reason: 'bad-own' };
      const sealed = await sealPayload(appId, own, to, text, random, lim);
      if (sealed.ok) grants.push({ to: to.device, file: sealed.file });
      else if (sealed.reason === 'bad-recipient') failed.add(to.device);
      else return { ok: false, reason: sealed.reason };
    }
    if (failed.size === 0) break;
    skipped.push(...[...failed].sort());
    active = active.filter((d) => !failed.has(d.device));
  }
  let added = addKey(state, record, lim);
  if (!added.ok && FULL.includes(added.reason)) {
    // Last resort: a full state drops the keys that only removed devices delivered, nothing else.
    added = addKey(dropRemovedSigners(state, trust), record, lim);
  }
  if (!added.ok) {
    // The state is full: a rotation never evicts. The app must `pruneGroup` and try again.
    if (added.reason === 'too-many-keys' || added.reason === 'epoch-full') {
      return { ok: false, reason: 'prune-first' };
    }
    return added;
  }
  return { ok: true, state: added.state, grants, skipped, rotated: { epoch, kid } };
}

export interface IssueParams extends Omit<RotateParams, 'state'> {
  readonly state: GroupState;
  /** The devices to give the keys to (each must be trusted and not removed). */
  readonly to: readonly string[];
  /** `current`: the key `preferredKey` names. `all`: every retained key (a new device that reads old data). */
  readonly which: 'current' | 'all';
}

/**
 * Passes keys this device holds on to trusted devices that lack them (a device that joined, or one
 * that missed a grant). The audience of each forwarded key grows by the recipient, so a device that
 * checks `needsRotation` sees it was given the key. Returns the state with the grown audiences.
 */
export async function issueGrants(params: IssueParams): Promise<IssueResult> {
  const { appId, own, trust, random } = params;
  let { state } = params;
  const lim = resolveGroupLimits(params.limits);
  if (!isDeviceText(own?.device) || !appIdOk(appId)) return { ok: false, reason: 'bad-input' };
  if (trust.selfRemoved === true || trust.removed.includes(own.device)) {
    return { ok: false, reason: 'self-removed' };
  }
  const current = preferredKeyFor(state, trust);
  if (!current) return { ok: false, reason: 'no-key' };
  const targets = sortedIds(params.to);
  const recipients = targets.map((id) => trust.trusted.find((d) => d.device === id));
  if (recipients.some((r) => !r || r.device === own.device || trust.removed.includes(r.device))) {
    return { ok: false, reason: 'bad-recipient' };
  }
  // `which: 'all'` passes on only keys with a signer who is not removed (a key that only removed devices
  // delivered stays held, old data readable, but is not forwarded). `which: 'current'` passes on the
  // preferred key (`preferredKeyFor`) even if every signer of every key held is removed: the original
  // signers stay as they are (forwarding is not endorsement).
  const gone = new Set<string>(trust.removed);
  const live = (k: GroupKey): boolean => {
    const sg = k.signers ?? [];
    return sg.length === 0 || sg.some((id) => !gone.has(id));
  };
  // A key whose AUTHOR is removed is never forwarded: `acceptGrant` refuses it (`author-removed`), so the
  // audience must not grow for it (the recipient would be reported as a holder without having the key).
  // Rotate instead (`rotateGroup` makes a key authored by a live device).
  const fine = (k: GroupKey): boolean => !gone.has(k.author);
  const keys = (params.which === 'all' ? state.keys.filter(live) : [current]).filter(fine);
  const skipped: string[] = [];
  if (keys.length === 0 && recipients.length > 0) {
    return { ok: true, state, grants: [], skipped: sortedIds(targets) };
  }
  let active = recipients as { device: string; dh: string; sig: string }[];
  // One audience per held key for every grant of it (the held audience and every recipient that really
  // gets a grant), so the recipients each see the others as holders. A recipient whose grant cannot be
  // sealed (an unusable key) is skipped and NOT named in any audience (`needsRotation` keeps listing it
  // as missing); the grants are then made again with the audience of the remaining recipients.
  for (;;) {
    const audiences = new Map<GroupKey, string[]>();
    for (const held of keys) {
      const audience = sortedIds([...held.audience, ...active.map((r) => r.device)]);
      if (audience.length > lim.maxAudience) return { ok: false, reason: 'audience-full' };
      audiences.set(held, audience);
    }
    const grants: IssuedGrant[] = [];
    const failed = new Set<string>();
    for (const to of active) {
      for (const held of keys) {
        const audience = audiences.get(held) as string[];
        const text = await signedGrant(appId, own, to.device, {
          ...held,
          set: state.dataSet,
          audience,
        });
        if (text === undefined) return { ok: false, reason: 'bad-own' };
        const sealed = await sealPayload(appId, own, to, text, random, lim);
        if (!sealed.ok) {
          if (sealed.reason !== 'bad-recipient') return { ok: false, reason: sealed.reason };
          failed.add(to.device);
          break;
        }
        grants.push({ to: to.device, file: sealed.file });
      }
    }
    if (failed.size > 0) {
      skipped.push(...[...failed].sort());
      active = active.filter((r) => !failed.has(r.device));
      continue;
    }
    // A forward is not an endorsement: the held key keeps its own signers (this device is NOT added), only
    // the audience grows. Adding the issuer revived keys planted by a removed signer.
    if (active.length > 0) {
      for (const held of keys) {
        const merged = addKey(
          state,
          { ...held, audience: audiences.get(held) as string[], signers: [] },
          lim,
        );
        if (merged.ok) state = merged.state;
      }
    }
    return { ok: true, state, grants, skipped };
  }
}

export interface AcceptParams {
  readonly appId: string;
  readonly own: GroupOwn;
  readonly trust: GroupTrust;
  readonly state: GroupState;
  readonly file: Uint8Array;
  readonly limits?: Partial<GroupLimits>;
}

export type AcceptResult =
  | {
      readonly ok: true;
      readonly state: GroupState;
      readonly key: GroupKey;
      readonly change: 'added' | 'audience' | 'same';
      /** The device that sent the file (it may differ from `key.author`: forwarded keys). */
      readonly from: string;
    }
  | { readonly ok: false; readonly reason: GroupRefusal };

/**
 * Takes a grant. Checks, in this order: the file is a file of this app for this device (strict
 * read, bounded); the sender is trusted and not removed (before any key agreement); the file opens;
 * the payload is a grant naming this sender and this device, its key id matches the key, and the
 * sender's signature (trusted signing key) verifies, all before the state is touched; the payload
 * is for this data set; the author is not removed; sender, author and this
 * device are in the audience; then the state's own rules (floor, epoch jump, caps). A replayed grant
 * of a held key changes nothing.
 */
export async function acceptGrant(params: AcceptParams): Promise<AcceptResult> {
  const { appId, own, trust, file } = params;
  const lim = resolveGroupLimits(params.limits);
  if (!isDeviceText(own?.device) || !isSetText(params.state?.dataSet) || !appIdOk(appId))
    return { ok: false, reason: 'bad-input' };
  let state = params.state;
  if (trust.selfRemoved === true || trust.removed.includes(own.device)) {
    return { ok: false, reason: 'self-removed' };
  }
  const opened = await openPayload(appId, own, trust, file, lim, 'not-a-grant');
  if (!opened.ok) return opened;
  const grant = parseGrant(appId, opened.text, lim);
  if (!grant) return { ok: false, reason: 'bad-payload' };
  // The signed claims must be about this file: issuer = the sender, recipient = this device.
  if (grant.from !== opened.from) return { ok: false, reason: 'bad-payload' };
  if (grant.to !== own.device) return { ok: false, reason: 'wrong-recipient' };
  // One key derivation (bounded: a 32-byte key), then one signature check, before anything else is
  // decided and before the state is touched. The signature covers the key id, so it covers the key.
  const kid = await deriveKeyId(appId, grant.set, grant.epoch, fromBase64url(grant.key));
  if (kid !== grant.kid) return { ok: false, reason: 'bad-payload' };
  if (!(await signedBy(opened.sigKey, grantSigText(appId, grant), grant.sig))) {
    return { ok: false, reason: 'bad-signature' };
  }
  if (grant.set !== state.dataSet) return { ok: false, reason: 'wrong-data-set' };
  if (trust.removed.includes(grant.author)) return { ok: false, reason: 'author-removed' };
  if (
    !grant.audience.includes(own.device) ||
    !grant.audience.includes(opened.from) ||
    !grant.audience.includes(grant.author)
  ) {
    return { ok: false, reason: 'not-in-audience' };
  }
  const key: GroupKey = {
    epoch: grant.epoch,
    author: grant.author,
    kid,
    key: grant.key,
    audience: grant.audience,
    // The one authenticated identity of this grant: the signer (= the file's sender).
    signers: [opened.from],
  };
  // Nothing held is deleted to make room unless the add would fail otherwise (full state, full epoch, epoch
  // jump past planted keys): then, as the last resort, the keys only removed devices delivered go. Planted
  // keys of a removed signer never shadow an honest key because the preferred key ignores them
  // (`preferredKeyFor`); an honest device removed later keeps its keys readable. A replay changes nothing.
  let added = addKey(state, key, lim);
  if (!added.ok && FULL.includes(added.reason) && !trust.removed.includes(own.device)) {
    added = addKey(dropRemovedSigners(state, trust), key, lim);
  }
  if (!added.ok) return added;
  return { ok: true, state: added.state, key, change: added.change, from: opened.from };
}

export interface RotationNeed {
  readonly needed: boolean;
  /** Trusted devices that are not in the audience of the current key: give them the key (`issueGrants`). */
  readonly missing: readonly string[];
  /** Removed devices that were given the current key: rotate (`rotateGroup`). */
  readonly removedHolders: readonly string[];
}

/**
 * What the current key still needs. `needed` is true when a removed device was given it or no key is
 * held at all. The audience is the author's own claim: it finds honest mistakes (a removal that came
 * after the rotation, a device that was missed), it does not find a device a compromised author gave
 * the key to in secret.
 */
export function needsRotation(state: GroupState, trust: GroupTrust): RotationNeed {
  const current = preferredKeyFor(state, trust);
  if (!current) return { needed: true, missing: [], removedHolders: [] };
  const removedHolders = sortedIds(current.audience.filter((id) => trust.removed.includes(id)));
  const missing = sortedIds(
    trust.trusted
      .map((d) => d.device)
      .filter((id) => !current.audience.includes(id) && !trust.removed.includes(id)),
  );
  return { needed: removedHolders.length > 0, missing, removedHolders };
}

/**
 * Whether this device is the one that should rotate now: the trusted device that holds the current
 * key and has the lowest id in UTF-8 order. A hint that spares the group a rotation by every device
 * at once; if that device is offline another may rotate anyway (concurrent rotations converge).
 */
export function isRotationLead(state: GroupState, trust: GroupTrust, own: string): boolean {
  const current = preferredKeyFor(state, trust);
  if (!current || trust.removed.includes(own)) return false;
  const holders = current.audience.filter(
    (id) =>
      !trust.removed.includes(id) && (id === own || trust.trusted.some((d) => d.device === id)),
  );
  return holders.length > 0 && holders[0] === own;
}

// --- rotation request -------------------------------------------------------------------------

export interface RequestSealParams {
  readonly appId: string;
  readonly own: GroupOwn;
  readonly to: { readonly device: string; readonly dh: string };
  readonly state: GroupState;
  readonly random: RandomBytes;
  readonly limits?: Partial<GroupLimits>;
}

/** Asks one device that holds the key to rotate it. The request names the highest epoch this device holds. */
export async function sealRotationRequest(
  params: RequestSealParams,
): Promise<{ ok: true; file: Uint8Array } | { ok: false; reason: GroupRefusal }> {
  const lim = resolveGroupLimits(params.limits);
  const { appId, own, to, state, random } = params;
  if (!isDeviceText(own?.device) || !isSetText(state?.dataSet) || !appIdOk(appId))
    return { ok: false, reason: 'bad-input' };
  if (!isDeviceText(to?.device)) return { ok: false, reason: 'bad-recipient' };
  const head = { set: state.dataSet, epoch: highestEpoch(state), from: own.device, to: to.device };
  let sig: string;
  try {
    sig = await signText(own.signing.privateKey, requestSigText(appId, head));
  } catch {
    return { ok: false, reason: 'bad-own' };
  }
  return sealPayload(appId, own, to, requestText(appId, { ...head, sig }), random, lim);
}

export type RequestResult =
  | {
      readonly ok: true;
      readonly from: string;
      readonly epoch: number;
      /** The requester holds an epoch below this device's: it is behind, not asking for a rotation. */
      readonly stale: boolean;
    }
  | { readonly ok: false; readonly reason: GroupRefusal };

/** Opens a rotation request signed by a trusted device; the app decides whether to rotate (`stale` false). */
export async function openRotationRequest(
  params: Omit<AcceptParams, 'limits'> & { readonly limits?: Partial<GroupLimits> },
): Promise<RequestResult> {
  const { appId, own, trust, state, file } = params;
  const lim = resolveGroupLimits(params.limits);
  if (!isDeviceText(own?.device) || !isSetText(state?.dataSet) || !appIdOk(appId))
    return { ok: false, reason: 'bad-input' };
  const opened = await openPayload(appId, own, trust, file, lim, 'not-a-request');
  if (!opened.ok) return opened;
  const request = parseRequest(appId, opened.text);
  if (!request) return { ok: false, reason: 'bad-payload' };
  if (request.from !== opened.from) return { ok: false, reason: 'bad-payload' };
  if (request.to !== own.device) return { ok: false, reason: 'wrong-recipient' };
  if (!(await signedBy(opened.sigKey, requestSigText(appId, request), request.sig))) {
    return { ok: false, reason: 'bad-signature' };
  }
  if (request.set !== state.dataSet) return { ok: false, reason: 'wrong-data-set' };
  return {
    ok: true,
    from: opened.from,
    epoch: request.epoch,
    stale: request.epoch < highestEpoch(state),
  };
}
