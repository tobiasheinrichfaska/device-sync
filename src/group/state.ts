import { allowsOnly } from '../core/hook.ts';
// The state of one device for one data set: the keys of every retained epoch. A plain value; every
// function returns a new one. The key of an epoch is chosen by one rule on the keys held (see
// `preferredKey`), so devices that hold the same keys choose the same key.
import { compareUtf8, isDeviceText, readBytes } from '../core/secure.ts';
import { fromBase64url } from '../core/encoding.ts';
import { deriveKeyId } from './derive.ts';
import { MAX_EPOCH, resolveGroupLimits, type GroupLimits } from './limits.ts';
import {
  compareKeys,
  isSetText,
  parseStateShape,
  stateText,
  type GroupKey,
  type GroupState,
} from './wire.ts';

export type { GroupKey, GroupState };

/** A state with no key for a data set. */
export function emptyGroupState(dataSet: string): GroupState {
  if (!isSetText(dataSet)) throw new TypeError('emptyGroupState: not a valid data set name');
  return { dataSet, floor: 0, keys: [] };
}

/** The highest epoch held, or the floor when no key is held (0 for a state that never held one). */
export const highestEpoch = (state: GroupState): number =>
  state.keys.length === 0 ? state.floor : (state.keys[state.keys.length - 1] as GroupKey).epoch;

/**
 * The key new data is encrypted under: the highest epoch; among concurrent keys of that epoch the
 * one whose author id is lowest in UTF-8 byte order. The choice depends only on the keys held, never
 * on arrival order or a clock.
 */
export function preferredKey(
  state: GroupState,
  usable?: (key: GroupKey) => boolean,
): GroupKey | undefined {
  if (usable === undefined) {
    const top = highestEpoch(state);
    return state.keys.find((k) => k.epoch === top);
  }
  // Only keys the app accepts (e.g. not by a removed author) compete; the order of `keys` is epoch, then author.
  let best: GroupKey | undefined;
  for (const k of state.keys) {
    if (allowsOnly(() => usable(k)) && (best === undefined || k.epoch > best.epoch)) best = k;
  }
  return best;
}

/**
 * The key new data is encrypted under, seen through a trust view: `preferredKey` over the keys that have at
 * least one recorded signer who is not removed (or no recorded signer at all); when there is none, over all
 * keys. Keys that only removed devices delivered stay held (old data under them stays readable) but are
 * never preferred, so a compromised signer's planted high-epoch keys cannot shadow an honest key. Depends
 * only on the keys held and the removed set, never on arrival order.
 */
export function preferredKeyFor(
  state: GroupState,
  trust: { readonly removed: readonly string[] },
  usable?: (key: GroupKey) => boolean,
): GroupKey | undefined {
  const gone = new Set<string>(Array.isArray(trust?.removed) ? trust.removed : []);
  const kept = state.keys.filter((k) => {
    const sg = k.signers ?? [];
    return sg.length === 0 || sg.some((id) => !gone.has(id));
  });
  const pool = kept.length > 0 ? { ...state, keys: kept } : state;
  return preferredKey(pool, usable);
}

/** The key with this epoch and key id, or undefined. */
export const findKey = (state: GroupState, epoch: number, kid: string): GroupKey | undefined =>
  state.keys.find((k) => k.epoch === epoch && k.kid === kid);

export type AddRefusal =
  'below-floor' | 'epoch-jump' | 'epoch-full' | 'too-many-keys' | 'audience-full';

export type AddResult =
  | {
      readonly ok: true;
      readonly state: GroupState;
      /** `added`: a key new to the state. `audience`: a held key's audience grew, its author label became a lower one or a signer was added. `same`: nothing new. */
      readonly change: 'added' | 'audience' | 'same';
    }
  | { readonly ok: false; readonly reason: AddRefusal };

const mergeIds = (a: readonly string[], b: readonly string[]): string[] =>
  [...new Set([...a, ...b])].sort(compareUtf8);

/** Keys of `epoch` that `signer` delivered, split into own (the claimed author is the signer) and forwarded. */
function signedCount(
  state: GroupState,
  epoch: number,
  signer: string,
): { readonly own: number; readonly fwd: number } {
  let own = 0;
  let fwd = 0;
  for (const k of state.keys) {
    if (k.epoch !== epoch || k.signers?.includes(signer) !== true) continue;
    if (k.author === signer) own++;
    else fwd++;
  }
  return { own, fwd };
}

/** Whether `signer` may deliver one more key of `epoch` claiming `author` (own and forwarded allowances apart). */
function signerFits(
  state: GroupState,
  epoch: number,
  signer: string,
  author: string,
  lim: GroupLimits,
): boolean {
  const c = signedCount(state, epoch, signer);
  // The stored-state reader bounds the TOTAL per signer and epoch; a later relabelling of a held key's
  // author can move it between classes, so the total is checked on every add besides the class.
  if (c.own + c.fwd >= lim.maxPerSigner + lim.maxPerSignerForwarded) return false;
  return author === signer ? c.own < lim.maxPerSigner : c.fwd < lim.maxPerSignerForwarded;
}

/**
 * Adds a key. A key held is NEVER evicted or dropped: a newcomer that would exceed a bound is refused.
 *
 * One key (epoch, key id) is one entry, whoever claims to be its author (the author is a claim of the
 * issuer, not authenticated). The same key again unites the audience (it can only grow), keeps the
 * LOWEST author claim in UTF-8 order, and unites the signers (see below), so below the bounds the
 * entry does not depend on arrival order. Different keys of one epoch are kept side by side.
 *
 * The one authenticated identity is the SIGNER of the grant (`key.signers`, set by `acceptGrant` and
 * the own rotation). A new key is refused (`epoch-full`) when the epoch holds `maxPerEpoch` keys or its
 * signer is at a cap. Two allowances per signer and epoch: `maxPerSigner` (2) keys whose claimed author
 * is the signer itself (its own rotations) and `maxPerSignerForwarded` (8) keys under any other
 * author (keys passed on). The author is a claim, so a compromised signer picks the class; it still
 * takes at most 2 + 8 = 10 of the 16 slots (`maxPerEpoch`), so two compromised signers fill an epoch and
 * one leaves 6 slots to others. A signer that is added to a held key by a repeat only counts while it
 * is under its cap (otherwise the key is simply held already). Under attack the bounds make arrival
 * order matter (which junk came first), never the loss of a key already held.
 * Pure: no signature or trust is looked at here.
 */
export function addKey(state: GroupState, key: GroupKey, limits?: Partial<GroupLimits>): AddResult {
  const lim = resolveGroupLimits(limits);
  if (key.epoch < state.floor) return { ok: false, reason: 'below-floor' };
  const same = state.keys.find((k) => k.epoch === key.epoch && k.kid === key.kid);
  if (same) {
    const author = compareUtf8(key.author, same.author) < 0 ? key.author : same.author;
    const audience = mergeIds(same.audience, key.audience);
    const held = same.signers ?? [];
    const extra = (key.signers ?? []).filter(
      (sg) => !held.includes(sg) && signerFits(state, key.epoch, sg, author, lim),
    );
    // At most `maxPerEpoch` signers are listed per key (bookkeeping only; keeps the state small).
    const room = Math.max(lim.maxPerEpoch - held.length, 0);
    const signers = extra.length === 0 || room === 0 ? held : mergeIds(held, extra.slice(0, room));
    if (
      author === same.author &&
      audience.length === same.audience.length &&
      signers.length === held.length
    ) {
      return { ok: true, state, change: 'same' };
    }
    if (audience.length > lim.maxAudience) return { ok: false, reason: 'audience-full' };
    const updated: GroupKey = {
      ...same,
      author,
      audience,
      ...(signers.length > 0 ? { signers } : {}),
    };
    const keys = state.keys.map((k) => (k === same ? updated : k)).sort(compareKeys);
    return { ok: true, change: 'audience', state: { ...state, keys } };
  }
  // The jump is measured from the highest epoch held; a state without a key (new device, or a floor
  // only) is bounded by an absolute ceiling above its floor, so a first grant cannot sit at the top.
  const ceiling =
    state.keys.length > 0
      ? highestEpoch(state) + lim.maxEpochJump
      : state.floor + lim.maxFirstEpoch;
  if (key.epoch > ceiling) return { ok: false, reason: 'epoch-jump' };
  if (state.keys.length >= lim.maxKeys) return { ok: false, reason: 'too-many-keys' };
  if (state.keys.filter((k) => k.epoch === key.epoch).length >= lim.maxPerEpoch) {
    return { ok: false, reason: 'epoch-full' };
  }
  for (const sg of key.signers ?? []) {
    if (!signerFits(state, key.epoch, sg, key.author, lim)) {
      return { ok: false, reason: 'epoch-full' };
    }
  }
  const keys = [...state.keys, key].sort(compareKeys);
  return { ok: true, change: 'added', state: { ...state, keys } };
}

/**
 * Forgets the keys of epochs below `keepFrom` and refuses them from now on (the floor). The highest
 * epoch is never dropped. Data still encrypted under a dropped key can no longer be read: the app
 * prunes only when everything it keeps was re-encrypted or may be lost.
 */
export function pruneGroup(state: GroupState, keepFrom: number): GroupState {
  if (!Number.isSafeInteger(keepFrom) || keepFrom < 0) return state;
  const floor = Math.min(
    Math.max(keepFrom, state.floor),
    Math.max(highestEpoch(state), 0),
    MAX_EPOCH,
  );
  if (floor <= state.floor) return state;
  return { ...state, floor, keys: state.keys.filter((k) => k.epoch >= floor) };
}

/**
 * Drops the keys that only removed devices delivered: a key with at least one recorded signer (`signers`, the
 * devices whose signed grant brought it, authenticated) of which EVERY one is in `removed`, and whose epoch is
 * at least `fromEpoch` (default 0: all). The claimed author is not asked (it is the forwarder's claim). Keys
 * without any recorded signer stay. Unlike `pruneGroup` this may drop the highest epoch and does not raise the
 * floor: a compromised signer that planted keys at high epochs (each up to `maxEpochJump` above the last)
 * cannot make a full state block the rotation after its removal. Data encrypted only under a dropped key is
 * lost, so nothing calls this unasked: `rotateGroup` does it only when the state is full, `acceptGrant` only
 * when it is full or such a key would shadow the incoming (lower) epoch. An app can also call it itself.
 */
export function dropRemovedSigners(
  state: GroupState,
  trust: { readonly removed: readonly string[] },
  fromEpoch = 0,
): GroupState {
  if (!Array.isArray(trust?.removed) || trust.removed.length === 0) return state;
  const gone = new Set<string>(trust.removed);
  const keys = state.keys.filter((k) => {
    const sg = k.signers ?? [];
    return !(k.epoch >= fromEpoch && sg.length > 0 && sg.every((id) => gone.has(id)));
  });
  return keys.length === state.keys.length ? state : { ...state, keys };
}

/** The state as text (compact JSON, one spelling). Holds SECRET keys: the app protects the text. */
export const storeGroupState = (appId: string, state: GroupState): string =>
  stateText(appId, state);

/** A stored state read strictly (also derives and so checks the key ids); undefined for anything else. */
export async function readGroupState(
  appId: string,
  text: unknown,
  limits?: Partial<GroupLimits>,
): Promise<GroupState | undefined> {
  const shape = parseStateShape(appId, text, limits);
  if (!shape) return undefined;
  const keys: GroupKey[] = [];
  for (const k of shape.keys) {
    if (!isDeviceText(k.author) || readBytes(k.key, 32, 32) === undefined) return undefined;
    const kid = await deriveKeyId(appId, shape.dataSet, k.epoch, fromBase64url(k.key));
    keys.push({ ...k, kid });
  }
  return { dataSet: shape.dataSet, floor: shape.floor, keys };
}
