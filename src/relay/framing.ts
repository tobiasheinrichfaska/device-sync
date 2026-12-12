// Putting a payload larger than one relay message onto the relay: a versioned frame per message,
// cut into parts, put together again strictly and within limits. This is a CONVENTION of this
// package, not part of the relay protocol (the relay sees opaque bytes; docs/relay-protocol.md,
// "Message framing"). The payload is opaque too: the app seals it before and opens it after.
//
// Frame (UTF-8 JSON, members in this order, one spelling):
//   {"m":"<app>-frame:1","t":"part","id":"<16 hex>","i":<index>,"n":<count>,"d":"<base64url>"}
import { isUint8Array } from '../core/bytes.ts';
import { base64url } from '../core/encoding.ts';
import { hasDuplicateKeys } from '../core/json.ts';
import { decodeUtf8, hasMembers, isPlain, parseJson, readBytes } from '../core/secure.ts';
import { RELAY_DEVICE_ID } from './readers.ts';
import { RELAY_LIMITS } from './limits.ts';

export const FRAME_VERSION = 1;

export interface FramingLimits {
  /** Payload bytes in one frame (before base64url). */
  readonly partBytes: number;
  /** Most parts of one payload. */
  readonly maxParts: number;
  /** Most payload bytes of one transfer. */
  readonly maxPayloadBytes: number;
  /** Incomplete transfers kept per sender; a further one pushes out the oldest. */
  readonly maxTransfersPerSender: number;
  /** Senders with an incomplete transfer; a further sender is refused until one is done or expired. */
  readonly maxSenders: number;
  /** Payload bytes held for all incomplete transfers together. */
  readonly maxBufferedBytes: number;
  /**
   * Payload bytes one sender may hold in incomplete transfers: its share of `maxBufferedBytes`, so one
   * device cannot fill the whole buffer and starve the others. Keep it at least `maxPayloadBytes`, or a
   * largest payload cannot complete.
   */
  readonly maxBufferedBytesPerSender: number;
  /** An incomplete transfer is dropped this long after its first part came. */
  readonly holdMs: number;
  /**
   * A clock that goes back by at most this much (NTP slew, a non-monotonic `Date.now`) is jitter: nothing is
   * dropped for it, and expiry is counted from the latest time seen so it is neither delayed nor refreshed.
   * A larger step back counts as "age unknown, expired" for every transfer that began after the new time.
   * Held at most a quarter of `holdMs`.
   */
  readonly clockStepBackMs: number;
}

export const FRAMING_LIMITS: FramingLimits = {
  partBytes: 40_000,
  maxParts: 210,
  maxPayloadBytes: 8_388_608,
  maxTransfersPerSender: 4,
  maxSenders: 64,
  maxBufferedBytes: 16_777_216,
  maxBufferedBytesPerSender: 8_388_608,
  holdMs: 120_000,
  clockStepBackMs: 5_000,
};

/**
 * The limits a caller gave laid over `FRAMING_LIMITS`: a member that is missing, not a safe integer above
 * zero (a fraction, `NaN`, an infinite or unsafe number, a non-number) keeps its default, so a cap can never be switched off by leaving it out (a `NaN` or
 * `undefined` makes every comparison false).
 */
export function resolveFramingLimits(given?: Partial<FramingLimits>): FramingLimits {
  const out = { ...FRAMING_LIMITS };
  if (typeof given !== 'object' || given === null) return out;
  for (const k of Object.keys(FRAMING_LIMITS) as Array<keyof FramingLimits>) {
    const v = (given as Record<string, unknown>)[k];
    if (typeof v === 'number' && Number.isSafeInteger(v) && v > 0) out[k] = v;
  }
  return out;
}

const APP_ID = /^[a-z][a-z0-9]{1,15}$/;
const TRANSFER_ID = /^[0-9a-f]{16}$/;
const utf8 = new TextEncoder();

/** The marker of the frames of an app: `<app>-frame:1`, or undefined for a bad app id. */
export function frameMark(appId: string): string | undefined {
  return typeof appId === 'string' && APP_ID.test(appId)
    ? `${appId}-frame:${FRAME_VERSION}`
    : undefined;
}

export interface Frame {
  readonly id: string;
  readonly index: number;
  readonly count: number;
  readonly data: Uint8Array;
}

const frameText = (
  mark: string,
  id: string,
  index: number,
  count: number,
  data: Uint8Array,
): string =>
  `{"m":"${mark}","t":"part","id":"${id}","i":${index},"n":${count},"d":"${base64url(data)}"}`;

export type SplitResult =
  | { readonly ok: true; readonly frames: readonly Uint8Array[] }
  | {
      readonly ok: false;
      readonly reason: 'bad-app' | 'bad-id' | 'empty' | 'too-large' | 'bad-limits';
    };

/** Cuts a payload into frames, each small enough for one relay message. `id` is 16 fresh lower-case hex digits. */
export function splitPayload(
  appId: string,
  payload: Uint8Array,
  id: string,
  limitsGiven: Partial<FramingLimits> = FRAMING_LIMITS,
): SplitResult {
  const limits = resolveFramingLimits(limitsGiven);
  const mark = frameMark(appId);
  if (mark === undefined) return { ok: false, reason: 'bad-app' };
  if (typeof id !== 'string' || !TRANSFER_ID.test(id)) return { ok: false, reason: 'bad-id' };
  if (!isUint8Array(payload) || payload.length === 0) return { ok: false, reason: 'empty' };
  if (payload.length > limits.maxPayloadBytes) return { ok: false, reason: 'too-large' };
  const count = Math.ceil(payload.length / limits.partBytes);
  if (!(limits.partBytes >= 1) || count > limits.maxParts)
    return { ok: false, reason: 'too-large' };
  const frames: Uint8Array[] = [];
  for (let i = 0; i < count; i += 1) {
    const part = payload.subarray(i * limits.partBytes, (i + 1) * limits.partBytes);
    const bytes = utf8.encode(frameText(mark, id, i, count, part));
    if (bytes.length > RELAY_LIMITS.maxContentBytes) return { ok: false, reason: 'bad-limits' };
    frames.push(bytes);
  }
  return { ok: true, frames };
}

/** A frame from message bytes, strictly (one spelling, bounded before parsing), else undefined. Never throws. */
export function readFrame(
  appId: string,
  bytes: unknown,
  limitsGiven: Partial<FramingLimits> = FRAMING_LIMITS,
): Frame | undefined {
  const limits = resolveFramingLimits(limitsGiven);
  const mark = frameMark(appId);
  if (mark === undefined || !isUint8Array(bytes)) return undefined;
  if (bytes.length === 0 || bytes.length > RELAY_LIMITS.maxContentBytes) return undefined;
  const text = decodeUtf8(bytes);
  if (text === undefined || !text.startsWith(`{"m":"${mark}","t":"part","id":"`)) return undefined;
  const raw = parseJson(text);
  if (!isPlain(raw) || !hasMembers(raw, ['m', 't', 'id', 'i', 'n', 'd'])) return undefined;
  if (hasDuplicateKeys(text)) return undefined;
  const { m, t, id, i, n, d } = raw;
  if (m !== mark || t !== 'part' || typeof id !== 'string' || !TRANSFER_ID.test(id))
    return undefined;
  if (typeof n !== 'number' || !Number.isInteger(n) || n < 1 || n > limits.maxParts)
    return undefined;
  if (typeof i !== 'number' || !Number.isInteger(i) || i < 0 || i >= n) return undefined;
  const data = readBytes(d, 1, limits.partBytes);
  if (!data) return undefined;
  // One spelling: the text must be exactly what `splitPayload` writes.
  if (text !== frameText(mark, id, i, n, data)) return undefined;
  return { id, index: i, count: n, data: Uint8Array.from(data) };
}

export type AssembleRefusal =
  | 'malformed'
  | 'bad-sender'
  | 'bad-time'
  | 'count-mismatch'
  | 'conflicting-duplicate'
  | 'too-large'
  | 'too-many-senders'
  | 'buffer-full'
  | 'sender-full';

export type AssembleResult =
  | {
      readonly kind: 'complete';
      readonly from: string;
      readonly id: string;
      readonly payload: Uint8Array;
    }
  | { readonly kind: 'pending' }
  | { readonly kind: 'duplicate' }
  | { readonly kind: 'refused'; readonly reason: AssembleRefusal };

interface Transfer {
  readonly count: number;
  readonly parts: Map<number, Uint8Array>;
  bytes: number;
  readonly startedMs: number;
  readonly order: number;
}

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * Puts the frames of each sender's transfers together. Parts may come in any order; an identical
 * repeat is ignored; a repeat with other bytes is refused (the first stays); a refusal never changes
 * the state. Only completion, expiry (`sweep`) and pushing out the oldest of a sender's transfers
 * remove anything. Time is a parameter; memory is bounded by `FramingLimits`. Cost per frame: the
 * sweep runs only when the earliest possible expiry has been reached (amortized: one full scan per
 * expiry, not per frame); a frame of a known transfer then costs one pass over that sender's own
 * transfers (at most `maxTransfersPerSender`); a new transfer on a full buffer costs one pass over
 * the held transfers per pushed-out payload (at most `maxSenders` senders), and a completing transfer
 * costs its size.
 */
export class FrameAssembler {
  private readonly senders = new Map<string, Map<string, Transfer>>();
  private held = 0;
  private counter = 0;
  /** A lower bound of the time at which anything held expires; no sweep before it. */
  private nextExpiryMs = Infinity;

  /** The latest start time of a held transfer: a clock before it was set back. */
  private latestStartMs = -Infinity;

  /** The latest time seen since the last step back; expiry is counted from it, so jitter changes nothing. */
  private maxSeenMs = -Infinity;

  private readonly limits: FramingLimits;

  constructor(
    private readonly appId: string,
    limits: Partial<FramingLimits> = FRAMING_LIMITS,
  ) {
    this.limits = resolveFramingLimits(limits);
  }

  /** Payload bytes held for incomplete transfers. */
  get bufferedBytes(): number {
    return this.held;
  }

  /** Incomplete transfers held. */
  get transferCount(): number {
    let n = 0;
    for (const transfers of this.senders.values()) n += transfers.size;
    return n;
  }

  private heldBy(from: string, except?: Transfer): number {
    let n = 0;
    for (const t of this.senders.get(from)?.values() ?? []) if (t !== except) n += t.bytes;
    return n;
  }

  private get tolerance(): number {
    return Math.min(this.limits.clockStepBackMs, Math.floor(this.limits.holdMs / 4));
  }

  /** Notes the time; true when the clock stepped back by more than the tolerance (not jitter). */
  private observe(nowMs: number): boolean {
    if (nowMs < this.maxSeenMs - this.tolerance) {
      this.maxSeenMs = nowMs;
      return true;
    }
    if (nowMs > this.maxSeenMs) this.maxSeenMs = nowMs;
    return false;
  }

  /** Drops the transfers whose first part came `holdMs` ago or longer; returns who and which. */
  sweep(nowMs: number): { readonly from: string; readonly id: string }[] {
    if (typeof nowMs !== 'number' || !Number.isFinite(nowMs)) return [];
    this.observe(nowMs);
    return this.sweepAt(nowMs);
  }

  private sweepAt(nowMs: number): { readonly from: string; readonly id: string }[] {
    const gone: { from: string; id: string }[] = [];
    const ref = this.maxSeenMs;
    const tol = this.tolerance;
    let next = Infinity;
    let latest = -Infinity;
    for (const [from, transfers] of this.senders) {
      for (const [id, t] of transfers) {
        // a clock set back by more than the jitter tolerance (a start after the clock) counts as expired: the
        // age is unknown, and a start in the future of the clock must not pin the transfer for the length of the
        // step-back. Smaller differences are jitter: age is counted from the latest time seen.
        if (t.startedMs - nowMs > tol || ref - t.startedMs >= this.limits.holdMs) {
          this.held -= t.bytes;
          transfers.delete(id);
          gone.push({ from, id });
        } else {
          next = Math.min(next, t.startedMs + this.limits.holdMs);
          latest = Math.max(latest, t.startedMs);
        }
      }
      if (transfers.size === 0) this.senders.delete(from);
    }
    this.nextExpiryMs = next;
    this.latestStartMs = latest;
    return gone;
  }

  /** Takes one frame that came from `from` (the device id the relay names) at time `nowMs`. */
  accept(from: string, frame: Uint8Array, nowMs: number): AssembleResult {
    if (typeof from !== 'string' || !RELAY_DEVICE_ID.test(from)) return refused('bad-sender');
    if (typeof nowMs !== 'number' || !Number.isFinite(nowMs)) return refused('bad-time');
    const f = readFrame(this.appId, frame, this.limits);
    if (!f) return refused('malformed');
    // Time may also run backwards (a later frame with an earlier time): then the bound still holds,
    // because it only ever moves down when a transfer starts.
    const steppedBack = this.observe(nowMs);
    if (
      steppedBack ||
      this.maxSeenMs >= this.nextExpiryMs ||
      this.latestStartMs - nowMs > this.tolerance
    )
      this.sweep(nowMs);
    const transfers = this.senders.get(from);
    const known = transfers?.get(f.id);
    if (known) {
      if (known.count !== f.count) return refused('count-mismatch');
      const have = known.parts.get(f.index);
      if (have)
        return sameBytes(have, f.data) ? { kind: 'duplicate' } : refused('conflicting-duplicate');
      if (known.bytes + f.data.length > this.limits.maxPayloadBytes) return refused('too-large');
      if (this.held + f.data.length > this.limits.maxBufferedBytes) return refused('buffer-full');
      if (this.heldBy(from) + f.data.length > this.limits.maxBufferedBytesPerSender)
        return refused('sender-full');
      known.parts.set(f.index, f.data);
      known.bytes += f.data.length;
      this.held += f.data.length;
      return known.parts.size === known.count
        ? this.finish(from, f.id, known)
        : { kind: 'pending' };
    }
    // A new transfer. Its first part alone may already be over the payload bound (custom limits with
    // `partBytes` above `maxPayloadBytes`).
    if (f.data.length > this.limits.maxPayloadBytes) return refused('too-large');
    // A single-part payload is complete at once and never occupies the buffer: it must not be refused or
    // push out another sender's transfer because of limits it does not use.
    if (f.count === 1) return { kind: 'complete', from, id: f.id, payload: f.data.slice() };
    if (!transfers && this.senders.size >= this.limits.maxSenders)
      return refused('too-many-senders');
    let victim: [string, Transfer] | undefined;
    if (transfers && transfers.size >= this.limits.maxTransfersPerSender) {
      for (const entry of transfers)
        if (!victim || entry[1].order < victim[1].order) victim = entry;
    }
    const freed = victim ? victim[1].bytes : 0;
    if (this.heldBy(from, victim?.[1]) + f.data.length > this.limits.maxBufferedBytesPerSender)
      return refused('sender-full');
    // A full buffer: fair sharing. The oldest incomplete transfer of the sender holding the most bytes
    // is pushed out, but only while that sender holds strictly more than the newcomer (counting what it
    // would then hold); otherwise the newcomer is refused. A transfer that is more than half complete
    // is never pushed out for a newcomer (it finishes or expires after `holdMs`), so a small sender
    // cannot throw away an honest large payload shortly before it completes. Planned first, so a
    // refusal changes nothing; one pass over the held transfers per pushed-out payload, no copies.
    const evict: [string, string, Transfer][] = [];
    let room = this.limits.maxBufferedBytes - (this.held - freed);
    if (room < f.data.length) {
      const mine = this.heldBy(from, victim?.[1]) + f.data.length;
      const planned = new Set<Transfer>();
      while (room < f.data.length) {
        let pick: [string, string, Transfer] | undefined;
        let most = 0;
        for (const [who, ts] of this.senders) {
          if (who === from) continue;
          let weight = 0;
          let oldest: [string, string, Transfer] | undefined;
          for (const [tid, t] of ts) {
            if (planned.has(t)) continue;
            weight += t.bytes;
            if (t.parts.size * 2 <= t.count && (!oldest || t.order < oldest[2].order)) {
              oldest = [who, tid, t];
            }
          }
          if (oldest && weight > most) {
            most = weight;
            pick = oldest;
          }
        }
        if (!pick || most <= mine) return refused('buffer-full');
        planned.add(pick[2]);
        evict.push(pick);
        room += pick[2].bytes;
      }
    }
    for (const [who, tid, t] of evict) {
      const ts = this.senders.get(who);
      ts?.delete(tid);
      if (ts && ts.size === 0) this.senders.delete(who);
      this.held -= t.bytes;
    }
    if (victim && transfers) {
      transfers.delete(victim[0]);
      this.held -= victim[1].bytes;
    }
    const t: Transfer = {
      count: f.count,
      parts: new Map([[f.index, f.data]]),
      bytes: f.data.length,
      startedMs: this.maxSeenMs,
      order: (this.counter += 1),
    };
    this.held += f.data.length;
    this.nextExpiryMs = Math.min(this.nextExpiryMs, t.startedMs + this.limits.holdMs);
    this.latestStartMs = Math.max(this.latestStartMs, t.startedMs);
    const mine = transfers ?? new Map<string, Transfer>();
    mine.set(f.id, t);
    this.senders.set(from, mine);
    return t.count === 1 ? this.finish(from, f.id, t) : { kind: 'pending' };
  }

  private finish(from: string, id: string, t: Transfer): AssembleResult {
    const payload = new Uint8Array(t.bytes);
    let at = 0;
    for (let i = 0; i < t.count; i += 1) {
      const part = t.parts.get(i) as Uint8Array;
      payload.set(part, at);
      at += part.length;
    }
    const transfers = this.senders.get(from);
    transfers?.delete(id);
    if (transfers && transfers.size === 0) this.senders.delete(from);
    this.held -= t.bytes;
    return { kind: 'complete', from, id, payload };
  }
}

const refused = (reason: AssembleRefusal): AssembleResult => ({ kind: 'refused', reason });
