// The memory of the sync layer between two steps: in RAM only, never stored. Losing it costs one
// new round per peer (nothing is resumed; the log's stand says what is still missing). One value per
// device and data set; `syncOnce` changes it in place and refuses a second call while one runs.
import {
  FrameAssembler,
  splitPayload,
  FRAMING_LIMITS,
  type FramingLimits,
} from '../relay/index.ts';
import type { Session } from '../log/index.ts';
import type { Mailbox, PostSession } from '../post/index.ts';
import type { SyncCode } from './limits.ts';
import type { Peer } from './roster.ts';

export interface Round {
  readonly id: string;
  readonly startedMs: number;
  session: Session;
  pieces: number;
  /** Frame transfer ids already taken in this round (a replayed piece is ignored). */
  readonly seen: Set<string>;
}

/** What this device remembers of one data set with one peer. */
export interface SetPeerState {
  round?: Round | undefined;
  /** Times of asks of this peer for this set that were answered or refused (sliding window). */
  asks: number[];
  /** Times this device sent an ask to this peer for this set (sliding window; keeps its own cadence below the peer's answer limit). */
  sent: number[];
  /** Round ids of asks already answered (an identical repeat is ignored). */
  answered: string[];
  /** The peer's last ask showed it ahead of this device: pull from it. */
  ahead: boolean;
  /** The last round took something or was cut: ask again at once. */
  again: boolean;
  /** The vector of this set when it last asked this peer (a change since then is news to tell). */
  askedVector?: string;
  /** When the last round ended (or failed). */
  endedMs?: number;
  /** The id of the last ask this device sent (a `behind` hint is believed only for it). */
  lastAsk?: string;
  /**
   * A round with this peer was refused with `forged:own-history`: THIS device is the problem (restored from an
   * old state). No new ask until `untilMs`; cleared by a round that ends without refusal.
   */
  selfRefused?:
    { readonly strikes: number; readonly sinceMs: number; readonly untilMs: number } | undefined;
  /**
   * Rounds with this peer were refused as `forged` (other than `forged:own-history`) in a row: after the free
   * rounds the next ask waits `untilMs` (doubling). Cleared by a round that ends without refusal.
   */
  refusedBack?:
    { readonly strikes: number; readonly sinceMs: number; readonly untilMs: number } | undefined;
  /** The peer said our stand is below its base: ask it for a snapshot when the window allows. */
  wantSnapshot: boolean;
  /** A snapshot asked for and not yet taken (or timed out). */
  snapWait?: { readonly id: string; readonly startedMs: number } | undefined;
  /** A snapshot of the awaited round that came in over `maxSnapshotsPerStep`: judged first in a later step. */
  heldSnap?: { readonly id: string; readonly snap: unknown } | undefined;
  /** When this device last asked this peer for a snapshot of this set. */
  snapAskedMs?: number;
  /** When this device last made a snapshot of this set for this peer. */
  snapMadeMs?: number;
  /** When this device last started making a snapshot of this set for this peer (made or not): the short retry window. */
  snapTriedMs?: number;
  /** A snapshot was refused for an approval reason: no new `want` until the approval state changes or `untilMs`. */
  snapBlock?:
    | {
        readonly strikes: number;
        readonly sinceMs: number;
        readonly untilMs: number;
        readonly key: string;
      }
    | undefined;
}

/** A mailbox exchange with one peer (`postStart` / `postStep`), over the exchange's own view of the mailbox. */
export interface PostRound {
  readonly id: string;
  readonly startedMs: number;
  session: PostSession;
  /** The newest envelopes the exchange works on (a bounded view of the mailbox). */
  view: Mailbox;
  pieces: number;
  readonly seen: Set<string>;
}

export interface PostPeerState {
  round?: PostRound | undefined;
  asks: number[];
  answered: string[];
  /** The mailbox check when this device last asked this peer (a changed mailbox is news to tell). */
  askedCheck?: string;
  endedMs?: number;
}

export interface PeerState {
  /** Per data set name. */
  readonly sets: Map<string, SetPeerState>;
  readonly post: PostPeerState;
}

export interface Queued {
  /** A removal notice: the one thing a removed device is sent. */
  readonly notice?: true;
  readonly frames: readonly Uint8Array[];
  readonly queuedMs: number;
  /** How long this message may wait for the relay (default `outboxMs`; a snapshot, and small messages sharing the queue with one, wait longer). */
  ttlMs?: number;
  /** A snapshot: small messages overtake it in the peer's queue (its own frames stay in order). */
  readonly bulk?: true;
  next: number;
}

export interface SyncState {
  /** True while `syncOnce` runs. */
  busy: boolean;
  readonly assembler: FrameAssembler;
  readonly peers: Map<string, PeerState>;
  readonly outbox: Map<string, Queued[]>;
  /** Until when frames count as recent activity (fast cadence). */
  busyUntil: number;
  /** Relay failures of the collect in a row. */
  failures: number;
  /** The devices whose removal counted at the last step. */
  removed: ReadonlySet<string>;
  /** Devices told of their removal (device to time), bounded by `rememberedNotices`; RAM only. */
  readonly told: Map<string, number>;
  /** Told devices that were not present at some step since (so told again after `retellMinMs`); RAM only, bounded with `told`. */
  readonly noticeLapsed: Set<string>;
  /** Told devices asked for presence only, to see a lapse (rebuilt every step). */
  noticeWatch: ReadonlyMap<string, Peer>;
  /** When a removed device was last asked for presence as a notice target (rotates the targets past the cap); RAM only, bounded. */
  readonly noticeAsked: Map<string, number>;
  /** The removed devices that may be told now, addressed by their entry's relay id (rebuilt every step). */
  noticeTargets: ReadonlyMap<string, Peer>;
  /** A removal notice proved that this device was removed: the step does nothing else any more. */
  removedProof: boolean;
  /** Totals since the state was made, by code. */
  readonly counters: Record<string, number>;
}

export function newSyncState(appId: string, framing: FramingLimits = FRAMING_LIMITS): SyncState {
  return {
    busy: false,
    busyUntil: 0,
    failures: 0,
    assembler: new FrameAssembler(appId, framing),
    peers: new Map(),
    outbox: new Map(),
    removed: new Set(),
    told: new Map(),
    noticeLapsed: new Set(),
    noticeWatch: new Map(),
    noticeAsked: new Map(),
    noticeTargets: new Map(),
    removedProof: false,
    counters: Object.create(null) as Record<string, number>,
  };
}

export const peerState = (state: SyncState, device: string): PeerState => {
  let p = state.peers.get(device);
  if (!p) state.peers.set(device, (p = { sets: new Map(), post: { asks: [], answered: [] } }));
  return p;
};

export const setPeer = (state: SyncState, device: string, set: string): SetPeerState => {
  const peer = peerState(state, device);
  let p = peer.sets.get(set);
  if (!p)
    peer.sets.set(
      set,
      (p = { asks: [], sent: [], answered: [], ahead: false, again: false, wantSnapshot: false }),
    );
  return p;
};

export const queuedFrames = (state: SyncState, device: string): number =>
  (state.outbox.get(device) ?? []).reduce((n, q) => n + q.frames.length - q.next, 0);

/** The count of every code the state has seen (a copy). */
export const totals = (state: SyncState): Record<SyncCode | string, number> => ({
  ...state.counters,
});

const hex = (bytes: Uint8Array): string =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

/** Frames of one payload with a fresh transfer id; undefined when the framing refuses it. */
export function frameOf(
  appId: string,
  payload: Uint8Array,
  random: (n: number) => Uint8Array,
  framing: FramingLimits = FRAMING_LIMITS,
): Uint8Array[] | undefined {
  const id = hex(random(8));
  const split = splitPayload(appId, payload, id, framing);
  return split.ok ? [...split.frames] : undefined;
}
