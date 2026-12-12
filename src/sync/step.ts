import { isUint8Array } from '../core/bytes.ts';
import { allowsOnly } from '../core/hook.ts';
// One step of the sync driver. The app calls `syncOnce` when it likes (a timer, a poll loop, a
// visibility change); the step reads the clock only from its parameter, keeps no timer and never
// loops: collect, judge, answer, ask, drop, report.
//
// What is enforced here, not left to the caller (docs/sync.md):
//  - recipients come from the trust layer (`Trust.trusted`), never from the caller; a removed,
//    untrusted or unknown device gets nothing, and what was queued for it is dropped;
//  - what comes in is filtered at the transport, before any merge: first by the relay id (a bound on
//    what is assembled), then by the sender named in the file and the key that opens it;
//  - the sender is the device whose agreement key opens the file, never the relay's `from`.
import {
  openFile,
  readFileHeader,
  sealFile,
  type DeviceKeys,
  type Envelope,
} from '../core/index.ts';
import {
  deviceNeverErase,
  computeTrust,
  deviceKeySource,
  resolveValidators,
  type KnownDevice,
  type NoticeVerdict,
  type Trust,
  type TrustOptions,
  judgeRemovalNotice,
  looksLikeRemovalNotice,
  readRemovalNotice,
  removalNotice,
  writeRemovalNotice,
} from '../trust/index.ts';
import { channelKeys } from '../channel/keys.ts';
import {
  EMPTY_MAILBOX,
  addEnvelopes,
  applyReceipts,
  mailboxCheck,
  postDone,
  postStart,
  postStep,
  pruneMailbox,
  readPostMessage,
  readReceipts,
  resolvePostLimits,
  type Mailbox,
} from '../post/index.ts';
import {
  catchUp,
  emptyReplica,
  insertSignatures,
  needsSnapshot,
  onSyncMessage,
  receiveJudged,
  seen,
  signOwnChanges,
  snapshot as makeSnapshot,
  startSession,
  type ApprovalOptions,
  type JudgeOptions,
  type Limits as LogLimits,
  type Replica,
  type SessionOptions,
  type Snapshot,
  type SyncMessage,
  type VersionVector,
} from '../log/index.ts';
import {
  FRAMING_LIMITS,
  RECOMMENDED_POLL,
  type CollectAllValue,
  type CollectedMessage,
  type DropResult,
  type DropValue,
  type RelayFailure,
  type RelayResult,
} from '../relay/index.ts';
import type { RelayClient } from '../relay/index.ts';
import { resolveSyncLimits, type SyncCode, type SyncLimits } from './limits.ts';
import { isDivergenceRefusal, readDirect, type Divergence } from './file.ts';

/** A peer and set whose rounds are refused as `forged:own-history` (this device was restored from an old state). */
const OWN_HISTORY = 'forged:own-history';
/** Refusal reasons that judge a valid signed change by the app's rules: not the fault of whoever relayed it. */
const POLICY_REFUSALS: ReadonlySet<string> = new Set([
  'not-allowed',
  'delete-not-allowed',
  'never-erase',
  'field-rules',
  'redacted-without-deletion',
]);

export interface Restored {
  readonly peer: string;
  readonly set: string;
  /** Refusals in a row. */
  readonly strikes: number;
}
import { elapsed, noteLapses, noticeTargetsOf, noticeWatchOf, rememberTold } from './notice.ts';
import { buildRoster, type Peer, type Roster } from './roster.ts';
import {
  frameOf,
  peerState,
  queuedFrames,
  setPeer,
  type PeerState,
  type Queued,
  type Round,
  type SetPeerState,
  type SyncState,
} from './state.ts';
import type { PostConfig, SetConfig, SnapshotConfig, SyncHeld } from './sets.ts';
import {
  isSetName,
  trustNamesOk,
  looksLikePacket,
  readPacket,
  writeBehindPacket,
  writePacket,
  writePostPacket,
  writeSnapshotPacket,
  writeWantPacket,
  ownEntry,
} from './wire.ts';

/** What the step needs from the relay client (a `RelayClient` is one; a test may wrap it). */
export type SyncRelay = Pick<RelayClient, 'deviceId' | 'collectAll' | 'drop'>;

export interface SyncConfig {
  /** App id, data set, strategy for who may vouch, validators: the trust layer's options. */
  readonly trust: TrustOptions;
  /** This device: its id and its keys (signing signs its own changes, agreement seals and opens files). */
  readonly own: { readonly device: string; readonly keys: DeviceKeys };
  readonly relay: SyncRelay;
  /** The devices met in person (the roots of the trust derivation); a function is asked on every step. */
  readonly direct: readonly KnownDevice[] | (() => readonly KnownDevice[]);
  /** Random bytes (exactly `n`): a parameter, never read from a global. */
  readonly random: (n: number) => Uint8Array;
  /** The app's hooks of the log layer (who may write, final deletion, quota, special cases). */
  readonly judge?: Pick<
    JudgeOptions,
    'mayWrite' | 'allowFinalDelete' | 'quota' | 'special' | 'rights'
  >;
  /** Hold back until approved (`docs/approval.md`). */
  readonly approval?: ApprovalOptions;
  readonly limits?: Partial<SyncLimits>;
  /** Overrides of the log layer's limits (not the round budget, which `limits` sets). */
  readonly log?: Partial<LogLimits>;
  /**
   * More data sets besides the main one (`trust.dataSet`), by name, with the app's rules for each. A set
   * that is registered here is exchanged with every peer its `mayExchange` allows; its replica comes in
   * `held.sets` and goes out in `SyncResult.sets`. A set not registered is refused (`unknown-set`).
   */
  readonly sets?: Readonly<Record<string, SetConfig>>;
  /** Envelope traffic: with it the mailbox travels with the sync (`held.mailbox`); without it none does. */
  readonly post?: PostConfig;
  /**
   * Snapshot catch-up for a device that is far behind peers that pruned their logs (`needsSnapshot`,
   * `Replica.base`). Off without it. With it this device answers a `want` with a snapshot of its own
   * replica, asks for one when a peer says its stand is below the peer's base, and takes one only from
   * a peer `trustProducer` accepts.
   */
  readonly snapshot?: SnapshotConfig;
}

/** A replica that started from (or moved forward with) a peer's snapshot at a step. */
export interface CaughtUp {
  readonly set: string;
  /** The producer: the trusted peer that sent it. */
  readonly from: string;
  /** Retained changes the replica did not hold and took in. */
  readonly added: number;
}

export interface SyncEvent {
  readonly code: SyncCode;
  readonly device?: string;
  /** A short code of the cause (a refusal reason of the log, a relay kind), never a sentence. */
  readonly detail?: string;
}

export interface PassedFile {
  /** The trusted device whose key opened the file. */
  readonly from: string;
  /** The file as received (for example a key grant: hand it to `acceptGrant`). */
  readonly file: Uint8Array;
}

export interface SyncReport {
  /** The derived trust this step worked with (at its end). */
  readonly trust: Trust;
  /** This device's own removal counts: the step did nothing else. */
  readonly selfRemoved: boolean;
  /**
   * The verdict of a removal notice judged at this step (at most `maxNoticesPerStep` per peer and `maxNoticesPerStepTotal` in all are judged; the
   * proof wins): `selfRemoved` true means a trusted device removed THIS device. Feed it to the lock:
   * `lockRemovedBy(lock, report.notice)`.
   */
  readonly notice?: NoticeVerdict;
  /** Removed devices that were told of their removal at this step (the relay took every frame). */
  readonly told: readonly string[];
  /** Devices whose removal counted for the first time at this step (their keys may need rotating). */
  readonly newlyRemoved: readonly string[];
  /** Devices the step exchanges with: trusted, with a usable relay id. */
  readonly peers: readonly string[];
  /** Peers the relay said are present (collected within 30 s). */
  readonly present: readonly string[];
  readonly collected: number;
  /** Changes merged into the replica by this step. */
  readonly applied: number;
  /** Frames the relay took, and messages (one sealed packet or file) completed. */
  readonly framesSent: number;
  readonly messagesSent: number;
  /** What was dropped at the transport this step, by code. */
  readonly dropped: Readonly<Record<string, number>>;
  /** Files of trusted devices that are not sync packets. */
  readonly passed: readonly PassedFile[];
  /**
   * Peers whose content was refused at this step because its history differs from the one held here
   * (`diverged:tip-mismatch` or `forged:equivocation`, in a round we asked for or one we were asked). Such a
   * peer is cut off from this device until the device whose history differs is dealt with: docs/sync.md
   * "Diverged". Also an event `diverged` per case.
   */
  readonly diverged: readonly Divergence[];
  /**
   * Peers and sets whose rounds are refused as `forged:own-history`: this device holds an older state of its own
   * log than the peers (restored from a backup). Retrying cannot help; the asks to those peers back off
   * (`ownHistoryBackoffMs` doubling to `ownHistoryBackoffMaxMs`). Tell the user to re-enrol with a NEW device id
   * (docs/sync.md "Restored device").
   */
  readonly restored: readonly Restored[];
  /** Snapshots taken at this step (a refused one is a `snapshot-refused` event with the reason). */
  readonly caughtUp: readonly CaughtUp[];
  /** Envelopes that came into the mailbox at this step (open the ones for this device: `openChannel`). */
  readonly received: readonly Envelope[];
  /** Envelopes dropped from the mailbox at this step because an allowed receipt covered them. */
  readonly acknowledged: number;
  readonly events: readonly SyncEvent[];
  /** Something is still going on (a round, queued frames, a cut answer): call again soon. */
  readonly busy: boolean;
  /** The relay call that failed, if any (the step went on with what it had). */
  readonly relay?: { readonly kind: string; readonly class: string };
  /** The wait before the next step that the relay layer recommends (busy: 1 s, idle: 10 s). */
  readonly nextMs: number;
}

export type SyncResult =
  | {
      readonly ok: true;
      /** The main replica. */
      readonly replica: Replica;
      /** The registered sets' replicas (every registered name, changed or not). */
      readonly sets: Readonly<Record<string, Replica>>;
      /** The mailbox (pruned, with what came in; the one given when there is no `cfg.post`). */
      readonly mailbox: Mailbox;
      readonly report: SyncReport;
    }
  | { readonly ok: false; readonly reason: 'busy' | 'not-enrolled' | 'bad-input' };

const vectorKey = (v: VersionVector): string => JSON.stringify(Object.entries(v).sort());

const isAhead = (theirs: VersionVector, ours: VersionVector): boolean =>
  Object.entries(theirs).some(([device, n]) => n > seen(ours, device));

/** Frames an answer packet of `bytes` needs at most (sealing: base64url plus the file members). */
const estimateFrames = (bytes: number, part: number): number =>
  Math.max(1, Math.ceil((Math.ceil(((bytes + 16) * 4) / 3) + 700) / part));

/**
 * One step. Order: sign own changes, derive trust and the roster, drop what belongs to devices that
 * are no peers any more, collect, take in what came (filtered, opened, judged, merged), answer asks,
 * ask the present peers that are due, drop what is queued. Returns the new replica and a report;
 * never throws on relay or peer input (a failure is a code in the report). The relay's failure of a
 * call does not end the step: what can be done without it is done.
 */
/** Asks of the answerer's window this device leaves free (its own count may differ by a clock or delay). */
const ASK_MARGIN = 2;

export async function syncOnce(
  cfg: SyncConfig,
  state: SyncState,
  replica: Replica,
  nowMs: number,
  held: SyncHeld = {},
): Promise<SyncResult> {
  if (state.busy) return { ok: false, reason: 'busy' };
  if (
    !Number.isFinite(nowMs) ||
    !Number.isFinite(new Date(nowMs).getTime()) ||
    !trustNamesOk(cfg.trust) ||
    replica.device !== cfg.own.device ||
    !registryOk(cfg, held)
  ) {
    return { ok: false, reason: 'bad-input' };
  }
  state.busy = true;
  try {
    return await run({ ...cfg, random: checkedRandom(cfg.random) }, state, replica, nowMs, held);
  } catch (error) {
    // the app's randomness failed (threw or gave the wrong bytes): the step is refused, never thrown
    if (error instanceof RandomFailure) return { ok: false, reason: 'bad-input' };
    throw error;
  } finally {
    state.busy = false;
  }
}

class RandomFailure extends Error {}

/** `cfg.random` that either gives `n` bytes (the first `n` of a longer answer) or fails with `RandomFailure` (caught by `syncOnce`). */
function checkedRandom(random: (n: number) => Uint8Array): (n: number) => Uint8Array {
  return (n) => {
    let out: unknown;
    try {
      out = random(n);
    } catch {
      throw new RandomFailure();
    }
    // Any byte view (also one from another realm) with at least `n` bytes: the first `n` are copied.
    if (!ArrayBuffer.isView(out) || Object.prototype.toString.call(out) !== '[object Uint8Array]')
      throw new RandomFailure();
    const view = out as Uint8Array;
    if (view.length < n) throw new RandomFailure();
    return Uint8Array.from(view.subarray(0, n));
  };
}

/** `call()`, or `fallback` when it throws or rejects. */
async function guarded<T, F>(call: () => Promise<T> | T, fallback: F): Promise<T | F> {
  try {
    return await call();
  } catch {
    return fallback;
  }
}

/**
 * A relay call whose answer is not trusted: a throw or rejection, a result that is no result, or a successful
 * value of the wrong shape becomes the failure `malformed` (class `fatal`), never an exception.
 */
async function hostileRelay<T>(
  call: () => Promise<unknown> | unknown,
  shape: (value: unknown) => T | undefined,
): Promise<RelayResult<T>> {
  const bad: RelayResult<T> = {
    ok: false,
    kind: 'malformed',
    token: null,
    status: null,
    class: 'fatal',
    retryAfterMs: null,
    attempts: 1,
  };
  // Every member is read once into a local, inside the try: a flipping getter, a Proxy or a sparse
  // array cannot make a second read differ from the first or throw out of the step.
  try {
    const r = (await call()) as { ok?: unknown; value?: unknown; kind?: unknown; class?: unknown };
    if (typeof r !== 'object' || r === null) return bad;
    const okFlag = r.ok;
    if (okFlag === true) {
      const raw = r.value;
      if (typeof raw !== 'object' || raw === null) return bad;
      const value = shape(raw);
      return value === undefined ? bad : ({ ...bad, ok: true, value } as unknown as RelayResult<T>);
    }
    if (okFlag === false) {
      const kind = r.kind;
      const cls = r.class;
      if (typeof kind === 'string' && typeof cls === 'string') {
        return { ...bad, kind, class: cls } as RelayResult<T>;
      }
    }
    return bad;
  } catch {
    return bad;
  }
}

/** The elements of an array-like answer as a fresh array, or undefined: no array, a hole or a throw; a length over `cap` is cut to the first `cap` elements. */
function copyList(value: unknown, cap: number): unknown[] | undefined {
  try {
    if (!Array.isArray(value)) return undefined;
    const n = value.length as number;
    if (!Number.isSafeInteger(n) || n < 0) return undefined;
    const out: unknown[] = [];
    for (let i = 0; i < Math.min(n, cap); i += 1) {
      if (!Object.hasOwn(value, i)) return undefined;
      out.push((value as unknown[])[i]);
    }
    return out;
  } catch {
    return undefined;
  }
}

/** The collected answer, copied once: messages `{from, content}`, `present` strings, `interrupted` `{kind, class}` or none. */
function shapeCollected(cap: number): (value: unknown) => CollectAllValue | undefined {
  return (value) => {
    try {
      const v = value as { messages?: unknown; present?: unknown; interrupted?: unknown };
      const rawMessages = copyList(v.messages, cap);
      const rawPresent = copyList(v.present, 10_000);
      const rawInterrupted = v.interrupted;
      if (!rawMessages || !rawPresent) return undefined;
      const messages: CollectedMessage[] = [];
      for (const m of rawMessages) {
        if (typeof m !== 'object' || m === null) return undefined;
        const from = (m as { from?: unknown }).from;
        const content = (m as { content?: unknown }).content;
        const age = (m as { ageMs?: unknown }).ageMs;
        if (typeof from !== 'string' || !isUint8Array(content)) return undefined;
        messages.push({
          from,
          content: Uint8Array.from(content),
          ageMs: typeof age === 'number' ? age : 0,
        });
      }
      if (!rawPresent.every((p) => typeof p === 'string')) return undefined;
      let interrupted: CollectAllValue['interrupted'];
      if (rawInterrupted !== undefined && rawInterrupted !== null && rawInterrupted !== false) {
        if (typeof rawInterrupted !== 'object') return undefined;
        const kind = (rawInterrupted as { kind?: unknown }).kind;
        const cls = (rawInterrupted as { class?: unknown }).class;
        if (typeof kind !== 'string' || typeof cls !== 'string') return undefined;
        interrupted = { kind, class: cls } as CollectAllValue['interrupted'];
      }
      return {
        messages,
        present: rawPresent as string[],
        more: false,
        ...(interrupted ? { interrupted } : {}),
      };
    } catch {
      return undefined;
    }
  };
}

/** The drop answer, copied once: per recipient `{ok, kind}` (a hole or a non-object is a refusal `malformed`). */
function shapeDropped(count: number): (value: unknown) => DropValue | undefined {
  return (value) => {
    try {
      const raw = (value as { results?: unknown }).results;
      if (!Array.isArray(raw)) return undefined;
      const results: DropResult[] = [];
      for (let i = 0; i < count; i += 1) {
        let item: unknown;
        try {
          item = Object.hasOwn(raw, i) ? (raw as unknown[])[i] : undefined;
        } catch {
          item = undefined;
        }
        let ok = false;
        let kind = 'malformed';
        try {
          if (typeof item === 'object' && item !== null) {
            const flag = (item as { ok?: unknown }).ok;
            const k = (item as { kind?: unknown }).kind;
            if (flag === true) ok = true;
            else if (typeof k === 'string') kind = k;
          }
        } catch {
          ok = false;
        }
        results.push(
          (ok
            ? { device: '', ok: true, present: false }
            : { device: '', ok: false, kind }) as DropResult,
        );
      }
      return { results, byDevice: Object.create(null) as DropValue['byDevice'] };
    } catch {
      return undefined;
    }
  };
}

/** The registry is well-formed: names of one spelling, not the main set, at most `maxSets`; held replicas are this device's. */
function registryOk(cfg: SyncConfig, held: SyncHeld): boolean {
  const names = Object.keys(cfg.sets ?? {});
  if (names.length > resolveSyncLimits(cfg.limits).maxSets) return false;
  if (names.some((n) => !isSetName(n) || n === cfg.trust.dataSet)) return false;
  return Object.entries(held.sets ?? {}).every(
    ([n, r]) => names.includes(n) && r.device === cfg.own.device,
  );
}

interface SetCtx {
  readonly name: string;
  readonly isMain: boolean;
  replica: Replica;
  judged: JudgeOptions;
  readonly options: SessionOptions;
  readonly config: SetConfig | undefined;
}

async function run(
  cfg: SyncConfig,
  state: SyncState,
  start: Replica,
  now: number,
  held: SyncHeld,
): Promise<SyncResult> {
  const { appId, dataSet } = cfg.trust;
  const lim = resolveSyncLimits(cfg.limits);
  // how long an asker waits for a snapshot: the longest one it takes (frames over steps at the cadence) plus a round
  const snapWaitMs =
    Math.ceil(lim.maxSnapshotFrames / bulkFramesPerStep(lim)) * lim.snapshotCadenceMs + lim.roundMs;
  const ownRelay = await guarded(() => cfg.relay.deviceId(), undefined);
  if (typeof ownRelay !== 'string') return { ok: false, reason: 'not-enrolled' };
  const own = cfg.own;
  const valid = resolveValidators(cfg.trust.valid);
  const first = readDirect(cfg);
  if (first === undefined) return { ok: false, reason: 'bad-input' };
  // `direct` is read ONCE per step: a per-step snapshot (a device met in person during a step counts from the next).
  const directNow = (): readonly KnownDevice[] => first;

  const dropped: Record<string, number> = Object.create(null) as Record<string, number>;
  const events: SyncEvent[] = [];
  const divergedMap = new Map<string, Divergence>();
  const noteDiverged = (peer: string, set: string, reason: string, subject?: string): void => {
    divergedMap.set(`${peer}\n${set}\n${reason}`, {
      peer,
      set,
      reason,
      ...(subject ? { subject } : {}),
    });
  };
  const note = (code: SyncCode, device?: string, detail?: string): void => {
    dropped[code] = (dropped[code] ?? 0) + 1;
    state.counters[code] = (state.counters[code] ?? 0) + 1;
    if (events.length < lim.maxEvents) {
      events.push({
        code,
        ...(device === undefined ? {} : { device }),
        ...(detail === undefined ? {} : { detail }),
      });
    }
  };
  const count = (code: string): void => {
    dropped[code] = (dropped[code] ?? 0) + 1;
    state.counters[code] = (state.counters[code] ?? 0) + 1;
  };

  // The log's session options: the round budget is the answer budget, in both directions.
  const roundLimits = (changes: number, chars: number): Partial<LogLimits> => ({
    ...cfg.log,
    maxSessionChanges: changes,
    maxSessionChars: chars,
    maxSnapshotChars: lim.maxSnapshotChars,
    maxSnapshotChanges: lim.maxSnapshotChanges,
  });
  const optionsFor = (approval: ApprovalOptions | undefined): SessionOptions => ({
    limits: roundLimits(lim.answerChanges, lim.answerChars),
    signedOnly: true,
    deviceId: valid.deviceId,
    ...(approval ? { approval } : {}),
  });
  const parseOptions = {
    limits: roundLimits(lim.answerChanges, lim.answerChars),
    deviceId: valid.deviceId,
  };
  const postCfg = cfg.post;
  const postLim = resolvePostLimits(postCfg?.limits);
  const today = new Date(now).toISOString().slice(0, 10);

  // 1. Own changes get their signatures (an unsigned change is never sent: numbering is gapless).
  const mainReplica = insertSignatures(
    start,
    await signOwnChanges(appId, own.keys.signing.privateKey, start, dataSet),
  );
  let replica = mainReplica;

  // 2. Trust and roster, from the replica as it stands.
  let direct = directNow();
  const judge = (): JudgeOptions => ({
    appId,
    dataSet,
    ownDevice: own.device,
    neverErase: deviceNeverErase(cfg.trust.collection),
    keys: deviceKeySource({
      ...cfg.trust,
      direct,
      own: { device: own.device, publicKey: own.keys.signing.publicKey },
    }),
    ...cfg.judge,
  });
  let trust = await computeTrust(replica, direct, cfg.trust);
  let trustedFor = replica;
  let roster = buildRoster(trust, own.device, ownRelay);

  // The data sets: the main one and the registered ones (keys for the others come from the same trust).
  const ctxs = new Map<string, SetCtx>();
  ctxs.set(dataSet, {
    name: dataSet,
    isMain: true,
    replica,
    judged: judge(),
    options: optionsFor(cfg.approval),
    config: undefined,
  });
  const otherKeys = channelKeys(() => trust, {
    device: own.device,
    publicKey: own.keys.signing.publicKey,
  }).keys;
  for (const [name, config] of Object.entries(cfg.sets ?? {})) {
    const held0 = ownEntry(held.sets, name) ?? emptyReplica(own.device);
    const signed = insertSignatures(
      held0,
      await signOwnChanges(appId, own.keys.signing.privateKey, held0, name),
    );
    ctxs.set(name, {
      name,
      isMain: false,
      replica: signed,
      judged: {
        appId,
        dataSet: name,
        ownDevice: own.device,
        keys: otherKeys,
        ...config.judge,
      },
      options: optionsFor(config.approval),
      config,
    });
  }
  const mainCtx = ctxs.get(dataSet) as SetCtx;
  const aim = (): void => {
    state.noticeTargets = trust.selfRemoved
      ? new Map()
      : noticeTargetsOf(
          trust,
          roster,
          state,
          ownRelay,
          lim.maxNoticeTargets,
          now,
          lim.retellMs,
          lim.retellMinMs,
        );
    state.noticeWatch = trust.selfRemoved
      ? new Map()
      : noticeWatchOf(trust, roster, state, ownRelay, lim.maxNoticeTargets, state.noticeTargets);
  };
  aim();
  const refresh = async (): Promise<void> => {
    if (trustedFor === mainCtx.replica) return;
    replica = mainCtx.replica;
    trust = await computeTrust(replica, direct, cfg.trust);
    trustedFor = replica;
    roster = buildRoster(trust, own.device, ownRelay);
    aim();
  };
  const may = (ctx: SetCtx, peer: Peer): boolean => {
    const rule = ctx.config?.mayExchange;
    return rule ? allowsOnly(() => rule(peer, trust)) : true;
  };
  const mayCarry = (peer: Peer): boolean => {
    const rule = postCfg?.mayCarry;
    return rule ? allowsOnly(() => rule(peer, trust)) : true;
  };

  // The mailbox: pruned once per step, kept only when envelope traffic is configured.
  let mailbox: Mailbox = held.mailbox ?? EMPTY_MAILBOX;
  if (postCfg) mailbox = pruneMailbox(appId, mailbox, today, postLim) ?? mailbox;
  const received: Envelope[] = [];
  let acknowledged = 0;

  let applied = 0;
  let collectedCount = 0;
  let collectFailed = false;
  let framesSent = 0;
  let messagesSent = 0;
  const passed: PassedFile[] = [];
  const caughtUp: CaughtUp[] = [];
  let snapshotsJudged = 0;
  let present: readonly string[] = [];
  let notice: NoticeVerdict | undefined;
  const noticesJudged = new Map<string, number>();
  let noticesTotal = 0;
  const told: string[] = [];
  let relayFailure: { kind: string; class: string } | undefined;

  const nextDelay = (busy: boolean): number => {
    if (collectFailed) {
      const wait = Math.min(
        lim.failureCapMs,
        lim.failureBaseMs * 2 ** Math.max(0, state.failures - 1),
      );
      return Math.max(wait, RECOMMENDED_POLL.minMs);
    }
    return busy || now < state.busyUntil ? RECOMMENDED_POLL.busyMs : RECOMMENDED_POLL.idleMs;
  };
  const finish = (): SyncResult => {
    const newlyRemoved = trust.removed.filter((id) => !state.removed.has(id));
    state.removed = new Set(trust.removed);
    // `again` (a follow-up ask is wanted) counts only for a peer that is present now: an absent peer
    // cannot be asked, so it must not keep the driver busy for ever
    const presentNow = new Set(present);
    const isPresent = (device: string): boolean => {
      const relayId = roster.peers.get(device)?.relayId;
      return relayId !== undefined && presentNow.has(relayId);
    };
    const busy =
      [...state.peers].some(
        ([device, p]) =>
          p.post.round !== undefined ||
          [...p.sets.values()].some(
            (sp) => sp.round !== undefined || (sp.again && isPresent(device)),
          ),
      ) || [...state.outbox.values()].some((q) => q.length > 0);
    const report: SyncReport = {
      trust,
      selfRemoved: trust.selfRemoved || state.removedProof,
      ...(notice ? { notice } : {}),
      told,
      newlyRemoved,
      peers: [...roster.peers.keys()],
      present: roster.peers.size === 0 ? [] : present.filter((id) => roster.byRelay.has(id)),
      collected: collectedCount,
      applied,
      framesSent,
      messagesSent,
      dropped,
      passed,
      caughtUp,
      diverged: [...divergedMap.values()],
      restored: [...state.peers].flatMap(([peer, p]) =>
        [...p.sets].flatMap(([set, sp]) =>
          sp.selfRefused ? [{ peer, set, strikes: sp.selfRefused.strikes }] : [],
        ),
      ),
      received,
      acknowledged,
      events,
      busy,
      ...(relayFailure ? { relay: relayFailure } : {}),
      nextMs: nextDelay(busy),
    };
    const sets: Record<string, Replica> = {};
    for (const [name, ctx] of ctxs) if (!ctx.isMain) sets[name] = ctx.replica;
    return { ok: true, replica: mainCtx.replica, sets, mailbox, report };
  };

  const forget = (device: string): void => {
    state.peers.delete(device);
    state.outbox.delete(device);
  };
  const purge = (): void => {
    // the outbox first: a queued file or grant for a device that left is noted before its peer
    // state (and with it the outbox entry) is deleted
    for (const device of [...state.outbox.keys()]) {
      if (!roster.peers.has(device)) {
        const queued = state.outbox.get(device) ?? [];
        // a removed device that may be told keeps the notice, nothing else
        const keep = state.noticeTargets.has(device) ? queued.filter((q) => q.notice) : [];
        for (let i = keep.length; i < queued.length; i += 1) note('recipient-not-trusted', device);
        if (keep.length === 0) forget(device);
        else state.outbox.set(device, keep);
      }
    }
    for (const device of [...state.peers.keys()])
      if (!roster.peers.has(device)) state.peers.delete(device);
  };

  // 3. A removed device does nothing: no collect (its messages are not its to take), no sending.
  const bailOut = (): SyncResult => {
    for (const device of [...state.peers.keys()]) forget(device);
    for (const device of [...state.outbox.keys()]) forget(device);
    state.noticeTargets = new Map();
    note('self-removed');
    return finish();
  };
  if (trust.selfRemoved || state.removedProof) return bailOut();
  for (const x of roster.excluded) note(x.reason, x.device);
  purge();

  // 4. Time passes: rounds and queued frames the relay would have dropped by now.
  for (const [device, p] of state.peers) {
    for (const sp of p.sets.values()) {
      if (sp.round && elapsed(now, sp.round.startedMs, lim.roundMs)) {
        sp.round = undefined;
        sp.again = true;
        sp.endedMs = now;
        note('round-timeout', device);
      }
      if (sp.snapWait && elapsed(now, sp.snapWait.startedMs, snapWaitMs)) {
        sp.snapWait = undefined;
        sp.heldSnap = undefined;
        note('round-timeout', device, 'snapshot');
      }
    }
    if (p.post.round && elapsed(now, p.post.round.startedMs, lim.roundMs)) {
      p.post.round = undefined;
      p.post.endedMs = now;
      note('round-timeout', device, 'post');
    }
  }
  for (const [device, list] of state.outbox) {
    const keep = list.filter((q) => !elapsed(now, q.queuedMs, q.ttlMs ?? lim.outboxMs));
    for (let i = keep.length; i < list.length; i += 1) note('outbox-expired', device);
    if (keep.length === 0) state.outbox.delete(device);
    else state.outbox.set(device, keep);
  }
  state.assembler.sweep(now);

  // 5. Collect (asking the presence of the peers in the same call).
  let collected: readonly CollectedMessage[] = [];
  const ask = [
    ...new Set([
      ...roster.byRelay.keys(),
      ...[...state.noticeTargets.values()].map((t) => t.relayId),
      ...[...state.noticeWatch.values()].map((t) => t.relayId),
    ]),
  ].slice(0, 200);
  const got = await hostileRelay<CollectAllValue>(
    () =>
      cfg.relay.collectAll({
        ask,
        maxCalls: lim.maxCollectCalls,
        maxMessages: lim.maxMessagesPerStep,
        maxBytes: lim.maxCollectBytes,
      }),
    // `maxMessagesPerStep` only stops further collect calls: the relay has already deleted what a call
    // returned, so everything returned is processed (at most one relay mailbox of 100 per call).
    shapeCollected(Math.max(lim.maxMessagesPerStep, lim.maxCollectCalls * 100)),
  );
  if (got.ok) {
    state.failures = 0;
    collected = got.value.messages;
    present = got.value.present;
    noteLapses(state, state.noticeWatch, new Set(present));
    if (got.value.interrupted) {
      relayFailure = { kind: got.value.interrupted.kind, class: got.value.interrupted.class };
      note('collect-interrupted', undefined, got.value.interrupted.kind);
    }
  } else {
    relayFailure = { kind: got.kind, class: got.class };
    collectFailed = true;
    state.failures += 1;
    note('collect-failed', undefined, got.kind);
  }

  // 6. What came in.
  await judgeHeld();
  collectedCount = collected.length;
  if (collectedCount > 0) state.busyUntil = now + lim.busyHoldMs;
  for (const message of collected) {
    await takeIn(message);
  }
  takeReceipts();
  // A removal notice proved this device removed: nothing else is done, nothing more is sent.
  if (state.removedProof) return bailOut();

  // 7. Ask the present peers that are due.
  await refresh();
  if (relayFailure === undefined || relayFailure.class === 'retry') {
    await askPeers();
    await askPost();
    await tellRemoved();
  }

  // 8. Drop what is queued.
  await drain();

  return finish();

  // ── inbound ─────────────────────────────────────────────────────────────────────────────────

  async function takeIn(message: CollectedMessage): Promise<void> {
    await refresh();
    // The relay's `from` is a routing hint: it bounds what is assembled (only peers' frames are),
    // and it is checked against the file's sender below. It identifies nobody.
    const device = roster.byRelay.get(message.from);
    if (device === undefined) {
      note(roster.removedRelay.has(message.from) ? 'removed-sender' : 'unknown-sender');
      return;
    }
    const piece = state.assembler.accept(message.from, message.content, now);
    if (piece.kind === 'pending') return;
    if (piece.kind === 'duplicate') return count('duplicate-frame');
    if (piece.kind === 'refused') return note('frame-refused', device, piece.reason);
    await takeFile(device, piece.id, piece.payload);
  }

  async function takeFile(expected: string, transfer: string, file: Uint8Array): Promise<void> {
    const header = readFileHeader(appId, file);
    if (!header) return note('not-a-file', expected);
    if (header.to !== own.device) return note('wrong-recipient', expected);
    if (header.from !== expected) return note('sender-mismatch', expected, header.from);
    const peer = roster.peers.get(header.from);
    if (!peer) return note('sender-not-trusted', header.from);
    const opened = await openFile({
      appId,
      own: { device: own.device, agreement: own.keys.agreement },
      from: { device: peer.device, dh: peer.dh },
      file,
    });
    if (!opened.ok) return note('cannot-open', peer.device, opened.reason);
    if (looksLikeRemovalNotice(appId, opened.payload)) return takeNotice(peer, opened.payload);
    if (!looksLikePacket(appId, opened.payload)) {
      if (passed.length < lim.maxPassedPerStep) passed.push({ from: peer.device, file });
      return;
    }
    const packet = readPacket(
      appId,
      opened.payload,
      parseOptions,
      postCfg?.limits,
      (set, round) => state.peers.get(peer.device)?.sets.get(set)?.snapWait?.id === round,
    );
    if (!packet) return note('bad-packet', peer.device);
    if (packet.kind === 'stale-snapshot') {
      return note(cfg.snapshot ? 'stale-round' : 'snapshot-disabled', peer.device);
    }
    if (packet.kind === 'post') return takePost(peer, packet.round, transfer, packet.text);
    const ctx = ctxs.get(packet.set);
    if (!ctx) return note('unknown-set', peer.device);
    if (!may(ctx, peer)) return note('set-not-allowed', peer.device);
    if (packet.kind === 'behind') return takeBehind(ctx, peer, packet.round);
    if (packet.kind === 'want') return answerWant(ctx, peer, packet.round, packet.vector);
    if (packet.kind === 'snapshot') {
      return takeSnapshot(ctx, peer, packet.round, packet.snapshot);
    }
    const m = packet.message;
    if (m.t === 'stand') return answerAsk(ctx, peer, packet.round, m);
    if (m.t === 'changes') {
      return takeAnswer(ctx, peer, packet.round, transfer, packet.raw, m.last);
    }
    if (m.t === 'overflow') return note('stand-too-large', peer.device);
    return note('ignored-message', peer.device, m.t);
  }

  async function takeAnswer(
    ctx: SetCtx,
    peer: Peer,
    roundId: string,
    transfer: string,
    raw: unknown,
    last: boolean,
  ): Promise<void> {
    const ps = state.peers.get(peer.device)?.sets.get(ctx.name);
    const round = ps?.round;
    if (!ps || !round || round.id !== roundId) return note('stale-round', peer.device);
    if (round.seen.has(transfer)) return note('duplicate-piece', peer.device);
    round.seen.add(transfer);
    round.pieces += 1;
    if (round.pieces > lim.maxPiecesPerRound) {
      ps.round = undefined;
      ps.endedMs = now;
      return note('round-overflow', peer.device);
    }
    const step = await receiveJudged(round.session, ctx.replica, raw, ctx.judged, ctx.options);
    if (step.session.refusal) {
      ps.round = undefined;
      ps.endedMs = now;
      const failure = `${step.session.refusal}:${step.session.refusalReason ?? ''}`;
      if (isDivergenceRefusal(failure)) {
        noteDiverged(peer.device, ctx.name, failure, step.session.subjectDevice);
        return note('diverged', peer.device, step.session.subjectDevice ?? failure);
      }
      // A strike for every integrity refusal (bad check, bad signature, bad chain link ...): the peer delivered
      // damaged content whoever the change claims to be from (`refusalDevice` is the CLAIMED author, so a hostile
      // peer that tampers with a genuine change of a third device must not escape by it). No strike for a POLICY
      // refusal (`not-allowed`, `delete-not-allowed`, `never-erase`, `field-rules`) that names a third device:
      // that is a valid, signed change an honest peer merely relayed.
      const culprit = step.session.refusalDevice;
      const reason = step.session.refusalReason;
      const policy = reason !== undefined && POLICY_REFUSALS.has(reason);
      if (
        failure.startsWith('forged:') &&
        failure !== OWN_HISTORY &&
        (!policy || culprit === undefined || culprit === peer.device)
      ) {
        const strikes = Math.min((ps.refusedBack?.strikes ?? 0) + 1, 32);
        const over = strikes - lim.refusedFreeRounds;
        if (over > 0) {
          const delay = Math.min(lim.refusedBackoffMs * 2 ** (over - 1), lim.refusedBackoffMaxMs);
          ps.refusedBack = { strikes, sinceMs: now, untilMs: now + delay };
        } else {
          ps.refusedBack = { strikes, sinceMs: now, untilMs: now };
        }
      }
      if (failure === OWN_HISTORY) {
        const strikes = Math.min((ps.selfRefused?.strikes ?? 0) + 1, 32);
        const delay = Math.min(
          lim.ownHistoryBackoffMs * 2 ** (strikes - 1),
          lim.ownHistoryBackoffMaxMs,
        );
        ps.selfRefused = { strikes, sinceMs: now, untilMs: now + delay };
      }
      return note('round-refused', peer.device, failure);
    }
    round.session = step.session;
    if (step.replica !== ctx.replica) {
      ctx.replica = step.replica;
    }
    if (!last) return;
    applied += step.session.taken;
    ps.selfRefused = undefined;
    ps.refusedBack = undefined;
    ps.round = undefined;
    ps.endedMs = now;
    ps.again =
      step.session.taken > 0 && (step.session.peerMore === true || step.session.truncated === true);
    await refresh();
  }

  async function answerAsk(
    ctx: SetCtx,
    peer: Peer,
    roundId: string,
    ask: Extract<SyncMessage, { t: 'stand' }>,
  ): Promise<void> {
    const ps = setPeer(state, peer.device, ctx.name);
    if (ps.answered.includes(roundId)) return note('duplicate-ask', peer.device);
    ps.asks = ps.asks.filter((t) => !elapsed(now, t, lim.askWindowMs));
    if (ps.asks.length >= lim.maxAsksPerWindow) return note('ask-rate-limited', peer.device);
    ps.asks.push(now);
    ps.answered.push(roundId);
    if (ps.answered.length > lim.rememberedAsks) ps.answered.shift();
    if (isAhead(ask.vector, ctx.replica.vector)) ps.ahead = true;

    let changes = lim.answerChanges;
    let chars = lim.answerChars;
    for (let attempt = 0; attempt < 10; attempt += 1) {
      const answer = onSyncMessage(startSession(ctx.replica).session, ctx.replica, ask, {
        ...ctx.options,
        limits: roundLimits(changes, chars),
      });
      if (answer.session.refusal) {
        if (answer.session.refusal === 'diverged') {
          noteDiverged(
            peer.device,
            ctx.name,
            `diverged:${answer.session.refusalReason ?? ''}`,
            answer.session.subjectDevice,
          );
        }
        return note(
          answer.session.refusal === 'diverged' ? 'diverged' : 'round-refused',
          peer.device,
          answer.session.subjectDevice ?? answer.session.refusalReason,
        );
      }
      const packets = answer.send.map((msg) => writePacket(appId, roundId, ctx.name, msg));
      // a peer whose stand is below our base cannot be served by changes: tell it (it may ask for a snapshot)
      const behind = cfg.snapshot ? needsSnapshot(ctx.replica, ask.vector) : [];
      if (behind.length > 0) packets.unshift(writeBehindPacket(appId, roundId, ctx.name, behind));
      const estimate = packets.reduce(
        (n, p) => n + estimateFrames(p.length, FRAMING_LIMITS.partBytes),
        0,
      );
      if (estimate <= lim.maxFramesPerAnswer) {
        return void (await sealAndQueue(peer, packets, lim.maxFramesPerAnswer));
      }
      if (changes <= 1 && chars <= 1) break;
      changes = Math.max(1, changes >> 1);
      chars = Math.max(1, chars >> 1);
    }
    note('answer-too-large', peer.device);
  }

  // ── snapshot catch-up ───────────────────────────────────────────────────────────────────────

  /** The peer answered our ask and says our stand is below its base: remember to ask for a snapshot. */
  function takeBehind(ctx: SetCtx, peer: Peer, roundId: string): void {
    if (!cfg.snapshot) return note('snapshot-disabled', peer.device);
    const ps = state.peers.get(peer.device)?.sets.get(ctx.name);
    if (!ps || ps.lastAsk !== roundId) return note('stale-round', peer.device, 'behind');
    ps.wantSnapshot = true;
  }

  /** A trusted peer asks for a snapshot: made only when its own stand really is below our base. */
  async function answerWant(
    ctx: SetCtx,
    peer: Peer,
    roundId: string,
    vector: VersionVector,
  ): Promise<void> {
    if (!cfg.snapshot) return note('snapshot-disabled', peer.device);
    const ps = setPeer(state, peer.device, ctx.name);
    if (ps.answered.includes(roundId)) return note('duplicate-ask', peer.device);
    if (ps.snapMadeMs !== undefined && !elapsed(now, ps.snapMadeMs, lim.snapshotWindowMs)) {
      return note('snapshot-rate-limited', peer.device);
    }
    // a failed attempt (signing costs O(retained)) is charged a short window, not the full one: a peer that
    // sends a fresh `want` every step while the answer cannot be queued must not make us sign every step
    if (ps.snapTriedMs !== undefined && !elapsed(now, ps.snapTriedMs, lim.askWindowMs)) {
      return note('snapshot-rate-limited', peer.device, 'retry');
    }
    if (needsSnapshot(ctx.replica, vector).length === 0) {
      return note('ignored-message', peer.device, 'want');
    }
    ps.snapTriedMs = now;
    ps.answered.push(roundId);
    if (ps.answered.length > lim.rememberedAsks) ps.answered.shift();
    const made = await makeSnapshot(ctx.replica, {
      appId,
      dataSet: ctx.name,
      signingKey: own.keys.signing.privateKey,
      limits: {
        ...cfg.log,
        maxSnapshotChars: lim.maxSnapshotChars,
        maxSnapshotChanges: lim.maxSnapshotChanges,
      },
    });
    if (!made.ok) {
      return note(
        made.reason === 'too-large' ? 'snapshot-too-large' : 'snapshot-refused',
        peer.device,
        made.reason,
      );
    }
    const packet = writeSnapshotPacket(appId, roundId, ctx.name, made.snapshot);
    if (packet.length > lim.maxSnapshotChars) return note('snapshot-too-large', peer.device);
    // the window is charged only for a snapshot that was queued
    if (await sealAndQueue(peer, [packet], lim.maxSnapshotFrames, false, true)) {
      ps.snapMadeMs = now;
    }
  }

  /** A snapshot from a peer, in the round of our `want`: `catchUp` judges it; nothing changes on a refusal. */
  async function takeSnapshot(
    ctx: SetCtx,
    peer: Peer,
    roundId: string,
    snap: Snapshot,
  ): Promise<void> {
    if (!cfg.snapshot) return note('snapshot-disabled', peer.device);
    const ps = state.peers.get(peer.device)?.sets.get(ctx.name);
    if (!ps?.snapWait || ps.snapWait.id !== roundId) return note('stale-round', peer.device);
    if (snap.producer !== peer.device || snap.set !== ctx.name) {
      return note('snapshot-refused', peer.device, 'wrong-producer');
    }
    // over the per-step cap the packet is kept (one per peer and set, the wait stays) and judged in a later step
    if (snapshotsJudged >= lim.maxSnapshotsPerStep) {
      ps.heldSnap = { id: roundId, snap };
      return note('snapshot-rate-limited', peer.device);
    }
    return judgeSnapshot(ctx, peer, ps, snap);
  }

  /** Over-cap snapshots of earlier steps, judged before new messages (the wait is still open for them). */
  async function judgeHeld(): Promise<void> {
    for (const [device, p] of [...state.peers]) {
      for (const [name, ps] of [...p.sets]) {
        const held = ps.heldSnap;
        if (!held) continue;
        if (snapshotsJudged >= lim.maxSnapshotsPerStep) return;
        ps.heldSnap = undefined;
        const peer = roster.peers.get(device);
        const ctx = ctxs.get(name);
        if (!peer || !ctx || !may(ctx, peer) || !cfg.snapshot) continue;
        if (!ps.snapWait || ps.snapWait.id !== held.id) continue;
        await refresh();
        await judgeSnapshot(ctx, peer, ps, held.snap as Snapshot);
      }
    }
  }

  async function judgeSnapshot(
    ctx: SetCtx,
    peer: Peer,
    ps: SetPeerState,
    snap: Snapshot,
  ): Promise<void> {
    ps.snapWait = undefined;
    snapshotsJudged += 1;
    const hook = ctx.options.approval?.hook;
    const result = await catchUp(ctx.replica, snap, {
      limits: parseOptions.limits,
      deviceId: valid.deviceId,
      judge: ctx.judged,
      trustProducer: cfg.snapshot?.trustProducer ?? (() => false),
      ...(hook ? { approval: hook } : {}),
    });
    if (!result.ok) {
      note('snapshot-refused', peer.device, result.reason);
      if (result.reason === 'not-approved' || result.reason === 'held-change') {
        // the same snapshot would be refused again until the app decides: back off, growing, capped
        const strikes = Math.min((ps.snapBlock?.strikes ?? 0) + 1, 32);
        const delay = Math.min(lim.snapshotWindowMs * 2 ** (strikes - 1), lim.snapshotBackoffMaxMs);
        ps.snapBlock = {
          strikes,
          sinceMs: now,
          untilMs: now + delay,
          key: approvalKey(ctx.replica),
        };
        note('snapshot-blocked', peer.device, result.reason);
      }
      return;
    }
    ps.snapBlock = undefined;
    ctx.replica = result.replica;
    applied += result.added;
    caughtUp.push({ set: ctx.name, from: peer.device, added: result.added });
    ps.again = true;
    await refresh();
  }

  // ── envelope traffic ────────────────────────────────────────────────────────────────────────

  /** What a step of the exchange brought into the view goes into the full mailbox (quota counted once). */
  function intake(added: readonly Envelope[], from: string): void {
    if (added.length === 0) return;
    const out = addEnvelopes(appId, mailbox, added, today, { from, limits: postLim });
    if (out.ok) {
      mailbox = out.mailbox;
      received.push(...out.added);
    }
  }

  async function takePost(
    peer: Peer,
    roundId: string,
    transfer: string,
    text: string,
  ): Promise<void> {
    if (!postCfg) return note('post-disabled', peer.device);
    if (!mayCarry(peer)) return note('set-not-allowed', peer.device, 'post');
    const pp = peerState(state, peer.device).post;
    const message = readPostMessage(appId, text, postLim);
    if (!message) return note('bad-packet', peer.device);
    let round = pp.round;
    let reply: readonly string[] = [];
    if (!round || round.id !== roundId) {
      // only a `days` message opens an exchange; two that open at once: the smaller id wins
      if (message.t !== 'days') return note('stale-round', peer.device);
      if (pp.answered.includes(roundId)) return note('duplicate-ask', peer.device);
      if (round && roundId > round.id) return note('stale-round', peer.device);
      pp.asks = pp.asks.filter((t) => !elapsed(now, t, lim.askWindowMs));
      if (pp.asks.length >= lim.maxAsksPerWindow) return note('ask-rate-limited', peer.device);
      pp.asks.push(now);
      pp.answered.push(roundId);
      if (pp.answered.length > lim.rememberedAsks) pp.answered.shift();
      const begun = postStart({ appId, mailbox, today, limits: postLim });
      if (!begun.ok) return note('post-refused', peer.device, begun.reason);
      round = {
        id: roundId,
        startedMs: now,
        session: begun.session,
        view: begun.mailbox,
        pieces: 0,
        seen: new Set(),
      };
      pp.round = round;
      reply = [...begun.send];
    }
    if (round.seen.has(transfer)) return note('duplicate-piece', peer.device);
    round.seen.add(transfer);
    round.pieces += 1;
    if (round.pieces > lim.maxPiecesPerRound) {
      pp.round = undefined;
      pp.endedMs = now;
      return note('round-overflow', peer.device, 'post');
    }
    const runStep = (maxSend: number) =>
      postStep({
        appId,
        session: round.session,
        mailbox: round.view,
        message: text,
        today,
        from: peer.device,
        limits: postLim,
        maxSend,
      });
    // every message is sealed as its own file (at least one frame each): a reply that would need more than
    // `maxFramesPerAnswer` frames is made again with half the envelope cap (newest first, as `postStep` picks),
    // down to one envelope, so the exchange always moves (like `answerAsk` halves its budget); bounded by the
    // halvings of `maxExchangeEnvelopes`
    let cap = lim.maxExchangeEnvelopes;
    let step = runStep(cap);
    let packets: Uint8Array[] = [];
    for (;;) {
      if (!step.ok) break;
      packets = [...reply, ...step.send].map((t) => writePostPacket(appId, roundId, t));
      const estimate = packets.reduce(
        (n, p) => n + estimateFrames(p.length, FRAMING_LIMITS.partBytes),
        0,
      );
      if (estimate <= lim.maxFramesPerAnswer || cap <= 1) break;
      cap >>= 1;
      step = runStep(cap);
    }
    if (!step.ok) {
      pp.round = undefined;
      pp.endedMs = now;
      return note('post-refused', peer.device, step.reason);
    }
    round.session = step.session;
    round.view = step.mailbox;
    intake(step.added, peer.device);
    if (postDone(step.session)) {
      pp.round = undefined;
      pp.endedMs = now;
    }
    if (packets.length > 0) {
      if (!(await sealAndQueue(peer, packets, lim.maxFramesPerAnswer))) {
        pp.round = undefined;
        pp.endedMs = now;
      }
    }
  }

  /** Receipts of the app's data drop what they cover (strict reader; the app says who may acknowledge). */
  function takeReceipts(): void {
    if (!postCfg?.receipts || mailbox.items.length === 0) return;
    let raw: unknown;
    try {
      raw = postCfg.receipts(new Map([...ctxs].map(([name, ctx]) => [name, ctx.replica])));
    } catch {
      return;
    }
    const receipts = readReceipts(raw, postLim);
    if (!receipts) return;
    const out = applyReceipts(
      appId,
      mailbox,
      receipts,
      (by) => {
        return allowsOnly(() => postCfg.mayAcknowledge?.(by, trust));
      },
      today,
      postLim,
    );
    if (out.ok) {
      mailbox = out.mailbox;
      acknowledged += out.dropped;
    }
  }

  async function askPost(): Promise<void> {
    if (!postCfg) return;
    const presentIds = new Set(present);
    let check: string | undefined;
    for (const peer of roster.peers.values()) {
      if (!presentIds.has(peer.relayId) || !mayCarry(peer)) continue;
      const pp = peerState(state, peer.device).post;
      if (pp.round) continue;
      check ??= mailboxCheck(appId, mailbox);
      const due =
        pp.askedCheck !== check ||
        pp.endedMs === undefined ||
        elapsed(now, pp.endedMs, lim.idleRoundMs);
      if (!due) continue;
      const begun = postStart({ appId, mailbox, today, limits: postLim });
      if (!begun.ok) continue;
      const id = Array.from(cfg.random(8), (b) => b.toString(16).padStart(2, '0')).join('');
      const packets = begun.send.map((t) => writePostPacket(appId, id, t));
      if (!(await sealAndQueue(peer, packets, lim.maxFramesPerAnswer))) continue;
      pp.round = {
        id,
        startedMs: now,
        session: begun.session,
        view: begun.mailbox,
        pieces: 0,
        seen: new Set(),
      };
      pp.askedCheck = check;
    }
  }

  /** A removal notice from a peer: judged on a throw-away copy, never merged. */
  async function takeNotice(peer: Peer, payload: Uint8Array): Promise<void> {
    const judgedFor = noticesJudged.get(peer.device) ?? 0;
    if (judgedFor >= lim.maxNoticesPerStep || noticesTotal >= lim.maxNoticesPerStepTotal) {
      return note('notice-rate-limited', peer.device);
    }
    noticesJudged.set(peer.device, judgedFor + 1);
    noticesTotal += 1;
    const changes = readRemovalNotice(appId, payload, {
      limits: cfg.log ?? {},
      deviceId: valid.deviceId,
      ...(cfg.trust.collection !== undefined ? { collection: cfg.trust.collection } : {}),
    });
    if (!changes) return note('bad-notice', peer.device);
    const verdict = await judgeRemovalNotice(replica, direct, changes, cfg.trust);
    if (verdict.selfRemoved) {
      state.removedProof = true;
      notice = verdict;
    } else {
      notice ??= verdict;
      note(
        verdict.reason === 'no-proof' ? 'notice-no-proof' : 'notice-refused',
        peer.device,
        verdict.detail ?? verdict.reason,
      );
    }
  }

  /** Queues the notice for each removed device that is present and not told yet. */
  async function tellRemoved(): Promise<void> {
    const presentIds = new Set(present);
    for (const target of state.noticeTargets.values()) {
      if (!presentIds.has(target.relayId)) continue;
      if ((state.outbox.get(target.device) ?? []).some((q) => q.notice)) continue;
      const made = removalNotice(replica, target.device, { ...cfg.trust, direct });
      if (!made.ok) {
        if (made.reason === 'too-large') note('notice-too-large', target.device);
        continue;
      }
      await sealAndQueue(
        target,
        [writeRemovalNotice(appId, made.changes)],
        lim.maxFramesPerAnswer,
        true,
      );
    }
  }

  // ── outbound ────────────────────────────────────────────────────────────────────────────────

  /** Seals each packet for the peer, frames it and queues it, all or nothing. */
  async function sealAndQueue(
    peer: Peer,
    packets: readonly Uint8Array[],
    maxFrames: number,
    isNotice = false,
    spread = false,
  ): Promise<boolean> {
    const queued: Queued[] = [];
    let total = 0;
    for (const payload of packets) {
      const sealed = await sealFile({
        appId,
        own: { device: own.device, agreement: own.keys.agreement },
        to: { device: peer.device, dh: peer.dh },
        payload,
        random: cfg.random(12),
      });
      if (!sealed.ok) {
        note('seal-failed', peer.device, sealed.reason);
        return false;
      }
      const frames = frameOf(appId, sealed.file, cfg.random);
      if (!frames) {
        note('seal-failed', peer.device, 'framing');
        return false;
      }
      total += frames.length;
      queued.push({
        frames,
        queuedMs: now,
        next: 0,
        ...(isNotice ? { notice: true as const } : {}),
      });
    }
    if (total > maxFrames) {
      note('answer-too-large', peer.device);
      return false;
    }
    // a long message goes out over several steps: it lives that long, or is not made at all
    let ttlMs: number | undefined;
    if (spread) {
      const rate = bulkFramesPerStep(lim);
      // its own transfer, from its first frame to its last, is what the receiver holds (`holdMs`, swept at `>=`
      // from the first frame); one cadence of jitter is part of the span
      const span = Math.ceil(total / rate) * lim.snapshotCadenceMs;
      if (span >= FRAMING_LIMITS.holdMs) {
        note('answer-too-large', peer.device, 'cadence');
        return false;
      }
      // it also waits for the snapshot frames queued ahead of it (one FIFO of the peer's snapshots)
      const ahead = (state.outbox.get(peer.device) ?? []).reduce(
        (n, q) => (q.bulk ? n + q.frames.length - q.next : n),
        0,
      );
      ttlMs = Math.max(lim.outboxMs, Math.ceil((ahead + total) / rate) * lim.snapshotCadenceMs);
    }
    if (queuedFrames(state, peer.device) + total > lim.maxQueuedFrames) {
      note('outbox-full', peer.device);
      return false;
    }
    const stamped =
      ttlMs === undefined ? queued : queued.map((q) => ({ ...q, ttlMs, bulk: true as const }));
    const list = [...(state.outbox.get(peer.device) ?? []), ...stamped];
    stampSmall(lim, list);
    state.outbox.set(peer.device, list);
    return true;
  }

  async function askPeers(): Promise<void> {
    const presentIds = new Set(present);
    for (const ctx of ctxs.values()) {
      const here = vectorKey(ctx.replica.vector);
      for (const peer of roster.peers.values()) {
        if (!presentIds.has(peer.relayId) || !may(ctx, peer)) continue;
        const ps: SetPeerState = setPeer(state, peer.device, ctx.name);
        if (ps.round) continue;
        // this device is the problem (restored): asking again at full cadence only costs work
        if (
          ps.selfRefused &&
          !elapsed(now, ps.selfRefused.sinceMs, ps.selfRefused.untilMs - ps.selfRefused.sinceMs)
        ) {
          continue;
        }
        // the peer's answers were refused as forged again and again: every round costs signature checks
        // (the wait holds back the ordinary ask only: a wanted snapshot is asked for at its own pace, bounded
        // by `snapshotWindowMs` and the snapshot back-off, so a back-off never delays a catch-up)
        const backedOff =
          ps.refusedBack !== undefined &&
          !elapsed(now, ps.refusedBack.sinceMs, ps.refusedBack.untilMs - ps.refusedBack.sinceMs);
        if (cfg.snapshot && ps.wantSnapshot && !ps.snapWait) {
          ps.wantSnapshot = false;
          const block = ps.snapBlock;
          if (
            block &&
            !elapsed(now, block.sinceMs, block.untilMs - block.sinceMs) &&
            block.key === approvalKey(ctx.replica)
          ) {
            note('snapshot-blocked', peer.device, 'approval');
          } else if (
            ps.snapAskedMs === undefined ||
            elapsed(now, ps.snapAskedMs, lim.snapshotWindowMs)
          ) {
            const wantId = Array.from(cfg.random(8), (b) => b.toString(16).padStart(2, '0')).join(
              '',
            );
            const queued = await sealAndQueue(
              peer,
              [writeWantPacket(appId, wantId, ctx.name, ctx.replica.vector)],
              lim.maxFramesPerAnswer,
            );
            if (queued) {
              ps.snapWait = { id: wantId, startedMs: now };
              ps.snapAskedMs = now;
            }
          }
        }
        const due =
          ps.ahead ||
          ps.again ||
          ps.askedVector !== here ||
          ps.endedMs === undefined ||
          elapsed(now, ps.endedMs, lim.idleRoundMs);
        if (!due || backedOff) continue;
        // keep this device's own asks below what the peer answers per window (the peer drops the rest
        // silently and the round would stay open for `roundMs`); the ask is simply made a little later
        ps.sent = ps.sent.filter((t) => !elapsed(now, t, lim.askWindowMs));
        if (ps.sent.length >= Math.max(1, lim.maxAsksPerWindow - ASK_MARGIN)) continue;
        const started = startSession(ctx.replica);
        const id = Array.from(cfg.random(8), (b) => b.toString(16).padStart(2, '0')).join('');
        const first = started.send[0];
        if (!first) continue;
        if (
          !(await sealAndQueue(
            peer,
            [writePacket(appId, id, ctx.name, first)],
            lim.maxFramesPerAnswer,
          ))
        ) {
          continue;
        }
        const round: Round = {
          id,
          startedMs: now,
          session: started.session,
          pieces: 0,
          seen: new Set(),
        };
        ps.round = round;
        ps.sent.push(now);
        ps.lastAsk = id;
        ps.ahead = false;
        ps.again = false;
        ps.askedVector = here;
      }
    }
  }

  async function drain(): Promise<void> {
    // calls of this step in which a small message of the peer went first (a snapshot keeps `bulkFramesPerStep`)
    const smallSent = new Map<string, number>();
    const smallBudget = lim.maxDropsPerStep - bulkFramesPerStep(lim);
    for (let call = 0; call < lim.maxDropsPerStep; call += 1) {
      const batch: { device: string; content: Uint8Array; q: Queued }[] = [];
      // the relay refuses two recipients with one relay id: one entry per relay id in a batch
      const batchRelay = new Set<string>();
      for (const [device, all] of state.outbox) {
        const trusted = roster.peers.get(device);
        const peer = trusted ?? state.noticeTargets.get(device);
        if (!peer) continue;
        // a device removed since the item was queued (learned during this step) gets the notice only
        const list = trusted ? all : all.filter((x) => x.notice);
        // a small message overtakes a queued snapshot (bulk) while the step's small budget lasts; within
        // each kind the order is first in, first out
        const small = list.find((x) => !x.bulk);
        const big = list.find((x) => x.bulk);
        const q =
          small && (!big || (smallSent.get(device) ?? 0) < smallBudget) ? small : (big ?? small);
        if (!q) continue;
        const content = q.frames[q.next];
        if (content && !batchRelay.has(peer.relayId)) {
          batchRelay.add(peer.relayId);
          batch.push({ device, content, q });
        }
        if (batch.length >= 50) break;
      }
      if (batch.length === 0) return;
      const result: RelayResult<DropValue> = await hostileRelay<DropValue>(
        () =>
          cfg.relay.drop(
            batch.map((b) => ({
              device:
                (roster.peers.get(b.device) ?? state.noticeTargets.get(b.device))?.relayId ?? '',
              content: b.content,
            })),
          ),
        shapeDropped(batch.length),
      );
      if (!result.ok) {
        relayFailure = { kind: result.kind, class: result.class };
        for (const b of batch) discard(b.device, b.q, 'drop-failed', result.kind);
        if (result.class === 'fatal' || result.class === 'reenrol') return;
        continue;
      }
      for (const [i, b] of batch.entries()) {
        const r = result.value.results[i];
        if (!r || !r.ok) {
          discard(b.device, b.q, 'drop-refused', r && !r.ok ? r.kind : 'missing');
          continue;
        }
        framesSent += 1;
        state.busyUntil = now + lim.busyHoldMs;
        if (!b.q.bulk) smallSent.set(b.device, (smallSent.get(b.device) ?? 0) + 1);
        b.q.next += 1;
        if (b.q.next >= b.q.frames.length) {
          messagesSent += 1;
          if (b.q.notice) {
            rememberTold(state, b.device, now, lim.rememberedNotices);
            told.push(b.device);
          }
          removeQueued(b.device, b.q);
        }
      }
    }
  }

  /** A frame the relay did not take: the rest of that message (the one this call tried) is useless (a gap), so it goes. */
  function discard(device: string, q: Queued, code: SyncCode, detail: string): void {
    note(code, device, detail);
    removeQueued(device, q);
  }

  function removeQueued(device: string, q: Queued): void {
    const list = state.outbox.get(device) ?? [];
    const at = list.indexOf(q);
    if (at >= 0) list.splice(at, 1);
    if (list.length === 0) state.outbox.delete(device);
  }
}

export type { PeerState, Roster, RelayFailure };

/**
 * Frames per step a queued snapshot is guaranteed per peer: small messages take at most the rest of
 * `maxDropsPerStep`, so a snapshot of N frames needs at most ceil(N / this) steps, under any small traffic.
 */
function bulkFramesPerStep(lim: SyncLimits): number {
  return Math.max(1, Math.floor(lim.maxDropsPerStep / 2));
}

/**
 * While a snapshot is queued for a peer, its small messages get only the rest of each step's drops
 * (`maxDropsPerStep` minus the bulk rate), so a small message of N frames behind M small frames needs
 * `ceil((M + N) / share)` steps: its time to live is stretched to that (never shortened, never past the framing's
 * hold minus a cadence, where the receiver would drop it anyway).
 */
function stampSmall(lim: SyncLimits, list: readonly Queued[]): void {
  if (!list.some((q) => q.bulk)) return;
  const share = Math.max(1, lim.maxDropsPerStep - bulkFramesPerStep(lim));
  const cap = FRAMING_LIMITS.holdMs - lim.snapshotCadenceMs;
  let ahead = 0;
  for (const q of list) {
    if (q.bulk) continue;
    ahead += q.frames.length - q.next;
    const need = Math.min(Math.ceil(ahead / share) * lim.snapshotCadenceMs, cap);
    q.ttlMs = Math.max(q.ttlMs ?? lim.outboxMs, need);
  }
}

/** A short value of the replica's approval state: it changes when a change is held, decided or leaves. */
function approvalKey(replica: Replica): string {
  let h = 2166136261;
  for (const e of replica.approval?.entries ?? []) {
    for (const ch of `${e.change.device}:${e.change.seq}:${e.decision};`) {
      h = Math.imul(h ^ ch.charCodeAt(0), 16777619) >>> 0;
    }
  }
  return `${replica.approval?.entries.length ?? 0}:${h}`;
}

/** Peers of this replica, as a step would see them (diagnostics and UI: who gets content). */
export async function currentRoster(
  cfg: SyncConfig,
  replica: Replica,
  ownRelayId: string,
): Promise<
  | { readonly ok: true; readonly trust: Trust; readonly roster: Roster }
  | { readonly ok: false; readonly reason: 'bad-input' }
> {
  // A throwing or invalid `direct` is refused like a step does (`bad-input`): an empty list would
  // show every device as distrusted.
  const direct = readDirect(cfg);
  if (direct === undefined) return { ok: false, reason: 'bad-input' };
  const trust = await computeTrust(replica, direct, cfg.trust);
  return { ok: true, trust, roster: buildRoster(trust, cfg.own.device, ownRelayId) };
}

/**
 * Queues a file that is already sealed (for example a key grant) for a trusted device. Nothing is
 * checked against the roster here: the step does that when it drops (a device that is no peer by
 * then is dropped with `recipient-not-trusted`), so a removal between queueing and sending holds.
 */
export function queueFile(
  cfg: Pick<SyncConfig, 'trust' | 'random' | 'limits'>,
  state: SyncState,
  device: string,
  file: Uint8Array,
  nowMs: number,
): { readonly ok: true } | { readonly ok: false; readonly reason: 'bad-input' | 'outbox-full' } {
  const lim = resolveSyncLimits(cfg.limits);
  let frames: ReturnType<typeof frameOf> | undefined;
  try {
    frames = isUint8Array(file)
      ? frameOf(cfg.trust.appId, Uint8Array.from(file), checkedRandom(cfg.random))
      : undefined;
  } catch (error) {
    if (!(error instanceof RandomFailure)) throw error;
  }
  if (!frames || !Number.isFinite(nowMs) || typeof device !== 'string') {
    return { ok: false, reason: 'bad-input' };
  }
  if (queuedFrames(state, device) + frames.length > lim.maxQueuedFrames) {
    return { ok: false, reason: 'outbox-full' };
  }
  const list = [...(state.outbox.get(device) ?? []), { frames, queuedMs: nowMs, next: 0 }];
  stampSmall(lim, list);
  state.outbox.set(device, list);
  return { ok: true };
}
