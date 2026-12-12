import { isAppId } from '../core/appid.ts';
import { allowsOnly, swallowThenable } from '../core/hook.ts';
// Opening a channel: the envelopes a device holds (its own mailbox) are opened with its keys, the
// author is checked against the trust layer and the app's role rule, and every change is judged by its
// signature and the app's rights before it is merged. One bad envelope is dropped and named; the others
// still count. Nothing here decides which role may write which channel: that is the `mayWrite` hook.
import { openEnvelope, readEnvelope, type Envelope, type EnvelopeLimits } from '../core/index.ts';
import {
  emptyReplica,
  merge,
  readChanges,
  type Change,
  seen,
  type JudgeOptions,
  type KeySource,
  type ParseOptions,
  type Replica,
  type VersionVector,
} from '../log/index.ts';
import { readChannelBody } from './body.ts';

/** Why an envelope was not taken (`rejected`: dropped for good, `waiting`: try again later). */
export type ChannelCode =
  | 'unknown-author'
  | 'bad-signature'
  | 'damaged'
  | 'key-mismatch'
  | 'bad-point'
  | 'not-an-envelope'
  | 'author-not-allowed'
  | 'bad-body'
  | 'bad-change'
  | 'pending'
  | 'held'
  | 'judge-failed';

export interface ChannelEntry {
  readonly id: string;
  /** The envelope's day (for the receipt record). */
  readonly day: string;
  readonly channel: string;
  /** The device whose signature opened it. */
  readonly from: string;
  /** The author's stand of the channel (what it held when it sealed this). */
  readonly stand: VersionVector;
  /** Changes of this envelope that were new and merged. */
  readonly applied: number;
}

export interface ChannelProblem {
  readonly id: string;
  readonly code: ChannelCode;
  /** With `bad-change`: the log's reason of the first refused change. */
  readonly detail?: string;
}

export interface OpenChannelResult {
  /** The channels' replicas: the given ones, changed ones replaced, a channel that was new added. */
  readonly replicas: Readonly<Record<string, Replica>>;
  /** Envelopes taken in whole: write them into the receipt record (`writeReceiptRecord`). */
  readonly taken: readonly ChannelEntry[];
  /** Envelopes dropped for good, with the code. The others are not affected. */
  readonly rejected: readonly ChannelProblem[];
  /** Envelopes that cannot be judged yet (an author the device list does not know yet, a gap): keep them, try again. */
  readonly waiting: readonly ChannelProblem[];
  /** Envelopes that are not for this device, already taken, or of a channel it does not take. */
  readonly skipped: number;
  /** Changes merged. */
  readonly applied: number;
}

export interface OpenChannelParams {
  readonly appId: string;
  /** This device: its id and the agreement pairs it opens with, tried in order (an archive identity first, then the device's own). */
  readonly own: { readonly device: string; readonly agreements: readonly CryptoKeyPair[] };
  readonly envelopes: readonly (Envelope | string)[];
  /** The replicas held per channel; a channel not in it starts empty (under this device's id). */
  readonly replicas?: Readonly<Record<string, Replica>>;
  /** The channels this device takes (default: any); an envelope of another counts as skipped. */
  readonly channels?: ReadonlySet<string> | ((channel: string) => boolean);
  /** Envelope ids taken before: skipped without opening. */
  readonly already?: ReadonlySet<string>;
  /**
   * The signing key (a point) of a device the trust layer knows and checks, else undefined (the author
   * is then `unknown-author`, and the envelope waits). From the trust layer: `trust.checkableById`.
   */
  readonly authorKey: (device: string) => string | undefined | Promise<string | undefined>;
  /** The key source for the changes' signatures (the trust layer's `deviceKeySource`, or `keysOfTrust`). */
  readonly keys: KeySource;
  /**
   * The role rule: may this device write into this channel at all? Asked for the envelope's author
   * (`author-not-allowed`) and for the author of every change. Nothing is decided here.
   */
  readonly mayWrite: (device: string, channel: string) => boolean;
  /** Further rights per channel (the log's hooks); `mayWrite` above is always added. */
  readonly judge?: (
    channel: string,
  ) => Pick<JudgeOptions, 'allowFinalDelete' | 'quota' | 'special' | 'fieldRules' | 'mayWrite'>;
  readonly log?: ParseOptions;
  /** Envelope limits (as `sealChannel` takes them): the same raised limits must be given on both sides. */
  readonly limits?: Partial<EnvelopeLimits>;
}

/**
 * Takes the envelopes into the channels' replicas. Per envelope, in this order: not already taken, opens
 * with one of this device's keys (else it is not for it: skipped), author known (`unknown-author`:
 * waits), channel wanted (skipped), author may write the channel, envelope signature (checked by the
 * envelope layer), body read strictly, every change judged by signature and rights (one false and the
 * envelope is dropped as a whole: `bad-change`), merged. An envelope whose changes cannot all be taken
 * yet (an author not checkable, a gap) waits and is not in `taken`: no receipt until it is. Never throws
 * on foreign input; a hook that throws counts as "no"; a `judge` that throws, answers with a Promise or a non-object leaves the
 * envelope waiting as `judge-failed` (nothing taken, no receipt).
 */
export async function openChannel(params: OpenChannelParams): Promise<OpenChannelResult> {
  const { appId, own } = params;
  if (!isAppId(appId)) {
    // No envelope of an invalid app id can be opened (the markers would throw): nothing is for this app.
    const count = Array.isArray(params.envelopes) ? params.envelopes.length : 0;
    return { replicas: {}, taken: [], rejected: [], waiting: [], skipped: count, applied: 0 };
  }
  // Channel names come from foreign envelopes: a prototype-less dictionary and own-property reads, so
  // `constructor` or `__proto__` is a name like any other.
  const replicas = Object.create(null) as Record<string, Replica>;
  for (const name of Object.keys(params.replicas ?? {})) {
    const given = params.replicas?.[name];
    if (given !== undefined && Object.prototype.hasOwnProperty.call(params.replicas, name))
      replicas[name] = given;
  }
  const taken: ChannelEntry[] = [];
  const rejected: ChannelProblem[] = [];
  const waiting: ChannelProblem[] = [];
  let skipped = 0;
  let appliedTotal = 0;
  const wanted = (channel: string): boolean => {
    const c = params.channels;
    return (
      c === undefined || (typeof c === 'function' ? allowsOnly(() => c(channel)) : c.has(channel))
    );
  };
  const may = (device: string, channel: string): boolean => {
    return allowsOnly(() => params.mayWrite(device, channel));
  };
  interface Later {
    readonly problem: ChannelProblem;
    readonly entry: ChannelEntry;
    readonly changes: readonly Change[];
    /** Refused only because of the state it was judged against (`not-allowed`): refused for good if the retry still refuses. */
    readonly stateRefused?: boolean;
  }
  const inCall = new Set<string>();
  const later: Later[] = [];
  // Hooks of the app: a throw (or a rejection) counts as "no".
  const knownId = (id: string): boolean => {
    try {
      const answer: unknown = params.already?.has(id);
      if (answer === true) return true;
      swallowThenable(answer);
      return false;
    } catch {
      return false;
    }
  };
  // The `judge` hook gates what is taken: absent means no extra hooks, but a throw, a Promise or other
  // thenable, or anything that is not an object FAILS CLOSED (`undefined`: the envelope waits).
  const judgeFor = (
    channel: string,
  ): ReturnType<NonNullable<OpenChannelParams['judge']>> | undefined | 'failed' => {
    if (params.judge === undefined) return undefined;
    try {
      const answer: unknown = params.judge(channel);
      swallowThenable(answer);
      return typeof answer === 'object' && answer !== null && !('then' in answer)
        ? (answer as ReturnType<NonNullable<OpenChannelParams['judge']>>)
        : 'failed';
    } catch {
      return 'failed';
    }
  };
  const judgeBatch = async (channel: string, replica: Replica, news: readonly Change[]) => {
    try {
      const extra = judgeFor(channel);
      if (extra === 'failed') return undefined;
      return await readChanges(replica, news, {
        appId,
        dataSet: channel,
        keys: params.keys,
        ownDevice: own.device,
        ...extra,
        mayWrite: (author, change, state) =>
          may(author, channel) && (extra?.mayWrite ? extra.mayWrite(author, change, state) : true),
      });
    } catch {
      return undefined;
    }
  };
  for (const envelope of params.envelopes) {
    const id =
      typeof envelope === 'string' ? readEnvelope(appId, envelope, params.limits)?.id : envelope.id;
    if (id !== undefined && (knownId(id) || inCall.has(id))) {
      skipped += 1;
      continue;
    }
    let opened: Awaited<ReturnType<typeof openEnvelope>> | undefined;
    for (const agreement of own.agreements) {
      opened = await openEnvelope({
        appId,
        own: { agreement },
        envelope,
        ...(params.limits ? { limits: params.limits } : {}),
        authorKey: async (from) => {
          try {
            return await params.authorKey(from);
          } catch {
            return undefined;
          }
        },
      });
      // not for this key: try the next one; any other outcome is final
      if (opened.ok || opened.reason !== 'not-for-me') break;
    }
    if (!opened || (!opened.ok && opened.reason === 'not-for-me')) {
      skipped += 1;
      continue;
    }
    const name = id ?? (opened.ok ? opened.id : '');
    if (!opened.ok) {
      if (opened.reason === 'unknown-author') {
        waiting.push({ id: name, code: 'unknown-author' });
      } else if (opened.reason === 'bad-own') {
        skipped += 1;
      } else {
        const code = opened.reason as ChannelCode;
        rejected.push({ id: name, code });
      }
      continue;
    }
    if (knownId(opened.id)) {
      skipped += 1;
      continue;
    }
    // the same envelope twice in one call counts once (one receipt)
    if (inCall.has(opened.id)) {
      skipped += 1;
      continue;
    }
    inCall.add(opened.id);
    const channel = opened.channel;
    if (channel.length === 0) {
      // a channel name is never empty (`sealChannel` refuses it); judging would need it as a data set
      rejected.push({ id: opened.id, code: 'bad-body' });
      continue;
    }
    if (!wanted(channel)) {
      skipped += 1;
      continue;
    }
    if (!may(opened.from, channel)) {
      rejected.push({ id: opened.id, code: 'author-not-allowed' });
      continue;
    }
    const body = readChannelBody(opened.body, params.log);
    if (!body) {
      rejected.push({ id: opened.id, code: 'bad-body' });
      continue;
    }
    const replica = Object.hasOwn(replicas, channel)
      ? (replicas[channel] as Replica)
      : emptyReplica(own.device);
    const news = body.changes.filter((c) => c.seq > seen(replica.vector, c.device));
    const judged = await judgeBatch(channel, replica, news);
    if (judged === undefined) {
      waiting.push({ id: opened.id, code: 'judge-failed' });
      continue;
    }
    if (judged.rejected > 0) {
      const first = judged.rejections[0];
      // An erased change whose deletion sits in another envelope is not a forgery: it waits for the
      // deletion (and the changes between), which the retry below judges together with it.
      // A `not-allowed` may depend on the state another envelope of this call brings (a right granted in
      // it): it waits for the joint retry below and is refused for good only if that still refuses it.
      if (
        judged.rejections.every(
          (r) => r.reason === 'redacted-without-deletion' || r.reason === 'not-allowed',
        )
      ) {
        const stateRefused = judged.rejections.some((r) => r.reason === 'not-allowed');
        const problem: ChannelProblem = {
          id: opened.id,
          code: 'pending',
          detail: stateRefused ? 'not-allowed' : 'redacted-without-deletion',
        };
        waiting.push(problem);
        later.push({
          problem,
          entry: {
            id: opened.id,
            day: opened.day,
            channel,
            from: opened.from,
            stand: body.stand,
            applied: 0,
          },
          changes: body.changes,
          ...(stateRefused ? { stateRefused } : {}),
        });
        continue;
      }
      rejected.push({
        id: opened.id,
        code: 'bad-change',
        ...(first
          ? { detail: first.detail ? `${first.reason}:${first.detail}` : first.reason }
          : {}),
      });
      continue;
    }
    const merged = merge(replica, judged.accepted);
    if (merged.applied > 0) replicas[channel] = merged.replica;
    appliedTotal += merged.applied;
    const entry: ChannelEntry = {
      id: opened.id,
      day: opened.day,
      channel,
      from: opened.from,
      stand: body.stand,
      applied: merged.applied,
    };
    if (judged.pending.length > 0 || merged.held.length > 0) {
      const problem: ChannelProblem = {
        id: opened.id,
        code: judged.pending.length > 0 ? 'pending' : 'held',
      };
      waiting.push(problem);
      if (merged.held.length > 0 || judged.pending.length > 0)
        later.push({ problem, entry, changes: body.changes });
      continue;
    }
    taken.push(entry);
  }
  // Waiting envelopes of one channel are judged together once: a final deletion cut across envelopes
  // (the erased changes in an earlier one, the deletion in a later one) and envelopes that came in a
  // different order than they were sealed need each other. An envelope whose changes the batch
  // refuses stays waiting and is left out of the next try, so one forged envelope cannot hold back
  // the honest ones.
  const byChannel = new Map<string, Later[]>();
  for (const w of later)
    byChannel.set(w.entry.channel, [...(byChannel.get(w.entry.channel) ?? []), w]);
  for (const [channel, group] of byChannel) {
    let rest = group;
    const current = (): Replica =>
      Object.hasOwn(replicas, channel) ? (replicas[channel] as Replica) : emptyReplica(own.device);
    const unwait = (w: Later): void => {
      const at = waiting.indexOf(w.problem);
      if (at >= 0) waiting.splice(at, 1);
    };
    const keyOf = (c: Change): string => `${c.device}\u0000${c.seq}`;
    // The passes below repeat together until none of them makes progress, so an envelope that waits on a
    // gap (its author's earlier number sits in a state-refused envelope) and a state-refused one that
    // waits on a right (granted by an envelope that itself waits) are both taken whatever the order the
    // envelopes came in. Every round that goes on takes or drops at least one envelope of `rest`.
    for (let round = 0; round < 2 * group.length + 6 && rest.length > 0; round += 1) {
      let progress = false;
      // Pass 1: envelopes that are not waiting on the state (a gap, a deletion in another envelope) are
      // judged together on the current state.
      const stateless = rest.filter((w) => !w.stateRefused);
      if (stateless.length > 0 && stateless.length < rest.length) {
        const base = current();
        const firstAll = new Map<string, Change>();
        for (const w of stateless)
          for (const c of w.changes)
            if (c.seq > seen(base.vector, c.device)) firstAll.set(keyOf(c), c);
        const first = await judgeBatch(channel, base, [...firstAll.values()]);
        if (first === undefined) break;
        if (first.rejected > 0) {
          // `redacted-without-deletion` is no forgery: the deletion may sit in a state-refused envelope
          // that is not in this batch (it needs a right another envelope grants). Such an envelope
          // stays in `rest` for the joint pass 3, once the state-refused ones have had their turn.
          const bad = new Set(
            first.rejections
              .filter((r) => r.reason !== 'redacted-without-deletion')
              .map((r) => keyOf(r.change)),
          );
          const keep = rest.filter(
            (w) => w.stateRefused || !w.changes.some((c) => bad.has(keyOf(c))),
          );
          if (keep.length < rest.length) {
            rest = keep;
            progress = true;
          }
        } else {
          const merged = merge(base, first.accepted);
          if (first.pending.length === 0 && merged.held.length === 0) {
            if (merged.applied > 0) replicas[channel] = merged.replica;
            appliedTotal += merged.applied;
            let left = merged.applied;
            for (const w of stateless) {
              const share = Math.min(left, w.changes.length);
              left -= share;
              unwait(w);
              taken.push({ ...w.entry, applied: share });
            }
            rest = rest.filter((w) => w.stateRefused);
            progress = true;
          }
        }
      }
      // Pass 2: state-refused envelopes are judged one by one against the growing state; what is accepted
      // is merged at once (a chain of grants). A pass over `rest` takes each envelope at most once.
      for (const w of [...rest]) {
        if (!w.stateRefused) continue;
        const cur = current();
        const news = w.changes.filter((c) => c.seq > seen(cur.vector, c.device));
        const one = await judgeBatch(channel, cur, news);
        if (one === undefined || one.rejected > 0 || one.pending.length > 0) continue;
        const m = merge(cur, one.accepted);
        if (m.held.length > 0) continue;
        if (m.applied > 0) replicas[channel] = m.replica;
        appliedTotal += m.applied;
        unwait(w);
        taken.push({ ...w.entry, applied: m.applied });
        rest = rest.filter((x) => x !== w);
        progress = true;
      }
      if (progress) continue;
      // Pass 3 (no progress above): everything left is judged together, which takes a final deletion cut
      // across envelopes. A refused envelope is dropped from `rest` and the rounds go on without it.
      const replica = current();
      const all = new Map<string, Change>();
      for (const w of rest)
        for (const c of w.changes) if (c.seq > seen(replica.vector, c.device)) all.set(keyOf(c), c);
      const judged = await judgeBatch(channel, replica, [...all.values()]);
      if (judged === undefined) break;
      if (judged.rejected > 0) {
        const bad = new Set(judged.rejections.map((r) => keyOf(r.change)));
        const keep = rest.filter((w) => !w.changes.some((c) => bad.has(keyOf(c))));
        // an envelope the joint judgement still refuses as `not-allowed` is refused for good
        for (const w of rest) {
          if (keep.includes(w) || !w.stateRefused) continue;
          const mine = new Set(w.changes.map(keyOf));
          const first = judged.rejections.find((r) => mine.has(keyOf(r.change)));
          if (first?.reason !== 'not-allowed') continue;
          unwait(w);
          rejected.push({
            id: w.entry.id,
            code: 'bad-change',
            detail: first.detail ? `${first.reason}:${first.detail}` : first.reason,
          });
        }
        if (keep.length === rest.length) break;
        rest = keep;
        continue;
      }
      const merged = merge(replica, judged.accepted);
      if (merged.applied > 0) replicas[channel] = merged.replica;
      appliedTotal += merged.applied;
      if (judged.pending.length === 0 && merged.held.length === 0) {
        let left = merged.applied;
        for (const w of rest) {
          const share = Math.min(left, w.changes.length);
          left -= share;
          unwait(w);
          taken.push({ ...w.entry, applied: share });
        }
      }
      break;
    }
  }
  return { replicas, taken, rejected, waiting, skipped, applied: appliedTotal };
}
