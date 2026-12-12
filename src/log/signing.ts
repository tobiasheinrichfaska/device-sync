import { FORMAT_VERSION, canonical, marker, signText, verifyText } from '../core/index.ts';
import { heldIn, idOf } from './chain.ts';
import { changeCheckValue, changeLink } from './check.ts';
import { LogCache } from './logCache.ts';
import { merge } from './merge.ts';
import { checkRights, type RightsOptions } from './rights.ts';
import type { Change, DeviceId, FieldRules, Replica } from './types.ts';
import { allowsOnly, own, ruleAnswer, swallowThenable } from './validate.ts';
import { MAX_CLOCK_JUMP, seen as seenIn } from './vector.ts';

/**
 * How a received change is judged: 'checked' (to be taken), 'pending' (its author cannot be checked
 * yet, or its deletion waits so: not taken, not passed on, it comes again) or 'false' (see
 * `judgeChange`).
 */
export type Verdict = 'checked' | 'pending' | 'false';

/**
 * Why a change was judged 'false'. What an app does:
 * - `own-history`: a change under THIS device's own id, correctly signed with its key, that this
 *   device does not hold: its own state is older than the world's (a restored backup, a cloned
 *   profile). It must stop writing and enrol again with a NEW device id; writing on would create
 *   equivocation. It is decided only after the signature verified: an unsigned or forged change
 *   under the own id is `unsigned` / `bad-signature` and says nothing about this device.
 * - `equivocation`: two signed changes of one device are in hand that cannot both be true: the same
 *   device and number signed twice with different content or head, or a change whose `prev` does not
 *   name the (signed) predecessor that is held. The author (`Rejection.change.device`,
 *   `Session.refusalDevice`) is faulty or malicious; the app should stop trusting that device. A
 *   `stand` that names another version is NOT this verdict: it ends the session as `tip-mismatch`
 *   without a culprit (see `proveEquivocation`).
 * - `bad-prev`: the hash chain is not spelled right: no `prev` after the first change, or one on
 *   the first.
 * - `bad-clock`: the change's clock is not above the clock of the same device's previous number
 *   (an honest device takes `max seen + 1`, so its clocks rise with its numbers; a pair that does not
 *   would make the replica's winners depend on how much of the log is kept).
 * - the others name the rule that failed: `unsigned`, `bad-check`, `bad-signature`,
 *   `unknown-member` (a member of the change that the signature does not cover; an erased change
 *   may only have device, seq, clock, collection, id, kind, check, prev and sig), `not-allowed`
 *   (`mayWrite` or `special`), `delete-not-allowed` (no `allowFinalDelete`, or it said no),
 *   `never-erase`, `redacted-without-deletion`.
 */
export type Reason =
  | 'unsigned'
  | 'bad-check'
  | 'bad-signature'
  | 'bad-prev'
  | 'bad-clock'
  | 'unknown-member'
  | 'not-allowed'
  | 'delete-not-allowed'
  | 'never-erase'
  | 'redacted-without-deletion'
  | 'equivocation'
  | 'own-history'
  | 'field-rules';

/** A verdict with the reason when it is 'false'. */
export interface Judgement {
  readonly verdict: Verdict;
  readonly reason?: Reason;
  /** With `field-rules`: the code the app's rule answered (see `FieldRules`). */
  readonly detail?: string;
}

/** A change that was refused and why. */
export interface Rejection {
  readonly change: Change;
  readonly reason: Reason;
  /** With `field-rules`: the code the app's rule answered. */
  readonly detail?: string;
}

/**
 * Where the author's public signing key comes from; the trust layer provides one. A key source says
 * who can be CHECKED, not who may write: a removed device stays checkable, and what it may still do
 * is the app's `mayWrite` (see docs/wire-format.md, "Trust derivation").
 */
export interface KeySource {
  /**
   * The key of a device, or undefined when this device cannot check it yet. `acceptedSoFar` is the
   * replica as it would be with everything taken so far (the batch's earlier changes included), so
   * a change that introduces a device can make its later changes checkable.
   */
  keyFor(
    device: DeviceId,
    acceptedSoFar: Replica,
  ): CryptoKey | undefined | Promise<CryptoKey | undefined>;
  /**
   * Optional: collections whose records are never finally deleted (e.g. the device list itself);
   * merged into `JudgeOptions.neverErase`.
   */
  readonly neverErase?: readonly string[];
  /**
   * Optional: `keyFor` believes nothing in the replica it is given that it cannot verify itself (the
   * trust layer checks the signature of every entry it reads), so `settle` may hand it a replica that
   * also holds changes that are not taken yet. An author that such changes introduce is then known
   * at once: a chain of devices that each introduce the next is read in one round instead of one
   * round per link. A source that reads the device list without verifying it must not set this.
   */
  readonly selfVerifying?: boolean;
}

export interface JudgeOptions {
  readonly appId: string;
  /** The data set the changes belong to; a signature names it, so it does not count in another. */
  readonly dataSet: string;
  readonly keys: KeySource;
  /** The receiving device: a change under its id that it does not hold is a forgery. */
  readonly ownDevice?: DeviceId;
  /** Collections whose records are never finally deleted (a 'delete' there is false). */
  readonly neverErase?: readonly string[];
  /**
   * Special case asked first: 'checked' / 'false' / 'pending' decides without a signature (e.g. start
   * data exactly as compiled in); undefined = judge as usual. Fail closed: any other answer (`true`,
   * a string, a Promise) and a throw refuse the change (`not-allowed`).
   */
  readonly special?: (change: Change) => Verdict | undefined;
  /**
   * Receiver-side right to write: `false` = this author may not write this change. Gets the replica
   * the change is judged against, so a rule can look at the data (e.g. who owns the record). This is
   * where an app restricts what a removed device may still do. Fail closed: only the answer `true`
   * allows; `false`, a string (a code, in `detail`), a Promise, any other value and a throw refuse
   * (`not-allowed`, detail `invalid-rule-answer` for the last three kinds). The hook must answer synchronously.
   */
  readonly mayWrite?: (author: DeviceId, change: Change, state: Replica) => boolean;
  /**
   * Whether this author may delete this record FOR GOOD. A final deletion is irreversible (the id
   * is dead forever, the content is erased on every device) and every member's signature makes one
   * valid, so the default is SAFE: without this hook every final deletion is judged false
   * (`delete-not-allowed`). An app that needs deletions passes a rule (e.g. only the creator, only
   * an administrator). Fail closed: only the answer `true` allows (a Promise or a throw refuses); a
   * refusal in this plain path carries no detail.
   */
  readonly allowFinalDelete?: (author: DeviceId, change: Change, state: Replica) => boolean;
  /**
   * The app's tool against a member flooding the log (the log itself is unbounded). Asked while
   * `receiveJudged` buffers a verified change: `count` is how many changes of this author the
   * session holds so far, this one included; `false` ENDS THE READING of the session (it is
   * `truncated`, everything verified so far is taken, the next session continues; not a refusal).
   * Default: unlimited. `mayWrite` bounds what an author may write at all. Synchronous; only `true`
   * allows (a Promise or a throw cuts like `false`).
   */
  readonly quota?: (author: DeviceId, count: number, state: Replica) => boolean;
  /**
   * The app's validation of names, values and relations per collection (see `FieldRules`). Asked
   * last, after the signature and `mayWrite`, once per change that has content or is a final
   * deletion; an answer other than `undefined` judges the change false (`field-rules`).
   */
  readonly fieldRules?: FieldRules;
  /**
   * Rights that look at the batch and the author's role (`RightsOptions`, `docs/rights.md`). Asked once
   * per judged batch, after everything is verified, in addition to the hooks above. With
   * `rights.allowFinalDelete` a final deletion is no longer refused for want of `allowFinalDelete`.
   */
  readonly rights?: RightsOptions<any>;
}

/** `JudgeOptions` with the replica the changes are judged against (what is known, and for the keys). */
export interface JudgeContext extends JudgeOptions {
  readonly state: Replica;
  /** What `KeySource.keyFor` is asked against, when it is not `state` (see `KeySource.selfVerifying`). */
  readonly keyState?: Replica;
  /**
   * What the app's rule hooks (`mayWrite`, `allowFinalDelete`, `fieldRules`) see, when it is not
   * `state`: the replica as it was before the batch, so a change that waited for a key is judged
   * against the same state as one that did not.
   */
  readonly ruleState?: Replica;
}

/** A batch sorted out: what to take, what waits, how many are false (then nothing is taken). */
export interface ReadResult {
  readonly accepted: readonly Change[];
  readonly pending: readonly Change[];
  readonly rejected: number;
  /** Every refused change with its reason (empty when nothing was refused). */
  readonly rejections: readonly Rejection[];
  /** Reading ended early at a limit, or what is still unverifiable was cut at `maxPendingChanges`. */
  readonly truncated: boolean;
}

const COMMON_MEMBERS = [
  'device',
  'seq',
  'clock',
  'collection',
  'id',
  'kind',
  'check',
  'sig',
  'prev',
];

/**
 * The only members a change may have. Anything else is not covered by the signature (it signs the
 * head and the check value of fields, knew, time and by), so it would travel and be stored unchecked.
 */
const CHANGE_MEMBERS: ReadonlySet<string> = new Set([
  ...COMMON_MEMBERS,
  'fields',
  'knew',
  'time',
  'by',
]);

/**
 * An erased change keeps only the head, the check value and the signature (what `merge` makes of
 * it): `time`, `by` and `knew` are not covered by the signature and would be stored and forwarded.
 */
const REDACTED_MEMBERS: ReadonlySet<string> = new Set(COMMON_MEMBERS);

/**
 * What is signed: the marker (app, kind 'change', format version), then the canonical form of
 * version, data set, head (with `prev`, the link to the previous change, when there is one) and the
 * content's check value. A redacted change counts as 'set'. A signature made for one app or data set
 * therefore never verifies in another.
 */
export function changeSigningText(appId: string, change: Change, dataSet: string): string {
  if (typeof dataSet !== 'string' || dataSet.length === 0) {
    throw new TypeError('changeSigningText: the data set must be a non-empty string');
  }
  const { device, seq, clock, collection, id, prev } = change;
  const kind = change.kind === 'redacted' ? 'set' : change.kind;
  const check = change.check ?? changeCheckValue(change);
  const body = canonical({
    v: FORMAT_VERSION,
    set: dataSet,
    device,
    seq,
    clock,
    collection,
    id,
    kind,
    check,
    ...(prev !== undefined ? { prev } : {}),
  });
  return `${marker(appId, 'change', FORMAT_VERSION)}|${body}`;
}

/**
 * Signs a change with the author's key and sets `check` (taken now from the content; an erased
 * change keeps the one taken before its content went; with none it cannot be signed and is
 * returned as it is).
 */
export async function signChange(
  appId: string,
  signingKey: CryptoKey,
  change: Change,
  dataSet: string,
): Promise<Change> {
  const check = change.kind === 'redacted' ? change.check : changeCheckValue(change);
  if (!check) return change;
  const withCheck = { ...change, check };
  const sig = await signText(signingKey, changeSigningText(appId, withCheck, dataSet));
  return { ...withCheck, sig };
}

/**
 * The one proof of equivocation an app may act on: two changes with the same device and number and
 * different signed texts that BOTH carry a signature that verifies under the author's key (and, for a
 * change that still has its content, a check value that matches it). A `tip-mismatch` of a session
 * is only a claim about someone's history and proves nothing; fetch the other version
 * (`changeAt` on the device that holds it) and ask this function. False for one change twice, for
 * changes of different authors or numbers, and for anything unsigned or invalid; never throws.
 */
export async function proveEquivocation(
  a: Change,
  b: Change,
  publicKey: CryptoKey,
  appId: string,
  dataSet: string,
): Promise<boolean> {
  try {
    if (a.device !== b.device || a.seq !== b.seq) return false;
    for (const c of [a, b]) {
      if (!c.sig || !c.check) return false;
      if (c.kind !== 'redacted' && changeCheckValue(c) !== c.check) return false;
    }
    const first = changeSigningText(appId, a, dataSet);
    const second = changeSigningText(appId, b, dataSet);
    if (first === second) return false;
    return (
      (await verifyText(publicKey, first, a.sig as string)) &&
      (await verifyText(publicKey, second, b.sig as string))
    );
  } catch {
    return false;
  }
}

/** This device's own changes without a signature, signed; `insertSignatures` puts them into a replica. */
export async function signOwnChanges(
  appId: string,
  signingKey: CryptoKey,
  replica: Replica,
  dataSet: string,
): Promise<Change[]> {
  const open = replica.log.filter((c) => c.device === replica.device && !c.sig);
  const signed = await Promise.all(open.map((c) => signChange(appId, signingKey, c, dataSet)));
  return signed.filter((c) => c.sig);
}

/**
 * Puts signatures into the log (by device and number), into whatever the replica is by now; also
 * into a write erased meanwhile, when its check value is the one signed.
 */
export function insertSignatures(replica: Replica, signed: readonly Change[]): Replica {
  if (signed.length === 0) return replica;
  const byId = new Map(signed.map((c) => [idOf(c), c]));
  let changed = false;
  const log = replica.log.map((c) => {
    const s = byId.get(idOf(c));
    if (!s?.sig || !s.check || c.sig) return c;
    if (c.kind === 'redacted' && c.check !== s.check) return c;
    changed = true;
    return { ...c, check: s.check, sig: s.sig };
  });
  return changed ? { ...replica, log } : replica;
}

/** What judging remembers of a verified change: its signed text and its place in the hash chain. */
export interface SeenChange {
  /** The signed text: what two versions of one device and number are compared by. */
  readonly text: string;
  /** Its link (`changeLink`): what its successor's `prev` must name. */
  readonly link: string;
  readonly prev: string | undefined;
  /** Its clock: a device's clock rises with its number (`bad-clock`). */
  readonly clock?: number;
}

interface Judged extends Judgement {
  /** The signed text of a verified change. */
  readonly text?: string;
}

const no = (reason: Reason, detail?: string): Judged => ({
  verdict: 'false',
  reason,
  ...(detail !== undefined ? { detail } : {}),
});

/**
 * Asks a key source, fail closed: a throw or a rejection is "no key" (the author is unknown), never
 * a rejected `readChanges`.
 */
export async function safeKeyFor(
  keys: KeySource,
  device: DeviceId,
  state: Replica,
): Promise<CryptoKey | undefined> {
  try {
    const key = await keys.keyFor(device, state);
    return key ?? undefined;
  } catch {
    return undefined;
  }
}

/**
 * The `special` hook, fail closed: only exactly 'checked' | 'pending' | 'false' | undefined mean
 * something; a throw, a Promise or other thenable (its rejection is swallowed) and any other value
 * refuse the change.
 */
function askSpecial(
  hook: ((change: Change) => Verdict | undefined) | undefined,
  change: Change,
): Verdict | 'refuse' | undefined {
  if (hook === undefined) return undefined;
  let answer: unknown;
  try {
    answer = hook(change);
  } catch {
    return 'refuse';
  }
  if (answer === undefined) return undefined;
  if (answer === 'checked' || answer === 'pending') return answer;
  swallowThenable(answer);
  return 'refuse';
}

async function judgeOne(
  context: JudgeContext,
  held: ReadonlyMap<string, Change>,
  change: Change,
): Promise<Judged> {
  const members = change.kind === 'redacted' ? REDACTED_MEMBERS : CHANGE_MEMBERS;
  if (Object.keys(change).some((member) => !members.has(member))) {
    return no('unknown-member');
  }
  const special = askSpecial(context.special, change);
  if (special === 'refuse') return no('not-allowed');
  if (special) return { verdict: special };
  const known = held.get(idOf(change));
  if (!change.sig || !change.check) return no('unsigned');
  // The hash chain is spelled one way: the first change has no `prev`, every later one has it.
  if (change.seq > 1 !== (change.prev !== undefined)) return no('bad-prev');
  if (
    change.kind === 'delete' &&
    (context.neverErase?.includes(change.collection) ||
      context.keys.neverErase?.includes(change.collection))
  ) {
    return no('never-erase');
  }
  if (change.kind !== 'redacted') {
    // A value the canonical form cannot write (too deep) is a bad change, not an exception.
    let expected: string | undefined;
    try {
      expected = changeCheckValue(change);
    } catch {
      expected = undefined;
    }
    if (expected !== change.check) return no('bad-check');
  }
  const key = await safeKeyFor(context.keys, change.device, context.keyState ?? context.state);
  if (!key) return { verdict: 'pending' };
  const text = changeSigningText(context.appId, change, context.dataSet);
  // The very change (same signed text, same signature) this replica holds was verified when it was
  // taken: a repeat costs no second signature check (a peer can only repeat what it was given).
  const repeat =
    known !== undefined &&
    known.sig === change.sig &&
    changeSigningText(context.appId, known, context.dataSet) === text;
  if (!repeat && !(await verifyText(key, text, change.sig))) return no('bad-signature');
  // Only a change that really carries this device's signature proves its own state is behind.
  if (change.device === context.ownDevice && !known) return no('own-history');
  // The same device and number, signed twice with different content: only seen when both meet.
  if (known && changeSigningText(context.appId, known, context.dataSet) !== text) {
    return no('equivocation');
  }
  // The hash chain against the predecessor this replica holds (numbering is gapless: a replica never
  // holds a successor without it).
  const before = change.seq > 1 ? held.get(`${change.device}#${change.seq - 1}`) : undefined;
  const beforeLink = before && changeLink(before);
  if (beforeLink !== undefined && beforeLink !== change.prev) return no('equivocation');
  if (before !== undefined && change.clock <= before.clock) return no('bad-clock');
  if (
    change.kind === 'delete' &&
    (context.allowFinalDelete
      ? !allowsFinalDelete(context.allowFinalDelete, change, context.ruleState ?? context.state)
      : !context.rights?.allowFinalDelete)
  ) {
    return no('delete-not-allowed');
  }
  if (context.mayWrite) {
    // Fail closed like the rights stage: only `true` allows. A Promise, a string (its text is the code),
    // any other non-boolean answer and a throw all refuse (a hook must answer synchronously).
    let answer: unknown;
    let threw = false;
    try {
      answer = context.mayWrite(change.device, change, context.ruleState ?? context.state);
    } catch {
      threw = true;
    }
    if (threw) return no('not-allowed', 'invalid-rule-answer');
    if (answer !== true) {
      // a rejected Promise must not surface as an unhandled rejection
      swallowThenable(answer);
      if (answer === false) return no('not-allowed');
      const code =
        typeof answer === 'string' && answer.length >= 1 && answer.length <= 120
          ? answer
          : 'invalid-rule-answer';
      return no('not-allowed', code);
    }
  }
  if (context.fieldRules && change.kind !== 'redacted') {
    const answer = ruleAnswer(context.fieldRules, change, context.ruleState ?? context.state);
    if (answer !== undefined) return no('field-rules', answer);
  }
  return { verdict: 'checked', text };
}

/** Only `true` allows; a throw, a Promise (its rejection is swallowed) or anything else refuses. */
function allowsFinalDelete(
  hook: (author: DeviceId, change: Change, state: Replica) => boolean,
  change: Change,
  state: Replica,
): boolean {
  try {
    const answer: unknown = hook(change.device, change, state);
    swallowThenable(answer);
    return answer === true;
  } catch {
    return false;
  }
}

/**
 * Judges each change on its own (see `judgeDetailed` for the order of the rules), and two different
 * versions of one device and number, or a broken hash chain, against each other (`seen` holds what
 * the batch, or the session, has verified so far; it is added to).
 */
async function judgeEach(
  context: JudgeContext,
  changes: readonly Change[],
  seen: Map<string, SeenChange>,
): Promise<Judged[]> {
  const held = heldIn(context.state.log);
  const judged = await Promise.all(changes.map((c) => judgeOne(context, held, c)));
  return judged.map((j, i) => {
    const change = changes[i] as Change;
    if (j.verdict !== 'checked' || j.text === undefined) return j;
    const link = changeLink(change) as string;
    const before = seen.get(idOf(change));
    if (before !== undefined && before.text !== j.text) return no('equivocation');
    const lower = change.seq > 1 ? seen.get(`${change.device}#${change.seq - 1}`) : undefined;
    if (lower !== undefined && lower.link !== change.prev) return no('equivocation');
    const upper = seen.get(`${change.device}#${change.seq + 1}`);
    if (upper?.prev !== undefined && upper.prev !== link) return no('equivocation');
    if (lower?.clock !== undefined && change.clock <= lower.clock) return no('bad-clock');
    if (upper?.clock !== undefined && upper.clock <= change.clock) return no('bad-clock');
    seen.set(idOf(change), { text: j.text, link, prev: change.prev, clock: change.clock });
    return j;
  });
}

const recordKey = (c: Change): string => JSON.stringify([c.collection, c.id]);

const deletedCache = new LogCache<Set<string>>();

/** Whether the replica holds the record's final deletion: in its data or as a change in its log. */
function isDeletedIn(state: Replica, c: Change): boolean {
  if (own(own(state.collections, c.collection), c.id)?.deleted === true) return true;
  const keys = deletedCache.getOrBuild(
    state.log,
    () => new Set(state.log.filter((x) => x.kind === 'delete').map(recordKey)),
  );
  return keys.has(recordKey(c));
}

/**
 * Rounds of the exact erasure fixpoint (`appliedErasures`) after which the linear pass no longer
 * counts on clock support from the batch. Input without clock jumps needs at most about three.
 */
const ERASURE_ROUNDS = 8;

/**
 * The erased changes that can NEVER be applied beside a deletion, found in one worklist pass (no
 * merge). It models what `merge` needs of every change: its author's earlier numbers (erased
 * changes fill gaps), the numbers its `knew` names, and a clock that has come within
 * `MAX_CLOCK_JUMP`. An erased change that is dropped (its record has no deletion that can still
 * apply) opens a gap at its number, which kills the later changes of that author and every change
 * whose `knew` names a number past the gap; a change that dies no longer lifts the clock, which kills
 * the changes that only it brought within reach; a deletion that dies leaves other erased changes
 * without a deletion, and so on. The clock is modelled from below: sorted by clock, a change is in
 * reach while no gap of more than `MAX_CLOCK_JUMP` lies between it and the replica's clock among the
 * changes still alive. That over-approximates what can apply (a change counts as lifting the clock
 * even when it could only apply after what it lifts), so it only ever names changes the exact
 * fixpoint drops as well; the exact check in `appliedErasures` then runs on the rest. With
 * `noJumps` (after `ERASURE_ROUNDS` rounds) no change counts on clock support from the batch: every
 * change more than `MAX_CLOCK_JUMP` past the replica's clock is taken as unable to apply. That is
 * no longer an over-approximation, so the result may be smaller than the greatest set (those wait
 * and come again), never inconsistent: `appliedErasures` still checks it with a real merge.
 * O(n log n) in the changes.
 */
function unsupportedErasures(
  state: Replica,
  base: readonly Change[],
  erased: readonly Change[],
  noJumps: boolean,
): Set<Change> {
  const doomed = new Set<Change>();
  if (erased.length === 0) return doomed;
  const nodes = [...base, ...erased].filter((c) => c.seq > seenIn(state.vector, c.device));
  const n = nodes.length;
  const nodeOf = new Map<Change, number>();
  nodes.forEach((c, i) => {
    if (!nodeOf.has(c)) nodeOf.set(c, i);
  });

  const have = new Map<DeviceId, Set<number>>();
  const ofDevice = new Map<DeviceId, number[]>();
  const byKnew = new Map<DeviceId, { readonly n: number; readonly node: number }[]>();
  nodes.forEach((c, i) => {
    let seqs = have.get(c.device);
    if (!seqs) have.set(c.device, (seqs = new Set()));
    seqs.add(c.seq);
    const list = ofDevice.get(c.device);
    if (list) list.push(i);
    else ofDevice.set(c.device, [i]);
    for (const [d, k] of Object.entries(c.knew ?? {})) {
      const entries = byKnew.get(d);
      if (entries) entries.push({ n: k, node: i });
      else byKnew.set(d, [{ n: k, node: i }]);
    }
  });
  for (const list of ofDevice.values()) {
    list.sort((a, b) => (nodes[a] as Change).seq - (nodes[b] as Change).seq);
  }
  for (const entries of byKnew.values()) entries.sort((a, b) => a.n - b.n);
  const reach = new Map<DeviceId, number>();
  const reachOf = (device: DeviceId): number => {
    let r = reach.get(device);
    if (r === undefined) {
      r = seenIn(state.vector, device);
      const seqs = have.get(device);
      while (seqs?.has(r + 1)) r += 1;
      reach.set(device, r);
    }
    return r;
  };

  const byRecord = new Map<string, Change[]>();
  for (const c of erased) {
    if (isDeletedIn(state, c)) continue;
    const key = recordKey(c);
    const list = byRecord.get(key);
    if (list) list.push(c);
    else byRecord.set(key, [c]);
  }
  const aliveCount = new Map<string, number>();
  for (const c of nodes) {
    if (c.kind !== 'delete' || !byRecord.has(recordKey(c))) continue;
    aliveCount.set(recordKey(c), (aliveCount.get(recordKey(c)) ?? 0) + 1);
  }

  // The changes sorted by clock, as a list of the living ones; every position from `cut` on is dead.
  const order = nodes
    .map((_, i) => i)
    .sort((a, b) => (nodes[a] as Change).clock - (nodes[b] as Change).clock);
  const position = new Int32Array(n);
  order.forEach((node, p) => (position[node] = p));
  const before = new Int32Array(n);
  const after = new Int32Array(n);
  for (let p = 0; p < n; p += 1) {
    before[p] = p - 1;
    after[p] = p + 1;
  }
  const clockAt = (p: number): number => (nodes[order[p] as number] as Change).clock;
  let cut = n;
  const dead = new Uint8Array(n);
  const work: number[] = [];

  const kill = (node: number): void => {
    if (dead[node] === 1) return;
    dead[node] = 1;
    work.push(node);
    const p = position[node] as number;
    const a = before[p] as number;
    const b = after[p] as number;
    if (a >= 0) after[a] = b;
    if (b < n) before[b] = a;
    if (p >= cut || b >= cut) return;
    const below = a >= 0 ? Math.max(state.clock, clockAt(a)) : state.clock;
    if (clockAt(b) <= below + MAX_CLOCK_JUMP) return;
    const old = cut;
    cut = b;
    for (let q = b; q < old;) {
      const next = after[q] as number;
      kill(order[q] as number);
      q = next;
    }
  };
  // Cuts a device at `to` (never above its reach): its later changes and every change whose `knew`
  // names one of them die.
  const lower = (device: DeviceId, to: number): void => {
    const at = Math.min(to, reachOf(device));
    reach.set(device, at);
    const list = ofDevice.get(device);
    while (list && list.length > 0 && (nodes[list[list.length - 1] as number] as Change).seq > at) {
      kill(list.pop() as number);
    }
    const entries = byKnew.get(device);
    while (entries && entries.length > 0 && (entries[entries.length - 1] as { n: number }).n > at) {
      kill((entries.pop() as { node: number }).node);
    }
  };
  const doom = (key: string): void => {
    for (const e of byRecord.get(key) ?? []) {
      if (doomed.has(e)) continue;
      doomed.add(e);
      const node = nodeOf.get(e);
      if (node !== undefined) kill(node);
    }
  };

  let top = state.clock;
  for (let p = 0; p < n; p += 1) {
    const clock = clockAt(p);
    if (clock > top + MAX_CLOCK_JUMP || (noJumps && clock > state.clock + MAX_CLOCK_JUMP)) {
      cut = p;
      break;
    }
    top = Math.max(top, clock);
  }
  for (let p = cut; p < n; p += 1) kill(order[p] as number);
  nodes.forEach((c, i) => {
    // without what the author knew `merge` never applies a write or a deletion
    if (c.kind !== 'redacted' && !c.knew) kill(i);
  });
  // what lies past a device's reach can never apply
  for (const device of new Set([...ofDevice.keys(), ...byKnew.keys()]))
    lower(device, reachOf(device));
  for (const [key] of byRecord) if ((aliveCount.get(key) ?? 0) === 0) doom(key);
  while (work.length > 0) {
    const c = nodes[work.pop() as number] as Change;
    lower(c.device, c.seq - 1);
    if (c.kind === 'delete' && byRecord.has(recordKey(c))) {
      const left = (aliveCount.get(recordKey(c)) ?? 1) - 1;
      aliveCount.set(recordKey(c), left);
      if (left === 0) doom(recordKey(c));
    }
  }
  return doomed;
}

/**
 * The erased changes of `candidates` that are really applied beside their record's final deletion
 * when `base` and they are merged into `state`: the greatest set that is consistent with itself.
 * An erased change fills the gap of its own number (so a deletion right after it applies), but one
 * whose deletion merge holds back (a gap, a missing `knew`, a clock jump) is left out, and so is
 * every deletion that only applied by the help of an erased change that was left out. The cascade is
 * found by one O(n log n) pass over the dependencies, clock reach included (`unsupportedErasures`),
 * the exact result by a few merges: a chain of erased changes that each need the next one, directly
 * or through the clock, no longer costs one merge per link. Only a cascade through clock support
 * that the pass cannot see as missing (a change that lifts the clock but applies only after what it
 * lifts) can need more rounds; after `ERASURE_ROUNDS` the pass stops counting on clock support from
 * the batch, so the result is still consistent (every erased change it names has its deletion
 * applied) but may leave out erased changes that would count: they wait and come again.
 */
function appliedErasures(
  state: Replica,
  base: readonly Change[],
  candidates: readonly Change[],
): Set<Change> {
  let erased = candidates;
  for (let round = 0; ; round += 1) {
    const doomed = unsupportedErasures(state, base, erased, round >= ERASURE_ROUNDS);
    const live = doomed.size === 0 ? erased : erased.filter((c) => !doomed.has(c));
    const now = merge(state, [...base, ...live]).replica;
    const next = live.filter((c) => isDeletedIn(now, c));
    if (next.length === erased.length) return new Set(erased);
    erased = next;
  }
}

/**
 * Decides whether the erasure fixpoint (`appliedErasures`) must run again in a key-learning round
 * of `settle`. Its outcome depends only on the candidates, on the accepted changes of the devices
 * that can matter to them, and on the clock reach. Those devices are the candidates' authors, the
 * devices their `knew` names, and (transitively through the `knew` of their accepted changes) the
 * authors of accepted deletions of a candidate's record; a later accepted change of any other
 * device, on another record, cannot change which erased changes apply. If a relevant change lies
 * more than `MAX_CLOCK_JUMP` past the replica's clock (the clock reach could then depend on any
 * change) the watch says "due" for every new change. Never says "not due" when the outcome could
 * differ, so results equal those of running it every round.
 */
class ErasureWatch {
  private seenAccepted = 0;
  private newCandidates = true;
  private hasRun = false;
  private indexed = 0;
  private readonly knewOf = new Map<DeviceId, Set<DeviceId>>();
  private readonly clockOf = new Map<DeviceId, number>();
  private readonly deletes = new Map<string, Change[]>();
  private readonly records = new Set<string>();
  private readonly authors = new Set<DeviceId>();

  constructor(private readonly state: Replica) {}

  /** A new erased change (or any candidate not seen before) forces a run. */
  add(_: Change): void {
    this.newCandidates = true;
  }

  ran(accepted: readonly Change[]): void {
    this.seenAccepted = accepted.length;
    this.newCandidates = false;
    this.hasRun = true;
  }

  due(accepted: readonly Change[], candidates: readonly Change[]): boolean {
    if (this.newCandidates || !this.hasRun) return true;
    if (accepted.length === this.seenAccepted) return false;
    for (; this.indexed < accepted.length; this.indexed += 1) {
      const c = accepted[this.indexed] as Change;
      let set = this.knewOf.get(c.device);
      if (!set) this.knewOf.set(c.device, (set = new Set()));
      for (const d of Object.keys(c.knew ?? {})) set.add(d);
      this.clockOf.set(c.device, Math.max(this.clockOf.get(c.device) ?? 0, c.clock));
      if (c.kind === 'delete') {
        const key = recordKey(c);
        const list = this.deletes.get(key);
        if (list) list.push(c);
        else this.deletes.set(key, [c]);
      }
    }
    this.records.clear();
    this.authors.clear();
    const reachable = this.state.clock + MAX_CLOCK_JUMP;
    const queue: DeviceId[] = [];
    const take = (d: DeviceId): void => {
      if (!this.authors.has(d)) {
        this.authors.add(d);
        queue.push(d);
      }
    };
    for (const c of candidates) {
      this.records.add(recordKey(c));
      take(c.device);
      for (const d of Object.keys(c.knew ?? {})) take(d);
      if (c.clock > reachable) return true;
    }
    for (const key of this.records) {
      for (const c of this.deletes.get(key) ?? []) {
        take(c.device);
        for (const d of Object.keys(c.knew ?? {})) take(d);
        if (c.clock > reachable) return true;
      }
    }
    for (let i = 0; i < queue.length; i += 1) {
      const d = queue[i] as DeviceId;
      if ((this.clockOf.get(d) ?? 0) > reachable) return true;
      for (const k of this.knewOf.get(d) ?? []) take(k);
    }
    for (let i = this.seenAccepted; i < accepted.length; i += 1) {
      const c = accepted[i] as Change;
      if (this.authors.has(c.device) || this.records.has(recordKey(c))) return true;
    }
    return false;
  }
}

const withoutText = ({ verdict, reason, detail }: Judged): Judgement =>
  reason ? { verdict, reason, ...(detail !== undefined ? { detail } : {}) } : { verdict };

/**
 * Judges the changes of one batch, in this order: a member the signature does not cover (false,
 * `unknown-member`); the special case; unsigned or without check value (false); a hash chain that is
 * not spelled right (false, `bad-prev`); final deletion in a `neverErase` collection (false); content
 * not matching its check value (false; an erased change has no content to match); author's key
 * unknown (pending); signature wrong (false); under the own id without being held here (false,
 * `own-history`); another version of the same device and number, or a `prev` that does not name
 * the held predecessor held or in the batch (false, `equivocation`); final deletion without `allowFinalDelete` saying yes (false); not allowed
 * by `mayWrite` (false); else checked. An erased change then counts only
 * beside its record's final deletion that is, in the replica as it would be with the batch's
 * verified changes merged, REALLY APPLIED (or already in the log); a deletion that is judged right
 * but that `merge` holds back (a gap, a missing `knew`, a clock jump) or that waits for a key makes
 * the erased change wait, else a forwarder could erase a signed write and keep the deletion away.
 */
export async function judgeDetailed(
  context: JudgeContext,
  changes: readonly Change[],
): Promise<Judgement[]> {
  const judged = await judgeEach(context, changes, new Map());
  const deletions = new Set<string>();
  const erased = changes.filter(
    (c, i) => c.kind === 'redacted' && judged[i]?.verdict === 'checked',
  );
  changes.forEach((c, i) => {
    const v = judged[i]?.verdict;
    if (c.kind === 'delete' && v !== 'false') deletions.add(recordKey(c));
  });
  const applied =
    erased.length === 0
      ? new Set<Change>()
      : appliedErasures(
          context.state,
          changes.filter((c, i) => c.kind !== 'redacted' && judged[i]?.verdict === 'checked'),
          erased,
        );
  const final = judged.map((j, i): Judgement => {
    const c = changes[i] as Change;
    if (c.kind !== 'redacted' || j.verdict !== 'checked' || applied.has(c)) return withoutText(j);
    return deletions.has(recordKey(c)) ? { verdict: 'pending' } : no('redacted-without-deletion');
  });
  return context.rights ? withRights(context, changes, final, false) : final;
}

/** The judgements with the rights stage applied to the changes that are 'checked' (one batch, one call). */
function withRights(
  context: JudgeContext,
  changes: readonly Change[],
  judgements: Judgement[],
  sparse: boolean,
): Judgement[] {
  const rights = context.rights as RightsOptions<unknown>;
  const checked = changes.filter((_, i) => judgements[i]?.verdict === 'checked');
  const refused = new Map(
    checkRights(context.state, checked, rights, sparse).map((r) => [r.change, r]),
  );
  if (refused.size === 0) return judgements;
  return judgements.map((j, i) => {
    const r = refused.get(changes[i] as Change);
    return r ? no(r.reason, r.detail) : j;
  });
}

/**
 * Judges changes that are not a gapless run (the retained changes of a snapshot): each on its own,
 * and against each other and the replica for two versions of one number and for the hash chain, but
 * without the rule that an erased change needs its deletion to be applied beside it (the caller
 * checks that the snapshot holds the deletion). Verdicts are as `judgeDetailed` gives them.
 */
export async function judgeRetained(
  context: JudgeContext,
  changes: readonly Change[],
): Promise<Judgement[]> {
  const judged = (await judgeEach(context, changes, new Map())).map(withoutText);
  return context.rights ? withRights(context, changes, judged, true) : judged;
}

/** The verdicts of `judgeDetailed`. */
export async function judgeChanges(
  context: JudgeContext,
  changes: readonly Change[],
): Promise<Verdict[]> {
  return (await judgeDetailed(context, changes)).map((j) => j.verdict);
}

/**
 * Judges one change on its own: exactly the verdict `judgeChanges(context, [change])` gives it, so a
 * lone erased change counts only if its deletion is already in `context.state`.
 */
export async function judgeChange(context: JudgeContext, change: Change): Promise<Verdict> {
  return (await judgeChanges(context, [change]))[0] ?? 'false';
}

/** Why reading a session ended early. */
export type LimitReason = 'session-changes' | 'session-chars' | 'quota';

/**
 * What judging has collected of a batch that arrives in pieces: verified changes to take, verified
 * erased changes waiting for their deletion, changes whose author's key is not known yet, and what
 * is needed to keep judging deterministic whatever the order and piece structure.
 *
 * It is PRIVATE TO ITS SESSION: `admit` adds to these collections in place (copying them per piece
 * made a long session quadratic), so a `Judging` is fed one piece after the other and never forked.
 */
export interface Judging {
  readonly accepted: Change[];
  readonly erased: Change[];
  readonly pending: Change[];
  /** Records of every verified final deletion so far: carried over all rounds and pieces. */
  readonly deletions: Set<string>;
  /** Records of verified erased changes whose deletion has not arrived yet (the group is still open). */
  readonly open: Set<string>;
  /** Every verified change by device and number: to see equivocation and a broken hash chain. */
  readonly seen: Map<string, SeenChange>;
  /** Verified changes per author (for the quota). A Map: any device id is an ordinary key. */
  readonly counts: Map<string, number>;
  /** JSON length of everything held. */
  chars: number;
  /** Reading has ended at a limit: later pieces are skipped, what is held is settled and taken. */
  truncated: boolean;
  /** Which limit ended it. */
  limit?: LimitReason;
}

export const emptyJudging = (): Judging => ({
  accepted: [],
  erased: [],
  pending: [],
  deletions: new Set(),
  open: new Set(),
  seen: new Map(),
  counts: new Map(),
  chars: 0,
  truncated: false,
});

export interface AdmitLimits {
  readonly maxSessionChanges: number;
  readonly maxSessionChars: number;
  /**
   * The budgets while an erased change waits for its deletion (`Limits.maxGroupChanges` and
   * `maxGroupChars`): the larger of the session budget and this one applies then. Missing: no
   * extension.
   */
  readonly maxGroupChanges?: number;
  readonly maxGroupChars?: number;
  /** What may still be unverifiable AFTER the key-learning rounds (see `settle`). */
  readonly maxPendingChanges: number;
}

export type Admission =
  | { readonly ok: true; readonly judging: Judging }
  | { readonly ok: false; readonly rejections: readonly Rejection[] };

/** All changes judging holds. */
export const heldCount = (j: Judging): number =>
  j.accepted.length + j.erased.length + j.pending.length;

/**
 * Takes a piece of changes in at once: everything but "is there a deletion beside this erased
 * change" is decided now. A false change refuses the piece; changes that cannot be checked yet go
 * to a buffer (bounded only by the session's overall size: authors a later change of the batch
 * introduces must fit, the pending cap applies after the rounds, see `settle`), erased ones to
 * another, verified ones to the third.
 *
 * The session limits END THE READING instead of refusing: a piece is cut where `maxSessionChanges`
 * or `maxSessionChars` would be exceeded (before any signature work), or where the `quota` hook says
 * no; the judging is then `truncated`, the rest of the piece and every later piece are skipped, and
 * what was verified is taken. Only a hostile change (a false verdict) is a refusal.
 */
export async function admit(
  state: Replica,
  judging: Judging,
  changes: readonly Change[],
  options: JudgeOptions,
  limits?: AdmitLimits,
): Promise<Admission> {
  if (judging.truncated) return { ok: true, judging };
  const sizes: number[] = [];
  let cut: LimitReason | undefined;
  let chars = judging.chars;
  const held = heldCount(judging);
  // While an erased change waits for its deletion the group is indivisible: the wider budget applies.
  const open = new Set(judging.open);
  const deleted = new Set<string>();
  for (const change of changes) {
    const size = JSON.stringify(change).length;
    if (limits) {
      const wide = open.size > 0;
      const maxChanges = wide
        ? Math.max(limits.maxSessionChanges, limits.maxGroupChanges ?? 0)
        : limits.maxSessionChanges;
      const maxChars = wide
        ? Math.max(limits.maxSessionChars, limits.maxGroupChars ?? 0)
        : limits.maxSessionChars;
      if (held + sizes.length >= maxChanges) cut = 'session-changes';
      // the first change always fits (it is bounded by the message limit): a budget smaller than one
      // change would otherwise make that change impossible to take
      else if (chars + size > maxChars && held + sizes.length > 0) cut = 'session-chars';
    }
    if (cut) break;
    sizes.push(size);
    chars += size;
    const key = recordKey(change);
    if (change.kind === 'delete') {
      open.delete(key);
      deleted.add(key);
    } else if (change.kind === 'redacted' && !deleted.has(key) && !judging.deletions.has(key)) {
      open.add(key);
    }
  }
  const kept = sizes.length === changes.length ? changes : changes.slice(0, sizes.length);
  const judged = await judgeEach({ ...options, state }, kept, judging.seen);
  const rejections: Rejection[] = [];
  judged.forEach((j, i) => {
    if (j.verdict === 'false') {
      rejections.push({
        change: kept[i] as Change,
        reason: j.reason ?? 'not-allowed',
        ...(j.detail !== undefined ? { detail: j.detail } : {}),
      });
    }
  });
  if (rejections.length > 0) return { ok: false, rejections };
  for (const [i, j] of judged.entries()) {
    const change = kept[i] as Change;
    if (j.verdict === 'pending') {
      judging.pending.push(change);
    } else {
      const count = (judging.counts.get(change.device) ?? 0) + 1;
      if (options.quota && !allowsOnly(() => options.quota?.(change.device, count, state))) {
        cut = 'quota';
        break;
      }
      judging.counts.set(change.device, count);
      const key = recordKey(change);
      if (change.kind === 'redacted') {
        judging.erased.push(change);
        if (!judging.deletions.has(key)) judging.open.add(key);
      } else judging.accepted.push(change);
      if (change.kind === 'delete') {
        judging.deletions.add(key);
        judging.open.delete(key);
      }
    }
    judging.chars += sizes[i] as number;
  }
  if (cut) {
    judging.truncated = true;
    judging.limit = cut;
  }
  return { ok: true, judging };
}

const rejectionOf = (r: { change: Change; reason: Reason; detail?: string }): Rejection => ({
  change: r.change,
  reason: r.reason,
  ...(r.detail !== undefined ? { detail: r.detail } : {}),
});

const refusedResult = (rejections: readonly Rejection[]): ReadResult => ({
  accepted: [],
  pending: [],
  rejected: rejections.length,
  rejections,
  truncated: false,
});

const byDeviceSeq = (a: Change, b: Change): number =>
  a.device < b.device ? -1 : a.device > b.device ? 1 : a.seq - b.seq;

export interface SettleOptions {
  /** `maxPendingChanges` caps what is still unverifiable once the rounds are over. */
  readonly limits?: AdmitLimits;
  /** The sender said more is to come (`more`): an erased change without its deletion may be a cut, not a forgery. */
  readonly more?: boolean;
  /**
   * Runs the erasure fixpoint in every key-learning round, as the first version did (reference for
   * the differential tests; the result is the same, only slower).
   */
  readonly everyRound?: boolean;
}

/**
 * Closes a batch after its last piece: judges what waited for a key against the replica as it would
 * be with everything verified so far (what is taken may make further authors known), and lets an
 * erased change count only beside a final deletion that is REALLY APPLIED in that replica (a
 * deletion that merge holds back, for a gap, a missing `knew` or a clock jump, leaves the erased
 * change waiting). Repeats until nothing more can be decided. One false change and nothing is taken.
 *
 * Each round judges only the waiting changes whose author has become checkable (one key lookup per
 * waiting author, not one judgement per waiting change) and merges only what the round added to the
 * replica of the round before, so a chain of devices that each introduce the next, delivered in any
 * order, costs one cheap round per link instead of a re-merge and re-judgement of everything waiting.
 *
 * What is still unverifiable at the end is capped at `limits.maxPendingChanges` (cut, and the result
 * `truncated`), not refused. A `quota` that says no for an author while pending changes become
 * verifiable stops taking that author's further changes (`truncated`). An erased change whose
 * deletion was never seen is a forgery (refusal `redacted-without-deletion`) unless the batch is
 * partial (`truncated`, or `more`), where it may be a cut and simply waits.
 */
export async function settle(
  state: Replica,
  judging: Judging,
  options: JudgeOptions,
  config: SettleOptions = {},
): Promise<ReadResult> {
  const seen = new Map(judging.seen);
  const counts = new Map(judging.counts);
  const deletions = new Set(judging.deletions);
  const accepted = [...judging.accepted];
  let erased = [...judging.erased];
  let pending = [...judging.pending];
  let truncated = judging.truncated;
  const blocked = new Set<DeviceId>();
  const dropped: Change[] = [];
  let taken: Change[] = [];
  // The replica as it would be with everything verified so far, extended round by round.
  let upTo = state;
  let carry: Change[] = [];
  let merged = 0;
  const mergedTaken = new Set<Change>();
  // Every round that goes on decided at least one waiting change, so this many rounds are enough;
  // the bound only guarantees the loop ends whatever a key source does.
  const maxRounds = pending.length + erased.length + 3;
  const watch = new ErasureWatch(state);
  let erasedSeen = 0;
  for (let round = 0; round < maxRounds; round += 1) {
    const fresh = [...accepted.slice(merged), ...taken.filter((c) => !mergedTaken.has(c))];
    merged = accepted.length;
    for (const c of taken) mergedTaken.add(c);
    if (fresh.length > 0 || carry.length > 0) {
      const result = merge(upTo, [...carry, ...fresh]);
      upTo = result.replica;
      carry = [...result.held];
    }
    let progress = false;
    if (pending.length > 0) {
      // A self-verifying key source may see what is waiting, too (never a change claiming this
      // device's own id: the derivation believes the own log without a signature check).
      // The verified changes that merge holds back (`carry`: a causal hold) belong to it too, so the
      // verdict does not depend on whether a change happens to be merged yet or held behind another.
      // Verified erased changes that wait for their deletion fill the numbering gap of their author
      // (an erased change has no content, so it cannot introduce a key): without them a key learned
      // through a later change of the same author, or through the deletion's author, is never seen.
      const keyState = merge(upTo, [
        ...carry,
        ...erased,
        ...(options.keys.selfVerifying ? pending.filter((c) => c.device !== upTo.device) : []),
      ]).replica;
      // Without a special-case hook only the key decides pending: look at each waiting author once.
      let ready: Set<DeviceId> | undefined;
      if (!options.special) {
        ready = new Set();
        for (const author of new Set(pending.map((c) => c.device))) {
          if (await safeKeyFor(options.keys, author, keyState)) ready.add(author);
        }
      }
      const todo = ready ? pending.filter((c) => ready.has(c.device)) : pending;
      const judged = await judgeEach(
        { ...options, state: upTo, keyState, ruleState: state },
        todo,
        seen,
      );
      const rejections: Rejection[] = [];
      judged.forEach((j, i) => {
        if (j.verdict === 'false') {
          rejections.push({
            change: todo[i] as Change,
            reason: j.reason ?? 'not-allowed',
            ...(j.detail !== undefined ? { detail: j.detail } : {}),
          });
        }
      });
      if (rejections.length > 0) return refusedResult(rejections);
      const stillWaiting = new Set<Change>(
        ready ? pending.filter((c) => !ready.has(c.device)) : [],
      );
      const verified: Change[] = [];
      for (const [i, j] of judged.entries()) {
        const change = todo[i] as Change;
        if (j.verdict === 'pending') {
          stillWaiting.add(change);
          continue;
        }
        progress = true;
        verified.push(change);
      }
      // By device and number, so a quota that ends one author keeps a gapless prefix of it.
      for (const change of verified.sort(byDeviceSeq)) {
        const count = (counts.get(change.device) ?? 0) + 1;
        if (
          blocked.has(change.device) ||
          (options.quota && !allowsOnly(() => options.quota?.(change.device, count, state)))
        ) {
          blocked.add(change.device);
          dropped.push(change);
          truncated = true;
          continue;
        }
        counts.set(change.device, count);
        if (change.kind === 'redacted') erased.push(change);
        else accepted.push(change);
        if (change.kind === 'delete') deletions.add(recordKey(change));
      }
      pending = pending.filter((c) => stillWaiting.has(c));
    }
    // What was taken stays taken: more verified changes only make a deletion more likely to apply.
    // The fixpoint is a merge of everything accepted, so it runs only when what it depends on
    // changed (`ErasureWatch`); a chain of key-learning rounds that accepts only unrelated changes
    // costs no further merges.
    for (const c of erased.slice(erasedSeen)) watch.add(c);
    erasedSeen = erased.length;
    const candidates = [...taken, ...erased];
    if (candidates.length > 0 && (config.everyRound === true || watch.due(accepted, candidates))) {
      const applied = appliedErasures(state, accepted, candidates);
      watch.ran(accepted);
      const now = candidates.filter((c) => applied.has(c));
      if (now.length > taken.length) progress = true;
      taken = now;
      erased = candidates.filter((c) => !applied.has(c));
      erasedSeen = erased.length;
    }
    if (!progress) break;
  }
  const open = new Set(pending.filter((c) => c.kind === 'delete').map(recordKey));
  const lost = erased.filter((c) => !open.has(recordKey(c)) && !deletions.has(recordKey(c)));
  if (lost.length > 0 && !truncated && config.more !== true) {
    return refusedResult(
      lost.map((change) => ({ change, reason: 'redacted-without-deletion' as const })),
    );
  }
  if (options.rights) {
    // The rights stage looks at the whole batch at once (never per piece: the verdict must not depend on
    // how the batch was cut), over what is about to be taken.
    const refused = checkRights(state, [...accepted, ...taken], options.rights);
    if (refused.length > 0) return refusedResult(refused.map(rejectionOf));
  }
  let waitingChanges = [...pending, ...erased, ...dropped];
  const cap = config.limits?.maxPendingChanges;
  if (cap !== undefined && waitingChanges.length > cap) {
    waitingChanges = waitingChanges.slice(0, cap);
    truncated = true;
  }
  return {
    accepted: [...accepted, ...taken],
    pending: waitingChanges,
    rejected: 0,
    rejections: [],
    truncated,
  };
}

/**
 * Judges a whole batch (`admit`, then `settle`): everything is decided from the batch itself, so the
 * verdict does not depend on how the batch was cut or in what order it came, and an honest batch is
 * never refused because of the rounds it takes to check it. One 'false' change and nothing is taken
 * (`rejected` counts them, `rejections` names them). Changes whose author cannot be checked yet are
 * `pending`: not taken, not stored, they must come again. Without `limits` nothing is cut.
 */
export async function readChanges(
  replica: Replica,
  changes: readonly Change[],
  options: JudgeOptions,
  limits?: AdmitLimits,
): Promise<ReadResult> {
  // Not an array (untyped caller): nothing to read, nothing taken, nothing thrown.
  if (!Array.isArray(changes)) return refusedResult([]);
  const admission = await admit(replica, emptyJudging(), changes, options, limits);
  if (!admission.ok) return refusedResult(admission.rejections);
  return settle(replica, admission.judging, options, limits ? { limits } : {});
}
