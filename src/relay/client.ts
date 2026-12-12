// Client of the relay (docs/relay-protocol.md). `fetch` and the credential store are injected, so it
// runs in a browser, a WebView and a Node test alike. Protocol errors are RESULTS with an error kind,
// never exceptions; the client acts on the kind, never on the relay's text; the access never appears
// in a result, an error or a log. Retries are bounded, with backoff, and only for kinds the protocol
// calls retryable (and, for a request that is not safe to repeat, only where nothing was stored).
import { isUint8Array } from '../core/bytes.ts';
import { base64url } from '../core/encoding.ts';
import { awaitHook, numberFrom, swallowThenable } from '../core/hook.ts';
import { kindOfToken, LOCAL_KINDS, type KindClass, type LocalKind } from './kinds.ts';
import { ENDPOINTS, RECOMMENDED_POLL, RELAY_LIMITS } from './limits.ts';
import {
  readBlockAnswer,
  readCertificate,
  readDevicesAnswer,
  readEnrolAnswerR2,
  readPingAnswerR2,
  readFounderTicket,
  readInvitationR2,
  readRenewAnswerR2,
  readUpgradeAnswer,
  RELAY_GROUP,
  RELAY_ROLE,
  type DevicesAnswer,
  type RelayInfo,
} from './admission.ts';
import {
  DEFAULT_HEADER_NAMES,
  isHeaderName,
  isRawPublicKey,
  possessionValue,
  type PossessionSigner,
  type RelayHeaderNames,
} from './possession.ts';
import {
  RELAY_DEVICE_ID,
  MAX_COLLECT_TEXT,
  readAccess,
  readCollectAnswer,
  readDropAnswer,
  dropAnswerChars,
  readEnrolAnswer,
  readErrorBody,
  readHealthAnswer,
  readInviteAnswer,
  readRenewAnswer,
  readRingAnswer,
  readStoredState,
  writeBlockedMark,
  writeStoredCredentials,
  type CollectAnswer,
  type CollectedMessage,
  type HealthAnswer,
  type InviteAnswer,
  type StoredCredentials,
  type StoredState,
} from './readers.ts';

export type FetchLike = (input: string, init: RequestInit) => Promise<Response>;

/**
 * Where the client keeps its credentials: one text. Injected; the package assumes no `localStorage`.
 * `set` and `remove` must settle (resolve or reject, never hang) and must not call back into the client
 * (no `enrol`, `forget`, `saveCredentials` or any request from inside them): the client writes through
 * one queue, so a write that waits for another client call would wait for itself for good.
 */
export interface CredentialStore {
  get(): Promise<string | undefined> | string | undefined;
  set(text: string): Promise<void> | void;
  remove(): Promise<void> | void;
}

/**
 * How a new device gets in. Version 1: a proof of the login script of a test zone, or an invitation
 * `e1` of a device. Revision 2 adds an invitation `e2` (the role and the group come with it), a
 * founder ticket and a developer password (both need the device key, `signer`). `role` is a claim
 * of the new device and is taken only by the old ways (proof, `e1`); the relay cannot check it, so
 * it gives such a device no right to block or list others. A `role` needs a client built with a
 * `signer` (it is sent together with the key); without one `enrol` answers `bad-argument` instead of
 * dropping the role and enrolling with the relay default.
 */
export type Enrolment =
  | { readonly proof: string; readonly role?: string }
  | { readonly invitation: string; readonly role?: string }
  | { readonly founder: string }
  | { readonly password: string; readonly group: string };

/** What an enrolment or the step to a certificate tells the caller. */
export interface EnrolValue {
  readonly device: string;
  readonly until: string;
  /** Certificate only. */
  readonly group?: string;
  readonly role?: string;
  /** What the relay said about itself (revision 2). */
  readonly info?: RelayInfo;
}

/** What a client learns about the revision of the relay. */
export interface RelayRevision {
  /** 1 = version 1 only (nothing said), 2 and up = the admission revision. */
  readonly revision: number;
  readonly abilities: readonly string[];
  readonly procedures?: RelayInfo['procedures'];
}

/** Told once to `onBlocked`: this device's own credential was refused as blocked. */
export interface BlockedInfo {
  readonly device: string;
  /** The day (UTC) the client noted it. */
  readonly day: string;
}

/** The longest delay a timer takes (2^31 - 1 ms): a larger one fires at once. */
const MAX_TIMER_MS = 2 ** 31 - 1;

/** A numeric option: not a finite number gives `def`, anything else is clamped into [min, max]. */
function numberOption(value: unknown, def: number, min: number, max: number): number {
  const n = typeof value === 'number' && Number.isFinite(value) ? value : def;
  return Math.min(max, Math.max(min, n));
}

export interface RelayClientOptions {
  /** `https://host` (plain `http` only for localhost); no path, no query. */
  readonly baseUrl: string;
  readonly appId: string;
  readonly fetch: FetchLike;
  readonly store: CredentialStore;
  /** Milliseconds since 1970 (a parameter: no clock is read inside the client). */
  readonly clock: () => number;
  /** Sent as the `Origin` header. Browsers set it themselves and ignore this. */
  readonly origin?: string;
  /**
   * Every number below: NaN, `Infinity` or a non-number gives the default; any other value is clamped into
   * its range, so no option can switch a bound off. Per attempt, 1 to 2^31-1 ms. Default 15 000.
   */
  readonly timeoutMs?: number;
  /** Attempts per call including the first; an integer from 1 to 10 (fractions floor). Default 3. */
  readonly maxAttempts?: number;
  /** First backoff, 0 to 2^31-1 ms. Default 1000. */
  readonly backoffBaseMs?: number;
  /** Longest backoff, 0 to 2^31-1 ms. Default 30 000. */
  readonly backoffCapMs?: number;
  /** Waits; rejects when the signal aborts. Default: a timer. */
  readonly sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  /** In [0, 1): jitter of the backoff. Default `Math.random`. */
  readonly random?: () => number;
  /** Called when the access is of no use any more; a returned enrolment makes the client enrol again once and retry. */
  readonly reenrol?: () => Promise<Enrolment | undefined> | Enrolment | undefined;
  /** Poll cadence: busy not below `RECOMMENDED_POLL.minMs`, idle not below busy, both at most 2^31-1 ms. */
  readonly poll?: { readonly busyMs: number; readonly idleMs: number };
  /**
   * Revision 2: signs for this device (its key is certified by the relay). Without it the client
   * speaks version 1 and nothing else. A stored certificate whose key is not this signer's is of no
   * use (`key-missing`, class `reenrol`). A signer that throws or rejects, answers a signature that
   * is not 64 bytes, or a clock that is no usable time is `signer-failed` (class `retry`): no re-enrolment.
   */
  readonly signer?: PossessionSigner;
  /** The names of the two headers of revision 2; default `DEFAULT_HEADER_NAMES`. */
  readonly headers?: RelayHeaderNames;
  /**
   * Called once when the relay answers a request that carried THIS device's current credential with
   * `gesperrt`, and when the relay confirms this device blocked itself. Never for a network failure,
   * a timeout, another refusal or a credential that is no longer the stored one. By then the client
   * has stored the blocked mark and refuses to enrol again until `forget()`; the package wipes
   * nothing (keys, data and screens are the app's to deal with in this hook).
   */
  readonly onBlocked?: (info: BlockedInfo) => void | Promise<void>;
}

export interface RelayFailure {
  readonly ok: false;
  /** The English name of the relay's kind, or a local kind (`network`, `timeout`, `aborted`, …). */
  readonly kind: string;
  /** The wire word, when the relay sent one. */
  readonly token: string | null;
  readonly status: number | null;
  readonly class: KindClass;
  readonly retryAfterMs: number | null;
  readonly attempts: number;
}

export type RelayResult<T> = { readonly ok: true; readonly value: T } | RelayFailure;

export type DropResult =
  | { readonly device: string; readonly ok: true; readonly present: boolean }
  | {
      readonly device: string;
      readonly ok: false;
      readonly kind: string;
      readonly token: string;
      readonly class: KindClass;
      readonly retryAfterMs: number | null;
    };

export interface DropValue {
  /** In the order of the recipients given. */
  readonly results: readonly DropResult[];
  /** The same by device id (no prototype). */
  readonly byDevice: Readonly<Record<string, DropResult>>;
}

export interface CollectOptions {
  readonly ask?: readonly string[];
  readonly signal?: AbortSignal;
}

export interface CollectAllOptions extends CollectOptions {
  /** Calls of one `collectAll`. Default 10. */
  readonly maxCalls?: number;
  /** Messages and content bytes of one `collectAll`; it stops after the call that reaches them. */
  readonly maxMessages?: number;
  readonly maxBytes?: number;
}

export interface CollectAllValue {
  readonly messages: readonly CollectedMessage[];
  readonly present: readonly string[];
  /** True when the relay still held messages when the loop stopped (a bound was reached or a later call failed). */
  readonly more: boolean;
  /** Set when a later call failed: the messages above were collected (and are gone from the relay). */
  readonly interrupted?: RelayFailure;
  /**
   * Set (true) when a call needed a repeat after an unclear outcome: an earlier answer may have been lost
   * after the relay deleted its messages, so an empty or short result is not proof that nothing was there.
   */
  readonly retried?: true;
}

export interface RingRequest {
  readonly endpoint: string;
  readonly vapid: string;
  readonly ttl: number;
  readonly urgency: 'very-low' | 'low' | 'normal' | 'high';
  readonly content: Uint8Array;
}

/** `none`: nothing stored; `ready`; `stale`: stored but the relay refused it; `blocked`: the blocked mark is stored. */
export type CredentialState = 'none' | 'ready' | 'stale' | 'blocked';

interface Spec<T> {
  readonly endpoint: string;
  readonly method: 'GET' | 'POST';
  readonly body?: string;
  readonly auth: boolean;
  readonly status: number;
  readonly maxChars: number;
  readonly read: (text: string, creds: StoredCredentials | undefined) => T | undefined;
  /** Whether repeating the request after an unclear outcome is harmless. */
  readonly repeatable: boolean;
  readonly signal?: AbortSignal | undefined;
  /** The scope of the public call this request belongs to (its steps share one time budget). */
  readonly scope?: Scope;
  /** Announce the protocol revision in the version header even for an access without a certificate. */
  readonly announce?: boolean;
  /** Marks a success that needed more than one attempt (only for a request whose repeat can hide a loss). */
  readonly onRetried?: (value: T) => T;
}

const PROOF = /^n1\.[A-Za-z0-9_-]{1,400}\.[A-Za-z0-9_-]{86}$/;
const INVITATION =
  /^e1\.[a-z][a-z0-9]{1,15}\.[1-9][0-9]{0,11}\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/;
/**
 * Copies the `ask` list once: undefined for anything that is not a plain list of distinct device ids
 * (sparse holes, non-strings, hostile getters or proxies included). An absent `ask` is the empty list.
 */
function copyAsk(opts: unknown): readonly string[] | undefined {
  try {
    if (opts === null || typeof opts !== 'object') return undefined;
    const given: unknown = (opts as { ask?: unknown }).ask;
    if (given === undefined) return [];
    if (!Array.isArray(given)) return undefined;
    const n = given.length;
    if (n > RELAY_LIMITS.maxPresenceAsk) return undefined;
    const out: string[] = [];
    const seen = new Set<string>();
    for (let i = 0; i < n; i++) {
      const id: unknown = given[i];
      if (typeof id !== 'string' || !RELAY_DEVICE_ID.test(id) || seen.has(id)) return undefined;
      seen.add(id);
      out.push(id);
    }
    return out;
  } catch {
    return undefined;
  }
}

/**
 * The list a `poll` hook answered, made fit for `collectAll`: valid ids only, each once, at most
 * `maxPresenceAsk` of them (the rest is dropped); a list that cannot be read asks nobody.
 */
function cleanAsk(given: readonly unknown[]): readonly string[] {
  const out: string[] = [];
  try {
    const seen = new Set<string>();
    const n = given.length;
    for (let i = 0; i < n && out.length < RELAY_LIMITS.maxPresenceAsk; i++) {
      const id: unknown = given[i];
      if (typeof id !== 'string' || !RELAY_DEVICE_ID.test(id) || seen.has(id)) continue;
      seen.add(id);
      out.push(id);
    }
  } catch {
    return [];
  }
  return out;
}

/** After this many `signer-failed` results in a row the kind becomes class `fatal` (a success resets the count). */
const SIGNER_FAILURES_MAX = 5;
/** The protocol revision this client speaks and announces. */
const REVISION = 2;
const URGENCIES = ['very-low', 'low', 'normal', 'high'];
/** Kinds after which nothing was stored or changed: safe to repeat even a drop or an enrolment. */
const NOTHING_DONE = new Set(['rate-limited', 'relay-busy', 'body-too-slow', 'signer-failed']);

const failure = (
  kind: string,
  cls: KindClass,
  attempts: number,
  token: string | null = null,
  status: number | null = null,
  retryAfterMs: number | null = null,
): RelayFailure => ({ ok: false, kind, token, status, class: cls, retryAfterMs, attempts });

const local = (kind: LocalKind, attempts = 0, status: number | null = null): RelayFailure =>
  failure(kind, LOCAL_KINDS[kind].class, attempts, null, status, LOCAL_KINDS[kind].retryAfterMs);

const defaultSleep = (ms: number, signal?: AbortSignal): Promise<void> =>
  new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new Error('aborted'));
    const timer = globalThis.setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = (): void => {
      globalThis.clearTimeout(timer);
      reject(new Error('aborted'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });

/** Latest time `new Date(ms).toISOString()` spells with a four-digit year (9999-12-31T23:59:59.999Z). */
const MAX_DAY_MS = 253_402_300_799_999;

/** The day `YYYY-MM-DD` (UTC) of a time in ms; undefined for a clock that is not a usable time (never throws). */
const dayOf = (ms: number): string | undefined =>
  typeof ms === 'number' && Number.isFinite(ms) && ms >= 0 && ms <= MAX_DAY_MS
    ? new Date(ms).toISOString().slice(0, 10)
    : undefined;

/** The day written into a blocked mark when the clock gives none. */
const NO_DAY = '1970-01-01';

/** Whole days from `fromDay` to `toDay` (both `YYYY-MM-DD`). */
const daysBetween = (fromDay: string, toDay: string): number =>
  Math.round((Date.parse(`${toDay}T00:00:00Z`) - Date.parse(`${fromDay}T00:00:00Z`)) / 86_400_000);

/** The text of a response body, read with a bound: undefined when it is longer or not UTF-8. */
async function readBody(response: Response, maxChars: number): Promise<string | undefined> {
  const maxBytes = maxChars * 3;
  const announced = Number(response.headers.get('content-length'));
  if (Number.isFinite(announced) && announced > maxBytes) return undefined;
  try {
    const reader = response.body?.getReader();
    if (!reader) {
      const text = await response.text();
      return text.length > maxChars ? undefined : text;
    }
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        return undefined;
      }
      chunks.push(value);
    }
    const all = new Uint8Array(total);
    let at = 0;
    for (const c of chunks) {
      all.set(c, at);
      at += c.length;
    }
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(all);
  } catch {
    return undefined;
  }
}

/** Whether an answer says it is JSON (`application/json`, parameters ignored: the protocol names `; charset=utf-8`). */
function isJsonType(response: Response): boolean {
  const type = response.headers?.get?.('content-type');
  return (
    typeof type === 'string' && type.split(';')[0]?.trim().toLowerCase() === 'application/json'
  );
}

/**
 * What one public call shares between its awaited external steps (store, signer, re-enrolment hook,
 * sleep): the caller's abort signal, the time the steps have used so far (one budget of `timeoutMs`
 * for all of them together, not one per step) and the first reason a step was cut (`cut`), after
 * which every further step of the call is skipped.
 */
interface Scope {
  readonly signal: AbortSignal | undefined;
  spent: number;
  cut: 'timeout' | 'aborted' | undefined;
}

const newScope = (signal?: AbortSignal): Scope => ({ signal, spent: 0, cut: undefined });

type StepResult<V> = { ok: true; v: V } | { ok: false; why: 'error' | 'timeout' | 'aborted' };

/**
 * Whether the `signal` of an options argument is something other than nothing or an abort signal
 * (a boolean `aborted` and the two listener functions). A garbage signal is `bad-argument`.
 */
function badSignal(opts: unknown): boolean {
  if (opts === null || typeof opts !== 'object') return false;
  let signal: unknown;
  try {
    signal = (opts as { signal?: unknown }).signal;
    if (signal === undefined) return false;
    const s = signal as {
      aborted?: unknown;
      addEventListener?: unknown;
      removeEventListener?: unknown;
    };
    return !(
      signal !== null &&
      typeof signal === 'object' &&
      typeof s.aborted === 'boolean' &&
      typeof s.addEventListener === 'function' &&
      typeof s.removeEventListener === 'function'
    );
  } catch {
    return true;
  }
}

export class RelayClient {
  private readonly base: string;
  private readonly timeoutMs: number;
  private readonly maxAttempts: number;
  private readonly backoffBaseMs: number;
  private readonly backoffCapMs: number;
  private readonly sleep: (ms: number, signal?: AbortSignal) => Promise<void>;
  private readonly random: () => number;
  private readonly pollBusyMs: number;
  private readonly pollIdleMs: number;
  /** The access text the relay last called of no use; while the store still holds it, calls fail at once. */
  private stale: string | undefined;
  private enrolling: Promise<RelayResult<EnrolValue>> | undefined;
  /** The `forgets` count the running enrolment started under. */
  private enrollingForgets = 0;
  private renewing: Promise<RelayResult<{ until: string; info?: RelayInfo }>> | undefined;
  /** The `forgets` count the running renewal started under. */
  private renewingForgets = 0;
  private reenrolFlight: Promise<boolean | 'timeout'> | undefined;
  /**
   * Counts every start and end of a store write or removal of this client. A read of the store that
   * began before a change (a slow `get` that was answered with the old text) is never trusted to
   * decide a write: `storeIfStill` and `noteBlocked` compare the count before and after the read.
   */
  private generation = 0;
  /** Consecutive `signer-failed` results of this client; reset by a signature that worked. */
  private signerFailures = 0;
  /** Event clock for `signerFailures`: a failed call counts only if it started after the last counted failure ended. */
  private failureTick = 0;
  private lastCountedEnd = 0;
  /** Counts `forget()` calls: an enrolment that was on its way when the person forgot is not stored. */
  private forgets = 0;
  /**
   * Credentials the relay issued but the store would not take (`store-failed`): kept for the life of
   * this client so the device is not lost (a proof or invitation works once), until `saveCredentials()`
   * stores them, an enrolment or `forget()` replaces them, or a store that holds credentials shows
   * that another tab saved its own.
   */
  private unsaved: StoredCredentials | undefined;
  /**
   * The access of the stored credentials that `unsaved` replaced (`undefined`: the store held nothing).
   * While the store still shows exactly that, `unsaved` is ours to use and to write over it; any other
   * content (another tab's credentials, a blocked mark) is not ours to overwrite.
   */
  private unsavedOver: string | undefined;
  /** Store writes and removals of this client that have started and not ended (see `storeIfStill`). */
  private writing = 0;
  private readonly headerNames: RelayHeaderNames;
  /** Devices the hook was told about (once each). */
  private readonly told = new Set<string>();

  constructor(private readonly o: RelayClientOptions) {
    let url: URL;
    try {
      url = new URL(o.baseUrl);
    } catch {
      throw new TypeError('baseUrl is not a URL');
    }
    const localhost = url.hostname === '127.0.0.1' || url.hostname === 'localhost';
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && localhost)) {
      throw new TypeError('baseUrl must be https (http only for localhost)');
    }
    if (url.username || url.password || url.search || url.hash || url.pathname !== '/') {
      throw new TypeError('baseUrl must be an origin without path, query or login');
    }
    if (typeof o.appId !== 'string' || !/^[a-z][a-z0-9]{1,15}$/.test(o.appId)) {
      throw new TypeError('invalid appId');
    }
    if (o.signer !== undefined && !isRawPublicKey(o.signer.publicKey)) {
      throw new TypeError('the signer needs a raw uncompressed P-256 public key');
    }
    const names = o.headers ?? DEFAULT_HEADER_NAMES;
    if (
      !isHeaderName(names.possession) ||
      !isHeaderName(names.version) ||
      names.possession === names.version
    ) {
      throw new TypeError('invalid header names');
    }
    this.headerNames = names;
    this.base = url.origin;
    this.timeoutMs = numberOption(o.timeoutMs, 15_000, 1, MAX_TIMER_MS);
    this.maxAttempts = Math.floor(numberOption(o.maxAttempts, 3, 1, 10));
    this.backoffBaseMs = numberOption(o.backoffBaseMs, 1_000, 0, MAX_TIMER_MS);
    this.backoffCapMs = numberOption(o.backoffCapMs, 30_000, 0, MAX_TIMER_MS);
    this.sleep = o.sleep ?? defaultSleep;
    this.random = o.random ?? Math.random;
    this.pollBusyMs = numberOption(
      o.poll?.busyMs,
      RECOMMENDED_POLL.busyMs,
      RECOMMENDED_POLL.minMs,
      MAX_TIMER_MS,
    );
    this.pollIdleMs = numberOption(
      o.poll?.idleMs,
      Math.max(this.pollBusyMs, RECOMMENDED_POLL.idleMs),
      this.pollBusyMs,
      MAX_TIMER_MS,
    );
  }

  // ── credentials ─────────────────────────────────────────────────────────────────────────────────

  /** The end of the last queued store write; it never rejects (see `writeStore`). */
  private writeTail: Promise<void> = Promise.resolve();

  /**
   * One awaited external step of a call (a store call, the signer, the re-enrolment hook, a sleep),
   * raced against the call's shared time budget and the caller's abort signal. Never rejects and never
   * leaves an unhandled rejection. A step that is cut sets `scope.cut`, and every later step of the
   * call is skipped; what the abandoned hook does later is not undone. `charge: false` (a sleep) does
   * not use up the budget; `extraMs` adds to the limit of this step.
   */
  private step<V>(
    scope: Scope,
    fn: () => V | PromiseLike<V>,
    opt: { extraMs?: number; charge?: boolean } = {},
  ): Promise<StepResult<V>> {
    if (scope.cut) return Promise.resolve({ ok: false, why: scope.cut });
    if (scope.signal?.aborted) {
      scope.cut = 'aborted';
      return Promise.resolve({ ok: false, why: 'aborted' });
    }
    const charge = opt.charge !== false;
    const limit = (charge ? this.timeoutMs - scope.spent : this.timeoutMs) + (opt.extraMs ?? 0);
    if (limit <= 0) {
      scope.cut = 'timeout';
      return Promise.resolve({ ok: false, why: 'timeout' });
    }
    const started = Date.now();
    return new Promise<StepResult<V>>((resolve) => {
      let done = false;
      let timer: ReturnType<typeof globalThis.setTimeout> | undefined;
      const finish = (r: StepResult<V>): void => {
        if (done) return;
        done = true;
        globalThis.clearTimeout(timer);
        scope.signal?.removeEventListener('abort', onAbort);
        if (charge) scope.spent += Math.max(0, Date.now() - started);
        resolve(r);
      };
      const onAbort = (): void => {
        scope.cut ??= 'aborted';
        finish({ ok: false, why: 'aborted' });
      };
      timer = globalThis.setTimeout(
        () => {
          scope.cut ??= 'timeout';
          finish({ ok: false, why: 'timeout' });
        },
        Math.min(limit, MAX_TIMER_MS),
      );
      scope.signal?.addEventListener('abort', onAbort, { once: true });
      let answer: Promise<V>;
      try {
        answer = awaitHook(fn());
      } catch {
        finish({ ok: false, why: 'error' });
        return;
      }
      answer.then(
        (v) => finish({ ok: true, v }),
        () => finish({ ok: false, why: 'error' }),
      );
    });
  }

  /**
   * `signer-failed` (class `retry`). Counting happens once per CALL in `call` (after its retry loop);
   * after `SIGNER_FAILURES_MAX` failed calls in a row the same kind has class `fatal`
   * (a signer that never works is lost: callers and `poll` stop). The re-enrolment hook is never run for it.
   */
  private signerFailed(attempts: number): RelayFailure {
    return local('signer-failed', attempts);
  }

  /** The failure of a step that did not end well: what cut the call, or `otherwise`. */
  private cutOr(scope: Scope, otherwise: LocalKind, attempts = 0): RelayFailure {
    return local(scope.cut ?? otherwise, attempts);
  }

  /**
   * Runs one write of the credential store and counts it from the call until it has settled. Writes are
   * serialised (a store whose `set`/`remove` take effect out of order cannot leave credentials after an
   * `ok` forget); `act` must not call `writeStore` itself (a deadlock). It throws when the write fails
   * or the call was cut (`scope.cut` says which). Waiting for the turn and the write itself are steps of
   * the call. A store call that never settles holds back later writes for at most `timeoutMs` from the
   * moment it started: then the queue goes on without it (the abandoned call may still complete later,
   * out of order with the writes after it).
   */
  private async writeStore(scope: Scope, text: string | undefined): Promise<void> {
    const act = (): Promise<void> | void =>
      text === undefined ? this.o.store.remove() : this.o.store.set(text);
    this.writing += 1;
    this.generation += 1;
    const before = this.writeTail;
    let release!: () => void;
    const mine = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.writeTail = before.then(() => mine);
    let started = false;
    try {
      const turn = await this.step(scope, () => before);
      if (!turn.ok) throw new Error('write not started');
      const r = await this.step(
        scope,
        () =>
          new Promise<void>((resolve, reject) => {
            started = true;
            const abandon = globalThis.setTimeout(release, this.timeoutMs);
            const end = (): void => {
              globalThis.clearTimeout(abandon);
              release();
            };
            let answer: Promise<void>;
            try {
              answer = awaitHook(act());
            } catch (error) {
              end();
              reject(error);
              return;
            }
            answer.then(
              () => {
                end();
                resolve();
              },
              (error) => {
                end();
                reject(error);
              },
            );
          }),
      );
      if (!r.ok) throw new Error('write failed');
    } finally {
      if (!started) release();
      this.writing -= 1;
      this.generation += 1;
    }
  }

  private async loadState(scope: Scope): Promise<StoredState | undefined | 'storage'> {
    const r = await this.step(scope, () => this.o.store.get());
    if (!r.ok) return 'storage';
    try {
      return r.v === undefined ? undefined : readStoredState(r.v, this.o.appId);
    } catch {
      return 'storage';
    }
  }

  private async credentials(
    scope: Scope,
  ): Promise<StoredCredentials | undefined | 'storage' | 'blocked'> {
    const s = await this.loadState(scope);
    // The store has nothing (or cannot be read) but the relay issued credentials that it would not take.
    if (this.unsaved !== undefined && this.ownsStore(s)) return this.unsaved;
    if (s === undefined || s === 'storage') return s;
    return s.kind === 'blocked' ? 'blocked' : s.credentials;
  }

  /** Whether the store shows nothing (or is unreadable) or the stale credentials that `unsaved` replaced. */
  private ownsStore(s: StoredState | undefined | 'storage'): boolean {
    if (s === undefined || s === 'storage') return true;
    return (
      s.kind !== 'blocked' &&
      this.unsavedOver !== undefined &&
      s.credentials.access === this.unsavedOver
    );
  }

  /** Whether the relay issued credentials that the store refused and that are only in memory (`store-failed`). */
  hasUnsavedCredentials(): boolean {
    return this.unsaved !== undefined;
  }

  /**
   * Tries again to store credentials that the store refused after an enrolment (`store-failed`). The
   * credentials stay in memory until this succeeds; it stores them only while the store holds nothing
   * else (a blocked mark or other credentials of another tab are never overwritten: `superseded`).
   */
  async saveCredentials(): Promise<RelayResult<null>> {
    const pending = this.unsaved;
    if (!pending) return { ok: true, value: null };
    const scope = newScope();
    const g = this.generation;
    const got = await this.step(scope, () => this.o.store.get());
    if (!got.ok) return this.cutOr(scope, 'storage');
    const stored = got.v;
    if (this.unsaved !== pending) {
      return this.unsaved ? local('superseded') : { ok: true, value: null };
    }
    // Whatever the store holds now (credentials of another tab, a blocked mark, a text of a newer
    // format) is not ours to overwrite.
    const shown = stored === undefined ? undefined : readStoredState(stored, this.o.appId);
    // The store held credentials when the write failed and is empty now: another tab forgot them.
    if (stored === undefined && this.unsavedOver !== undefined) {
      this.unsaved = undefined;
      return local('superseded');
    }
    if (
      (stored !== undefined && !(shown !== undefined && this.ownsStore(shown))) ||
      this.writing > 0 ||
      this.generation !== g
    ) {
      this.unsaved = undefined;
      return local('superseded');
    }
    try {
      await this.writeStore(scope, writeStoredCredentials(pending));
    } catch {
      return this.cutOr(scope, 'store-failed');
    }
    if (this.unsaved === pending) this.unsaved = undefined;
    return { ok: true, value: null };
  }

  /** `none`: nothing stored (or unreadable); `stale`: stored but the relay refused it; `blocked`: the blocked mark; `ready` otherwise. */
  async state(): Promise<CredentialState> {
    const c = await this.credentials(newScope());
    if (c === 'blocked') return 'blocked';
    if (c === undefined || c === 'storage') return 'none';
    return this.stale === c.access ? 'stale' : 'ready';
  }

  /** This device's id, when enrolled (not when it is marked blocked). */
  async deviceId(): Promise<string | undefined> {
    const c = await this.credentials(newScope());
    return c === undefined || c === 'storage' || c === 'blocked' ? undefined : c.device;
  }

  /**
   * The relay refused THIS device's credential as blocked (or confirmed that it blocked itself):
   * the blocked mark replaces the credentials and the hook runs, once. Ignored when the store holds
   * another credential by now (an earlier enrolment refused late), nothing, or the mark already.
   */
  private async noteBlocked(creds: StoredCredentials): Promise<void> {
    // Its own scope: the mark and the hook do not depend on the caller's abort (the answer was read).
    const scope = newScope();
    const g = this.generation;
    const state = await this.loadState(scope);
    if (this.generation !== g || this.writing > 0) return;
    const mine = this.unsaved?.access === creds.access;
    if (state !== 'storage') {
      if (mine && this.ownsStore(state)) {
        // Credentials only in memory (`store-failed`): the mark replaces them.
      } else {
        if (state === undefined || state.kind === 'blocked') return;
        if (state.credentials.access !== creds.access) return;
      }
    }
    if (this.told.has(creds.device)) return;
    // The day first: a clock that throws or gives no day must not lose the mark or the hook.
    let day = NO_DAY;
    try {
      day = dayOf(numberFrom(() => this.o.clock())) ?? NO_DAY;
    } catch {
      // keep NO_DAY
    }
    this.told.add(creds.device);
    try {
      await this.writeStore(scope, writeBlockedMark(creds.device, day));
      if (mine) this.unsaved = undefined;
    } catch {
      // The mark could not be stored: the hook still runs once; the next start asks the relay again.
    }
    this.stale = undefined;
    const hook = this.o.onBlocked;
    if (!hook) return;
    // A hook that fails or never answers does not break the client; the mark is stored.
    await this.step(scope, () => hook({ device: creds.device, day }), { charge: false });
  }

  /** Forgets the credentials (the store's `remove`). */
  async forget(): Promise<RelayResult<null>> {
    this.forgets += 1;
    this.unsaved = undefined;
    this.unsavedOver = undefined;
    const scope = newScope();
    try {
      await this.writeStore(scope, undefined);
    } catch {
      return this.cutOr(scope, 'storage');
    }
    this.stale = undefined;
    return { ok: true, value: null };
  }

  // ── transport ───────────────────────────────────────────────────────────────────────────────────

  private delayFor(attempt: number, hint: number | null): number {
    const raw = this.backoffBaseMs * 2 ** (attempt - 1) * (0.5 + this.random() / 2);
    const backoff = Number.isFinite(raw) ? raw : this.backoffCapMs; // a random() that is not a number
    // the kind's hint is a floor (never retry faster); the cap bounds only the exponential part
    return Math.max(RECOMMENDED_POLL.minMs, hint ?? 0, Math.min(this.backoffCapMs, backoff));
  }

  private retryable(f: RelayFailure, repeatable: boolean): boolean {
    if (f.class !== 'retry') return false;
    if (repeatable) return true;
    return NOTHING_DONE.has(f.kind);
  }

  /** One attempt: the request, the status, the body. */
  private async attempt<T>(
    spec: Spec<T>,
    attempts: number,
    used: { access?: string },
    scope: Scope,
  ): Promise<RelayResult<T>> {
    let creds: StoredCredentials | undefined;
    if (spec.auth) {
      const c = await this.credentials(scope);
      if (c === 'storage') return this.cutOr(scope, 'storage', attempts);
      if (c === 'blocked') return local('blocked-mark', attempts);
      if (c === undefined || this.stale === c.access) return local('no-credentials', attempts);
      creds = c;
      used.access = c.access;
    }
    const headers: Record<string, string> = {};
    if (spec.method === 'POST') headers['Content-Type'] = 'application/json';
    if (creds) {
      headers['Authorization'] = `Bearer ${creds.access}`;
      const cert = readCertificate(creds.access);
      if (cert) {
        // A certificate is worth nothing without the proof of possession: signed for this very
        // request, with the key the certificate names.
        const signer = this.o.signer;
        if (!signer || signer.publicKey !== cert.key) return local('key-missing', attempts);
        const signed = await this.step(scope, () =>
          possessionValue({
            signer,
            method: spec.method,
            path: `/${spec.endpoint}`,
            body: spec.body ?? '',
            certificate: creds.access,
            nowMs: numberFrom(() => this.o.clock()),
          }),
        );
        if (!signed.ok) {
          return scope.cut === undefined
            ? this.signerFailed(attempts)
            : this.cutOr(scope, 'signer-failed', attempts);
        }
        const value = signed.v;
        // The signer threw, answered badly or the clock is no usable time: a local, passing failure. The
        // device is not lost, so this is NOT `key-missing` (that would run the re-enrolment hook).
        if (value === undefined) return this.signerFailed(attempts);
        this.signerFailures = 0;
        headers[this.headerNames.possession] = value;
        headers[this.headerNames.version] = String(REVISION);
      } else if (spec.announce) {
        headers[this.headerNames.version] = String(REVISION);
      }
    }
    if (this.o.origin) headers['Origin'] = this.o.origin;
    const controller = new AbortController();
    let timedOut = false;
    let settled = false;
    let timer: ReturnType<typeof globalThis.setTimeout> | undefined;
    let onCallerAbort: (() => void) | undefined;
    // The time limit and the caller's abort do not depend on the fetch (or the body) listening to the
    // signal: the call is raced against them, and a result that comes after them is thrown away.
    try {
      return await new Promise<RelayResult<T>>((resolve) => {
        const end = (r: RelayResult<T>): void => {
          if (settled) return;
          settled = true;
          resolve(r);
        };
        timer = globalThis.setTimeout(() => {
          timedOut = true;
          controller.abort();
          end(local('timeout', attempts));
        }, this.timeoutMs);
        onCallerAbort = (): void => {
          controller.abort();
          end(local('aborted', attempts));
        };
        if (spec.signal?.aborted) onCallerAbort();
        else spec.signal?.addEventListener('abort', onCallerAbort, { once: true });
        void (async (): Promise<RelayResult<T>> => {
          let response: Response;
          try {
            response = await awaitHook(
              this.o.fetch(`${this.base}/${spec.endpoint}`, {
                method: spec.method,
                headers,
                ...(spec.body === undefined ? {} : { body: spec.body }),
                credentials: 'omit',
                cache: 'no-store',
                redirect: 'error',
                referrerPolicy: 'no-referrer',
                mode: 'cors',
                signal: controller.signal,
              }),
            );
          } catch {
            if (spec.signal?.aborted) return local('aborted', attempts);
            return local(timedOut ? 'timeout' : 'network', attempts);
          }
          if (settled) return local('aborted', attempts);
          // `redirect: 'error'` is the rule; a fetch that followed a redirect anyway gives an answer of another
          // address, which is not the relay's.
          if (response.redirected === true || !this.sameOrigin(response.url)) {
            await response.body?.cancel().catch(() => undefined);
            return local('malformed', attempts, response.status);
          }
          const text = await readBody(response, spec.maxChars);
          if (settled) return local('aborted', attempts);
          if (spec.signal?.aborted) return local('aborted', attempts);
          if (text === undefined) {
            if (timedOut) return local('timeout', attempts, response.status);
            return local('malformed', attempts, response.status);
          }
          // Every answer of the relay is JSON (docs/relay-protocol.md, "Transport rules"): an answer of
          // another type is not the relay's (a gateway's page), whatever its text says.
          const json = isJsonType(response);
          if (response.status === spec.status) {
            if (!json) return local('malformed', attempts, response.status);
            const value = spec.read(text, creds);
            return value === undefined
              ? local('malformed', attempts, response.status)
              : { ok: true, value };
          }
          const failed = this.failureOf(response.status, json ? text : '', creds, attempts);
          // Only the relay's own 403 with this very word counts, and only for the credential this request carried.
          if (creds && failed.token === 'gesperrt' && failed.status === 403)
            await this.noteBlocked(creds);
          return failed;
        })().then(end, () => end(local('network', attempts)));
      });
    } finally {
      globalThis.clearTimeout(timer);
      if (onCallerAbort) spec.signal?.removeEventListener('abort', onCallerAbort);
    }
  }

  /** Whether the address of an answer is the relay's origin (an empty one, as a mock gives, is not judged). */
  private sameOrigin(url: unknown): boolean {
    if (typeof url !== 'string' || url === '') return true;
    try {
      return new URL(url).origin === this.base;
    } catch {
      return false;
    }
  }

  private failureOf(
    status: number,
    text: string,
    creds: StoredCredentials | undefined,
    attempts: number,
  ): RelayFailure {
    const body = readErrorBody(text);
    if (!body) {
      // A gateway or proxy in front of the relay: no protocol body.
      return status === 408 || status === 429 || (status >= 500 && status <= 599)
        ? local('unavailable', attempts, status)
        : local('malformed', attempts, status);
    }
    const kind = kindOfToken(body.token);
    if (!kind) {
      // A word this version does not know: only the status says what to do.
      return status === 429 || (status >= 500 && status <= 599)
        ? local('unavailable', attempts, status)
        : local('malformed', attempts, status);
    }
    if (kind.status === null || kind.status !== status) {
      // A status that does not fit the word counts like an unknown word.
      return status === 429 || (status >= 500 && status <= 599)
        ? local('unavailable', attempts, status)
        : local('malformed', attempts, status);
    }
    if (kind.class === 'reenrol' && creds) this.stale = creds.access;
    return failure(kind.name, kind.class, attempts, kind.token, status, kind.retryAfterMs);
  }

  /** The call with bounded retries, and one re-enrolment when the access is no use any more. */
  private async call<T>(spec: Spec<T>): Promise<RelayResult<T>> {
    const started = ++this.failureTick;
    const r = await this.callOnce(spec);
    // One failure per sequential run, counted after the retry loop (a success of the signature resets
    // it): a call that began before the last counted failure ended belongs to the same burst and does
    // not count, so concurrent calls during one short fault are one failure.
    if (!r.ok && r.kind === 'signer-failed' && started > this.lastCountedEnd) {
      this.signerFailures += 1;
      this.lastCountedEnd = ++this.failureTick;
      if (this.signerFailures >= SIGNER_FAILURES_MAX) return { ...r, class: 'fatal' };
    }
    return r;
  }

  private async callOnce<T>(spec: Spec<T>): Promise<RelayResult<T>> {
    if (badSignal(spec)) return local('bad-argument');
    // One scope per public call: the awaited steps outside the request share one time budget.
    const scope = spec.scope ?? newScope(spec.signal);
    let attempts = 0;
    let reenrolled = false;
    let refreshed = false;
    // True once an attempt ended unclearly (timeout, network, unavailable): the relay may have acted and
    // the answer got lost. A clean refusal (busy, rate limit, stale access and a re-enrolment) is not that.
    let unclear = false;
    for (;;) {
      attempts += 1;
      const used: { access?: string } = {};
      const r = await this.attempt(spec, attempts, used, scope);
      if (r.ok) {
        return unclear && spec.onRetried ? { ok: true, value: spec.onRetried(r.value) } : r;
      }
      // A step outside the request (store, signer) was cut: the call ends with that, no retry.
      if (scope.cut) return local(scope.cut, attempts);
      if (r.class === 'reenrol' && spec.auth && used.access !== undefined && !refreshed) {
        // Another call re-enrolled, renewed or enrolled while this one was on its way: the access it
        // carried is no longer the stored one, so the refusal says nothing about the stored one. Try that.
        const now = await this.credentials(scope);
        if (scope.cut) return local(scope.cut, attempts);
        if (typeof now === 'object' && now.access !== used.access) {
          refreshed = true;
          attempts -= 1;
          continue;
        }
      }
      if (r.class === 'reenrol' && spec.auth && !reenrolled && this.o.reenrol) {
        reenrolled = true;
        const again = await this.untilAborted(this.runReenrol(used.access), spec.signal);
        if (again === 'aborted') return local('aborted', attempts);
        if (again === 'timeout') return local('timeout', attempts);
        if (again) {
          attempts -= 1;
          continue;
        }
        return r;
      }
      if (attempts >= this.maxAttempts || !this.retryable(r, spec.repeatable)) return r;
      if (!NOTHING_DONE.has(r.kind)) unclear = true;
      const pause = this.delayFor(attempts, r.retryAfterMs);
      // A sleep that ignores the abort or never ends is cut after its own length plus `timeoutMs`.
      const slept = await this.step(scope, () => this.sleep(pause, spec.signal), {
        extraMs: pause,
        charge: false,
      });
      if (!slept.ok) return local(slept.why === 'timeout' ? 'timeout' : 'aborted', attempts);
    }
  }

  /** One re-enrolment at a time: calls that fail together share it (one proof is used, not several). */
  private untilAborted<V>(p: Promise<V>, signal: AbortSignal | undefined): Promise<V | 'aborted'> {
    if (!signal) return p;
    if (signal.aborted) return Promise.resolve('aborted');
    return new Promise((resolve) => {
      const onAbort = () => resolve('aborted');
      signal.addEventListener('abort', onAbort, { once: true });
      void p.then(
        (v) => {
          signal.removeEventListener('abort', onAbort);
          resolve(v);
        },
        () => {
          signal.removeEventListener('abort', onAbort);
          resolve('aborted');
        },
      );
    });
  }

  /**
   * One re-enrolment at a time, shared by the calls that fail together. It belongs to the client, not to
   * the call that started it: a caller's abort only detaches that caller (`untilAborted`); the flight
   * is limited by the enrolment's own timeout.
   */
  private runReenrol(failed: string | undefined): Promise<boolean | 'timeout'> {
    if (this.reenrolFlight) return this.reenrolFlight;
    const p = (async (): Promise<boolean | 'timeout'> => {
      // A re-enrolment that finished while this call was deciding has already replaced the access this
      // call used: no second proof is burned, the call just tries what is stored.
      const scope = newScope();
      if (failed !== undefined) {
        const now = await this.credentials(scope);
        if (typeof now === 'object' && now.access !== failed) return true;
      }
      // The hook is one step of the flight, cut after `timeoutMs` (the flight belongs to the client).
      const asked = await this.step<unknown>(scope, () => this.o.reenrol?.());
      if (!asked.ok) return asked.why === 'timeout' ? 'timeout' : false;
      const given = asked.v;
      // Only an object is an enrolment: `true`, `'yes'` or `1` mean "no enrolment".
      const enrolment =
        typeof given === 'object' && given !== null ? (given as Enrolment) : undefined;
      if (!enrolment) return false;
      const r = await this.enrol(enrolment);
      // `store-failed`: the credentials are good and kept in memory, the call goes on with them.
      return r.ok || r.kind === 'store-failed';
    })().finally(() => {
      this.reenrolFlight = undefined;
    });
    this.reenrolFlight = p;
    return p;
  }

  // ── endpoints ───────────────────────────────────────────────────────────────────────────────────

  /** `GET /gesund`: no access needed. */
  health(opts: { signal?: AbortSignal } = {}): Promise<RelayResult<HealthAnswer>> {
    return this.call({
      endpoint: ENDPOINTS.health,
      method: 'GET',
      auth: false,
      status: 200,
      maxChars: 60_000,
      read: (t) => readHealthAnswer(t),
      repeatable: true,
      signal: signalOf(opts),
    });
  }

  /**
   * Enrols this device and stores what the relay gives (an access, or with a `signer` a certificate).
   * One enrolment at a time: a second call while one runs gets the same answer. A proof, an
   * invitation, a founder ticket works once, so a lost answer is not retried (`already-used`
   * follows): the caller fetches a new one. A device that is marked blocked does not enrol itself
   * back (`blocked-mark`): the app calls `forget()` when the person chose to start again.
   */
  enrol(how: Enrolment, opts: { signal?: AbortSignal } = {}): Promise<RelayResult<EnrolValue>> {
    if (how === null || typeof how !== 'object' || opts === null || typeof opts !== 'object') {
      return Promise.resolve(local('bad-argument'));
    }
    if (badSignal(opts)) return Promise.resolve(local('bad-argument'));
    // A caller that is already aborted starts no new flight (it would burn a one-time proof for nobody);
    // joining a flight that runs is fine.
    const flying = this.enrolling && this.enrollingForgets === this.forgets;
    if (!flying && signalOf(opts)?.aborted) return Promise.resolve(local('aborted'));
    // An enrolment that began before a `forget()` is never shared with a call after it: that one is
    // superseded and stores nothing, so the later call runs its own with its own proof.
    // The flight belongs to the client, not to the caller that started it: it runs without any caller's
    // signal (each request is still cut after `timeoutMs`), and every caller races only its own abort.
    let flight = this.enrolling;
    if (!flight || this.enrollingForgets !== this.forgets) {
      const p: Promise<RelayResult<EnrolValue>> = this.doEnrol(
        how,
        undefined,
        this.forgets,
      ).finally(() => {
        if (this.enrolling === p) this.enrolling = undefined;
      });
      this.enrolling = p;
      this.enrollingForgets = this.forgets;
      flight = p;
    }
    return this.detach(flight, signalOf(opts));
  }

  /** What one caller of a shared flight gets: the flight's answer, or `aborted` when its own signal fires first. */
  private async detach<V>(
    flight: Promise<RelayResult<V>>,
    signal: AbortSignal | undefined,
  ): Promise<RelayResult<V>> {
    const r = await this.untilAborted(flight, signal);
    return r === 'aborted' ? local('aborted') : r;
  }

  /** The member, the text and what the way allows; undefined when the argument is not shaped as the protocol says. */
  private wayOf(
    how: Enrolment,
  ): { member: string; text: string; old: boolean; role?: string; group?: string } | undefined {
    const appId = this.o.appId;
    const roleOk = (r: unknown): string | undefined =>
      r === undefined ? undefined : typeof r === 'string' && RELAY_ROLE.test(r) ? r : '';
    if ('proof' in how) {
      const role = roleOk(how.role);
      if (typeof how.proof !== 'string' || !PROOF.test(how.proof) || role === '') return undefined;
      return { member: 'nachweis', text: how.proof, old: true, ...(role ? { role } : {}) };
    }
    if ('invitation' in how) {
      const text = how.invitation;
      if (typeof text !== 'string') return undefined;
      if (text.startsWith('e2.')) {
        const e = readInvitationR2(text);
        if (!e || e.app !== appId || how.role !== undefined) return undefined;
        return { member: 'einladung', text, old: false };
      }
      const role = roleOk(how.role);
      if (!INVITATION.test(text) || role === '') return undefined;
      return { member: 'einladung', text, old: true, ...(role ? { role } : {}) };
    }
    if ('founder' in how) {
      const g = readFounderTicket(how.founder);
      if (!g || g.app !== appId || !this.o.signer) return undefined;
      return { member: 'gruender', text: how.founder, old: false };
    }
    if ('password' in how) {
      const pw = how.password;
      if (typeof pw !== 'string' || pw.length < 1 || pw.length > 200 || /\p{Cc}/u.test(pw)) {
        return undefined;
      }
      if (typeof how.group !== 'string' || !RELAY_GROUP.test(how.group) || !this.o.signer) {
        return undefined;
      }
      return { member: 'passwort', text: pw, old: false, group: how.group };
    }
    return undefined;
  }

  private async doEnrol(
    how: Enrolment,
    signal: AbortSignal | undefined,
    forgotten: number,
  ): Promise<RelayResult<EnrolValue>> {
    // A blocked mark may be stored: a store that cannot be read, or holds a text this version does not
    // understand (a mark of a newer format?), never lets the device enrol itself back. `forget()` clears it.
    const scope = newScope(signal);
    const got = await this.step(scope, () => this.o.store.get());
    if (!got.ok) return this.cutOr(scope, 'storage');
    const stored = got.v;
    if (stored !== undefined) {
      const state = readStoredState(stored, this.o.appId);
      if (state === undefined) return local('storage');
      if (state.kind === 'blocked') return local('blocked-mark');
    }
    const way = this.wayOf(how);
    if (!way) return local('bad-argument');
    const signer = this.o.signer;
    // A claimed role travels only with the device key (revision 2); a version-1 relay does not know the
    // member. Without a signer it would be dropped silently, so it is refused before anything is sent.
    if (way.role !== undefined && !signer) return local('bad-argument');
    // An invitation of revision 2 is taken in together with this device's key: without a signer nothing is sent.
    if (way.member === 'einladung' && !way.old && !signer) return local('no-signer');
    const request = (withKey: boolean) => {
      const body: Record<string, string> = { [way.member]: way.text };
      if (way.group !== undefined) {
        body['app'] = this.o.appId;
        body['mandant'] = way.group;
      }
      if (withKey && signer) body['geraetSchluessel'] = signer.publicKey;
      if (withKey && way.role !== undefined) body['rolle'] = way.role;
      return this.call<{ creds: StoredCredentials; info?: RelayInfo }>({
        endpoint: `v1/${ENDPOINTS.enrol}`,
        method: 'POST',
        body: JSON.stringify(body),
        auth: false,
        status: 201,
        maxChars: 60_000,
        read: (t) => {
          if (withKey && signer) {
            const a = readEnrolAnswerR2(t, this.o.appId, signer.publicKey);
            return a
              ? {
                  creds: {
                    device: a.device,
                    access: a.access,
                    until: a.until,
                    group: a.group,
                    role: a.role,
                  },
                  ...(a.info ? { info: a.info } : {}),
                }
              : undefined;
          }
          const a = readEnrolAnswer(t, this.o.appId);
          return a ? { creds: { device: a.device, access: a.access, until: a.until } } : undefined;
        },
        repeatable: false,
        signal,
        scope,
      });
    };
    let r = await request(signer !== undefined);
    // A relay of version 1 does not know the key and refuses the unknown member before it takes
    // the proof or invitation: once more without key and role, for the old ways only.
    if (!r.ok && signer && way.old && r.kind === 'unreadable') r = await request(false);
    if (!r.ok) return r;
    // `forget()` while the enrolment was on its way: the person chose to forget, nothing is stored.
    if (this.forgets !== forgotten) return local('superseded', 1);
    // The baseline is read BEFORE the write that may fail: credentials another tab stores in the
    // window after the failure must not become the baseline that `saveCredentials()` overwrites.
    const before = await this.loadState(scope);
    // A `forget()` that returned (or began) while the baseline was read: nothing is stored. No await
    // lies between this check and the call of `writeStore` (which may itself wait for an earlier write
    // in the queue); a `forget()` during the write is checked again in the catch below.
    if (this.forgets !== forgotten) return local('superseded', 1);
    try {
      await this.writeStore(scope, writeStoredCredentials(r.value.creds));
      this.unsaved = undefined;
    } catch {
      // `forget()` ran while the write was pending: the person chose to forget, so the credentials
      // are not kept in memory either (`hasUnsavedCredentials()` stays false).
      if (this.forgets !== forgotten) return local('superseded', 1);
      // The relay has issued credentials (a proof or an invitation works once): keep them in memory
      // so the app can save them again (`saveCredentials()`); the device is not lost.
      const shown = before;
      this.unsavedOver =
        shown !== undefined && shown !== 'storage' && shown.kind !== 'blocked'
          ? shown.credentials.access
          : undefined;
      this.unsaved = r.value.creds;
      this.stale = undefined;
      this.told.delete(r.value.creds.device);
      // A write cut by the time limit or the caller's abort ends with that kind: the credentials are
      // kept in memory all the same (`hasUnsavedCredentials()`), and the abandoned write may still land.
      return local(scope.cut ?? 'store-failed', 1);
    }
    this.stale = undefined;
    this.told.delete(r.value.creds.device);
    const c = r.value.creds;
    return {
      ok: true,
      value: {
        device: c.device,
        until: c.until,
        ...(c.group !== undefined ? { group: c.group } : {}),
        ...(c.role !== undefined ? { role: c.role } : {}),
        ...(r.value.info ? { info: r.value.info } : {}),
      },
    };
  }

  /** `ping`: whether the access is good, and until when. With a certificate it also says the group and the role. */
  ping(opts: { signal?: AbortSignal } = {}): Promise<
    RelayResult<{
      device: string;
      until: string;
      group?: string;
      role?: string;
      info?: RelayInfo;
    }>
  > {
    return this.pingWith(false, signalOf(opts));
  }

  private pingWith(announce: boolean, signal?: AbortSignal) {
    return this.call({
      endpoint: `v1/${ENDPOINTS.ping}`,
      method: 'POST',
      body: '{}',
      auth: true,
      status: 200,
      maxChars: 60_000,
      announce,
      read: (t, creds) => {
        const a = readPingAnswerR2(t);
        if (!a || a.app !== this.o.appId || a.device !== creds?.device) return undefined;
        const cert = readCertificate(creds.access);
        // What a relay says about itself only comes to a client that announced its revision.
        if (a.info && !cert && !announce) return undefined;
        // A certificate's ping names its group and role, and they must be the certificate's.
        if (cert && (a.group !== cert.group || a.role !== cert.role)) return undefined;
        if (!cert && (a.group !== undefined || a.role !== undefined)) return undefined;
        return {
          device: a.device,
          until: a.until,
          ...(a.group !== undefined ? { group: a.group } : {}),
          ...(a.role !== undefined ? { role: a.role } : {}),
          ...(a.info ? { info: a.info } : {}),
        };
      },
      repeatable: true,
      signal,
    });
  }

  /**
   * Which revision of the protocol the relay speaks, by what it says about itself: with a credential
   * a `ping` that announces this client's revision (a version-1 relay answers without `v`), without
   * one `GET /gesund`. A ping that fails as a network error without a certificate is tried once more
   * without the announcing header (a version-1 relay refuses unknown headers already at the
   * preflight). A relay that says nothing is revision 1.
   */
  async negotiate(opts: { signal?: AbortSignal } = {}): Promise<RelayResult<RelayRevision>> {
    if (badSignal(opts)) return local('bad-argument');
    const scope = newScope(signalOf(opts));
    const c = await this.credentials(scope);
    if (scope.cut) return local(scope.cut);
    if (c === 'blocked') return local('blocked-mark');
    const from = (info: RelayInfo | undefined): RelayRevision =>
      info
        ? {
            revision: info.revision,
            abilities: info.abilities,
            ...(info.procedures ? { procedures: info.procedures } : {}),
          }
        : { revision: 1, abilities: [] };
    if (c === undefined || c === 'storage' || this.stale === c.access) {
      const h = await this.health(opts);
      if (!h.ok) return h;
      return {
        ok: true,
        value: {
          revision: h.value.revision ?? 1,
          abilities: h.value.abilities ?? [],
          ...(h.value.procedures ? { procedures: h.value.procedures } : {}),
        },
      };
    }
    let r = await this.pingWith(true, signalOf(opts));
    if (!r.ok && r.kind === 'network' && !readCertificate(c.access)) {
      r = await this.pingWith(false, signalOf(opts));
    }
    return r.ok ? { ok: true, value: from(r.value.info) } : r;
  }

  /** `erneuern`: a new access or certificate for the same device, stored. One renewal at a time. */
  renew(
    opts: { signal?: AbortSignal } = {},
  ): Promise<RelayResult<{ until: string; info?: RelayInfo }>> {
    if (badSignal(opts)) return Promise.resolve(local('bad-argument'));
    const joinable = this.renewing !== undefined && this.renewingForgets === this.forgets;
    if (!joinable && signalOf(opts)?.aborted) return Promise.resolve(local('aborted'));
    // Shared flight without any caller's signal (see `enrol`): one caller's abort detaches only that caller.
    // A flight that began before a `forget()` is not joined: a renewal after it starts its own.
    let flight = joinable ? this.renewing : undefined;
    if (!flight) {
      const p = this.doRenew(undefined).finally(() => {
        if (this.renewing === p) this.renewing = undefined;
      });
      this.renewing = p;
      this.renewingForgets = this.forgets;
      flight = p;
    }
    return this.detach(flight, signalOf(opts));
  }

  /**
   * Stores `next` only while the store still holds the credential (`was`, by its access text) that
   * the request used: a block noted, a `forget()` or an enrolment meanwhile is never overwritten by
   * a late answer. A write of this client that is still in flight counts as "changed" too (the read
   * could not see it). `superseded` is no failure of the credentials: the caller uses what is stored now.
   * Residual window: the store has no compare-and-set, so a write by ANOTHER tab or process that lands
   * between the read and our write is not noticed.
   */
  private async storeIfStill(
    was: string,
    next: StoredCredentials,
    scope: Scope,
  ): Promise<'stored' | 'changed' | 'storage'> {
    if (this.writing > 0) return 'changed';
    const g = this.generation;
    const state = await this.loadState(scope);
    if (state === 'storage') return 'storage';
    // Any write or removal of this client since the read began (a `forget()` above all) means the
    // text read may be an old one: a slow `get` is never allowed to bring credentials back.
    if (this.writing > 0 || this.generation !== g) return 'changed';
    // Credentials only in memory (`store-failed`) are the ones the request used: keep the new ones
    // in memory and try to store them.
    if (this.unsaved?.access === was && this.ownsStore(state)) {
      this.unsaved = next;
      try {
        await this.writeStore(scope, writeStoredCredentials(next));
      } catch {
        return 'storage';
      }
      if (this.unsaved === next) this.unsaved = undefined;
      return 'stored';
    }
    if (state === undefined || state.kind === 'blocked' || state.credentials.access !== was) {
      return 'changed';
    }
    try {
      await this.writeStore(scope, writeStoredCredentials(next));
    } catch {
      return 'storage';
    }
    return 'stored';
  }

  private async doRenew(
    signal: AbortSignal | undefined,
  ): Promise<RelayResult<{ until: string; info?: RelayInfo }>> {
    let used = '';
    const scope = newScope(signal);
    const r = await this.call<{ creds: StoredCredentials; info?: RelayInfo }>({
      endpoint: `v1/${ENDPOINTS.renew}`,
      method: 'POST',
      body: '{}',
      auth: true,
      status: 200,
      maxChars: 60_000,
      read: (t, creds) => {
        if (!creds) return undefined;
        used = creds.access;
        const cert = readCertificate(creds.access);
        if (cert) {
          const a = readRenewAnswerR2(t, this.o.appId, cert);
          return a
            ? {
                creds: {
                  device: creds.device,
                  access: a.access,
                  until: a.until,
                  group: cert.group,
                  role: cert.role,
                },
                ...(a.info ? { info: a.info } : {}),
              }
            : undefined;
        }
        const a = readRenewAnswer(t, this.o.appId, creds.device, readAccess(creds.access)?.endS);
        return a
          ? { creds: { device: creds.device, access: a.access, until: a.until } }
          : undefined;
      },
      repeatable: true,
      signal,
      scope,
    });
    if (!r.ok) return r;
    const kept = await this.storeIfStill(used, r.value.creds, scope);
    if (kept === 'storage') return this.cutOr(scope, 'storage', 1);
    if (kept === 'changed') return local('superseded');
    this.stale = undefined;
    return {
      ok: true,
      value: { until: r.value.creds.until, ...(r.value.info ? { info: r.value.info } : {}) },
    };
  }

  /**
   * The step from an old access to a certificate (revision 2): the stored access asks `erneuern`
   * with this device's key (and a role it claims, which the relay cannot check). A version-1 relay
   * refuses the unknown member as `unreadable` and keeps the access. Needs a `signer`.
   */
  async upgrade(
    opts: { signal?: AbortSignal; role?: string } = {},
  ): Promise<RelayResult<EnrolValue>> {
    if (opts === null || typeof opts !== 'object' || badSignal(opts)) return local('bad-argument');
    const signer = this.o.signer;
    const role = opts.role;
    if (!signer || (role !== undefined && (typeof role !== 'string' || !RELAY_ROLE.test(role))))
      return local('bad-argument');
    const scope = newScope(signalOf(opts));
    const c = await this.credentials(scope);
    if (c === 'storage') return this.cutOr(scope, 'storage');
    if (c === 'blocked') return local('blocked-mark');
    if (c === undefined) return local('no-credentials');
    if (readCertificate(c.access)) return local('bad-argument');
    const r = await this.call<{ creds: StoredCredentials; info?: RelayInfo }>({
      endpoint: `v1/${ENDPOINTS.renew}`,
      method: 'POST',
      body: JSON.stringify({
        geraetSchluessel: signer.publicKey,
        ...(role !== undefined && role !== 'ohne' ? { rolle: role } : {}),
      }),
      auth: true,
      status: 200,
      maxChars: 60_000,
      read: (t, creds) => {
        if (!creds) return undefined;
        const a = readUpgradeAnswer(t, this.o.appId, creds.device, signer.publicKey);
        return a
          ? {
              creds: {
                device: a.device,
                access: a.access,
                until: a.until,
                group: a.group,
                role: a.role,
              },
              ...(a.info ? { info: a.info } : {}),
            }
          : undefined;
      },
      repeatable: true,
      signal: signalOf(opts),
      scope,
    });
    if (!r.ok) return r;
    const kept = await this.storeIfStill(c.access, r.value.creds, scope);
    if (kept === 'storage') return this.cutOr(scope, 'storage', 1);
    if (kept === 'changed') return local('superseded');
    this.stale = undefined;
    const k = r.value.creds;
    return {
      ok: true,
      value: {
        device: k.device,
        until: k.until,
        ...(k.group !== undefined ? { group: k.group } : {}),
        ...(k.role !== undefined ? { role: k.role } : {}),
        ...(r.value.info ? { info: r.value.info } : {}),
      },
    };
  }

  /** Renews when fewer than 30 days of the access or certificate are left (by the stored end day and the clock). */
  async renewIfDue(
    opts: { signal?: AbortSignal } = {},
  ): Promise<RelayResult<{ renewed: boolean; until: string }>> {
    if (badSignal(opts)) return local('bad-argument');
    const scope = newScope(signalOf(opts));
    const c = await this.credentials(scope);
    if (c === 'storage') return this.cutOr(scope, 'storage');
    if (c === 'blocked') return local('blocked-mark');
    if (c === undefined) return local('no-credentials');
    let today: string | undefined;
    try {
      today = dayOf(numberFrom(() => this.o.clock()));
    } catch {
      today = undefined;
    }
    // A clock that is not a usable time cannot say a renewal is due: nothing is renewed.
    if (today === undefined) return { ok: true, value: { renewed: false, until: c.until } };
    const left = daysBetween(today, c.until);
    if (left >= RELAY_LIMITS.renewBelowDays)
      return { ok: true, value: { renewed: false, until: c.until } };
    const r = await this.renew(opts);
    return r.ok ? { ok: true, value: { renewed: true, until: r.value.until } } : r;
  }

  /**
   * `einladen`: an invitation another device can enrol with (10 minutes, once). With a certificate
   * it is an `e2` that carries the group and the role the invited device gets; `role` (default: none
   * for the office, its own for an `lb:<id>` device) is the inviter's choice and the relay refuses what
   * the inviter's role does not allow (`role-not-allowed`).
   */
  invite(opts: { signal?: AbortSignal; role?: string } = {}): Promise<RelayResult<InviteAnswer>> {
    if (opts === null || typeof opts !== 'object' || badSignal(opts)) {
      return Promise.resolve(local('bad-argument'));
    }
    if (opts.role !== undefined && (typeof opts.role !== 'string' || !RELAY_ROLE.test(opts.role))) {
      return Promise.resolve(local('bad-argument'));
    }
    return this.call({
      endpoint: `v1/${ENDPOINTS.invite}`,
      method: 'POST',
      body: opts.role === undefined ? '{}' : JSON.stringify({ rolle: opts.role }),
      auth: true,
      status: 201,
      maxChars: 60_000,
      read: (t, creds) => {
        const a = readInviteAnswer(t, this.o.appId);
        if (!a) return undefined;
        // An `e2` only for a certificate, and made for this device's group; an old access gets an `e1`.
        const cert = creds ? readCertificate(creds.access) : undefined;
        if (
          a.group !== undefined &&
          (!cert || a.group !== cert.group || a.inviter !== cert.device)
        ) {
          return undefined;
        }
        if (a.group === undefined && cert) return undefined;
        // The role asked for is the role the invitation carries (the relay refuses, never changes it).
        if (opts.role !== undefined && a.group !== undefined && a.role !== opts.role) {
          return undefined;
        }
        return a;
      },
      repeatable: false,
      signal: signalOf(opts),
    });
  }

  /** `geraete` (revision 2, certificate only): the devices the relay lists for this group as this device's role may see them. */
  devices(opts: { signal?: AbortSignal } = {}): Promise<RelayResult<DevicesAnswer>> {
    return this.call({
      endpoint: `v1/${ENDPOINTS.devices}`,
      method: 'POST',
      body: '{}',
      auth: true,
      status: 200,
      maxChars: 300_000,
      read: (t) => readDevicesAnswer(t),
      repeatable: true,
      signal: signalOf(opts),
    });
  }

  /**
   * `sperren` (revision 2, certificate only): blocks a device of this group, as far as this device's
   * role allows (`role-not-allowed` otherwise). The relay keeps the block in RAM for 90 days, so
   * whoever blocks repeats it (`blockplan.ts`). When the device blocks ITSELF and the relay confirms,
   * the blocked mark is stored and `onBlocked` runs, as for a refusal.
   */
  async block(
    device: string,
    opts: { signal?: AbortSignal } = {},
  ): Promise<RelayResult<{ device: string }>> {
    if (typeof device !== 'string' || !RELAY_DEVICE_ID.test(device)) {
      return local('bad-argument');
    }
    if (badSignal(opts)) return local('bad-argument');
    const scope = newScope(signalOf(opts));
    const own = await this.credentials(scope);
    if (scope.cut) return local(scope.cut);
    const r = await this.call({
      endpoint: `v1/${ENDPOINTS.block}`,
      method: 'POST',
      body: JSON.stringify({ geraet: device }),
      auth: true,
      status: 200,
      maxChars: 60_000,
      read: (t) => (readBlockAnswer(t, device) ? { device } : undefined),
      repeatable: true,
      signal: signalOf(opts),
      scope,
    });
    if (
      r.ok &&
      own !== undefined &&
      own !== 'storage' &&
      own !== 'blocked' &&
      own.device === device
    ) {
      await this.noteBlocked(own);
    }
    return r;
  }

  /**
   * `ablegen`: one message per recipient (1 to 50, each once, not this device), each 1 to 64 KB. A
   * refusal of one recipient is a result of that recipient, the others may be stored. A drop is
   * repeated only when nothing was stored (rate limit, busy, slow body), never after an unclear outcome.
   */
  async drop(
    recipients: readonly { readonly device: string; readonly content: Uint8Array }[],
    opts: { signal?: AbortSignal } = {},
  ): Promise<RelayResult<DropValue>> {
    if (!Array.isArray(recipients) || recipients.length < 1) return local('bad-argument');
    if (recipients.length > RELAY_LIMITS.maxRecipients) return local('bad-argument');
    const own = await this.deviceId();
    const seen = new Set<string>();
    for (const r of recipients) {
      if (!r || typeof r.device !== 'string' || !RELAY_DEVICE_ID.test(r.device))
        return local('bad-argument');
      if (!isUint8Array(r.content)) return local('bad-argument');
      if (r.content.length < 1 || r.content.length > RELAY_LIMITS.maxContentBytes) {
        return local('bad-argument');
      }
      if (seen.has(r.device) || r.device === own) return local('bad-argument');
      seen.add(r.device);
    }
    const ids = recipients.map((r) => r.device);
    const body = JSON.stringify({
      an: recipients.map((r) => ({ geraet: r.device, inhalt: base64url(r.content) })),
    });
    const r = await this.call({
      endpoint: `v1/${ENDPOINTS.drop}`,
      method: 'POST',
      body,
      auth: true,
      status: 200,
      maxChars: dropAnswerChars(ids),
      read: (t) => readDropAnswer(t, ids),
      repeatable: false,
      signal: signalOf(opts),
    });
    if (!r.ok) return r;
    const byDevice = Object.create(null) as Record<string, DropResult>;
    const results = r.value.map((e): DropResult => {
      let item: DropResult;
      if (e.ok) item = { device: e.device, ok: true, present: e.present };
      else {
        const kind = kindOfToken(e.token);
        item = {
          device: e.device,
          ok: false,
          kind: kind?.status === null ? kind.name : 'unknown-refusal',
          token: e.token,
          class: kind?.status === null ? kind.class : 'fatal',
          retryAfterMs: kind?.status === null ? kind.retryAfterMs : null,
        };
      }
      byDevice[e.device] = item;
      return item;
    });
    return { ok: true, value: { results, byDevice } };
  }

  /** `abholen`: collects once. Messages come in the order of dropping and are gone from the relay. */
  collect(opts: CollectOptions = {}): Promise<RelayResult<CollectAnswer>> {
    const ask = copyAsk(opts);
    if (ask === undefined) return Promise.resolve(local('bad-argument'));
    return this.call({
      endpoint: `v1/${ENDPOINTS.collect}`,
      method: 'POST',
      body: ask.length === 0 ? '{}' : JSON.stringify({ anwesend: ask }),
      auth: true,
      status: 200,
      maxChars: MAX_COLLECT_TEXT,
      read: (t) => readCollectAnswer(t, ask),
      repeatable: true,
      onRetried: (v) => ({ ...v, retried: true }),
      signal: signalOf(opts),
    });
  }

  /**
   * Collects again at once while the relay says `more`, within bounds. What was collected is never
   * lost: when a later call fails, the messages so far are returned with `interrupted` set.
   */
  async collectAll(opts: CollectAllOptions = {}): Promise<RelayResult<CollectAllValue>> {
    if (opts === null || typeof opts !== 'object' || badSignal(opts)) return local('bad-argument');
    const ask = copyAsk(opts);
    if (ask === undefined) return local('bad-argument');
    const maxCalls = Math.floor(numberOption(opts.maxCalls, 10, 1, 1_000));
    const maxMessages = numberOption(opts.maxMessages, 500, 1, Number.MAX_SAFE_INTEGER);
    const maxBytes = numberOption(opts.maxBytes, 8 * 1_048_576, 1, Number.MAX_SAFE_INTEGER);
    const messages: CollectedMessage[] = [];
    let bytes = 0;
    let present: readonly string[] = [];
    let retried = false;
    const note = <V extends object>(v: V): V | (V & { retried: true }) =>
      retried ? { ...v, retried: true as const } : v;
    for (let call = 1; call <= maxCalls; call += 1) {
      const r = await this.collect(
        opts.signal === undefined ? { ask } : { ask, signal: opts.signal },
      );
      if (!r.ok) {
        if (call === 1) return r;
        return { ok: true, value: note({ messages, present, more: true, interrupted: r }) };
      }
      if (r.value.retried) retried = true;
      messages.push(...r.value.messages);
      for (const m of r.value.messages) bytes += m.content.length;
      present = r.value.present;
      if (!r.value.more) return { ok: true, value: note({ messages, present, more: false }) };
      if (messages.length >= maxMessages || bytes >= maxBytes) break;
    }
    return { ok: true, value: note({ messages, present, more: true }) };
  }

  /** `klingeln`: hands a finished push request to the relay; the push layer builds it. Not repeated after an unclear outcome. */
  ring(
    request: RingRequest,
    opts: { signal?: AbortSignal } = {},
  ): Promise<RelayResult<{ service: number; ms: number }>> {
    const r = request;
    if (
      !r ||
      typeof r.endpoint !== 'string' ||
      r.endpoint.length < 1 ||
      r.endpoint.length > RELAY_LIMITS.ringEndpointMax ||
      typeof r.vapid !== 'string' ||
      r.vapid.length < 1 ||
      r.vapid.length > RELAY_LIMITS.ringVapidMax ||
      !Number.isInteger(r.ttl) ||
      r.ttl < 0 ||
      r.ttl > RELAY_LIMITS.ringTtlMax ||
      !URGENCIES.includes(r.urgency) ||
      !isUint8Array(r.content) ||
      r.content.length < 1 ||
      r.content.length > RELAY_LIMITS.ringContentMax
    ) {
      return Promise.resolve(local('bad-argument'));
    }
    const body = JSON.stringify({
      endpunkt: r.endpoint,
      vapid: r.vapid,
      ttl: r.ttl,
      dringlichkeit: r.urgency,
      inhalt: base64url(r.content),
    });
    if (new TextEncoder().encode(body).length > RELAY_LIMITS.maxBodyRing)
      return Promise.resolve(local('bad-argument'));
    return this.call({
      endpoint: `v1/${ENDPOINTS.ring}`,
      method: 'POST',
      body,
      auth: true,
      status: 200,
      maxChars: 60_000,
      read: (t) => readRingAnswer(t),
      repeatable: false,
      signal: signalOf(opts),
    });
  }

  /**
   * Collects in a loop at the documented cadence (about every second while `busy()` says an exchange
   * runs, otherwise every 10 seconds) until the signal aborts or an answer says this client cannot
   * go on (a fatal kind, or the access is of no use and no re-enrolment is possible). After a failure
   * it waits 2, 4, 8 … at most 60 seconds, never less than the kind's hint.
   */
  async poll(
    onBatch: (batch: CollectAllValue) => void | Promise<void>,
    opts: {
      readonly signal: AbortSignal;
      readonly ask?: () => readonly string[];
      readonly busy?: () => boolean;
    },
  ): Promise<RelayFailure> {
    if (opts === null || typeof opts !== 'object' || badSignal(opts) || opts.signal === undefined) {
      return local('bad-argument');
    }
    let failures = 0;
    while (!opts.signal.aborted) {
      // A hook that throws or answers no list asks nobody; `busy` that throws is "not busy".
      let ask: readonly string[] = [];
      try {
        const given: unknown = opts.ask?.();
        if (Array.isArray(given)) ask = cleanAsk(given);
        else swallowThenable(given);
      } catch {
        ask = [];
      }
      const r = await this.collectAll({ ask, signal: opts.signal });
      let wait: number;
      if (r.ok) {
        failures = 0;
        // A handler that fails does not stop the loop; the messages are the handler's to keep. One that
        // never settles is cut by the abort and by the time budget (`timeoutMs`), like every other step.
        // Handlers never overlap: the next collect waits until this handler has settled (its failure
        // is ignored). Only the caller's abort ends the wait, so a handler that never settles cannot
        // hold the loop past an abort, and a slow one is never run twice at once.
        const handler: Promise<true> = (async () => {
          try {
            await awaitHook(onBatch(r.value));
          } catch {
            /* the handler's failure does not stop the loop */
          }
          return true as const;
        })();
        const handled = await this.untilAborted(handler, opts.signal);
        if (handled === 'aborted' || opts.signal.aborted) return local('aborted');
        let busy = false;
        try {
          const answer: unknown = opts.busy?.();
          busy = answer === true;
          if (!busy) swallowThenable(answer);
        } catch {
          busy = false;
        }
        wait = busy ? this.pollBusyMs : this.pollIdleMs;
        if (r.value.interrupted) wait = Math.max(wait, r.value.interrupted.retryAfterMs ?? 0);
      } else {
        if (r.kind === 'aborted') return r;
        if (r.class === 'fatal' || r.class === 'reenrol') return r;
        failures += 1;
        wait = Math.max(Math.min(60_000, 2_000 * 2 ** (failures - 1)), r.retryAfterMs ?? 0);
      }
      const pause = Math.max(RECOMMENDED_POLL.minMs, wait);
      const slept = await this.step(newScope(opts.signal), () => this.sleep(pause, opts.signal), {
        extraMs: pause,
        charge: false,
      });
      if (!slept.ok) return local(slept.why === 'timeout' ? 'timeout' : 'aborted');
    }
    return local('aborted');
  }
}

/** The caller's abort signal of an options argument that may be anything (`null`, a string): none then. */
function signalOf(opts: unknown): AbortSignal | undefined {
  if (opts === null || typeof opts !== 'object') return undefined;
  const signal = (opts as { signal?: AbortSignal }).signal;
  return signal;
}

/** The access of a stored credential text, for a caller that needs the expiry second. */
export const accessEnd = (access: string): number | undefined => readAccess(access)?.endS;
