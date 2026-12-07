import { swallowThenable, numberFrom } from '../core/hook.ts';
import { fail, isName, pass, type BrowserResult } from './limits.ts';
import { errorName } from './idb.ts';
import {
  LEADER_DEFAULTS,
  isLeaseValid,
  leaderConfigProblem,
  leaderMessage,
  leaderRelease,
  leaderStart,
  leaderTick,
  readLeaderMessage,
  usableClock,
  writeLeaderMessage,
  type LeaderConfig,
  type LeaderState,
  type LeaderStep,
} from './leader.ts';

/** `navigator.locks`, as far as it is used here (no `steal`, no `ifAvailable`: the request waits in line). */
export interface LockManagerLike {
  request(
    name: string,
    options: { signal?: AbortSignal },
    callback: (lock: unknown) => Promise<unknown> | unknown,
  ): Promise<unknown>;
}

/**
 * The handler type is bivariant on purpose: the DOM's `BroadcastChannel.onmessage` takes a `MessageEvent`,
 * and a real channel must fit `ChannelLike` without a cast (`tests/browser/types.test.ts`).
 */
type MessageHandler = { bivarianceHack(ev: { data: unknown }): void }['bivarianceHack'];

/** A `BroadcastChannel`, as far as it is used here. */
export interface ChannelLike {
  postMessage(data: unknown): void;
  onmessage: MessageHandler | null;
  close(): void;
}

export interface TimerLike {
  set(fn: () => void, ms: number): unknown;
  clear(handle: unknown): void;
}

export type ListenerErrorCode = 'locks-failed' | 'channel-failed' | 'callback-threw';

export interface SingleListenerOptions {
  /** Names the lock or the channel: one name per app and device. */
  readonly name: string;
  /** Preferred: waits in line for an exclusive lock; the browser frees it when the tab dies. */
  readonly locks?: LockManagerLike;
  /** Fallback when there are no locks: a channel with heartbeats (needs `id`, `clock`, `timers`). */
  readonly channel?: ChannelLike;
  /** This peer's id, unique among the tabs (a random name); only the channel fallback uses it. */
  readonly id?: string;
  /** Milliseconds, the same clock in every tab (`Date.now`); only the channel fallback uses it. */
  readonly clock?: () => number;
  /** Also used by the lock path: the pause before a failed lock request is made again. */
  readonly timers?: TimerLike;
  /** First pause (ms) before a rejected lock request is repeated; it doubles up to `maxRetryMs`. Default 1000. */
  readonly retryMs?: number;
  /** Longest pause (ms) between two lock requests after failures. Default 60000. */
  readonly maxRetryMs?: number;
  readonly heartbeatMs?: number;
  readonly timeoutMs?: number;
  readonly delayMs?: number;
  readonly lateMs?: number;
  /** This tab is the listener now. */
  readonly onGain: () => void;
  /** This tab is not the listener any more (called once after each `onGain`, also on `release`). */
  readonly onLose: () => void;
  readonly onError?: (code: ListenerErrorCode) => void;
}

export interface SingleListener {
  /** Gives up the role (a leader at once) and stops everything. Safe to call twice. */
  release(): void;
  /** Whether this tab may act as the listener now (the lease is checked against the clock). */
  isLeader(): boolean;
}

export type ListenerReason = 'bad-config' | 'no-mechanism' | 'locks-failed';

/** The app's `onError`, called so that a throw or a rejected Promise of it is ignored. */
function reportError(o: SingleListenerOptions, code: ListenerErrorCode): void {
  try {
    swallowThenable((o.onError as ((c: ListenerErrorCode) => unknown) | undefined)?.(code));
  } catch {
    // a failing notifier is ignored
  }
}

export function createSingleListener(
  o: SingleListenerOptions,
): BrowserResult<SingleListener, ListenerReason> {
  if (!o || !isName(o.name) || typeof o.onGain !== 'function' || typeof o.onLose !== 'function')
    return fail('bad-config');
  // An app callback may throw or answer with a Promise (its rejection is swallowed): never an escape.
  const safe = (fn: () => void): void => {
    try {
      swallowThenable((fn as () => unknown)());
    } catch {
      reportError(o, 'callback-threw');
    }
  };
  if (o.locks) return withLocks(o, o.locks, safe);
  if (o.channel) return withChannel(o, o.channel, safe);
  return fail('no-mechanism');
}

function withLocks(
  o: SingleListenerOptions,
  locks: LockManagerLike,
  safe: (fn: () => void) => void,
): BrowserResult<SingleListener, ListenerReason> {
  const ac = new AbortController();
  let leader = false;
  let released = false;
  let free: (() => void) | undefined;
  let failures = 0;
  let retryHandle: unknown;
  let retryPending = false;
  const timers: TimerLike = o.timers ?? {
    set: (fn, ms) => setTimeout(fn, ms),
    clear: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
  };
  // Delays are clamped as on the channel path: a finite number of at least 1 ms and at most 2^31-1 (a
  // larger value would fire at once and loop); anything that is not a finite number is the default.
  const delayOf = (n: unknown, fallback: number): number =>
    typeof n === 'number' && Number.isFinite(n)
      ? Math.min(2_147_483_647, Math.max(1, n))
      : fallback;
  const pause = (): number =>
    delayOf(
      Math.min(
        delayOf(o.maxRetryMs, 60_000),
        delayOf(o.retryMs, 1000) * 2 ** Math.min(failures - 1, 20),
      ),
      60_000,
    );
  // A rejected request (not an abort by `release`) is reported and made again after a bounded, growing pause:
  // a listener that gave up for good would leave the device without any listener.
  const retryLater = (): void => {
    failures += 1;
    if (released || retryPending) return;
    retryPending = true;
    retryHandle = timers.set(() => {
      retryPending = false;
      if (!released && !request()) {
        reportError(o, 'locks-failed');
        retryLater();
      }
    }, pause());
  };
  const settled = (e?: unknown): void => {
    if (leader) {
      leader = false;
      safe(o.onLose);
    }
    if (e !== undefined && !(released && errorName(e) === 'AbortError')) {
      reportError(o, 'locks-failed');
      retryLater();
    }
  };
  const grant = () =>
    new Promise<void>((resolve) => {
      if (released) return resolve();
      leader = true;
      failures = 0;
      free = resolve;
      safe(o.onGain);
    });
  function request(): boolean {
    try {
      locks.request(`device-sync:${o.name}`, { signal: ac.signal }, grant).then(
        () => settled(),
        (e: unknown) => settled(e ?? new Error('locks')),
      );
    } catch {
      return false;
    }
    return true;
  }
  if (!request()) return fail('locks-failed');
  return pass({
    isLeader: () => leader,
    release() {
      if (released) return;
      released = true;
      if (retryPending) {
        retryPending = false;
        timers.clear(retryHandle);
      }
      ac.abort();
      free?.();
      if (leader) {
        leader = false;
        safe(o.onLose);
      }
    },
  });
}

function withChannel(
  o: SingleListenerOptions,
  channel: ChannelLike,
  safe: (fn: () => void) => void,
): BrowserResult<SingleListener, ListenerReason> {
  const cfg: LeaderConfig = {
    id: o.id as string,
    heartbeatMs: o.heartbeatMs ?? LEADER_DEFAULTS.heartbeatMs,
    timeoutMs: o.timeoutMs ?? LEADER_DEFAULTS.timeoutMs,
    delayMs: o.delayMs ?? LEADER_DEFAULTS.delayMs,
    lateMs: o.lateMs ?? LEADER_DEFAULTS.lateMs,
  };
  if (typeof o.clock !== 'function' || !o.timers || leaderConfigProblem(cfg))
    return fail('bad-config');
  const { timers } = o;
  const appClock = o.clock;
  // A clock that throws (or answers no number) is an unusable clock: NaN, which the machine ignores.
  const clock = (): number => numberFrom(() => appClock());
  let state: LeaderState;
  let handle: unknown;
  let timerSet = false;

  const apply = (s: LeaderStep): void => {
    state = s.state;
    for (const m of s.send) {
      try {
        channel.postMessage(writeLeaderMessage(m));
      } catch {
        reportError(o, 'channel-failed');
      }
    }
    if (timerSet) timers.clear(handle);
    timerSet = false;
    if (s.state.role !== 'released') {
      // A timer delay is always a finite number of at least 1 ms and at most 2^31-1 (a larger value would fire
      // at once and loop); a clock that is not a finite number is unusable: the machine does nothing, and this
      // asks again after one heartbeat instead of storming.
      const now = clock();
      const usable = usableClock(now);
      if (s.wake !== undefined || !usable) {
        const raw = usable && s.wake !== undefined ? s.wake - now : cfg.heartbeatMs;
        const delay = Number.isFinite(raw)
          ? Math.min(2_147_483_647, Math.max(1, raw))
          : cfg.heartbeatMs;
        handle = timers.set(tick, delay);
        timerSet = true;
      }
    }
    if (s.lost) safe(o.onLose);
    if (s.gained) safe(o.onGain);
  };
  function tick(): void {
    timerSet = false;
    apply(leaderTick(cfg, state, clock()));
  }
  channel.onmessage = (ev) => {
    const m = readLeaderMessage(ev?.data);
    if (m) apply(leaderMessage(cfg, state, m, clock()));
  };
  const first = leaderStart(cfg, clock());
  state = first.state;
  apply(first);
  return pass({
    isLeader: () => {
      try {
        return isLeaseValid(cfg, state, clock());
      } catch {
        return false;
      }
    },
    release() {
      if (state.role === 'released') return;
      apply(leaderRelease(cfg, state));
      channel.onmessage = null;
      try {
        channel.close();
      } catch {
        // already closed
      }
    },
  });
}
