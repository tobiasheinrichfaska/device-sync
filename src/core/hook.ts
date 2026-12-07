// Fail-closed handling of answers from app hooks (core: used by every layer, imports nothing).

/**
 * A hook that answered with a Promise (or other thenable) must not leave an unhandled rejection
 * behind: the rejection is swallowed, also when `then` returns a rejected Promise itself, and a
 * throwing getter or `then` is ignored.
 */
export function swallowThenable(answer: unknown): void {
  try {
    const then = (answer as { then?: unknown } | null)?.then;
    if (typeof then === 'function') {
      const returned: unknown = then.call(answer, undefined, () => undefined);
      swallowReturned(returned);
    }
  } catch {
    // a hostile thenable: nothing more to do
  }
}

function swallowReturned(returned: unknown): void {
  try {
    const then = (returned as { then?: unknown } | null)?.then;
    if (typeof then === 'function') then.call(returned, undefined, () => undefined);
  } catch {
    // ignored
  }
}

/**
 * Runs a strict reader so that it never throws on a hostile in-process input (a Proxy whose trap
 * throws, a throwing getter, a revoked proxy): the answer is `fallback` (default `undefined`).
 */
export function guarded<T, F = undefined>(run: () => T, fallback?: F): T | F {
  try {
    return run();
  } catch {
    return fallback as F;
  }
}

/**
 * Fail-closed answer of an app hook that gates a decision: only exactly `true` allows. A throw, a
 * Promise or other thenable (its rejection is swallowed) and any other value refuse.
 */
export function allowsOnly(call: () => unknown): boolean {
  let answer: unknown;
  try {
    answer = call();
  } catch {
    return false;
  }
  if (answer === true) return true;
  swallowThenable(answer);
  return false;
}

/**
 * Awaits what an app hook returned (a value, a Promise or a hostile thenable) without leaving an
 * unhandled rejection: a `then` that returns a rejected Promise of its own is swallowed too. A throw
 * of the thenable's `then` becomes a rejection of the result.
 */
export function awaitHook<T>(answer: T | PromiseLike<T>): Promise<T> {
  let then: unknown;
  try {
    then = (answer as { then?: unknown } | null)?.then;
  } catch (error) {
    return Promise.reject(error);
  }
  if (typeof then !== 'function') return Promise.resolve(answer as T);
  return new Promise<T>((resolve, reject) => {
    try {
      swallowReturned(then.call(answer, resolve, reject));
    } catch (error) {
      reject(error);
    }
  });
}

/** A hook's number (a clock): `NaN` for a throw, a thenable (swallowed) or anything but a number. */
export function numberFrom(call: () => unknown): number {
  try {
    const answer = call();
    if (typeof answer === 'number') return answer;
    swallowThenable(answer);
  } catch {
    // fall through
  }
  return Number.NaN;
}
