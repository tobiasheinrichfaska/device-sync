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
