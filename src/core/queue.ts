/**
 * Runs asynchronous jobs one after the other, in the order they were queued. A tiny helper for
 * one target that has ONE writer at a time (a stored replica, a mailbox, a group state): without it
 * two overlapping "snapshot the value, then await the write" calls can land in the wrong order and an
 * older value overwrites a newer one.
 *
 * `enqueue(fn)` starts `fn` once every earlier job has settled (fulfilled or rejected: a failing job
 * never blocks the queue) and returns `fn`'s own result or rejection. Use one queue per target and
 * take the value INSIDE the job, so the job sees the state left by the one before it:
 *
 *   const queue = createWriteQueue();
 *   await queue.enqueue(() => storeReplica(write, currentReplica()));
 *
 * A job must never await another `enqueue` on the SAME queue: that job waits for this one to settle and
 * this one waits for it, so both wait for ever (a deadlock). Call the inner work directly instead.
 *
 * It orders jobs inside one tab only; two tabs need a lock (see `createSingleListener`).
 */
export interface WriteQueue {
  enqueue<T>(job: () => Promise<T> | T): Promise<T>;
}

export function createWriteQueue(): WriteQueue {
  let tail: Promise<unknown> = Promise.resolve();
  return {
    enqueue<T>(job: () => Promise<T> | T): Promise<T> {
      const run = tail.then(() => job());
      tail = run.then(
        () => undefined,
        () => undefined,
      );
      return run;
    },
  };
}
