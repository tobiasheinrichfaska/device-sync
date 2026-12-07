// Process-wide memory of the ephemeral pairs that opened a session (internal, not exported from the
// package index). A second session on the same pair would repeat the nonces (the counters) under the
// same keys. Keyed by the public point, not by the key object, so a structured clone of the same
// private key (a pair loaded twice from storage, two tabs of one process) is recognised too. Bounded:
// the oldest entry is forgotten after `MAX_USED_EPHEMERALS` sessions.

export const MAX_USED_EPHEMERALS = 100_000;

const used = new Set<string>();

/** Marks the pair of this public point as used; false when it was used already (nothing changes). */
export function claimEphemeral(point: string): boolean {
  if (used.has(point)) return false;
  used.add(point);
  if (used.size > MAX_USED_EPHEMERALS) {
    const oldest = used.values().next().value;
    if (oldest !== undefined) used.delete(oldest);
  }
  return true;
}

/** Takes the mark back (no session was made, no key was used). */
export function releaseEphemeral(point: string): void {
  used.delete(point);
}

/** Forgets every mark. For tests that open a session of a fixed vector more than once; never call it in an app. */
export function forgetUsedEphemerals(): void {
  used.clear();
}
