// The removal notice in the sync driver (`docs/sync.md`, "Removal notice"). Who is told: a device whose
// removal counts in this replica, once, with the writes that prove it (`removalNotice`), although the
// roster otherwise sends a removed device nothing. Who is believed: a notice that arrives from a peer is
// judged on a throw-away copy (`judgeRemovalNotice`); only a valid proof that a trusted device removed
// THIS device makes the step stop for good. The notice is never merged.
import { RELAY_DEVICE_ID } from '../relay/index.ts';
import type { Trust } from '../trust/index.ts';
import type { Peer, Roster } from './roster.ts';
import type { SyncState } from './state.ts';

/**
 * True when `span` ms have passed since `since`, or when the clock stands BEFORE `since` (it was set
 * back: the step cannot know how long it has been, so the waiting is over rather than stalled).
 */
export function elapsed(nowMs: number, since: number, span: number): boolean {
  return nowMs < since || nowMs - since >= span;
}

/**
 * The removed devices that may be told now: removal counts, an entry that names a usable relay id and
 * agreement key, a relay id no trusted peer or this device uses, and not told within `retellMs` (a
 * message the relay lost is never noticed, but a device that learned stops collecting and so is never
 * present again, while one that did not is told again). At most `max`: those asked for presence longest ago (or never) first, so a device that is never present does not hold a slot for good. They are addressed like peers (the relay id of their entry) but get nothing else.
 */
export function noticeTargetsOf(
  trust: Trust,
  roster: Roster,
  state: SyncState,
  ownRelayId: string,
  max: number,
  nowMs: number,
  retellMs: number,
): Map<string, Peer> {
  const candidates: { id: string; peer: Peer; rank: number }[] = [];
  for (const id of trust.removed) {
    const at = state.told.get(id);
    if (at !== undefined && !elapsed(nowMs, at, retellMs)) continue;
    const entry = trust.checkableById.get(id);
    const relayId = entry?.relayId;
    if (!entry || relayId === undefined || !RELAY_DEVICE_ID.test(relayId)) continue;
    if (relayId === ownRelayId || roster.byRelay.has(relayId)) continue;
    const asked = state.noticeAsked.get(id);
    // chosen already in this step first (the choice is stable), then never asked, then the longest ago
    const rank = asked === nowMs ? -2 : asked === undefined ? -1 : asked;
    candidates.push({ id, peer: { device: id, dh: entry.dh, relayId }, rank });
  }
  // presence is not known yet: devices that are never present must not hold the slots for good
  candidates.sort((x, y) => x.rank - y.rank);
  const out = new Map<string, Peer>();
  for (const c of candidates.slice(0, Math.max(0, max))) {
    out.set(c.id, c.peer);
    state.noticeAsked.delete(c.id);
    state.noticeAsked.set(c.id, nowMs);
  }
  while (state.noticeAsked.size > Math.max(256, max * 4)) {
    const oldest = state.noticeAsked.keys().next().value;
    if (oldest === undefined) break;
    state.noticeAsked.delete(oldest);
  }
  return out;
}

/** Remembers that a device was told; the memory is bounded (the oldest entry goes first). */
export function rememberTold(state: SyncState, device: string, nowMs: number, max: number): void {
  state.told.delete(device);
  state.told.set(device, nowMs);
  while (state.told.size > max) {
    const oldest = state.told.keys().next().value;
    if (oldest === undefined) break;
    state.told.delete(oldest);
  }
}
