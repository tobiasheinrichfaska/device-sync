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
 * back: the step cannot know how long it has been, so the waiting is over rather than stalled). A time that
 * is not a finite number counts as elapsed too: a removed device is told again rather than never.
 */
export function elapsed(nowMs: number, since: number, span: number): boolean {
  if (!Number.isFinite(nowMs) || !Number.isFinite(since) || !Number.isFinite(span)) return true;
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
  retellMinMs: number = retellMs,
): Map<string, Peer> {
  for (const id of state.noticeLapsed) if (!state.told.has(id)) state.noticeLapsed.delete(id);
  const candidates: { id: string; peer: Peer; rank: number }[] = [];
  for (const id of trust.removed) {
    const at = state.told.get(id);
    // told: due again after `retellMs`, or after `retellMinMs` once its presence lapsed (it was not
    // present at some step since, so it may have been "present" only by the relay's 30 s window)
    if (at !== undefined && !elapsed(nowMs, at, retellMs)) {
      if (!state.noticeLapsed.has(id) || !elapsed(nowMs, at, retellMinMs)) continue;
    }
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
  const out = new Map<string, Peer>();
  // two removed devices may name one relay id: only the first (by rank, then id) is a target, so the
  // relay is never asked or sent to the same id twice
  const usedRelay = new Set<string>();
  for (const c of candidates.sort(
    (x, y) => x.rank - y.rank || (x.id < y.id ? -1 : x.id > y.id ? 1 : 0),
  )) {
    if (out.size >= Math.max(0, max)) break;
    if (usedRelay.has(c.peer.relayId)) continue;
    usedRelay.add(c.peer.relayId);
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

/**
 * Removed devices that were told, are not due yet and whose presence has not lapsed since: they are asked
 * for presence too (at most `max`), so a gap in their presence is seen (`noticeLapsed`, see `noteLapses`).
 */
export function noticeWatchOf(
  trust: Trust,
  roster: Roster,
  state: SyncState,
  ownRelayId: string,
  max: number,
  targets: ReadonlyMap<string, Peer>,
): Map<string, Peer> {
  const out = new Map<string, Peer>();
  const removed = new Set(trust.removed);
  const usedRelay = new Set<string>();
  for (const t of targets.values()) usedRelay.add(t.relayId);
  for (const id of state.told.keys()) {
    if (out.size >= Math.max(0, max)) break;
    if (!removed.has(id) || targets.has(id) || state.noticeLapsed.has(id)) continue;
    const entry = trust.checkableById.get(id);
    const relayId = entry?.relayId;
    if (!entry || relayId === undefined || !RELAY_DEVICE_ID.test(relayId)) continue;
    if (relayId === ownRelayId || roster.byRelay.has(relayId) || usedRelay.has(relayId)) continue;
    usedRelay.add(relayId);
    out.set(id, { device: id, dh: entry.dh, relayId });
  }
  return out;
}

/** A watched device that is not present at this step has lapsed: it may be told again after `retellMinMs`. */
export function noteLapses(
  state: SyncState,
  watch: ReadonlyMap<string, Peer>,
  present: ReadonlySet<string>,
): void {
  for (const [id, peer] of watch) if (!present.has(peer.relayId)) state.noticeLapsed.add(id);
}

/** Remembers that a device was told; the memory is bounded (the oldest entry goes first). */
export function rememberTold(state: SyncState, device: string, nowMs: number, max: number): void {
  state.noticeLapsed.delete(device);
  state.told.delete(device);
  state.told.set(device, nowMs);
  while (state.told.size > max) {
    const oldest = state.told.keys().next().value;
    if (oldest === undefined) break;
    state.told.delete(oldest);
  }
}
