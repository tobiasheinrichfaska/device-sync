// The packet: what the sealed file of one relay exchange carries. One compact JSON text, members in
// this order. Two shapes:
//   {"m":"<app>-sync:2","r":"<16 hex>","s":"<set>","msg":<one message of the log exchange>}
//   {"m":"<app>-sync:2","r":"<16 hex>","post":"<one message text of the mailbox exchange>"}
// `r` names the round (chosen by the asker, 64 random bits); `s` names the data set the message is
// about; `msg` is exactly a message of docs/wire-format.md, "Exchange" (`stand` asks, `changes` pieces
// answer; `done` is never sent); `post` is exactly a message text of "Mailbox". The reader is strict
// (one member list per shape, duplicate keys refused, the message read by the log's or the post
// layer's parser, set names of one spelling) and bounded before it parses. Never throws.
// Three more shapes carry the snapshot catch-up (docs/sync.md, "Snapshot catch-up"), all with `m`, `r`, `s`:
//   "behind":[<device>,...]   answerer to asker, in the asked round: your stand is below my base
//   "want":<version vector>   asker to answerer, a new round: send me a snapshot (my stand is this)
//   "snap":<snapshot>         answerer to asker, in the round of `want`
import { isAppId } from '../core/appid.ts';
import { isUint8Array } from '../core/bytes.ts';
import { allowsOnly } from '../core/hook.ts';
import { hasDuplicateKeys, isCompactJson } from '../core/json.ts';
import { marker } from '../core/markers.ts';
import { decodeUtf8, hasMembers, isPlain, parseJson } from '../core/secure.ts';
import {
  DEFAULT_DEVICE_ID,
  parseSnapshot,
  parseSyncMessage,
  parseVector,
  resolveLimits,
  type ParseOptions,
  type Snapshot,
  type SyncMessage,
  type VersionVector,
} from '../log/index.ts';
import {
  maxMessageChars,
  readPostMessage,
  resolvePostLimits,
  type PostLimits,
} from '../post/index.ts';

const ROUND = /^[0-9a-f]{16}$/;
const SET = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,79}$/;
const utf8 = new TextEncoder();

export const syncMark = (appId: string): string => marker(appId, 'sync', 2);

/** Whether a round id is well-formed (16 lower-case hex digits). */
export const isRoundId = (text: unknown): text is string =>
  typeof text === 'string' && ROUND.test(text);

/** Whether a data set name is well-formed: 1 to 80 of letters, digits and `:._-`, starting with a letter or digit. */
export const isSetName = (text: unknown): text is string =>
  typeof text === 'string' && SET.test(text);

/** A registry entry read by its OWN name: `constructor`, `toString` and the like are valid set names and must not find inherited members. */
export const ownEntry = <T>(
  table: Readonly<Record<string, T>> | undefined,
  name: string,
): T | undefined =>
  table !== undefined && table !== null && Object.hasOwn(table, name) ? table[name] : undefined;

export function writePacket(
  appId: string,
  round: string,
  set: string,
  message: SyncMessage,
): Uint8Array {
  return utf8.encode(
    `{"m":"${syncMark(appId)}","r":"${round}","s":${JSON.stringify(set)},"msg":${JSON.stringify(message)}}`,
  );
}

/** A packet of the mailbox exchange: `text` is one message text of the post layer. */
export function writePostPacket(appId: string, round: string, text: string): Uint8Array {
  return utf8.encode(`{"m":"${syncMark(appId)}","r":"${round}","post":${JSON.stringify(text)}}`);
}

/** The answerer tells the asker (in the asked round) that its stand is below the base for these devices. */
export function writeBehindPacket(
  appId: string,
  round: string,
  set: string,
  devices: readonly string[],
): Uint8Array {
  return utf8.encode(
    `{"m":"${syncMark(appId)}","r":"${round}","s":${JSON.stringify(set)},"behind":${JSON.stringify(devices)}}`,
  );
}

/** The asker wants a snapshot; its own stand says what it lacks. */
export function writeWantPacket(
  appId: string,
  round: string,
  set: string,
  vector: VersionVector,
): Uint8Array {
  return utf8.encode(
    `{"m":"${syncMark(appId)}","r":"${round}","s":${JSON.stringify(set)},"want":${JSON.stringify(vector)}}`,
  );
}

/** A snapshot (`JSON.stringify` of the object `snapshot` made) in the round of the `want` it answers. */
export function writeSnapshotPacket(
  appId: string,
  round: string,
  set: string,
  snap: Snapshot,
): Uint8Array {
  return utf8.encode(
    `{"m":"${syncMark(appId)}","r":"${round}","s":${JSON.stringify(set)},"snap":${JSON.stringify(snap)}}`,
  );
}

export type Packet =
  | {
      readonly kind: 'log';
      readonly round: string;
      readonly set: string;
      readonly message: SyncMessage;
      /** The message as read from the text: `receiveJudged` takes it again, strictly. */
      readonly raw: unknown;
    }
  | { readonly kind: 'post'; readonly round: string; readonly text: string }
  | {
      readonly kind: 'behind';
      readonly round: string;
      readonly set: string;
      readonly devices: readonly string[];
    }
  | {
      readonly kind: 'want';
      readonly round: string;
      readonly set: string;
      readonly vector: VersionVector;
    }
  | {
      readonly kind: 'snapshot';
      readonly round: string;
      readonly set: string;
      readonly snapshot: Snapshot;
    }
  | { readonly kind: 'stale-snapshot'; readonly round: string; readonly set: string };

/** Whether the bytes begin like a packet of this app (a cheap look before the strict reader). */
export function looksLikePacket(appId: string, bytes: Uint8Array): boolean {
  if (!isAppId(appId)) return false;
  const head = utf8.encode(`{"m":"${syncMark(appId)}","r":"`);
  return bytes.length > head.length && head.every((b, i) => bytes[i] === b);
}

/** The most bytes of a packet a reader takes (one message of either exchange plus the frame around it). */
export const maxPacketBytes = (options: ParseOptions, post?: Partial<PostLimits>): number => {
  const limits = resolveLimits(options.limits);
  return (
    Math.max(
      limits.maxMessageChars * 4,
      maxMessageChars(resolvePostLimits(post)) * 6,
      limits.maxSnapshotChars * 4,
    ) + 256
  );
};

export function readPacket(
  appId: string,
  bytes: unknown,
  options: ParseOptions = {},
  post?: Partial<PostLimits>,
  /** Asked before the strict reading of a snapshot: false means nobody waits for it (`stale-snapshot`, not parsed). */
  expectSnapshot?: (set: string, round: string) => boolean,
): Packet | undefined {
  try {
    return readPacketUnguarded(appId, bytes, options, post, expectSnapshot);
  } catch {
    return undefined; // null or wrong-typed options, a throwing getter or hook: refused, never thrown
  }
}

function readPacketUnguarded(
  appId: string,
  input: unknown,
  options: ParseOptions,
  post: Partial<PostLimits> | undefined,
  expectSnapshot: ((set: string, round: string) => boolean) | undefined,
): Packet | undefined {
  if (!isUint8Array(input) || input.length === 0) return undefined;
  const bytes = Uint8Array.from(input);
  if (bytes.length > maxPacketBytes(options, post) || !looksLikePacket(appId, bytes)) {
    return undefined;
  }
  const text = decodeUtf8(bytes);
  if (text === undefined) return undefined;
  if (hasDuplicateKeys(text)) return undefined;
  const raw = parseJson(text);
  if (!isPlain(raw) || !isCompactJson(text, raw)) return undefined;
  if (raw.m !== syncMark(appId) || !isRoundId(raw.r)) return undefined;
  if (hasMembers(raw, ['m', 'r', 's', 'msg'])) {
    if (!isSetName(raw.s)) return undefined;
    const message = parseSyncMessage(raw.msg, options);
    return message && { kind: 'log', round: raw.r, set: raw.s, message, raw: raw.msg };
  }
  if (hasMembers(raw, ['m', 'r', 'post'])) {
    if (typeof raw.post !== 'string') return undefined;
    return readPostMessage(appId, raw.post, post)
      ? { kind: 'post', round: raw.r, text: raw.post }
      : undefined;
  }
  if (hasMembers(raw, ['m', 'r', 's', 'behind'])) {
    if (!isSetName(raw.s) || !Array.isArray(raw.behind)) return undefined;
    const ok = options.deviceId ?? ((id: string) => DEFAULT_DEVICE_ID.test(id));
    const devices = raw.behind as unknown[];
    if (devices.length === 0 || devices.length > resolveLimits(options.limits).maxStandDevices) {
      return undefined;
    }
    if (!devices.every((d) => typeof d === 'string' && allowsOnly(() => ok(d)))) return undefined;
    return { kind: 'behind', round: raw.r, set: raw.s, devices: devices as string[] };
  }
  if (hasMembers(raw, ['m', 'r', 's', 'want'])) {
    if (!isSetName(raw.s)) return undefined;
    const vector = parseVector(raw.want, options);
    return vector && { kind: 'want', round: raw.r, set: raw.s, vector };
  }
  if (hasMembers(raw, ['m', 'r', 's', 'snap'])) {
    if (!isSetName(raw.s)) return undefined;
    if (expectSnapshot && !allowsOnly(() => expectSnapshot(raw.s as string, raw.r as string))) {
      return { kind: 'stale-snapshot', round: raw.r, set: raw.s };
    }
    const snapshot = parseSnapshot(raw.snap, options);
    return snapshot && { kind: 'snapshot', round: raw.r, set: raw.s, snapshot };
  }
  return undefined;
}

/** Whether the trust options name a valid app id and data set; the markers and signing texts throw on anything else, so drivers ask first and answer `bad-input`. */
export const trustNamesOk = (trust: unknown): boolean => {
  if (typeof trust !== 'object' || trust === null) return false;
  const t = trust as { readonly appId?: unknown; readonly dataSet?: unknown };
  return isAppId(t.appId) && isSetName(t.dataSet);
};
