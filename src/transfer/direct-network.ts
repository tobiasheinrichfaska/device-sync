// What a description and the connection statistics say about the network, as codes: which kinds of
// candidates a device offers and which way the connection took. Never keeps an address, only its kind.
import { TRANSFER_LIMITS as L } from './limits.ts';

export type Family = 'ipv4' | 'ipv6' | 'mdns';
export type Scope = 'local' | 'public';
export type CandidateType = 'host' | 'srflx' | 'prflx' | 'relay';

// Addresses that do not reach beyond the local network or the provider's address translation
// (100.64.0.0/10 is carrier-grade NAT in mobile networks); everything else counts as public.
const LOCAL_ADDRESSES: readonly RegExp[] = [
  /^10\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^169\.254\./,
  /^127\./,
  /^0\./,
  /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,
  /^f[cd][0-9a-f]{2}:/i,
  /^fe[89ab][0-9a-f]:/i,
  /^::1?$/,
];

const IPV4 = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/;

/** Dotted IPv4 in one spelling: four octets 0 to 255, no leading zeros (`010.0.0.1` is refused). */
function readIpv4(a: string): string | undefined {
  const m = IPV4.exec(a);
  if (!m || m.slice(1).some((part) => Number(part) > 255)) return undefined;
  return a;
}

/** The eight 16-bit groups of an IPv6 text (an IPv4 tail counts as two), or undefined when malformed. */
function readIpv6(a: string): number[] | undefined {
  if (!/^[0-9a-f:.]+$/i.test(a)) return undefined;
  const halves = a.split('::');
  if (halves.length > 2) return undefined;
  const side = (t: string, last: boolean): number[] | undefined => {
    if (t === '') return [];
    const out: number[] = [];
    const parts = t.split(':');
    for (const [i, part] of parts.entries()) {
      if (part.includes('.')) {
        if (!last || i !== parts.length - 1 || !readIpv4(part)) return undefined;
        const o = part.split('.').map(Number);
        out.push(
          ((o[0] as number) << 8) | (o[1] as number),
          ((o[2] as number) << 8) | (o[3] as number),
        );
      } else if (/^[0-9a-f]{1,4}$/i.test(part)) out.push(parseInt(part, 16));
      else return undefined;
    }
    return out;
  };
  const head = side(halves[0] ?? '', halves.length === 1);
  const tail = halves.length === 2 ? side(halves[1] ?? '', true) : [];
  if (!head || !tail) return undefined;
  if (halves.length === 1) return head.length === 8 ? head : undefined;
  const missing = 8 - head.length - tail.length;
  if (missing < 1) return undefined;
  return [...head, ...new Array<number>(missing).fill(0), ...tail];
}

/**
 * Family and scope of an address. One spelling per address: IPv4 without leading zeros, IPv6 well formed
 * (anything else is `undefined`). An IPv4-mapped IPv6 address (`::ffff:a.b.c.d` or `::ffff:hhhh:hhhh`)
 * is classified by the IPv4 address it carries; its family stays `ipv6`.
 */
export function addressKind(address: string): { family: Family; scope: Scope } | undefined {
  if (typeof address !== 'string' || address.length > 100) return undefined;
  // Brackets only as a balanced pair around an IPv6 address; any other bracket is a bad spelling.
  const bracketed = /^\[([^[\]]*)\]$/.exec(address);
  const a = bracketed ? (bracketed[1] as string) : address;
  if (/[[\]]/.test(a) || (bracketed && !a.includes(':'))) return undefined;
  if (/^[0-9a-z-]+\.local$/i.test(a)) return { family: 'mdns', scope: 'local' };
  const local = (text: string): Scope =>
    LOCAL_ADDRESSES.some((r) => r.test(text)) ? 'local' : 'public';
  if (a.includes('.') && !a.includes(':')) {
    return readIpv4(a) ? { family: 'ipv4', scope: local(a) } : undefined;
  }
  if (!a.includes(':')) return undefined;
  const g = readIpv6(a);
  if (!g) return undefined;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    const v4 = `${(g[6] as number) >> 8}.${(g[6] as number) & 255}.${(g[7] as number) >> 8}.${(g[7] as number) & 255}`;
    return { family: 'ipv6', scope: local(v4) };
  }
  const first = g[0] as number;
  const unspecifiedOrLoopback = g.slice(0, 7).every((x) => x === 0) && (g[7] as number) <= 1;
  const isLocal =
    unspecifiedOrLoopback || (first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80;
  return { family: 'ipv6', scope: isLocal ? 'local' : 'public' };
}

export interface CandidateInfo {
  readonly type: CandidateType;
  readonly protocol: 'udp' | 'tcp';
  readonly family: Family;
  readonly scope: Scope;
}

/** One ICE candidate line (RFC 8839), with or without the `a=` of the SDP. */
export function parseCandidate(line: string): CandidateInfo | undefined {
  if (typeof line !== 'string' || line.length > L.sdpLineCharsMax) return undefined;
  const m =
    /^(?:a=)?candidate:\S+ \d+ (udp|tcp) \d+ (\S+) \d+ typ (host|srflx|prflx|relay)(?: |$)/i.exec(
      line.trim(),
    );
  if (!m) return undefined;
  const kind = addressKind(m[2] ?? '');
  if (!kind) return undefined;
  return {
    type: (m[3] ?? '').toLowerCase() as CandidateType,
    protocol: (m[1] ?? '').toLowerCase() as 'udp' | 'tcp',
    ...kind,
  };
}

export function candidatesOfSdp(sdp: string): CandidateInfo[] {
  if (typeof sdp !== 'string' || sdp.length > L.sdpCharsMax) return [];
  return sdp
    .split(/\r?\n/, L.sdpLinesMax)
    .filter((line) => line.startsWith('a=candidate:'))
    .map(parseCandidate)
    .filter((c): c is CandidateInfo => c !== undefined);
}

export type Reach =
  'ipv4-stun' | 'ipv6-stun' | 'ipv4-public-host' | 'ipv6-public-host' | 'local' | 'relay' | 'none';

/** How a device can be reached, as codes (no addresses). */
export function reachability(candidates: readonly CandidateInfo[]): Reach[] {
  const out: Reach[] = [];
  for (const [f, code] of [
    ['ipv4', 'ipv4-stun'],
    ['ipv6', 'ipv6-stun'],
  ] as const)
    if (candidates.some((c) => (c.type === 'srflx' || c.type === 'prflx') && c.family === f))
      out.push(code);
  for (const [f, code] of [
    ['ipv4', 'ipv4-public-host'],
    ['ipv6', 'ipv6-public-host'],
  ] as const)
    if (candidates.some((c) => c.type === 'host' && c.scope === 'public' && c.family === f))
      out.push(code);
  if (candidates.some((c) => c.type === 'host' && c.scope === 'local')) out.push('local');
  if (candidates.some((c) => c.type === 'relay')) out.push('relay');
  return out.length > 0 ? out : ['none'];
}

export interface PathEnd {
  readonly type: CandidateType;
  readonly family?: Family;
  readonly scope?: Scope;
}

export interface ChosenPath {
  readonly local: PathEnd;
  readonly remote: PathEnd;
  readonly protocol?: 'udp' | 'tcp';
  readonly rttMs?: number;
}

export type PathKind = 'relay' | 'same-network' | 'translated' | 'public' | 'unclear';

// A STUN-mapped address, or a public IPv4 address learned during the checks (peer-reflexive), means a
// router or the mobile network translated the address.
const translated = (e: PathEnd): boolean =>
  e.type === 'srflx' || (e.type === 'prflx' && e.family === 'ipv4' && e.scope === 'public');

/** First matching rule names the way (data, so a case is a row). Each device sees the pair from its side. */
const PATH_RULES: readonly {
  readonly when: (p: ChosenPath) => boolean;
  readonly kind: PathKind;
}[] = [
  { when: (p) => [p.local, p.remote].some((e) => e.type === 'relay'), kind: 'relay' },
  { when: (p) => [p.local, p.remote].every((e) => e.scope === 'local'), kind: 'same-network' },
  { when: (p) => [p.local, p.remote].some(translated), kind: 'translated' },
  { when: (p) => [p.local, p.remote].some((e) => e.scope === 'public'), kind: 'public' },
];

export function pathKind(path: ChosenPath): PathKind {
  return PATH_RULES.find((r) => r.when(path))?.kind ?? 'unclear';
}

type Stat = Readonly<Record<string, unknown>>;

function pathEnd(stat: Stat): PathEnd | undefined {
  const type = stat.candidateType;
  if (type !== 'host' && type !== 'srflx' && type !== 'prflx' && type !== 'relay') return undefined;
  const address = typeof stat.address === 'string' ? stat.address : stat.ip;
  const kind = typeof address === 'string' && address !== '' ? addressKind(address) : undefined;
  // A host candidate without a readable address is hidden behind an mDNS name, i.e. local.
  if (kind) return { type, ...kind };
  return type === 'host' ? { type, family: 'mdns', scope: 'local' } : { type };
}

/** The candidate pair the connection uses, from the entries of `RTCPeerConnection.getStats()`. */
export function chosenPath(stats: readonly Stat[]): ChosenPath | undefined {
  if (!Array.isArray(stats) || stats.length > L.statsMax) return undefined;
  const entries = stats.filter((s) => typeof s === 'object' && s !== null);
  const byId = new Map(entries.map((s) => [s.id, s]));
  const transport = entries.find(
    (s) => s.type === 'transport' && typeof s.selectedCandidatePairId === 'string',
  );
  const pair = transport
    ? byId.get(transport.selectedCandidatePairId)
    : entries.find(
        (s) =>
          s.type === 'candidate-pair' &&
          (s.selected === true || (s.nominated === true && s.state === 'succeeded')),
      );
  if (!pair) return undefined;
  const local = byId.get(pair.localCandidateId);
  const remote = byId.get(pair.remoteCandidateId);
  const l = local && pathEnd(local);
  const r = remote && pathEnd(remote);
  if (!l || !r) return undefined;
  const protocol = local?.protocol;
  const rtt = pair.currentRoundTripTime;
  return {
    local: l,
    remote: r,
    ...(protocol === 'udp' || protocol === 'tcp' ? { protocol } : {}),
    ...(typeof rtt === 'number' && Number.isFinite(rtt) && rtt >= 0
      ? { rttMs: Math.round(rtt * 1000) }
      : {}),
  };
}
