// Runs the extra committed vectors (check-code groups, session-multibyte, file refusals, envelope-random,
// push-extra) against the code AND against independent derivations written from the documents with
// node:crypto only (tests/core/reference.ts, tests/core/envelope-reference.ts, tests/push/reference.ts).
// All keys in the vectors are throw-away keys.
import { forgetUsedEphemerals } from '../../src/core/ephemerals.ts';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  checkCode,
  encodeHello,
  openFile,
  openSession,
  parseHello,
  parseSealedMessage,
  sealEnvelope,
} from '../../src/core/index.ts';
import { buildVapid, checkVapid, encryptPushMessage } from '../../src/push/index.ts';
import { refInner, refOpen as refEnvOpen, refText } from '../core/envelope-reference.ts';
import {
  dh,
  messageAad,
  nonce,
  pointToJwk,
  refFile,
  refOpen,
  refSeal,
  refSession,
  jwkToPoint,
  type PrivateJwk,
} from '../core/reference.ts';
import { pairFromJwk } from '../core/secure-helpers.ts';
import { pairFromScalar, refDecrypt, refEncrypt, refVerifyJwt } from '../push/reference.ts';

const load = <T>(name: string): T =>
  JSON.parse(readFileSync(new URL(`./${name}.json`, import.meta.url), 'utf8')) as T;
const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64url');
const utf8 = new TextEncoder();
const field = (t: string): string => `${Buffer.byteLength(t)}:${t}`;
const FORBIDDEN_IN_ID = /[\p{Cc}\p{Cf}\p{Cs}|]/u;

/** The device id rule of the end-to-end layers, from docs/wire-format.md. */
const coreId = (id: unknown): boolean =>
  typeof id === 'string' && id.length >= 1 && id.length <= 200 && !FORBIDDEN_IN_ID.test(id);
/** A point as one spelling of 65 bytes starting with 0x04. */
const shapeOk = (p: unknown): boolean => {
  if (typeof p !== 'string' || !/^[A-Za-z0-9_-]{87}$/.test(p)) return false;
  const raw = Buffer.from(p, 'base64url');
  return raw.length === 65 && raw[0] === 4 && b64(raw) === p;
};
/** On the curve, decided by node:crypto. */
const onCurve = (p: string): boolean => {
  try {
    createPublicKey({ key: { ...pointToJwk(p) }, format: 'jwk' });
    return true;
  } catch {
    return false;
  }
};

describe('vectors: check code with groups, long and multibyte ids', () => {
  const file = load<{
    groupCases: {
      appId: string;
      deviceId: string;
      sig: string;
      dh: string;
      groups: number;
      code: string;
    }[];
    refusedGroups: number[];
    refused: { name: string; appId: string; deviceId: string; sig: string; dh: string }[];
    cases: { sig: string; dh: string }[];
  }>('check-code');

  /** Independent: SHA-256 over the documented text, 2 bytes per group, modulo 10000. */
  const independent = (
    c: { appId: string; deviceId: string; sig: string; dh: string },
    g: number,
  ) => {
    const hash = createHash('sha256')
      .update(`${c.appId}-device:2|${field(c.deviceId)}|${field(c.sig)}|${field(c.dh)}`)
      .digest();
    return Array.from({ length: g }, (_, i) =>
      String(hash.readUInt16BE(2 * i) % 10000).padStart(4, '0'),
    ).join(' ');
  };

  it('every code follows from the documented text, with 5, 6, 8 and 10 groups', async () => {
    for (const c of file.groupCases) {
      expect(independent(c, c.groups), c.deviceId.slice(0, 12)).toBe(c.code);
      expect(await checkCode(c.appId, c.deviceId, { sig: c.sig, dh: c.dh }, c.groups)).toBe(c.code);
      expect(c.code.split(' ')).toHaveLength(c.groups);
    }
  });

  it('the first five groups are the same for every length', () => {
    const same = file.groupCases.filter((c) => c.deviceId === file.groupCases[0]?.deviceId);
    expect(same.map((c) => c.groups)).toEqual([5, 6, 8, 10]);
    const five = (same[0] as { code: string }).code;
    for (const c of same) expect(c.code.startsWith(five)).toBe(true);
    // also for the multibyte and the long id: the prefix property holds for any id
    for (const c of file.groupCases.filter((x) => x.groups === 8)) {
      expect(independent(c, 5)).toBe(c.code.split(' ').slice(0, 5).join(' '));
    }
  });

  it('the check code has no length cap, the end-to-end layers cap a device id at 200 units', () => {
    const long = file.groupCases.find((c) => c.deviceId.length > 200);
    expect(long).toBeDefined();
    expect(coreId((long as { deviceId: string }).deviceId)).toBe(false);
    expect(FORBIDDEN_IN_ID.test((long as { deviceId: string }).deviceId)).toBe(false);
  });

  it('groups outside 5 to 10 are a TypeError', async () => {
    const c = file.cases[0] as { sig: string; dh: string };
    for (const g of file.refusedGroups) {
      await expect(checkCode('demo', 'device-1', c, g)).rejects.toThrow(TypeError);
    }
  });

  it('the refused ids are exactly those the character rule forbids', () => {
    for (const r of file.refused) {
      expect(
        r.deviceId === '' || FORBIDDEN_IN_ID.test(r.deviceId) || !shapeOk(r.sig) || !shapeOk(r.dh),
        r.name,
      ).toBe(true);
    }
  });
});

describe('vectors: session between ids that sort differently in UTF-8 and UTF-16', () => {
  interface Dev {
    device: string;
    staticPrivateJwk: PrivateJwk;
    staticPoint: string;
    ephemeralPrivateJwk: PrivateJwk;
  }
  interface OpenCase {
    name: string;
    reason: string;
    ownDevice: string;
    ownStatic: 'a';
    ownEphemeral: 'a' | 'astatic';
    ownHello: Record<string, unknown>;
    peer: { device: string; dh: string };
    peerHello: Record<string, unknown>;
  }
  const v = load<{
    appId: string;
    utf8OrderLo: 'a' | 'b';
    utf16OrderLo: 'a' | 'b';
    devices: { a: Dev; b: Dev; c: Omit<Dev, 'device'> };
    hellos: { a: string; b: string };
    lo: 'a' | 'b';
    transcript: string;
    saltHex: string;
    secrets: {
      ee: string;
      loEphemeralHiStatic: string;
      loStaticHiEphemeral: string;
      ss: string;
    };
    ikmHex: string;
    keysBySender: Record<string, string>;
    messages: {
      from: 'a' | 'b';
      n: number;
      plaintextHex: string;
      aad: string;
      nonceHex: string;
      wire: string;
    }[];
    helloRefusals: { name: string; text: string }[];
    openCases: OpenCase[];
  }>('session-multibyte');
  const { a, b } = v.devices;
  const side = (d: Dev) => ({
    device: d.device,
    staticPriv: d.staticPrivateJwk,
    staticDh: d.staticPoint,
    ephPriv: d.ephemeralPrivateJwk,
    ephPoint: jwkToPoint(d.ephemeralPrivateJwk),
  });
  const sa = side(a);
  const sb = side(b);

  it('the ids really sort the other way in UTF-16', () => {
    expect(Buffer.compare(Buffer.from(a.device), Buffer.from(b.device))).toBeLessThan(0);
    expect(a.device > b.device).toBe(true); // UTF-16 code unit order says the opposite
    expect(v.utf8OrderLo).toBe('a');
    expect(v.utf16OrderLo).toBe('b');
    expect(v.lo).toBe('a');
  });

  it('transcript, salt, secrets and keys follow from the documented rules (UTF-8 lengths and order)', () => {
    const view = refSession(
      v.appId,
      sa,
      { device: sb.device, staticDh: sb.staticDh, ephPoint: sb.ephPoint },
      {},
    );
    const other = refSession(
      v.appId,
      sb,
      { device: sa.device, staticDh: sa.staticDh, ephPoint: sa.ephPoint },
      {},
    );
    expect(view.transcript).toBe(v.transcript);
    expect(other.transcript).toBe(v.transcript);
    expect(v.transcript).toContain(`|${field(a.device)}|`);
    expect(field(a.device).startsWith('5:')).toBe(true);
    expect(field(b.device).startsWith('6:')).toBe(true);
    expect(hex(view.salt)).toBe(v.saltHex);
    expect(hex(dh(sa.ephPriv, sb.ephPoint))).toBe(v.secrets.ee);
    expect(hex(dh(sa.ephPriv, sb.staticDh))).toBe(v.secrets.loEphemeralHiStatic);
    expect(hex(dh(sa.staticPriv, sb.ephPoint))).toBe(v.secrets.loStaticHiEphemeral);
    expect(hex(dh(sa.staticPriv, sb.staticDh))).toBe(v.secrets.ss);
    expect(
      v.secrets.ee + v.secrets.loEphemeralHiStatic + v.secrets.loStaticHiEphemeral + v.secrets.ss,
    ).toBe(v.ikmHex);
    expect(hex(view.ikm)).toBe(v.ikmHex);
    expect(hex(other.ikm)).toBe(v.ikmHex);
    for (const id of [a.device, b.device]) expect(hex(view.keyOf(id))).toBe(v.keysBySender[id]);
  });

  it('the hellos are the documented texts', () => {
    expect(v.hellos.a).toBe(
      `{"m":"demo-hello:2","device":${JSON.stringify(a.device)},"eph":"${sa.ephPoint}"}`,
    );
    expect(encodeHello(v.appId, { device: a.device, eph: sa.ephPoint })).toBe(v.hellos.a);
    expect(encodeHello(v.appId, { device: b.device, eph: sb.ephPoint })).toBe(v.hellos.b);
    expect(parseHello(v.appId, v.hellos.b)).toEqual({ device: b.device, eph: sb.ephPoint });
  });

  it('every message opens with the independent derivation and has the documented counter nonce', () => {
    for (const m of v.messages) {
      const s = m.from === 'a' ? sa : sb;
      const r = m.from === 'a' ? sb : sa;
      expect(m.aad).toBe(messageAad(v.appId, s.device, r.device, m.n));
      expect(m.nonceHex).toBe(hex(nonce(m.n)));
      const parsed = parseSealedMessage(v.appId, m.wire);
      const plain = refOpen(
        Buffer.from(v.keysBySender[s.device] as string, 'hex'),
        nonce(m.n),
        m.aad,
        parsed?.ct as Uint8Array,
      );
      expect(plain && hex(plain)).toBe(m.plaintextHex);
      expect(
        refSeal(
          v.appId,
          Buffer.from(v.keysBySender[s.device] as string, 'hex'),
          s.device,
          r.device,
          m.n,
          Buffer.from(m.plaintextHex, 'hex'),
        ).text,
      ).toBe(m.wire);
    }
  });

  it('the code opens a session from the vector keys, opens every message and seals the very same texts', async () => {
    const open = async (s: Dev, peer: Dev) => {
      forgetUsedEphemerals();
      const r = await openSession({
        appId: v.appId,
        own: { device: s.device, agreement: await pairFromJwk(s.staticPrivateJwk) },
        peer: { device: peer.device, dh: peer.staticPoint },
        ephemeral: await pairFromJwk(s.ephemeralPrivateJwk),
        ownHello: { device: s.device, eph: jwkToPoint(s.ephemeralPrivateJwk) },
        peerHello: { device: peer.device, eph: jwkToPoint(peer.ephemeralPrivateJwk) },
      });
      if (!r.ok) throw new Error(r.reason);
      return r.session;
    };
    const sessions = { a: await open(a, b), b: await open(b, a) };
    expect(v.messages.length).toBeGreaterThan(0);
    for (const m of v.messages) {
      const sender = sessions[m.from];
      const receiver = sessions[m.from === 'a' ? 'b' : 'a'];
      const sealed = await sender.seal(Buffer.from(m.plaintextHex, 'hex'));
      expect(sealed.ok && sealed.text, `seal ${m.from}${m.n}`).toBe(m.wire);
      const opened = await receiver.open(m.wire);
      expect(opened.ok && hex(opened.plaintext), `open ${m.from}${m.n}`).toBe(m.plaintextHex);
    }
  });

  /** An independent hello reader written from the document. */
  const helloOk = (text: string): boolean => {
    let o: unknown;
    try {
      o = JSON.parse(text);
    } catch {
      return false;
    }
    if (typeof o !== 'object' || o === null || Array.isArray(o)) return false;
    const h = o as { m?: unknown; device?: unknown; eph?: unknown };
    if (Object.keys(h).join(',') !== 'm,device,eph') return false;
    if (h.m !== 'demo-hello:2' || !coreId(h.device) || !shapeOk(h.eph)) return false;
    return (
      text ===
      `{"m":"demo-hello:2","device":${JSON.stringify(h.device)},"eph":"${h.eph as string}"}`
    );
  };

  it('every hello refusal is refused by the independent rule and by parseHello; the real hellos pass', () => {
    expect(helloOk(v.hellos.a)).toBe(true);
    expect(helloOk(v.hellos.b)).toBe(true);
    for (const r of v.helloRefusals) {
      expect(helloOk(r.text), r.name).toBe(false);
      expect(parseHello(v.appId, r.text), r.name).toBeUndefined();
    }
  });

  /** The precedence table of docs/wire-format.md, rows 1 to 14, decided from the case data. */
  const expected = (c: OpenCase): string => {
    if (!coreId(c.ownDevice)) return 'bad-own';
    if (!coreId(c.peer.device)) return 'bad-peer';
    const helloShape = (h: Record<string, unknown>) =>
      Object.keys(h).length === 2 && coreId(h.device) && shapeOk(h.eph);
    if (!helloShape(c.ownHello) || !helloShape(c.peerHello)) return 'bad-hello';
    if (c.ownHello.device !== c.ownDevice) return 'own-hello-mismatch';
    if (c.peerHello.device !== c.peer.device) return 'wrong-device';
    if (c.ownDevice === c.peer.device) return 'same-device';
    if (c.ownHello.eph === c.peerHello.eph) return 'mirrored';
    if (!shapeOk(c.peer.dh)) return 'bad-peer-key';
    const ownEph = c.ownEphemeral === 'a' ? a.ephemeralPrivateJwk : a.staticPrivateJwk;
    if (jwkToPoint(ownEph) !== c.ownHello.eph) return 'own-hello-mismatch';
    if (jwkToPoint(ownEph) === a.staticPoint) return 'bad-own';
    if (c.peer.dh === a.staticPoint) return 'same-key';
    if (!onCurve(c.peerHello.eph as string)) return 'bad-point';
    if (!onCurve(c.peer.dh)) return 'bad-peer-key';
    return 'ok';
  };

  it('every opening case gets the documented reason (independent evaluation and the code)', async () => {
    const names = new Set<string>();
    for (const c of v.openCases) {
      names.add(c.reason);
      expect(expected(c), c.name).toBe(c.reason);
      forgetUsedEphemerals();
      const r = await openSession({
        appId: v.appId,
        own: { device: c.ownDevice, agreement: await pairFromJwk(a.staticPrivateJwk) },
        peer: c.peer,
        ephemeral: await pairFromJwk(
          c.ownEphemeral === 'a' ? a.ephemeralPrivateJwk : a.staticPrivateJwk,
        ),
        ownHello: c.ownHello as never,
        peerHello: c.peerHello as never,
      });
      expect(r.ok ? 'ok' : r.reason, c.name).toBe(c.reason);
    }
    for (const reason of [
      'bad-own',
      'bad-peer',
      'bad-hello',
      'own-hello-mismatch',
      'wrong-device',
      'same-device',
      'mirrored',
      'bad-peer-key',
      'same-key',
      'bad-point',
      'ok',
    ])
      expect(names.has(reason), reason).toBe(true);
  });
});

describe('vectors: encrypted file refusals', () => {
  const v = load<{
    appId: string;
    sender: { device: string; staticPoint: string };
    recipient: { device: string; staticPrivateJwk: PrivateJwk; staticPoint: string };
    file: string;
    plaintextHex: string;
    otherParty: { device: string; staticPrivateJwk: PrivateJwk; staticPoint: string };
    mustRefuse: {
      name: string;
      opener: 'recipient' | 'sameIdOtherKey' | 'otherDevice';
      claimedSender: 'sender' | 'wrongPoint' | 'otherId' | 'otherIdFile';
      file: string;
      appId?: string;
      reason: string;
    }[];
  }>('file');

  const resolve = (c: (typeof v.mustRefuse)[number]) => {
    const own =
      c.opener === 'recipient'
        ? { device: v.recipient.device, jwk: v.recipient.staticPrivateJwk }
        : c.opener === 'sameIdOtherKey'
          ? { device: v.recipient.device, jwk: v.otherParty.staticPrivateJwk }
          : { device: v.otherParty.device, jwk: v.otherParty.staticPrivateJwk };
    const from =
      c.claimedSender === 'sender'
        ? { device: v.sender.device, dh: v.sender.staticPoint }
        : c.claimedSender === 'wrongPoint'
          ? { device: v.sender.device, dh: v.recipient.staticPoint }
          : c.claimedSender === 'otherId'
            ? { device: 'device-someone', dh: v.sender.staticPoint }
            : { device: (JSON.parse(c.file) as { from: string }).from, dh: v.sender.staticPoint };
    return { own, from };
  };

  /** The refusal, decided independently from the document (opening order) with node:crypto. */
  const expected = (c: (typeof v.mustRefuse)[number]): string => {
    const { own, from } = resolve(c);
    const app = c.appId ?? v.appId;
    let f: Record<string, string>;
    try {
      f = JSON.parse(c.file) as Record<string, string>;
    } catch {
      return 'not-a-file';
    }
    const spelled = `{"m":"${app}-file:2","from":${JSON.stringify(f.from)},"to":${JSON.stringify(f.to)},"eph":"${f.eph}","iv":"${f.iv}","ct":"${f.ct}"}`;
    if (spelled !== c.file || !coreId(f.from) || !coreId(f.to) || f.from === f.to)
      return 'not-a-file';
    if (f.to !== own.device) return 'wrong-recipient';
    if (f.from !== from.device) return 'wrong-sender';
    if (!onCurve(f.eph as string) || !onCurve(from.dh)) return 'bad-point';
    const k = refFile(
      app,
      {
        from: f.from as string,
        to: f.to as string,
        fromDh: from.dh,
        toDh: jwkToPoint(own.jwk),
        eph: f.eph as string,
      },
      { toPriv: own.jwk },
    );
    const plain = refOpen(
      k.key,
      Buffer.from(f.iv as string, 'base64url'),
      k.header,
      Buffer.from(f.ct as string, 'base64url'),
    );
    return plain ? 'ok' : 'cannot-open';
  };

  it('every case gets the listed reason from the independent derivation and from openFile', async () => {
    const seen = new Set<string>();
    for (const c of v.mustRefuse) {
      seen.add(c.reason);
      expect(expected(c), c.name).toBe(c.reason);
      const { own, from } = resolve(c);
      const r = await openFile({
        appId: c.appId ?? v.appId,
        own: { device: own.device, agreement: await pairFromJwk(own.jwk) },
        from,
        file: utf8.encode(c.file),
      });
      expect(r.ok ? 'ok' : r.reason, c.name).toBe(c.reason);
      if (r.ok) expect(hex(r.payload)).toBe(v.plaintextHex);
    }
    for (const reason of [
      'ok',
      'wrong-recipient',
      'wrong-sender',
      'not-a-file',
      'bad-point',
      'cannot-open',
    ])
      expect(seen.has(reason), reason).toBe(true);
  });
});

describe('vectors: envelope made from a fixed stream of random bytes', () => {
  interface EnvV {
    appId: string;
    author: { device: string; signingPoint: string; signingPrivateJwk: PrivateJwk };
    channel: string;
    day: string;
    bodyHex: string;
    recipients: string[];
    readers: { agreementPrivateJwk: PrivateJwk; agreementPoint: string }[];
    drawLengths: number[];
    drawsHex: string[];
    slotOrder: number[];
    envelope: string;
    refusalCases: {
      name: string;
      reason: string;
      recipients: string;
      bodyLength: number;
      random: 'ok' | 'wrong-length' | 'throws' | 'not-a-function';
      slots?: number;
    }[];
  }
  const v = load<EnvV>('envelope-random');
  const draws = v.drawsHex.map((h) => Buffer.from(h, 'hex'));
  const signing = () =>
    crypto.subtle.importKey(
      'jwk',
      v.author.signingPrivateJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign'],
    );

  /** The shuffle of the document, written independently. */
  const shuffleOrder = (bytes: Buffer, n: number): number[] => {
    const idx = Array.from({ length: n }, (_, i) => i);
    for (let i = n - 1; i > 0; i -= 1) {
      const j = bytes.readUInt32BE(4 * i) % (i + 1);
      [idx[i], idx[j]] = [idx[j] as number, idx[i] as number];
    }
    return idx;
  };

  /** Checks an envelope text against the stream: content key, iv, padding bytes and slot positions. */
  const checkStructure = (text: string) => {
    const parts = JSON.parse(text) as { iv: string; k: string[] };
    expect(parts.k).toHaveLength(8);
    expect(parts.iv).toBe(b64(draws[1] as Buffer));
    const order = shuffleOrder(draws[7] as Buffer, 8);
    expect(order).toEqual(v.slotOrder);
    // readers: the list with the repeat dropped is reader0, reader1, reader2
    v.readers.forEach((r, i) => {
      const o = refEnvOpen(v.appId, text, r.agreementPrivateJwk);
      expect(o?.slotIndex, `reader ${i}`).toBe(order.indexOf(i));
      expect(hex(o?.contentKey as Buffer)).toBe(v.drawsHex[0]);
    });
    parts.k.forEach((slot, p) => {
      const pre = order[p] as number;
      if (pre >= 3) expect(slot, `padding at ${p}`).toBe(b64(draws[2 + (pre - 3)] as Buffer));
    });
  };

  it('draw order and lengths: content key, iv, one 48-byte draw per padding slot, 4 x slots for the shuffle', () => {
    expect(v.drawLengths).toEqual([32, 12, 48, 48, 48, 48, 48, 32]);
    expect(draws.map((d) => d.length)).toEqual(v.drawLengths);
    // 4 recipients with one repeat: 3 readers, rounded up to 8 slots, 5 padding draws
    expect(new Set(v.recipients).size).toBe(3);
    expect(v.recipients).toHaveLength(4);
  });

  it('the committed envelope has the structure the stream dictates', () => {
    checkStructure(v.envelope);
  });

  it('the code consumes exactly that stream and makes an envelope of the same structure', async () => {
    const seen: number[] = [];
    let at = 0;
    const r = await sealEnvelope({
      appId: v.appId,
      author: { device: v.author.device, signing: await signing() },
      recipients: v.recipients,
      channel: v.channel,
      day: v.day,
      body: Buffer.from(v.bodyHex, 'hex'),
      random: (n) => {
        seen.push(n);
        return new Uint8Array(draws[at++] as Buffer);
      },
    });
    expect(r.ok).toBe(true);
    expect(seen).toEqual(v.drawLengths);
    checkStructure((r as { envelope: { text: string } }).envelope.text);
  });

  it('refusal order: every case gets its reason from the document order and from the code', async () => {
    const reader = v.readers[0] as { agreementPoint: string };
    const raw = Buffer.from(reader.agreementPoint, 'base64url');
    raw[64] = (raw[64] as number) ^ 1;
    const off = b64(raw);
    const list = (k: string): unknown[] =>
      k === 'junk65'
        ? Array.from({ length: 65 }, () => 'x')
        : k === 'copies65'
          ? Array.from({ length: 65 }, () => reader.agreementPoint)
          : k === 'copies64'
            ? Array.from({ length: 64 }, () => reader.agreementPoint)
            : k === 'none'
              ? []
              : k === 'shape'
                ? ['x']
                : k === 'offcurve'
                  ? [off]
                  : [reader.agreementPoint];
    // document order: random not a function, no recipients, too many (as passed), shape, ceiling, curve, draws
    const independent = (c: EnvV['refusalCases'][number]): string => {
      const rs = list(c.recipients);
      if (c.random === 'not-a-function') return 'bad-random';
      if (rs.length === 0) return 'no-recipients';
      if (rs.length > 64) return 'too-many-recipients';
      if (!rs.every(shapeOk)) return 'bad-recipient';
      if (c.bodyLength > Math.floor((11000 * 3) / 4)) return 'too-large';
      if (!rs.every((p) => onCurve(p as string))) return 'bad-recipient';
      if (c.random === 'wrong-length' || c.random === 'throws') return 'bad-random';
      // last of all: the finished text may not be longer than maxEnvelopeBytes (11000)
      const fans = Math.ceil(new Set(rs).size / 8) * 8;
      const body = Buffer.alloc(c.bodyLength).toString('base64url');
      const inner = refInner(v.author.device, v.channel, 'S'.repeat(86), body);
      const parts = {
        day: v.day,
        eph: 'E'.repeat(87),
        iv: 'I'.repeat(16),
        kc: 'K'.repeat(43),
        ct: Buffer.alloc(Buffer.byteLength(inner) + 16).toString('base64url'),
        k: Array.from({ length: fans }, () => 'k'.repeat(64)),
      };
      return refText(v.appId, 'D'.repeat(22), parts).length > 11000 ? 'too-large' : 'ok';
    };
    for (const c of v.refusalCases) {
      expect(independent(c), c.name).toBe(c.reason);
      let at = 0;
      const random = (n: number): Uint8Array => {
        if (c.random === 'throws') throw new Error('no randomness');
        if (c.random === 'wrong-length') return new Uint8Array(n - 1);
        const d = draws[at++];
        return d && d.length === n ? new Uint8Array(d) : new Uint8Array(n);
      };
      const r = await sealEnvelope({
        appId: v.appId,
        author: { device: v.author.device, signing: await signing() },
        recipients: list(c.recipients) as string[],
        channel: v.channel,
        day: v.day,
        body: new Uint8Array(c.bodyLength),
        random: (c.random === 'not-a-function' ? null : random) as never,
      });
      expect(r.ok ? 'ok' : r.reason, c.name).toBe(c.reason);
      if (r.ok && c.slots !== undefined) {
        expect((JSON.parse(r.envelope.text) as { k: string[] }).k).toHaveLength(c.slots);
      }
    }
  });
});

describe('vectors: push (VAPID spelling of this package, record sizes other than 4096)', () => {
  const v = load<{
    vapid: {
      publicKey: string;
      cases: {
        name: string;
        endpoint: string;
        nowS: number;
        lifetimeS: number | null;
        subject: string | null;
        header: string;
        jwtHeaderText: string;
        claimsText: string;
        audience: string;
        expiresS: number;
      }[];
      refused: { name: string; header: string; reason: string }[];
      privateJwk: JsonWebKey;
    };
    messages: {
      receiverPublic: string;
      receiverPrivateJwk: PrivateJwk;
      senderPrivateHex: string;
      senderPublic: string;
      authSecret: string;
      salt: string;
      cases: {
        name: string;
        plaintextHex: string;
        padding: number;
        recordSize: number;
        bodyHex: string;
        bodyLength: number;
      }[];
      refused: {
        name: string;
        plaintextHex: string;
        padding: number;
        recordSize: number;
        reason: string;
      }[];
    };
  }>('push-extra');

  it('the VAPID tokens are in the one spelling: aud, exp, sub order, `vapid t=..., k=...`', async () => {
    for (const c of v.vapid.cases) {
      const m =
        /^vapid t=([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{86}), k=([A-Za-z0-9_-]{87})$/.exec(
          c.header,
        );
      expect(m, c.name).not.toBeNull();
      const [, h, cl, , k] = m as RegExpExecArray;
      expect(k).toBe(v.vapid.publicKey);
      expect(Buffer.from(h as string, 'base64url').toString()).toBe('{"typ":"JWT","alg":"ES256"}');
      expect(c.jwtHeaderText).toBe('{"typ":"JWT","alg":"ES256"}');
      // independent: the audience is the origin of the endpoint, exp = nowS + lifetime (default 43200)
      const aud = new URL(c.endpoint).origin;
      const exp = c.nowS + (c.lifetimeS ?? 43200);
      const claims = c.subject === null ? { aud, exp } : { aud, exp, sub: c.subject };
      expect(Buffer.from(cl as string, 'base64url').toString()).toBe(JSON.stringify(claims));
      expect(c.claimsText).toBe(JSON.stringify(claims));
      expect(c.audience).toBe(aud);
      expect(c.expiresS).toBe(exp);
      const jwt = c.header.slice('vapid t='.length, c.header.indexOf(', k='));
      expect(refVerifyJwt(jwt, v.vapid.publicKey), c.name).toBe(true);
      const r = await checkVapid({ header: c.header, endpoint: c.endpoint, nowS: c.nowS });
      expect(r.ok, c.name).toBe(true);
    }
  });

  it('buildVapid writes the same text up to the (randomised) signature', async () => {
    const key = await crypto.subtle.importKey(
      'jwk',
      v.vapid.privateJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign'],
    );
    for (const c of v.vapid.cases) {
      const r = await buildVapid({
        endpoint: c.endpoint,
        privateKey: key,
        publicKey: v.vapid.publicKey,
        nowS: c.nowS,
        ...(c.lifetimeS === null ? {} : { lifetimeS: c.lifetimeS }),
        ...(c.subject === null ? {} : { subject: c.subject }),
      });
      expect(r.ok, c.name).toBe(true);
      const made = (r as { value: { header: string } }).value.header;
      const cut = (s: string) => s.slice(0, s.lastIndexOf('.') + 1) + s.slice(s.indexOf(', k='));
      expect(cut(made), c.name).toBe(cut(c.header));
    }
  });

  it('the refused headers are refused with the listed reason', async () => {
    const first = v.vapid.cases[1] as (typeof v.vapid.cases)[number];
    for (const r of v.vapid.refused) {
      const got = await checkVapid({
        header: r.header,
        endpoint: first.endpoint,
        nowS: first.nowS,
      });
      expect(got.ok ? 'ok' : got.reason, r.name).toBe(r.reason);
    }
  });

  const m = v.messages;
  const args = (c: { plaintextHex: string; padding: number; recordSize: number }) => ({
    plaintext: Buffer.from(c.plaintextHex, 'hex'),
    receiverPublic: m.receiverPublic,
    authSecret: m.authSecret,
    salt: Buffer.from(m.salt, 'base64url'),
    padding: c.padding,
    recordSize: c.recordSize,
  });

  it('messages: the independent implementation makes and opens the same bytes; rs is the requested size', async () => {
    const { pair, point } = await pairFromScalar(Buffer.from(m.senderPrivateHex, 'hex'));
    expect(point).toBe(m.senderPublic);
    const receiverPriv = Buffer.from(m.receiverPrivateJwk.d, 'base64url');
    for (const c of m.cases) {
      const a = args(c);
      const body = refEncrypt({
        plaintext: Buffer.from(a.plaintext),
        uaPublic: Buffer.from(m.receiverPublic, 'base64url'),
        auth: Buffer.from(m.authSecret, 'base64url'),
        salt: Buffer.from(a.salt),
        asPrivate: Buffer.from(m.senderPrivateHex, 'hex'),
        padding: c.padding,
        rs: c.recordSize,
      });
      expect(hex(body), c.name).toBe(c.bodyHex);
      expect(body.length).toBe(c.bodyLength);
      expect(body.readUInt32BE(16), 'the rs field is the requested record size').toBe(c.recordSize);
      expect(body.length).toBe(86 + a.plaintext.length + 1 + c.padding + 16);
      expect(body.length - 86).toBeLessThanOrEqual(c.recordSize);
      expect(
        refDecrypt(body, receiverPriv, Buffer.from(m.authSecret, 'base64url'))?.toString('hex'),
      ).toBe(c.plaintextHex);
      const r = await encryptPushMessage({ ...a, ephemeral: pair });
      expect(r.ok && hex(r.value), c.name).toBe(c.bodyHex);
    }
  });

  it('messages: the refusal codes', async () => {
    const { pair } = await pairFromScalar(Buffer.from(m.senderPrivateHex, 'hex'));
    for (const c of m.refused) {
      const r = await encryptPushMessage({ ...args(c), ephemeral: pair });
      expect(r.ok ? 'ok' : r.reason, c.name).toBe(c.reason);
    }
  });
});
