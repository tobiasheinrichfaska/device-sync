// audit 78: buffers of another realm (vm context, iframe) are accepted like local ones by the core entry
// points that used to test `instanceof Uint8Array`.
import vm from 'node:vm';
import { beforeAll, describe, expect, it } from 'vitest';
import { openFile, readFileHeader, sealFile } from '../../src/core/index.ts';
import { sealEnvelope } from '../../src/core/index.ts';
import { newDeviceId, parseMeetingCode, signMeetingCode } from '../../src/trust/index.ts';
import { readRemovalNotice, writeRemovalNotice } from '../../src/trust/index.ts';
import { A, APP, B, connect, party, show, text, type Party } from './secure-helpers.ts';
import { DAY, member, seededRandom, type Member } from './envelope-helpers.ts';
import { dev } from '../trust/helpers.ts';

const foreign = (b: Uint8Array): Uint8Array =>
  vm.runInNewContext('new Uint8Array(a)', { a: Array.from(b) }) as Uint8Array;

let PA: Party;
let PB: Party;
beforeAll(async () => {
  [PA, PB] = [await party(A), await party(B)];
});

it('the helper really makes a buffer of another realm', () => {
  expect(foreign(text('x')) instanceof Uint8Array).toBe(false);
});

describe('audit 78: foreign-realm buffers (core)', () => {
  it('session seal gives the same plaintext as a local buffer', async () => {
    const { a, b } = await connect(PA, PB);
    const r = await a.seal(foreign(text('hello')));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const o = await b.open(r.text);
    expect(o.ok && show(o.plaintext)).toBe('hello');
  });

  it('sealFile, openFile and readFileHeader take foreign payload, random and file', async () => {
    const mk = (payload: Uint8Array, random: Uint8Array) =>
      sealFile({
        appId: APP,
        own: { device: A, agreement: PA.agreement },
        to: { device: B, dh: PB.dh },
        payload,
        random,
      });
    const r = await mk(foreign(text('payload')), foreign(new Uint8Array(12).fill(3)));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const f = foreign(r.file);
    expect(readFileHeader(APP, f)).toEqual(readFileHeader(APP, r.file));
    expect(readFileHeader(APP, f)).toBeDefined();
    const o = await openFile({
      appId: APP,
      own: { device: B, agreement: PB.agreement },
      from: { device: A, dh: PA.dh },
      file: f,
    });
    expect(o.ok && show(o.payload)).toBe('payload');
  });

  it('sealEnvelope takes a foreign body', async () => {
    const au: Member = await member('device-aaaa');
    const rd: Member = await member('device-bbb1');
    const mk = (body: Uint8Array) =>
      sealEnvelope({
        appId: APP,
        author: { device: au.device, signing: au.keys.signing.privateKey },
        recipients: [rd.dh],
        channel: 'c',
        day: DAY,
        body,
        random: seededRandom(4),
      });
    const local = await mk(text('body'));
    const other = await mk(foreign(text('body')));
    expect(local.ok).toBe(true);
    expect(other.ok).toBe(true);
  });
});

describe('audit 78: foreign-realm buffers (trust)', () => {
  it('parseMeetingCode reads a foreign buffer', async () => {
    const c = await dev('Phone C');
    const P = { appId: APP };
    const bytes = await signMeetingCode(
      P,
      c.intro,
      'member',
      1_800_000_000_000,
      c.keys.signing.privateKey,
    );
    const local = parseMeetingCode(P, bytes);
    expect(local).toBeDefined();
    expect(parseMeetingCode(P, foreign(bytes))).toEqual(local);
  });

  it('readRemovalNotice reads a foreign buffer; newDeviceId takes foreign random', () => {
    expect(readRemovalNotice(APP, foreign(text('{}')))).toBeUndefined();
    const bytes = writeRemovalNotice(APP, []);
    expect(readRemovalNotice(APP, foreign(bytes))).toEqual(readRemovalNotice(APP, bytes));
    const r = new Uint8Array(16).fill(5);
    expect(newDeviceId(foreign(r))).toBe(newDeviceId(r));
  });
});
