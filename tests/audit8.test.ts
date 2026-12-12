// Audit batch 8: input copies for Node Buffers, drain and the shared buffer threshold, a throwing clock,
// service worker URL normalisation, VAPID expiry, strict key import, canonical base64url, record names.
import { describe, expect, it } from 'vitest';
import {
  ChunkAssembler,
  chunkMessage,
  createDirect,
  createFountainReceiver,
  createFountainSender,
  parseFrame,
  readChunk,
  TRANSFER_LIMITS as L,
} from '../src/transfer/index.ts';
import { buildServiceWorkerSource, buildVapid, generateVapidKeys } from '../src/push/index.ts';
import {
  base64url,
  exportDeviceKeys,
  fromBase64url,
  generateExportableDeviceKeys,
  importDeviceKeys,
  publicKeys,
} from '../src/core/index.ts';
import { groupStateRecordName } from '../src/browser/index.ts';
import { VirtualTime } from './browser/fakes.ts';
import { FakeChannel, FakePeer, settle } from './transfer/direct-fakes.ts';
import { APP } from './transfer/helpers.ts';

describe('inputs are copied even when they are Node Buffers', () => {
  it('the fountain sender does not follow a later change of the payload', () => {
    const payload = Buffer.from('hello fountain payload, long enough');
    const s = createFountainSender({ appId: APP, payload, transferId: 7, blockBytes: 8 });
    if (!s.ok) throw new Error(s.reason);
    const before = s.value.frame(3);
    payload.fill(0);
    expect(s.value.frame(3)).toEqual(before);
  });

  it('parsed frame data and the receiver payload are not views of the caller buffers', () => {
    const text = Buffer.from('some payload bytes for frames');
    const s = createFountainSender({ appId: APP, payload: text, transferId: 1, blockBytes: 8 });
    if (!s.ok) throw new Error(s.reason);
    const f = s.value.frame(0);
    if (!f.ok) throw new Error(f.reason);
    const buf = Buffer.from(f.value);
    const p = parseFrame(APP, buf);
    if (!p.ok) throw new Error(p.reason);
    const copy = Uint8Array.from(p.value.data);
    buf.fill(0xaa);
    expect(p.value.data).toEqual(copy);
    const rx = createFountainReceiver({ appId: APP });
    if (!rx.ok) throw new Error(rx.reason);
    for (let i = 0; i < 40 && !rx.value.status().complete; i++) {
      const g = s.value.frame(i);
      if (g.ok) rx.value.add(Buffer.from(g.value));
    }
    const out = rx.value.payload();
    if (!out.ok) throw new Error(out.reason);
    const keep = Uint8Array.from(out.value);
    (out.value as Uint8Array).fill(1);
    const again = rx.value.payload();
    expect(again.ok && Uint8Array.from(again.value)).toEqual(keep);
  });

  it('readChunk and ChunkAssembler copy', () => {
    const msg = new Uint8Array(L.chunkBytes * 2).map((_, i) => i & 255);
    const chunks = chunkMessage(5, msg);
    if (!chunks.ok) throw new Error(chunks.reason);
    const bufs = chunks.value.map((c) => Buffer.from(c));
    const read = readChunk(bufs[0]);
    if (!read.ok) throw new Error(read.reason);
    const snap = Uint8Array.from(read.value.data);
    bufs[0]!.fill(0);
    expect(read.value.data).toEqual(snap);
    const asm = new ChunkAssembler();
    const owned = bufs.map((_b, i) => Buffer.from(chunks.value[i] as Uint8Array));
    let last;
    for (const b of owned) {
      last = asm.push(b);
      b.fill(0);
    }
    expect(last && last.ok && last.value).toEqual(msg);
  });
});

describe('direct connection: drain, shared threshold, throwing clock', () => {
  function make(role: 'caller' | 'callee', time: VirtualTime, extra = {}) {
    let peer!: FakePeer;
    const r = createDirect({
      appId: APP,
      role,
      session: role === 'caller' ? '0123456789abcdef' : undefined,
      createPeer: () => (peer = new FakePeer()),
      timers: time,
      clock: time.clock,
      ...extra,
    });
    if (!r.ok) throw new Error(r.reason);
    return { c: r.value, peer };
  }
  async function connect(time: VirtualTime) {
    const caller = make('caller', time);
    const callee = make('callee', time);
    const offer = await caller.c.makeOffer();
    if (!offer.ok) throw new Error(offer.reason);
    const answer = await callee.c.acceptOffer(offer.value);
    if (!answer.ok) throw new Error(answer.reason);
    await caller.c.acceptAnswer(answer.value);
    await caller.c.opened();
    await callee.c.opened();
    return { caller, callee };
  }

  it('drain waits for queued sends that wait on a full buffer, then for 0', async () => {
    const time = new VirtualTime();
    const { caller } = await connect(time);
    const ch = caller.peer.channel as FakeChannel;
    ch.bufferedAmount = L.highWaterBytes + 1;
    const sending = caller.c.send(Uint8Array.of(1));
    await settle();
    let drained = false;
    const d = caller.c.drain().then((r) => ((drained = true), r));
    await settle();
    expect(drained).toBe(false);
    ch.bufferedAmount = L.lowWaterBytes - 1; // send may go on, but data is still buffered
    ch.emit('bufferedamountlow');
    expect(await sending).toEqual({ ok: true, value: null });
    await settle();
    expect(drained).toBe(false);
    ch.bufferedAmount = 0;
    ch.emit('bufferedamountlow');
    expect(await d).toEqual({ ok: true, value: null });
  });

  it('a send and a drain on one buffer both finish; a missed event is covered by the poll', async () => {
    const time = new VirtualTime();
    const { caller } = await connect(time);
    const ch = caller.peer.channel as FakeChannel;
    ch.bufferedAmountLowThreshold = 123;
    ch.bufferedAmount = L.highWaterBytes + 1;
    const sending = caller.c.send(Uint8Array.of(1));
    await settle();
    const d = caller.c.drain();
    await settle();
    ch.bufferedAmount = 0; // no event at all
    time.advanceTo(time.now + 1500);
    expect(await sending).toEqual({ ok: true, value: null });
    expect(await d).toEqual({ ok: true, value: null });
    expect(ch.bufferedAmountLowThreshold).toBe(123); // restored
  });

  it('a clock that throws does not reject makeOffer or wait', async () => {
    const time = new VirtualTime();
    const bad = make('caller', time, {
      clock: () => {
        throw new Error('boom');
      },
    });
    expect(await bad.c.makeOffer()).toEqual({ ok: false, reason: 'bad-time' });
    const callee = make('callee', time, {
      clock: () => {
        throw new Error('boom');
      },
    });
    expect(callee.c.wait()).toEqual({ ok: false, reason: 'bad-time' });
  });
});

describe('service worker URLs the URL parser would change or refuse', () => {
  const opts = (over: Record<string, unknown>) =>
    buildServiceWorkerSource({
      texts: { en: { title: 'T', body: 'B' } },
      fallback: 'en',
      appUrl: 'https://app.example/start/',
      tag: 'x',
      ...over,
    } as never);
  it('refuses bad hosts, ports and paths that leave the scope', () => {
    for (const u of [
      'https://999.999.999.999',
      'https://a.b:99999/',
      'https://app.example/a/../b',
      'https://app.example/%2e%2e/b',
      'https://app.example/./b',
      '/../x',
      '/a/%2E%2E/x',
      '/./x',
      'https://App.example/',
      'https://app.example:443/',
    ])
      expect(opts({ appUrl: u }), u).toEqual({ ok: false, reason: 'url' });
    expect(opts({ icon: '/a/../i.png' })).toEqual({ ok: false, reason: 'url' });
  });
  it('still takes ordinary URLs', () => {
    for (const u of [
      'https://app.example',
      'https://app.example/',
      'https://app.example:8443/s/?q=1',
      '/s/x',
    ])
      expect(opts({ appUrl: u }).ok, u).toBe(true);
  });
});

describe('VAPID expiry must be a safe integer', () => {
  it('a huge nowS is refused', async () => {
    const keys = await generateVapidKeys();
    const r = await buildVapid({
      endpoint: 'https://push.example.net/p/abc',
      ...keys,
      nowS: Number.MAX_SAFE_INTEGER - 5,
      lifetimeS: 3600,
    });
    expect(r.ok).toBe(false);
  });
});

describe('key import is strict about the text and about expect', () => {
  it('only the exact compact text is read; a pretty-printed or 1.0 text is unreadable', async () => {
    const keys = await generateExportableDeviceKeys();
    const e = await exportDeviceKeys(keys);
    if (!e.ok) throw new Error(e.reason);
    expect((await importDeviceKeys(e.text)).ok).toBe(true);
    const o = JSON.parse(e.text) as Record<string, unknown>;
    for (const t of [
      JSON.stringify(o, null, 2),
      e.text + '\n',
      e.text.replace('"v":1', '"v":1.0'),
      e.text.replace('"v":1', '"v":1e0'),
      ' ' + e.text,
    ])
      expect(await importDeviceKeys(t)).toEqual({ ok: false, reason: 'unreadable' });
  });
  it('an explicit expect that is null, undefined or malformed fails closed', async () => {
    const keys = await generateExportableDeviceKeys();
    const e = await exportDeviceKeys(keys);
    if (!e.ok) throw new Error(e.reason);
    for (const expect_ of [null, undefined, {}, 'x', { sig: 1, dh: 2 }])
      expect(await importDeviceKeys(e.text, { expect: expect_ } as never)).toEqual({
        ok: false,
        reason: 'wrong-keys',
      });
    expect((await importDeviceKeys(e.text, { expect: await publicKeys(keys) })).ok).toBe(true);
    expect((await importDeviceKeys(e.text, {})).ok).toBe(true);
  });
  it('swapped signing and agreement keys still import (documented): expect is the check', async () => {
    const keys = await generateExportableDeviceKeys();
    const e = await exportDeviceKeys(keys);
    if (!e.ok) throw new Error(e.reason);
    const o = JSON.parse(e.text) as { v: number; sig: unknown; dh: unknown };
    const swapped = JSON.stringify({ v: 1, sig: o.dh, dh: o.sig });
    expect((await importDeviceKeys(swapped)).ok).toBe(true);
    expect(await importDeviceKeys(swapped, { expect: await publicKeys(keys) })).toEqual({
      ok: false,
      reason: 'wrong-keys',
    });
  });
});

describe('canonical base64url', () => {
  it('refuses spare bits that are not zero and bad lengths', () => {
    expect(() => fromBase64url('AB')).toThrow();
    expect(() => fromBase64url('AAB')).toThrow();
    expect(() => fromBase64url('A')).toThrow();
    expect(fromBase64url('AA')).toEqual(Uint8Array.of(0));
    expect(fromBase64url('')).toEqual(new Uint8Array(0));
    for (let n = 0; n < 40; n++) {
      const b = Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 255);
      expect(fromBase64url(base64url(b))).toEqual(b);
    }
  });
});

describe('group state record names', () => {
  it('pairs that used to collide differ', () => {
    expect(groupStateRecordName('testapp', 'a\nb')).not.toBe(
      groupStateRecordName('testapp\na', 'b'),
    );
    expect(groupStateRecordName('ab', 'c')).not.toBe(groupStateRecordName('a', 'bc'));
  });
});
