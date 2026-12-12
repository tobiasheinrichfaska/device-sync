// Audit 51: one spelling in the direct-connection texts, timers clamped, no address trimming.
import { describe, expect, it } from 'vitest';
import { base64url } from '../../src/core/index.ts';
import { addressKind, createDirect, readDirectText } from '../../src/transfer/index.ts';
import { VirtualTime } from '../browser/fakes.ts';
import { FakeChannel, FakePeer, settle } from './direct-fakes.ts';
import { APP } from './helpers.ts';

const SESSION = '0123456789abcdef';

function side(role: 'caller' | 'callee', time: VirtualTime, delays: number[], extra = {}) {
  let peer!: FakePeer;
  const r = createDirect({
    appId: APP,
    role,
    session: role === 'caller' ? SESSION : undefined,
    createPeer: () => (peer = new FakePeer({})),
    timers: {
      set: (fn: () => void, ms: number) => (delays.push(ms), time.set(fn, ms)),
      clear: (h: unknown) => time.clear(h),
    },
    clock: time.clock,
    ...extra,
  } as never);
  if (!r.ok) throw new Error(r.reason);
  return { c: r.value, peer: () => peer };
}

describe('audit 51: transfer', () => {
  it('a byte order mark in front of the description is refused, not stripped', async () => {
    const time = new VirtualTime();
    const caller = side('caller', time, []);
    const offer = await caller.c.makeOffer();
    if (!offer.ok) throw new Error(offer.reason);
    expect(readDirectText(APP, offer.value).ok).toBe(true);
    const [m, role, session, body] = offer.value.split('.') as [string, string, string, string];
    const plain = new Uint8Array(Buffer.from(body, 'base64url'));
    const withBom = new Uint8Array([0xef, 0xbb, 0xbf, ...plain]);
    const text = [m, role, session, base64url(withBom)].join('.');
    expect(readDirectText(APP, text)).toEqual({ ok: false, reason: 'bad-sdp' });
  });

  it('sendTimeoutMs is clamped to what a timer can honour', async () => {
    const time = new VirtualTime();
    const delays: number[] = [];
    const a = side('caller', time, delays, {
      sendTimeoutMs: 5_000_000_000,
    });
    const b = side('callee', time, []);
    const offer = await a.c.makeOffer();
    if (!offer.ok) throw new Error(offer.reason);
    const answer = await b.c.acceptOffer(offer.value);
    if (!answer.ok) throw new Error(answer.reason);
    await a.c.acceptAnswer(answer.value);
    await a.c.opened();
    (a.peer().channel as FakeChannel).bufferedAmount = 10_000_000;
    void a.c.send(Uint8Array.of(1));
    await settle();
    expect(delays.every((d) => d <= 2_147_483_647)).toBe(true);
    expect(delays).toContain(2_147_483_647);
  });

  it('addressKind does not trim: one spelling', () => {
    expect(addressKind(' 192.168.1.5')).toBeUndefined();
    expect(addressKind('192.168.1.5 ')).toBeUndefined();
    expect(addressKind('192.168.1.5')).toEqual({ family: 'ipv4', scope: 'local' });
  });
});
