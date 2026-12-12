// Audit round 73: byte buffers of another realm (vm context, iframe) are accepted like local ones.
import { runInNewContext } from 'node:vm';
import { describe, expect, it } from 'vitest';
import {
  chunkMessage,
  createFountainSender,
  encodeToneMessage,
  parseFrame,
  TONE_PLANS,
} from '../../src/transfer/index.ts';

const foreign = (list: number[]): Uint8Array =>
  runInNewContext(`new Uint8Array([${list.join(',')}])`) as Uint8Array;

const sender = (payload: Uint8Array) =>
  createFountainSender({ appId: 'syncdemo', payload, transferId: 7, blockBytes: 2 } as never);

describe('buffers of another realm', () => {
  it('is not an instance here, yet accepted', () => {
    expect(foreign([1]) instanceof Uint8Array).toBe(false);
  });

  it('createFountainSender accepts a foreign payload', () => {
    expect(sender(foreign([1, 2, 3, 4, 5])).ok).toBe(true);
  });

  it('chunkMessage accepts a foreign message', () => {
    expect(chunkMessage(1, foreign([1, 2, 3, 4, 5])).ok).toBe(true);
  });

  it('parseFrame accepts a foreign frame', () => {
    const s = sender(new Uint8Array([1, 2, 3, 4, 5]));
    if (!s.ok) throw new Error('sender');
    const frame = s.value.next();
    if (!frame.ok) throw new Error('frame');
    const copy = foreign([...frame.value]);
    expect(parseFrame('syncdemo', copy).ok).toBe(true);
  });

  it('encodeToneMessage accepts a foreign payload', () => {
    const r = encodeToneMessage('syncdemo', foreign([1, 2]), TONE_PLANS[0]!, 48000);
    expect(r.ok).toBe(true);
  });
});
