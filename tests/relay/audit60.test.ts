// audit 60: a single-part payload never uses buffer space, so no buffer limit applies to it.
import { describe, expect, it } from 'vitest';
import { FrameAssembler, splitPayload } from '../../src/relay/framing.ts';

const limits = {
  maxPayloadBytes: 8000,
  partBytes: 1000,
  maxParts: 20,
  maxBufferedBytes: 4000,
  maxBufferedBytesPerSender: 4000,
  maxTransfersPerSender: 4,
  maxSenders: 64,
};
const bytes = (n: number, v = 7) => new Uint8Array(n).fill(v);
const frames = (len: number, id: string) => {
  const r = splitPayload('alpha', bytes(len), id, limits);
  if (!r.ok) throw new Error(r.reason);
  return r.frames;
};
const hex = (n: number) => n.toString(16).padStart(16, '0');
const A = 'geraet-' + 'a'.repeat(32);
const B = 'geraet-' + 'b'.repeat(32);
const C = 'geraet-' + 'c'.repeat(32);

describe('single-frame payloads', () => {
  it('do not evict another sender incomplete transfer', () => {
    const a = new FrameAssembler('alpha', limits);
    const fa = frames(8000, hex(1));
    for (let i = 0; i < 4; i += 1) expect(a.accept(A, fa[i]!, 0).kind).toBe('pending');
    const r = a.accept(C, frames(500, hex(2))[0]!, 1);
    expect(r.kind).toBe('complete');
    if (r.kind === 'complete') expect(r.payload).toEqual(bytes(500));
    // A's transfer is still held (a repeat of a held part is a duplicate, not a new transfer)
    expect(a.accept(A, fa[0]!, 2).kind).toBe('duplicate');
  });
  it('complete when the buffer is full of more than half complete transfers', () => {
    const a = new FrameAssembler('alpha', limits);
    const fa = frames(5000, hex(1));
    for (let i = 0; i < 4; i += 1) expect(a.accept(A, fa[i]!, 0).kind).toBe('pending');
    // buffer is now exactly full (4000 of 4000)
    expect(a.accept(B, frames(100, hex(3))[0]!, 1).kind).toBe('complete');
  });
  it('complete for a sender at its own cap', () => {
    const a = new FrameAssembler('alpha', limits);
    const fa = frames(8000, hex(1));
    for (let i = 0; i < 4; i += 1) a.accept(A, fa[i]!, 0);
    const r = a.accept(A, frames(300, hex(4))[0]!, 1);
    expect(r.kind).toBe('complete');
  });
  it('complete when partBytes is above the payload bound but the part fits', () => {
    const a = new FrameAssembler('alpha', { ...limits, partBytes: 9000, maxPayloadBytes: 8000 });
    const r = splitPayload('alpha', bytes(8000), hex(5), {
      ...limits,
      partBytes: 9000,
    });
    expect(r.ok).toBe(true);
    if (r.ok) expect(a.accept(A, r.frames[0]!, 0).kind).toBe('complete');
  });
});
