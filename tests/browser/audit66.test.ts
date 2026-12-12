// Audit 66: a microphone emit that arrives after stop() never reaches the handler.
import { describe, expect, it } from 'vitest';
import { microphoneSource, type MediaDevicesLike } from '../../src/browser/media.ts';

describe('microphoneSource audit 66', () => {
  it('ignores samples emitted after stop()', async () => {
    let emit: ((b: { samples: Float32Array; sampleRate: number }) => void) | undefined;
    const devices: MediaDevicesLike = {
      getUserMedia: async () => ({ getTracks: () => [{ stop() {} }] }),
    };
    const got: number[] = [];
    const src = microphoneSource({
      mediaDevices: devices,
      attach: (_s, e) => {
        emit = e;
        return () => {};
      },
    });
    expect((await src.start((s) => got.push(s.length))).ok).toBe(true);
    const buf = { samples: new Float32Array(4), sampleRate: 48_000 };
    emit!(buf);
    expect(got).toEqual([4]);
    src.stop();
    emit!(buf);
    expect(got).toEqual([4]);
  });
});
