// Audit 75: stop() called while attach is still running (synchronous first emit).
import { describe, expect, it } from 'vitest';
import { microphoneSource, type MediaDevicesLike } from '../../src/browser/media.ts';

describe('microphoneSource audit 75', () => {
  it('stop() inside a synchronous first emit ends the start as stopped', async () => {
    let stops = 0;
    let undone = 0;
    let emit: ((b: { samples: Float32Array; sampleRate: number }) => void) | undefined;
    const devices: MediaDevicesLike = {
      getUserMedia: async () => ({ getTracks: () => [{ stop: () => void stops++ }] }),
    };
    const buf = { samples: new Float32Array(4), sampleRate: 48_000 };
    const got: number[] = [];
    const src = microphoneSource({
      mediaDevices: devices,
      attach: (_s, e) => {
        emit = e;
        e(buf);
        return () => void undone++;
      },
    });
    const r = await src.start((s) => {
      got.push(s.length);
      src.stop();
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toBe('stopped');
    emit!(buf);
    expect(got).toEqual([4]);
    expect(undone).toBe(1);
    expect(stops).toBe(1);
    src.stop();
    expect(stops).toBe(1);
  });
});
