// Audit round 74: foreign-realm arrays in the media readers.
import { runInNewContext } from 'node:vm';
import { describe, expect, it } from 'vitest';
import { readCameraFrame, readSamples } from '../../src/browser/index.ts';

describe('audit 74: cross-realm media', () => {
  it('readSamples takes a foreign Float32Array', () => {
    const x = runInNewContext('new Float32Array([0, 0.5])') as Float32Array;
    expect(Array.from(readSamples(x, 48000) ?? [])).toEqual([0, 0.5]);
  });
  it('readCameraFrame takes a foreign Uint8ClampedArray', () => {
    const data = runInNewContext('new Uint8ClampedArray(4)') as Uint8ClampedArray;
    expect(readCameraFrame({ width: 1, height: 1, data })).toBeDefined();
  });
});
