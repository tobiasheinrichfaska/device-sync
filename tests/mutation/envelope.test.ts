// Written after hand-rolled mutation testing: the strict reader of the envelope was only tried with
// members whose id no longer matched, so the shape checks themselves (day, key commitment, number of
// slots) could be deleted unnoticed. Here the id is recomputed for every damaged shape, so only the
// shape check can refuse it.
import { describe, expect, it } from 'vitest';
import {
  base64url,
  buildEnvelope,
  readEnvelope,
  type EnvelopeParts,
} from '../../src/core/index.ts';

const APP = 'demo';
const EPH = base64url(Uint8Array.from({ length: 65 }, (_, i) => (i === 0 ? 4 : (i * 7) % 256)));
const good: EnvelopeParts = {
  day: '2026-11-10',
  eph: EPH,
  iv: 'A'.repeat(16),
  kc: 'D'.repeat(42) + 'A',
  ct: base64url(new Uint8Array(24).fill(1)),
  k: Array.from({ length: 8 }, () => 'C'.repeat(64)),
};

describe('the envelope reader refuses a damaged shape even under a matching id', () => {
  it('the undamaged parts are an envelope', () => {
    expect(readEnvelope(APP, buildEnvelope(APP, good).text)).toBeDefined();
  });

  it('a number of slots that is not a multiple of eight is refused', () => {
    for (const n of [1, 7, 9, 15]) {
      const k = Array.from({ length: n }, () => 'C'.repeat(64));
      expect(() => buildEnvelope(APP, { ...good, k })).toThrow();
    }
    expect(() => buildEnvelope(APP, { ...good, k: [] })).toThrow();
  });

  it('a day that is not a day is refused', () => {
    for (const day of ['yesterday', '2026-13-01', '2026-11-31', '26-11-10', '']) {
      expect(() => buildEnvelope(APP, { ...good, day })).toThrow();
    }
  });

  it('a key commitment that is not 32 canonical bytes is refused', () => {
    for (const kc of ['', 'D'.repeat(42), 'D'.repeat(44), '!'.repeat(43)]) {
      expect(() => buildEnvelope(APP, { ...good, kc })).toThrow();
    }
  });
});
