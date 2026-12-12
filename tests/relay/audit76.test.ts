import { describe, expect, it } from 'vitest';
import { canBlock } from '../../src/relay/admission.ts';

describe('audit 76: canBlock checks role shapes', () => {
  it('refuses an invalid role or target role', () => {
    expect(canBlock('bogus', undefined, true)).toBe(false);
    expect(canBlock('buero', 'bogus', false)).toBe(false);
    expect(canBlock('buero', 'lb:x', false)).toBe(true);
    expect(canBlock('lb:x', 'lb:x', false)).toBe(true);
  });
});
