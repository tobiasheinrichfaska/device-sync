// Audit 51: a stored version-1 credential text must carry the end day of its access, like version 2.
import { describe, expect, it } from 'vitest';
import { readStoredState } from '../../src/relay/readers.ts';

describe('audit 51: stored v1 credentials', () => {
  const device = `geraet-${'0'.repeat(32)}`;
  const access = `z1.alpha.${device}.1999999999.${'A'.repeat(43)}`;
  const text = (until: string): string => JSON.stringify({ v: 1, device, access, until });
  it('is read when until is the end day of the access', () => {
    expect(readStoredState(text('2033-05-18'), 'alpha')).toMatchObject({ kind: 'credentials' });
  });
  it('is refused when until names another day', () => {
    expect(readStoredState(text('2030-01-01'), 'alpha')).toBeUndefined();
  });
});
