// docs/group.md: a shape-invalid text answers undefined whatever the app id; a well-formed text read
// with an invalid app id throws `invalid appId`.
import { describe, expect, it } from 'vitest';
import {
  emptyGroupState,
  parseGrant,
  parseRequest,
  readGroupState,
  storeGroupState,
} from '../../src/group/index.ts';
import { requestText } from '../../src/group/wire.ts';

describe('group readers with an invalid appId', () => {
  const req = requestText('myapp', {
    set: 'main',
    epoch: 1,
    from: 'A',
    to: 'B',
    sig: 'A'.repeat(86),
  });
  const st = storeGroupState('myapp', emptyGroupState('main'));
  it('shape-invalid text: undefined', async () => {
    expect(parseRequest('Bad', 'x')).toBeUndefined();
    expect(parseGrant('Bad', 'x')).toBeUndefined();
    expect(await readGroupState('Bad', 'x')).toBeUndefined();
  });
  it('well-formed text: throws invalid appId', async () => {
    expect(parseRequest('myapp', req)).toBeDefined();
    expect(() => parseRequest('Bad', req)).toThrow(/invalid appId/);
    await expect(readGroupState('Bad', st)).rejects.toThrow(/invalid appId/);
  });
});
