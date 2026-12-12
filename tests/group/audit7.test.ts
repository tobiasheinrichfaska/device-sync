// Audit regression: the app can exclude keys (e.g. by a removed author) when choosing the encryption key.
import { describe, expect, it } from 'vitest';
import {
  addGroupKey,
  emptyGroupState,
  encryptGroup,
  preferredKey,
  type GroupKey,
  type GroupState,
} from '../../src/group/index.ts';
import { APP, seeded } from './helpers.ts';

const key = (epoch: number, author: string, kid: string, n: number): GroupKey => ({
  epoch,
  author,
  kid,
  key: Buffer.alloc(32, n).toString('base64url'),
  audience: [author],
});
function two(): GroupState {
  let s = emptyGroupState('main');
  s = (addGroupKey(s, key(1, 'a', 'kid-a', 1)) as { state: GroupState }).state;
  s = (addGroupKey(s, key(1, 'b', 'kid-b', 2)) as { state: GroupState }).state;
  return s;
}
describe('usable predicate', () => {
  it('default unchanged; a predicate skips the removed author', async () => {
    const s = two();
    expect(preferredKey(s)?.author).toBe('a');
    expect(preferredKey(s, (k) => k.author !== 'a')?.author).toBe('b');
    const r = await encryptGroup({
      appId: APP,
      state: s,
      plaintext: new Uint8Array(1),
      random: seeded(1),
      usable: (k) => k.author !== 'a',
    });
    expect(r).toMatchObject({ ok: true, kid: 'kid-b' });
    const none = await encryptGroup({
      appId: APP,
      state: s,
      plaintext: new Uint8Array(1),
      random: seeded(1),
      usable: () => false,
    });
    expect(none).toMatchObject({ ok: false, reason: 'no-key' });
  });
});
