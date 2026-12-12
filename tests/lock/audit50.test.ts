// Audit 50: applyLockOrder uses the full state guard.
import { describe, expect, it } from 'vitest';
import { applyLockOrder, signLockOrder } from '../../src/lock/index.ts';
import { APP, OP, PEER, SELF, operatorKeys, start } from './helpers.ts';

describe('audit 50: applyLockOrder on an unusable state', () => {
  it('a state with only a usable opN is not-a-state', async () => {
    const k = await operatorKeys();
    const o = await signLockOrder({
      appId: APP,
      from: OP,
      to: SELF,
      op: 'lock',
      n: 5,
      privateKey: k.signing.privateKey,
    });
    if (!o.ok) throw new Error('sign');
    const params = {
      appId: APP,
      self: SELF,
      keys: () => k.signing.publicKey,
      mayOperate: () => true,
    };
    const bad = { ...start(PEER), removed: 'yes' } as never;
    expect(await applyLockOrder(bad, o.text, params)).toEqual({ ok: false, reason: 'not-a-state' });
    expect(await applyLockOrder({ opN: 0 } as never, o.text, params)).toEqual({
      ok: false,
      reason: 'not-a-state',
    });
    expect((await applyLockOrder(start(PEER), o.text, params)).ok).toBe(true);
  });
});
