// A new `lockStart` after a final lock must not make an old recorded operator order new again.
import { describe, expect, it } from 'vitest';
import {
  applyLockOrder,
  lockRemoved,
  lockStart,
  lockStatus,
  readLockState,
  storeLockState,
} from '../../src/lock/index.ts';
import { APP, OP, PEER, SELF, operatorKeys, start } from './helpers.ts';
import { signLockOrder } from '../../src/lock/index.ts';

describe('restart after a final lock', () => {
  it('opFloor keeps old orders refused; without it they would apply again', async () => {
    const k = await operatorKeys();
    const sig = await signLockOrder({
      appId: APP,
      from: OP,
      to: SELF,
      op: 'lock',
      n: 500,
      privateKey: k.signing.privateKey,
    });
    if (!sig.ok) throw new Error(sig.reason);
    const p = {
      appId: APP,
      self: SELF,
      keys: (d: string) => (d === OP ? k.signing.publicKey : undefined),
      mayOperate: (d: string) => d === OP,
    };
    const a = await applyLockOrder(start(PEER), sig.text, p);
    if (!a.ok) throw new Error(a.reason);
    const removed = lockRemoved(a.state);
    expect(removed.opN).toBe(500);

    const again = lockStart({ ...PEER, opFloor: removed.opN }, 10);
    if (!again.ok) throw new Error(again.reason);
    expect(again.state.opN).toBe(500);
    expect(lockStatus(again.state, 10).status).toBe('ok');
    const replay = await applyLockOrder(again.state, sig.text, p);
    expect(replay).toEqual({ ok: false, reason: 'replayed' });
    // The floor survives storing and reading.
    expect(readLockState(storeLockState(again.state))).toEqual(again.state);
  });

  it('default floor is 0; a bad floor is bad-config', () => {
    const d = lockStart(PEER, 0);
    expect(d.ok && d.state.opN).toBe(0);
    for (const opFloor of [-1, 1.5, Number.NaN, 2 ** 60, '5' as unknown as number]) {
      expect(lockStart({ ...PEER, opFloor }, 0)).toEqual({ ok: false, reason: 'bad-config' });
    }
  });
});
