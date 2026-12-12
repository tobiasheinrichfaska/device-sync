// Audit 87 (lock): the `wiped` mark was never cleared, so a second lock cycle handed out no wipe.
import { describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import {
  applyLockOrder,
  lockCheck,
  lockMarkWiped,
  lockRemoved,
  recordLockContact,
  signLockOrder,
} from '../../src/lock/index.ts';
import { APP, DAY_MS, OP, PEER, SELF, start } from './helpers.ts';

const onLocked = (i: { reason: string }) => ({ erase: ['all'], why: i.reason });

describe('a lifted lock starts a new wipe cycle', () => {
  it('revive: expired, wiped, revived, expired again hands the wipe out again', () => {
    const s = start({ ...PEER, revive: true });
    const first = lockCheck(s, 11 * DAY_MS, { onLocked });
    expect(first.wipe).toBeDefined();
    const wiped = lockMarkWiped(first.state);
    expect(lockCheck(wiped, 11 * DAY_MS, { onLocked }).wipe).toBeUndefined();
    const r = recordLockContact(wiped, 'peer', 12 * DAY_MS, 12 * DAY_MS, {});
    if (!r.ok || !r.counted) throw new Error('contact not counted');
    expect(r.state.wiped).toBe(false);
    expect(lockCheck(r.state, 30 * DAY_MS, { onLocked }).wipe).toBeDefined();
  });

  it('an unlock order does not re-arm the wipe of a removed device', async () => {
    const k = await generateDeviceKeys();
    const p = {
      appId: APP,
      self: SELF,
      keys: (d: string) => (d === OP ? k.signing.publicKey : undefined),
      mayOperate: (d: string) => d === OP,
    };
    const signed = await signLockOrder({
      appId: APP,
      from: OP,
      to: SELF,
      op: 'unlock',
      n: 1,
      privateKey: k.signing.privateKey,
    });
    if (!signed.ok) throw new Error(signed.reason);
    const state = lockMarkWiped(lockRemoved(start(PEER)));
    const r = await applyLockOrder(state, signed.text, p);
    if (!r.ok) throw new Error(r.reason);
    expect(r.state.removed).toBe(true);
    expect(lockCheck(r.state, 1, { onLocked }).wipe).toBeUndefined();
  });

  it('a contact that lifts the expiry does not re-arm the wipe while an operator hold remains', () => {
    const s = { ...start({ ...PEER, revive: true }), held: true, by: OP, opN: 1 };
    const first = lockCheck(s, 11 * DAY_MS, { onLocked });
    const wiped = lockMarkWiped(first.state);
    const r = recordLockContact(wiped, 'peer', 12 * DAY_MS, 12 * DAY_MS, {});
    if (!r.ok || !r.counted) throw new Error('contact not counted');
    expect(lockCheck(r.state, 12 * DAY_MS, { onLocked }).wipe).toBeUndefined();
  });
});
