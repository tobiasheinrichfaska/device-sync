// audit 58: the order reader refuses a non-canonical signature before any key lookup; pin the known limit
// of a held-back remote answer on a `revive` lock whose clock was set back to match its lag (docs/lock.md).
import { describe, expect, it, vi } from 'vitest';
import {
  DAY_MS,
  applyLockOrder,
  lockObserve,
  lockStatus,
  readLockOrder,
  recordLockContact,
  signLockOrder,
} from '../../src/lock/index.ts';
import { APP, OP, PEER, SELF, SERVER, operatorKeys, start } from './helpers.ts';

describe('readLockOrder signature spelling', () => {
  it('refuses an 86-character signature that is not base64url, and never asks the keys lookup', async () => {
    const k = await operatorKeys();
    const signed = await signLockOrder({
      appId: APP,
      to: SELF,
      from: OP,
      op: 'lock',
      n: 1,
      privateKey: k.signing.privateKey,
    });
    if (!signed.ok) throw new Error(signed.reason);
    expect(readLockOrder(signed.text, APP)).toBeDefined();
    const sig = JSON.parse(signed.text).sig as string;
    const bad = signed.text.replace(sig, 'é'.repeat(86));
    expect(readLockOrder(bad, APP)).toBeUndefined();
    const keys = vi.fn(() => undefined);
    const r = await applyLockOrder(start(PEER), bad, {
      appId: APP,
      self: SELF,
      keys,
      mayOperate: () => true,
    });
    expect(r.ok).toBe(false);
    expect(keys).not.toHaveBeenCalled();
  });
});

describe('pinned limit: held-back genuine answer with a clock set back to match its lag', () => {
  it('is counted on a remote revive lock (documented, not fixed: it breaks the corrected-jump recovery)', () => {
    const REVIVE = { ...SERVER, revive: true };
    const observed = lockObserve(start(REVIVE, 0, 0), 20 * DAY_MS);
    expect(lockStatus(observed, 20 * DAY_MS).status).toBe('locked');
    const r = recordLockContact(observed, 'server', 1 * DAY_MS, 1 * DAY_MS);
    expect(r.ok).toBe(true);
  });
});
