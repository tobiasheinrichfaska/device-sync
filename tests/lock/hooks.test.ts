import { describe, expect, it } from 'vitest';
import { lockCheck } from '../../src/lock/index.ts';
import { REFUSING, boom, rejected, unhandled } from '../hook-matrix.ts';
import { DAY_MS, PEER, start } from './helpers.ts';

describe('lockCheck: the onLocked notifier', () => {
  it('a throwing onLocked keeps the observed state and the status and hands out no wipe', () => {
    const s = start(PEER);
    const plain = lockCheck(s, 11 * DAY_MS, {});
    const c = lockCheck(s, 11 * DAY_MS, { onLocked: boom });
    expect(c.status).toEqual(plain.status);
    expect(c.state).toEqual(plain.state);
    expect(c.wipe).toBeUndefined();
  });
  it('a rejected Promise or hostile thenable is swallowed, nothing unhandled', async () => {
    const seen = await unhandled(() => {
      for (const [, hook] of REFUSING) {
        const c = lockCheck(start(PEER), 11 * DAY_MS, { onLocked: hook as never });
        expect(c.status.status).toBe('locked');
      }
      lockCheck(start(PEER), 11 * DAY_MS, { onLocked: rejected as never });
    });
    expect(seen).toEqual([]);
  });
});
