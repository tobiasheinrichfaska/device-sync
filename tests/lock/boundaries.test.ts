// Exact boundaries of the two "ahead" allowances: the value at the limit counts, one above does not.
import { describe, expect, it } from 'vitest';
import { applyLockOrder, recordLockContact, signLockOrder } from '../../src/lock/index.ts';
import { CREATED_AHEAD_MS } from '../../src/lock/state.ts';
import { ORDER_AHEAD_MS } from '../../src/lock/order.ts';
import { APP, DAY_MS, OP, PEER, SELF, operatorKeys, start } from './helpers.ts';

describe('CREATED_AHEAD_MS', () => {
  it('a created exactly at local + allowance is counted, one above is not', () => {
    const local = DAY_MS;
    const at = (created: number) =>
      recordLockContact(start(PEER), 'peer', local, local, { created });
    expect(at(local + CREATED_AHEAD_MS)).toMatchObject({ ok: true, counted: true });
    expect(at(local + CREATED_AHEAD_MS + 1)).toMatchObject({
      ok: true,
      counted: false,
      why: 'created-in-future',
    });
  });
});

describe('ORDER_AHEAD_MS', () => {
  it('a counter exactly at now + allowance is applied, one above is counter-ahead', async () => {
    const k = await operatorKeys();
    const now = 1_700_000_000_000;
    const p = {
      appId: APP,
      self: SELF,
      keys: () => k.signing.publicKey,
      mayOperate: (d: string) => d === OP,
      now,
    };
    const order = async (n: number): Promise<string> => {
      const r = await signLockOrder({
        appId: APP,
        from: OP,
        to: SELF,
        op: 'lock',
        n,
        privateKey: k.signing.privateKey,
      });
      if (!r.ok) throw new Error(r.reason);
      return r.text;
    };
    const s0 = start(PEER);
    expect(await applyLockOrder(s0, await order(now + ORDER_AHEAD_MS + 1), p)).toMatchObject({
      ok: false,
      reason: 'counter-ahead',
    });
    expect(await applyLockOrder(s0, await order(now + ORDER_AHEAD_MS), p)).toMatchObject({
      ok: true,
    });
  });
});
