// audit 54: `createInvitation` refuses a clock whose end of validity is no readable count.
import { describe, expect, it } from 'vitest';
import { INVITATION_MS, createInvitation, vouchRoles } from '../../src/trust/index.ts';
import { APP, dev } from './helpers.ts';

describe('trust audit 54', () => {
  it('createInvitation answers bad-time when now + 24 h is not a count', async () => {
    const a = await dev('Admin A');
    const entry = { ...a.intro, role: 'admin', removed: false, private: false };
    const make = (now: number) =>
      createInvitation(
        { appId: APP, voucher: vouchRoles(['admin']) },
        entry,
        'member',
        new Uint8Array(16).fill(7),
        now,
      );
    expect(make(Number.MAX_SAFE_INTEGER)).toEqual({ ok: false, reason: 'bad-time' });
    expect(make(Number.MAX_SAFE_INTEGER - INVITATION_MS + 1)).toEqual({
      ok: false,
      reason: 'bad-time',
    });
    expect(make(1_800_000_000_000).ok).toBe(true);
  });
});
