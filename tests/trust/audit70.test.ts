import { describe, expect, it } from 'vitest';
import {
  createInvitation,
  invitationLink,
  parseInvitation,
  vouchRoles,
} from '../../src/trust/index.ts';
import { APP, dev } from './helpers.ts';

const P = { appId: APP, voucher: vouchRoles(['admin']) };

describe('audit 70: invitationLink total length', () => {
  it('throws for a link the reader would refuse for size, page part included', async () => {
    const a = await dev('a');
    const made = createInvitation(
      P,
      { ...a.intro, role: 'admin', removed: false, private: false },
      'member',
      new Uint8Array(16).fill(7),
      1_800_000_000_000,
    );
    if (!made.ok) throw new Error('no invitation');
    const ok = invitationLink(APP, 'https://example.org/' + 'x'.repeat(100), made.invitation);
    expect(ok.length).toBeLessThanOrEqual(4000);
    expect(parseInvitation(P, ok)).toBeDefined();
    expect(() =>
      invitationLink(APP, 'https://example.org/' + 'x'.repeat(3600), made.invitation),
    ).toThrow('invitation too large');
  });
});
