// audit 59: encoded size is checked against the reader's caps; `addDevice` names broken keys `bad-keys`.
import { describe, expect, it } from 'vitest';
import { generateDeviceKeys } from '../../src/core/index.ts';
import { emptyReplica } from '../../src/log/index.ts';
import {
  addDevice,
  createInvitation,
  invitationLink,
  parseInvitation,
  parseReply,
  replyText,
  signMeetingCode,
  parseMeetingCode,
  vouchRoles,
  type DeviceEntry,
  type Reply,
} from '../../src/trust/index.ts';
import { APP, dev, opts } from './helpers.ts';

const NOW = 1_800_000_000_000;
const RANDOM = new Uint8Array(16).fill(7);
const loose = { name: () => true };

describe('size caps of the encoded texts', () => {
  it('createInvitation answers too-large instead of making a link nobody can read', async () => {
    const a = await dev('A');
    const entry = { ...a.intro, role: 'admin', removed: false, private: false } as DeviceEntry;
    const o = { appId: APP, voucher: vouchRoles(['admin']), valid: loose };
    expect(
      createInvitation(o, { ...entry, name: 'x'.repeat(1500) }, 'member', RANDOM, NOW),
    ).toEqual({
      ok: false,
      reason: 'too-large',
    });
    const fine = createInvitation(o, { ...entry, name: 'x'.repeat(40) }, 'member', RANDOM, NOW);
    expect(fine.ok).toBe(true);
    if (!fine.ok) return;
    expect(
      parseInvitation(o, invitationLink(APP, 'https://e.org/', fine.invitation)),
    ).toBeDefined();
    const big = { ...fine.invitation, newName: 'y'.repeat(2000) };
    expect(() => invitationLink(APP, 'https://e.org/', big)).toThrow();
  });
  it('replyText throws for a reply parseReply could never read', async () => {
    const n = await dev('N');
    const reply: Reply = {
      to: n.id,
      introduction: { ...n.intro, name: 'z'.repeat(2000) },
      proof: 'p'.repeat(43),
    };
    expect(() => replyText(APP, reply)).toThrow();
    const small: Reply = { ...reply, introduction: n.intro };
    expect(parseReply({ appId: APP }, replyText(APP, small))).toBeUndefined(); // bad proof shape, but size is fine
  });
  it('signMeetingCode throws when the code would pass 2000 bytes', async () => {
    const c = await dev('C');
    const o = { appId: APP, valid: loose };
    const long = { ...c.intro, name: 'n'.repeat(2100) };
    await expect(
      signMeetingCode(o, long, 'member', NOW, c.keys.signing.privateKey),
    ).rejects.toThrow();
    const ok = await signMeetingCode(o, c.intro, 'member', NOW, c.keys.signing.privateKey);
    expect(parseMeetingCode(o, ok)).toBeDefined();
  });
});

describe('addDevice reason for broken keys', () => {
  it('names bad-keys for garbage or equal keys, bad-name/bad-id as before', async () => {
    const d = await dev('D');
    const a = await dev('A');
    const r = emptyReplica(a.id);
    const o = opts();
    const go = (who: object) => addDevice(r, o, who as never, 'member', {});
    expect(go({ ...d.intro, sig: 'garbage' })).toEqual({ ok: false, reason: 'bad-keys' });
    expect(go({ ...d.intro, dh: d.intro.sig })).toEqual({ ok: false, reason: 'bad-keys' });
    expect(go({ ...d.intro, name: '' })).toEqual({ ok: false, reason: 'bad-name' });
    expect(go({ ...d.intro, device: 'nope' })).toEqual({ ok: false, reason: 'bad-id' });
    void generateDeviceKeys;
  });
});
