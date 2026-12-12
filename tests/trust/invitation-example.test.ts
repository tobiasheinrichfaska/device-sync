// The invitation flow of docs/getting-started.md in a longer form (with a second use refused): if this
// test changes, check the document too.
import { expect, it } from 'vitest';
import { generateDeviceKeys, publicKeys } from '../../src/core/index.ts';
import {
  checkReply,
  createInvitation,
  invitationId,
  invitationLink,
  invitationProof,
  newDeviceId,
  parseInvitation,
  parseReply,
  replyText,
  vouchRoles,
  type DeviceEntry,
  type InvitationLedger,
} from '../../src/trust/index.ts';

it('README: inviting a device, with the inviter re-checked and one use per invitation', async () => {
  const APP = 'notesapp';
  const voucher = vouchRoles(['admin']);
  const options = { appId: APP, voucher };
  const now = 1_800_000_000_000;

  // The inviting device (an admin) and the new device each have an id and public keys.
  const mk = async (name: string) => {
    const id = newDeviceId(crypto.getRandomValues(new Uint8Array(16)));
    return { id, name, ...(await publicKeys(await generateDeviceKeys())) };
  };
  const admin = await mk('Admin');
  const adminEntry: DeviceEntry = {
    ...admin,
    device: admin.id,
    role: 'admin',
    removed: false,
    private: false,
  };
  const joiner = await mk('Phone');
  const joinerIntro = { device: joiner.id, name: joiner.name, sig: joiner.sig, dh: joiner.dh };

  // 1. The inviter makes the invitation. `link` goes to the new device; `open` stays on the inviter
  //    (store it; dropping it ends the invitation, a leaked link is valid until then).
  const made = createInvitation(
    options,
    adminEntry,
    'member',
    crypto.getRandomValues(new Uint8Array(16)),
    now,
  );
  if (!made.ok) throw new Error(made.reason);
  const link = invitationLink(APP, 'https://example.org/app', made.invitation);

  // 2. The new device reads the link and answers with a proof.
  const invitation = parseInvitation({ appId: APP }, link);
  if (!invitation) throw new Error('unreadable invitation');
  const proof = await invitationProof(APP, invitation, joinerIntro);
  const text = replyText(APP, { to: invitation.from.device, introduction: joinerIntro, proof });

  // 3. The inviter reads the answer and checks it. It passes its CURRENT entry (re-checked against the
  //    voucher) and the app's ledger of used invitations; the package keeps no state of its own.
  const usedIds = new Set<string>(); // the app persists this
  const ledger: InvitationLedger = { has: (id) => usedIds.has(id) };
  const reply = parseReply({ appId: APP }, text);
  if (!reply) throw new Error('unreadable reply');
  const check = await checkReply(
    options,
    made.open,
    admin.id,
    reply,
    now + 1000,
    adminEntry,
    ledger,
  );
  expect(check).toEqual({ ok: true });

  // 4. Only now: add the device to the list (`addDevice`), and in the same step mark the invitation used.
  usedIds.add(await invitationId(made.open));

  // The same code proved again (by the same or another device) is refused.
  const again = await checkReply(
    options,
    made.open,
    admin.id,
    reply,
    now + 2000,
    adminEntry,
    ledger,
  );
  expect(again).toEqual({ ok: false, reason: 'already-used' });
});
