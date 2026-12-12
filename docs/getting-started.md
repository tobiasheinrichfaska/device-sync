# Getting started: three devices, one invitation flow, one sync

> **Not security-reviewed by a human — do not use for real data.** The package is private and
> unpublished (see the README, "Install"); import it from a packed tarball or a checkout.

This page builds the smallest complete path: three devices (an admin `A`, then `B` and `C`), each
invited by a link and a checked reply, entered into the device list, and then synchronised through a
relay. Every code block below is extracted and run, in order, by
[`tests/getting-started.test.ts`](https://github.com/tobiasheinrichfaska/device-sync/blob/main/tests/getting-started.test.ts)
under strict TypeScript (`strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`), so the
blocks together are one program. The test lives in the repository checkout, not in the package.

What the example leaves to your app: where keys and replicas are stored (see `docs/browser.md`), the
real relay (`RelayClient`, `docs/relay-protocol.md`), who may invite whom (here `vouchRoles(['admin'])`),
a persistent ledger of used invitations, timers that call `syncOnce` repeatedly, and every screen.

## 1. Imports, devices and a stand-in relay

A device is an id, a key pair (signing and agreement, non-extractable) and its public introduction. The
relay here is a few lines of memory with the three calls the sync driver uses (`deviceId`, `drop`,
`collectAll`). In an app you pass a `RelayClient` instead; the reference relay server used by the
package's own tests is in the repository checkout only (`tests/relay/reference-server.ts`) and is not
shipped.

```ts
import {
  addDevice,
  checkCode,
  checkReply,
  createInvitation,
  emptyReplica,
  generateDeviceKeys,
  invitationId,
  invitationLink,
  invitationProof,
  listDevices,
  newDeviceId,
  newSyncState,
  parseInvitation,
  parseReply,
  publicKeys,
  replyText,
  syncOnce,
  vouchRoles,
  write,
  type DeviceEntry,
  type DeviceKeys,
  type InvitationLedger,
  type Introduction,
  type KnownDevice,
  type Replica,
  type SyncConfig,
  type SyncRelay,
  type SyncState,
  type TrustOptions,
} from 'device-sync';

const APP = 'notesapp';
const SET = 'main';
const TRUST: TrustOptions = { appId: APP, dataSet: SET, voucher: vouchRoles(['admin']) };

interface Device {
  readonly name: string;
  readonly id: string;
  readonly relayId: string;
  readonly keys: DeviceKeys;
  readonly intro: Introduction;
  replica: Replica;
  state: SyncState;
  config?: SyncConfig;
}

const randomBytes = (n: number): Uint8Array => crypto.getRandomValues(new Uint8Array(n));

let relayCounter = 0;
async function makeDevice(name: string): Promise<Device> {
  const id = newDeviceId(randomBytes(16));
  const keys = await generateDeviceKeys();
  const intro: Introduction = { device: id, name, ...(await publicKeys(keys)) };
  // The relay hands out its own id at enrolment: `geraet-` and 32 hex digits.
  relayCounter += 1;
  const relayId = `geraet-${relayCounter.toString(16).padStart(32, '0')}`;
  return { name, id, relayId, keys, intro, replica: emptyReplica(id), state: newSyncState(APP) };
}

// A relay in memory: `drop` stores a message for each recipient, `collectAll` hands over (and
// removes) what is waiting. A real relay also expires messages after 30 seconds.
const mailboxes = new Map<string, { from: string; content: Uint8Array; ageMs: number }[]>();
const relayFor = (own: string): SyncRelay => ({
  deviceId: async () => own,
  drop: async (recipients) => {
    const results = recipients.map((r) => {
      const box = mailboxes.get(r.device) ?? [];
      box.push({ from: own, content: r.content, ageMs: 0 });
      mailboxes.set(r.device, box);
      return { device: r.device, ok: true as const, present: true };
    });
    return {
      ok: true,
      value: { results, byDevice: Object.fromEntries(results.map((r) => [r.device, r])) },
    };
  },
  collectAll: async (opts) => {
    const messages = mailboxes.get(own) ?? [];
    mailboxes.set(own, []);
    return { ok: true, value: { messages, present: [...(opts?.ask ?? [])], more: false } };
  },
});

const a = await makeDevice('Admin');
const b = await makeDevice('Phone');
const c = await makeDevice('Tablet');
```

## 2. Invite a device

The inviter makes an invitation: a link (sent to the new device by any channel) and an `open` value
that stays on the inviter. The new device answers with a proof. `checkReply` keeps no state of its own,
so you pass the inviter's **current** entry and a ledger of used invitations; without the ledger a
second device that has the code would pass too. A ledger whose `has` throws, rejects or answers anything but `false` refuses (`already-used`). Only after `checkReply` says yes is the device entered
with `addDevice`, and the invitation marked as used in the same step.

```ts
const inviterEntry: DeviceEntry = { ...a.intro, role: 'admin', removed: false, private: false };
const usedInvitations = new Set<string>(); // your app persists this
const ledger: InvitationLedger = { has: (id) => usedInvitations.has(id) };
let now = 1_800_000_000_000;

async function invite(newcomer: Device): Promise<void> {
  // Inviter: make the invitation. Keep `made.open`; send `link` to the new device.
  const made = createInvitation(
    { appId: APP, voucher: TRUST.voucher },
    inviterEntry,
    'member',
    randomBytes(16),
    now,
  );
  if (!made.ok) throw new Error(made.reason);
  const link = invitationLink(APP, 'https://example.org/app', made.invitation);

  // New device: read the link (undefined if it is not one) and answer with a proof.
  const invitation = parseInvitation({ appId: APP }, link);
  if (!invitation) throw new Error('unreadable invitation');
  const proof = await invitationProof(APP, invitation, newcomer.intro);
  const text = replyText(APP, { to: invitation.from.device, introduction: newcomer.intro, proof });

  // Inviter: read and check the answer, then enter the device and mark the invitation used.
  const reply = parseReply({ appId: APP }, text);
  if (!reply) throw new Error('unreadable reply');
  now += 1000;
  const checked = await checkReply(
    { appId: APP, voucher: TRUST.voucher },
    made.open,
    a.id,
    reply,
    now,
    inviterEntry,
    ledger,
  );
  if (!checked.ok) throw new Error(checked.reason);
  const added = addDevice(
    a.replica,
    TRUST,
    reply.introduction,
    made.open.role,
    { time: now, by: a.name },
    { relayId: newcomer.relayId },
  );
  if (!added.ok) throw new Error(added.reason);
  a.replica = added.replica;
  usedInvitations.add(await invitationId(made.open));
}

await invite(b);
await invite(c);
```

## 3. Configure the devices and sync

Each device is configured with its own id and keys, a relay, the devices it met **in person** (the
roots of trust) and a random source. `B` and `C` met `A` in person, so `A` is in their `direct` list
(the check code is what the two people compare on screen). `A` needs no list. Trust is derived from
the device list in the log, never stored; `syncOnce` runs one pull round and runs no timers, so your
app calls it again and again (on a timer, on a push ring, on focus). **Keep the `SyncState` of a device
for the life of the app and pass the same object to every call**: an ask is answered in a later step, and
a state made fresh for each step never receives anything (the reports only show `stale-round` events).
Only an app restart may lose it.

```ts
const metA: KnownDevice = {
  ...a.intro,
  role: 'admin',
  relayId: a.relayId,
  since: '2026-12-01',
  checkCode: await checkCode(APP, a.id, a.intro),
};
for (const device of [a, b, c]) {
  device.config = {
    trust: TRUST,
    own: { device: device.id, keys: device.keys },
    relay: relayFor(device.relayId),
    direct: device === a ? [] : [metA],
    random: randomBytes,
  };
}

async function round(): Promise<void> {
  for (const device of [a, b, c]) {
    if (!device.config) throw new Error('not configured');
    const result = await syncOnce(device.config, device.state, device.replica, now);
    if (!result.ok) throw new Error(result.reason);
    device.replica = result.replica;
  }
  now += 1000;
}

// C writes a note; a few rounds carry it to A and B (and A's device list to B and C).
const note = write(c.replica, 'notes', 'n1', { title: 'Hello from the tablet' });
if (!note.ok) throw new Error(note.reason);
c.replica = note.replica;
for (let i = 0; i < 8; i += 1) await round();

const titleOf = (device: Device): unknown =>
  device.replica.collections.notes?.n1?.fields.title?.value;
console.log(titleOf(a), titleOf(b)); // both: Hello from the tablet
console.log(listDevices(b.replica, TRUST).map((d) => d.name)); // the device list B holds
```

Consumer setup: the package is ESM-only with `exports` (`moduleResolution` `node16`, `nodenext` or `bundler`),
and its `.d.ts` files use DOM types (`CryptoKey`, `SubtleCrypto`): include `"dom"` in `lib` or set `skipLibCheck`.

## What to do next

- Replace the stand-in relay by a `RelayClient` (`docs/relay-protocol.md`) and keep keys in the
  browser key store (`docs/browser.md`).
- **Removing a device that introduced others** strands everything downstream of it: in A -> B -> C -> D,
  A removing B leaves A with no peers, C and D never see the removal and the group key is rotated for
  nobody. First `addDevice` the downstream devices on the removing device (or remove from the lowest
  rank side) and check `Trust.removed` and the peers (`docs/sync.md`, "Removal notice").
- `checkReply` takes the inviter's entry from `listDevices`, which is the RAW record. Pass `own`
  (the derived `Trust`, or anything with a boolean `selfRemoved`) as the last argument, or a removed inviter is accepted.
- Read `docs/sync.md` for the round, the report, removal and the mailbox exchange, and
  `docs/threat-model.md` for what is and is not protected.
