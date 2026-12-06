# device-sync

Secure device-to-device data sync for offline-first web apps: a signed, gapless change log per
device, end-to-end encrypted transfer (files, envelopes, sessions), device trust and invitation, a
client for a simple message relay, and Web Push helpers. The package is app-independent: record
shapes, merge rules on a business level, rights, texts and UI belong to your app.

> **Not security-reviewed by a human — do not use for real data.** Four adversarial AI review rounds have been run; the latest still found high-severity availability and consistency issues, which are being fixed. The end-to-end session, the encrypted file, the envelope and the mailbox are new and have had no review round yet.

**Status: work in progress (0.0.0), not published to npm.** Layers (see
[docs/architecture.md](docs/architecture.md)):

- `core`: canonical JSON, check values, device keys, signatures, end-to-end session, encrypted file, sealed envelope
- `log`: signed change log, merge, judging, exchange protocol with strict parsers, snapshots, approval and review
- `trust`: device list, derived trust, meeting code, invitation, removal notice
- `post`: mailbox for envelopes carried for others, per-day exchange, receipts
- `relay`: client of a store-and-forward relay ([docs/relay-protocol.md](docs/relay-protocol.md)), framing, conformance cases (`device-sync/conformance`)
- `transfer`: QR fountain frames, tone messages, direct connection by exchanged texts
- `push`: ring request, Web Push encryption, VAPID, service worker template
- `browser`: IndexedDB key store, credential store, one listener per tab, camera and audio interfaces ([docs/browser.md](docs/browser.md); 24 opt-in tests in real Chromium, not on real devices or other browsers)
- `group`: shared key per data set, epochs, grants, rotation on removal
- `lock`: contact deadline, signed operator orders (the wipe is only a hook result)
- `sync`: pull rounds over the relay, removal enforced at the transport, mailbox exchange, snapshot catch-up
- `channel`: changes cut into envelopes for named readers

## Quick start

Two devices write, sign and exchange their change logs (this exact code runs in
[tests/readme-example.test.ts](tests/readme-example.test.ts)). Which public key belongs to which
device is the job of the `trust` layer; here the key source is a plain lookup.

```ts
import {
  emptyReplica,
  fingerprint,
  generateDeviceKeys,
  insertSignatures,
  receiveJudged,
  signOwnChanges,
  startSession,
  write,
  type KeySource,
  type Replica,
} from 'device-sync';

const APP = 'notesapp';
const SET = 'main';
const keys = { a: await generateDeviceKeys(), b: await generateDeviceKeys() };
const keySource: KeySource = {
  keyFor: (device) =>
    device === 'a' || device === 'b' ? keys[device].signing.publicKey : undefined,
};

// Replicas are immutable values; every write returns a new one.
const first = write(emptyReplica('a'), 'notes', 'n1', { title: 'Hello' });
const second = write(emptyReplica('b'), 'notes', 'n2', { title: 'World' });
if (!first.ok || !second.ok) throw new Error('write refused');

// Sign a device's own changes before they leave it.
const sign = async (replica: Replica, device: 'a' | 'b'): Promise<Replica> =>
  insertSignatures(
    replica,
    await signOwnChanges(APP, keys[device].signing.privateKey, replica, SET),
  );
let a = await sign(first.replica, 'a');
let b = await sign(second.replica, 'b');

// Exchange: open a session, send the messages as JSON, judge and merge what arrives.
const judge = (ownDevice: string) => ({ appId: APP, dataSet: SET, keys: keySource, ownDevice });
const wire = (messages: readonly unknown[]): unknown[] =>
  messages.map((m) => JSON.parse(JSON.stringify(m)));
const sa = startSession(a);
const sb = startSession(b);
let sessionA = sa.session;
let sessionB = sb.session;
a = sa.replica;
b = sb.replica;
let toB = wire(sa.send);
let toA = wire(sb.send);
while (toA.length > 0 || toB.length > 0) {
  const inA = toA.splice(0);
  const inB = toB.splice(0);
  for (const message of inA) {
    const step = await receiveJudged(sessionA, a, message, judge('a'));
    sessionA = step.session;
    a = step.replica;
    toB.push(...wire(step.send));
  }
  for (const message of inB) {
    const step = await receiveJudged(sessionB, b, message, judge('b'));
    sessionB = step.session;
    b = step.replica;
    toA.push(...wire(step.send));
  }
}
console.log(fingerprint(a) === fingerprint(b)); // true: both hold both notes
```

## Inviting a device

An invitation is a link with a one-time code. `checkReply` checks the new device's answer; it keeps **no
state**, so the app has two duties: pass the inviter's _current_ entry (the voucher's `mayInvite` is asked
again; a missing entry is refused as `no-inviter`) and keep a ledger of used invitations (`invitationId`),
otherwise a second device that has the code passes too. A leaked link is valid until the app drops the
`OpenInvitation` it keeps or the invitation expires (24 h). The example below runs as
`tests/trust/invitation-example.test.ts`.

```ts
const options = { appId: 'notesapp', voucher: vouchRoles(['admin']) };

// Inviter: make the invitation; keep `made.open` (store it), send `link` to the new device.
const made = createInvitation(options, adminEntry, 'member', random16Bytes, now);
if (!made.ok) throw new Error(made.reason);
const link = invitationLink('notesapp', 'https://example.org/app', made.invitation);

// New device: read the link, answer with a proof.
const invitation = parseInvitation({ appId: 'notesapp' }, link);
const proof = await invitationProof('notesapp', invitation, myIntroduction);
const text = replyText('notesapp', {
  to: invitation.from.device,
  introduction: myIntroduction,
  proof,
});

// Inviter: check the answer with its current entry and the app's ledger.
const used = new Set<string>(); // persisted by the app
const ledger = { has: (id: string) => used.has(id) };
const check = await checkReply(
  options,
  made.open,
  myId,
  parseReply(options, text)!,
  now,
  adminEntry,
  ledger,
);
if (check.ok) {
  // addDevice(...), then mark the invitation used in the same step:
  used.add(await invitationId(made.open));
}
```

## Install and test

```bash
npm install
npm test
npm run typecheck
```

Security reviewers: start with [docs/review-guide.md](docs/review-guide.md) (threat model, claims mapped to code and tests, known limits, open questions).

Security reports: see [SECURITY.md](SECURITY.md). Changes: [CHANGELOG.md](CHANGELOG.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).

Bug reports and ideas: [GitHub Issues](https://github.com/tobiasheinrichfaska/device-sync/issues).

## License

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)

This project is licensed under the **GNU Affero General Public License v3.0** (AGPLv3).
You are free to use, modify, and distribute this software under the terms of the AGPLv3.
If you use this software to provide a network service, you must make the full source code
of your modifications available to users of that service.

**Commercial License:** If you wish to use this software in a closed-source or proprietary
product, a commercial license is available. Contact: tobias.a.w.heinrich@gmail.com

See [LICENSE](LICENSE) for the full AGPLv3 text.
See [LICENSE_COMMERCIAL.md](LICENSE_COMMERCIAL.md) for commercial licensing terms.
