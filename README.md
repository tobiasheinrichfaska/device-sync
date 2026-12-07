# device-sync

Secure device-to-device data sync for offline-first web apps: a signed, gapless change log per
device, end-to-end encrypted transfer (files, envelopes, sessions), device trust and invitation, a
client for a simple message relay, and Web Push helpers. The package is app-independent: record
shapes, merge rules on a business level, rights, texts and UI belong to your app.

> **Not security-reviewed by a human — do not use for real data.** Many adversarial AI audit rounds have been run (early review rounds on core primitives, log and trust, then session, file, envelope, mailbox, relay, push, transfer and browser, followed by audit rounds over the whole package); every round still found issues. The group, lock, sync, channel, snapshot, approval and review layers have had no review round. See [docs/review-guide.md](docs/review-guide.md), section 8.

**Status: work in progress (0.0.0), not published to npm.** Layers (see
[docs/architecture.md](docs/architecture.md)):

- `core`: canonical JSON, check values, device keys, signatures, end-to-end session, encrypted file, sealed envelope
- `log`: signed change log, merge, judging, exchange protocol with strict parsers, snapshots, approval and review
- `trust`: device list, derived trust, meeting code, invitation, removal notice
- `post`: mailbox for envelopes carried for others, per-day exchange, receipts
- `relay`: client of a store-and-forward relay ([docs/relay-protocol.md](docs/relay-protocol.md)), framing, conformance cases (`device-sync/conformance`)
- `transfer`: QR fountain frames, tone messages, direct connection by exchanged texts
- `push`: ring request, Web Push encryption, VAPID, service worker template
- `browser`: IndexedDB key store, credential store, one listener per tab, camera and audio interfaces ([docs/browser.md](docs/browser.md); 25 opt-in tests in real Chromium, not on real devices or other browsers)
- `group`: shared key per data set, epochs, grants, rotation on removal
- `lock`: contact deadline, signed operator orders (the wipe is only a hook result)
- `sync`: pull rounds over the relay, removal enforced at the transport, mailbox exchange, snapshot catch-up
- `channel`: changes cut into envelopes for named readers

## Quick start

Two devices write, sign and exchange their change logs (this exact code runs in
[tests/readme-example.test.ts](https://github.com/tobiasheinrichfaska/device-sync/blob/main/tests/readme-example.test.ts) (in the repository only)). Which public key belongs to which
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

## Three devices, invitation and sync

The complete path (imports, three devices, an invitation with `checkReply`, the inviter's current entry and a ledger of
used invitations, `addDevice`, and `syncOnce` over a relay) is a runnable program in
[docs/getting-started.md](docs/getting-started.md). Its code blocks are executed by
[tests/getting-started.test.ts](https://github.com/tobiasheinrichfaska/device-sync/blob/main/tests/getting-started.test.ts) in the repository checkout. `checkReply` keeps
**no state**: pass the inviter's _current_ entry and a ledger of used invitations (`invitationId`), otherwise a second
device that has the code passes too.

## Install

The package is **private and not published to npm** (`"private": true`), so `npm install device-sync` does
not work. Use one of:

- **Tarball:** in a checkout run `npm install && npm pack`, then `npm install ./device-sync-0.0.0.tgz` in your
  app. The build runs on `prepare`, so the tarball holds `dist/`, the documents in `docs/`, the conformance case
  files and this repository's top-level documents.
- **Git checkout:** `npm install github:tobiasheinrichfaska/device-sync` (or a local path) builds it on install.

**Consuming the package:** it is ESM-only and resolves through `exports` (no CommonJS `require`, no `node10`
module resolution: use `moduleResolution` `node16`, `nodenext` or `bundler`). The shipped `.d.ts` files use DOM
types (`CryptoKey`, `SubtleCrypto`, ...): add `"dom"` to `lib` in your `tsconfig.json` (or an equivalent
types package), or set `skipLibCheck`.

The tarball does not contain the tests, so `tests/relay/reference-server.ts` (the in-memory relay the tests and the
getting-started example stand in for) is in the repository checkout only. `device-sync/conformance` ships the runner
and the case files to test your own relay server.

## Develop and test (repository checkout)

```bash
npm install
npm test
npm run typecheck
```

`npm test` and the files it runs exist in the checkout, not in the package.

Security reviewers: start with [docs/review-guide.md](docs/review-guide.md) (threat model, claims mapped to code and tests, known limits, open questions).

Security reports: see [SECURITY.md](SECURITY.md). Changes: [CHANGELOG.md](CHANGELOG.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md). (All three ship in the package; the GitHub copies are the current ones.)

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
