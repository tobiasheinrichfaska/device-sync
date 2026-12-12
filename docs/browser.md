# Browser layer: key storage, one listener per device, camera and audio

**New, not yet reviewed, and only exercised in real Chromium by the opt-in `npm run test:browser` suite (25 tests, headless, no real camera, microphone or other browsers).** This document says what `src/browser/` builds,
what it does not protect, and the numbers and codes the tests hold the code to
(`tests/browser/docs.test.ts`). Everything was tested against small fakes written for this repository (an
in-memory IndexedDB, a Web Locks manager, a broadcast channel, a virtual clock, a `MediaDevices` with counted
tracks). Apart from the opt-in real-Chromium suite, no Chrome, Firefox or Safari was involved; where this text says what a browser does, it says what
the specifications say, not what was observed.

The layer touches no global at import time. Every browser API is a parameter: an `IDBFactory`, a lock manager
(`navigator.locks`), a `BroadcastChannel`, a timer pair, a clock, a `MediaDevices`. Compile-time checks in
`tests/browser/fake-idb.test.ts` show that a real `IDBFactory` and `IDBDatabase` fit the structural types used
here. Every function answers `{ ok: true, value }` or `{ ok: false, reason }`; the reason is a code, not a
sentence.

## What is built

| Part                                               | What it does                                                                                                                                                                                                                                        |
| -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `openKeyStore(idb, { name })`                      | opens one IndexedDB database with one object store and returns a `KeyStore`                                                                                                                                                                         |
| `KeyStore`                                         | `getKeys`/`putKeys` (the device's key pairs), `getText`/`putText` (small named texts), `remove`, `wipe`, `close`, `isOpen`                                                                                                                          |
| `readRecord(value, kind)`                          | the strict reader of one stored value (exported so tests and migration code can use it)                                                                                                                                                             |
| `KeyStore` (group state)                           | `getWrapKey`/`putWrapKey`/`putWrapKeyIfAbsent` (a non-extractable AES-256-GCM key; the last is one atomic `add`, used by `loadOrCreateWrapKey`, so two tabs agree on one key), `getSealed`/`putSealed` (a sealed text up to `sealedMax` characters) |
| `generateWrapKey()`, `loadOrCreateWrapKey(store)`  | the wrap key of the group state: `extractable: false`, usages encrypt and decrypt, kept in the store                                                                                                                                                |
| `putGroupState`, `getGroupState`                   | seal and store, load and open the group state of one data set (one record per data set)                                                                                                                                                             |
| `relayCredentialStore(store)`                      | the `CredentialStore` the `RelayClient` expects, on top of one text record                                                                                                                                                                          |
| `createSingleListener({ name, locks \| channel })` | one tab per app and device is "the listener": Web Locks when there are any, a heartbeat election over a channel when there are not                                                                                                                  |
| `leaderStart`, `leaderTick`, `leaderMessage`, ...  | the pure state machine behind the channel election (no clock, timer or channel in it)                                                                                                                                                               |
| `streamSource`, `cameraSource`, `microphoneSource` | adapters over `MediaDevices` that map errors to codes and always stop every track                                                                                                                                                                   |
| `CameraSource`, `AudioSource`, `AudioSink`         | the narrow interfaces the later `transfer` layer will use (no QR or tone coding here)                                                                                                                                                               |
| `readCameraFrame`, `readSamples`                   | strict readers of a camera frame (RGBA, whole dimensions) and of audio samples (finite, in [-1, 1])                                                                                                                                                 |

## Key storage

### Schema

One database (the app chooses its name), schema version 1, one object store `records`, key = the name of the
record. Every value is a plain object with a version member:

- `{ v: 1, kind: 'text', text }`: a text of at most 8 192 characters (device id, relay credential, ...).
- `{ v: 1, kind: 'keys', signing: { privateKey, publicKey }, agreement: { privateKey, publicKey } }`: the
  `DeviceKeys` of the core layer, stored as structured-cloned `CryptoKey` objects.
- `{ v: 1, kind: 'sealed', text }`: a sealed text of at most 16 777 216 characters (the group state at rest).
- `{ v: 1, kind: 'wrapkey', key }`: one non-extractable AES-256-GCM `CryptoKey`.

Names are 1 to 100 characters of `A-Z a-z 0-9 . _ : -`, not starting with a punctuation character. The names
this package's callers use are in `RECORD_NAMES`: `device-keys`, `device-id`, `relay-credential`, `group-wrap-key`.

### Reading is strict and never throws

A value that is not exactly a record of this schema is answered with a code, never an exception and never a
guess: not an object or with a foreign prototype, a member too many or too few, a version that is not 1
(`unsupported-version` for a higher one, `corrupt` for anything else), an unknown `kind`, a text over the
limit, a key that is not a P-256 key of the right kind and usage, or a private key that **is extractable**
(`corrupt`: a key that can be exported is not what this layer ever wrote). A record of the other kind is
`wrong-kind`. The record is left as it is: the app decides whether to `remove` it and enrol again.
`putKeys` refuses what `readRecord` would refuse (`bad-value`, `extractable-private-key`) and writes nothing.

An answer for a write comes **after the transaction has committed**, not after the request: a quota error
shows up at commit time and must not be reported as a success.

### Structured-cloned keys, not JWK: what the app gains and loses

`generateDeviceKeys` (core layer) makes private keys with `extractable: false`. This layer stores the
`CryptoKey` objects themselves (IndexedDB structured-clones them) and refuses to store an extractable private
key.

- **Gained:** no script, including an injected one, can read the private key bytes (`exportKey` rejects). The
  key never exists as text, so it cannot end up in a log, a crash report, a backup file or the clipboard.
  The key stays usable for exactly what it was made for: signing (ECDSA) and `deriveBits` (ECDH).
- **Lost:** **no backup and no export.** A device's identity cannot be copied to another device or restored
  from a file. A lost or cleared store means the device is gone (see "A vanished key store" below). This is
  the intended trade for this package: a device is a device; a new device gets a new id and is introduced
  again by the trust layer.

### What IndexedDB protects and what it does not

- **Same origin, any script.** Every script of the page's origin, including an XSS payload, can **use** the
  keys for as long as the page runs: it can sign as the device and derive shared secrets. It cannot export
  them. Non-extractable is a barrier of the API, not a vault: the key material is in the browser's profile on
  disk, and malware with access to the profile or the logged-in session is out of scope.
- **No encryption at rest by this layer, except for the group state** (see "The group state at rest"). The
  relay credential and the device id are texts in the same database. The credential is an access token of a few hundred characters; whoever reads the origin's
  storage reads it. Keep it short-lived (the relay renews it) and rely on the device's own disk encryption.
- **Other origins cannot read it**, subdomains included (IndexedDB is per origin).
- **The browser may delete it.** Storage is "best effort" unless the app asks for persistence
  (`navigator.storage.persist()`, not done here): it is cleared under storage pressure, by the user, in
  private windows when they close, and by some browsers after about 7 days without a visit to the site
  (script-writable storage in Safari). The app must treat a store that is gone as normal.
- **Private mode.** Some browsers refuse IndexedDB there or throw a `SecurityError`; the answer is
  `unavailable`. The app should say so instead of running without a store.

### The group state at rest

The group layer's state holds raw 32-byte keys (`docs/group.md`, "The state at rest"). The app does not store
its text as plain text: `loadOrCreateWrapKey(store)` returns `{ ok: true, value: { key, created } }`, where `key` is a non-extractable
AES-256-GCM `CryptoKey` (`generateKey` with `extractable: false`, usages `encrypt` and `decrypt`; record `group-wrap-key`, kind
`wrapkey`, structured-cloned like the device keys) and `putGroupState`/`getGroupState` seal and open the state
with it. The sealed text is a record of kind `sealed` (`{ v: 1, kind: 'sealed', text }`, up to `sealedMax`
characters), named `group-state:<hash of app and data set>` (the hash input is length-prefixed, so no two pairs of app id and data set name share a record), one per data set. The reader of the key store is
as strict as for the other kinds: an extractable key, another algorithm, an extra member, a record of another
kind are `corrupt` or `wrong-kind`; `putWrapKey` refuses an extractable key (`extractable-private-key`) or
another key (`bad-value`). Records of the new kinds are unknown to an older version of this layer (it calls
them `corrupt`).

- **Protects:** a copy of the origin's IndexedDB or of its storage files without the browser profile's access
  to the key (a backup, a storage dump, a forensic copy of the database alone): the state is ciphertext and the
  wrap key cannot be exported (`exportKey` fails; in a real browser the key is held by the profile's key
  handling, not as bytes in the page).
- **Does not protect:** a script of the origin (it decrypts exactly as the app does), malware with the
  profile or the session, **a rollback** (an older sealed state is valid and opens: whoever can write the
  database can put it back), and metadata (size, time).
- **A vanished wrap key.** `loadOrCreateWrapKey` answers `created: true` when it made a new key. If a sealed
  record of the app already exists, the old key is gone and that record never opens (`cannot-open`): treat it
  as a lost key store for the group keys (delete the record, ask the other devices for grants again). This
  layer never decides that for the app. Calls on one store wait in line and the key is read back after it was
  written, so two concurrent callers (also of two tabs, as far as the store's last write goes) end with the key that
  is really stored.
- Tested on the in-memory IndexedDB (`tests/browser/groupstore.test.ts`) and on the real one, across a page
  reload, with the wrap key refused for export (`tests/real-browser/browser.real.ts`).

### A vanished key store means "device lost"

If `getKeys` answers `{ ok: true, value: undefined }` on a device that had keys before (the app knows it had:
it remembers a device id elsewhere, or the user says so), the keys are gone and **cannot be recovered**.
The app must not generate new keys under the old device id: the old id is known to others with the old keys,
a new pair under the same id is `other-keys` in the trust layer and looks like a forgery. The recovery is
**re-enrolment with a new device id** (new keys, new introduction); the old device is then removed by a
trusted device like any lost device. `wipe` does this on purpose: it clears every record, closes the
connection and deletes the database.

### Failures

| Situation                                             | Answer                                                                                                |
| ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| no `indexedDB`, `open` throws, the open request fails | `unavailable`                                                                                         |
| `open` is blocked by another connection               | `blocked` (a connection that opens later is closed again at once, so it does not block the other tab) |
| the stored database is newer than this code           | `unsupported-version`                                                                                 |
| a database of that name without our store             | `foreign-database` (closed again, nothing written)                                                    |
| the quota is exhausted                                | `quota`; the transaction is aborted and the old value stays                                           |
| another transaction error                             | `aborted` or `failed`                                                                                 |
| another tab upgrades or deletes the database          | this connection is closed at once (`onversionchange`); every later call answers `closed`              |
| a value that cannot be cloned                         | `bad-value`                                                                                           |

`wipe` is final from the moment it is called: the store counts as closed at once, so a write issued after
`wipe()` (also through the credential store) answers `closed` and cannot survive the clear; writes issued
before the call run before the clear. It clears the store first, then closes and deletes the database: the data is gone even if another tab
keeps the delete from finishing (`blocked`); it answers ok when either step succeeded and the failure of the
delete only when both failed. After such a failure the handle stays closed (writes answer `closed`), and
a second `wipe()` tries the delete again; once a wipe has answered ok, later calls answer `closed`.

`wipe()` also works on a store that was closed before (by `close()` or by a version change from another tab):
there is no handle to clear through, so it goes straight to deleting the database, which needs none and removes
every record. It answers ok when the delete succeeded and the failure otherwise (a second `wipe()` tries again).

### The credential store

`relayCredentialStore(store, recordName?)` is the `CredentialStore` of the relay client: `get` returns the
text or `undefined`, `set` and `remove` write. A failure is **thrown** as a `KeyStoreError` with a `code`
(the interface has no result type); `RelayClient` catches it and reports `storage`, and treats an unreadable
credential as "not enrolled". A corrupt record is thrown as `corrupt`, not turned into "nothing there", so
the app can see it.

## One listener per device

Only one tab of an app should poll the relay (and later hold a connection). `createSingleListener` answers
that with `onGain`, `onLose` (each `onLose` follows exactly one `onGain`, also on `release`) and a handle:
`release()` and `isLeader()`. Every app callback (`onGain`, `onLose`, `onError`) and the `clock` is called inside a
try: a throw is reported as `callback-threw` (a failing `onError` is ignored), a rejected Promise is swallowed, and a
clock that throws is an unusable clock (`isLeader()` is false).

### With Web Locks (preferred)

One exclusive lock named `device-sync:<name>`; a tab waits in line, holds it while it leads and releases it
on `release`. The browser frees the lock when the tab dies, so a crashed leader is replaced at once, with no
timeout. A tab that releases before it was granted aborts its request, so it never leads. No `steal`, no
`ifAvailable`: waiting in line is what makes the hand-over automatic. A rejecting lock manager is reported
as `locks-failed` through `onError` and the request is made again after a growing, bounded pause (`retryMs`, doubling
up to `maxRetryMs`; default 1 s to 60 s; both are clamped as the channel path's timer delays are: a finite number of 1 ms up to 2^31-1 ms, anything else (NaN, infinite, not a number) is the default; `timers` if given, else `setTimeout`; reset once the lock is granted; `release`
stops it), so a tab does not stay without a listener for good; one that throws on the first `request` is a result `locks-failed`. Names may not
start with `-` (reserved by Web Locks): `isName` refuses them.

### Without Web Locks: a heartbeat election over a channel

The state machine in `leader.ts` is pure; `listener.ts` connects it to a channel, a clock and timers.

- **Messages:** `beat` (the leader, every `heartbeatMs`), `claim` (with its time), `bye` (the leader lets go).
  A strict reader refuses anything else, including a member too many.
- **Leases.** A leader's lease runs from the send time of its latest beat to that plus `timeoutMs`. It is a
  leader only while the clock is inside the lease (`isLeader()` reads the clock; a frozen tab turns into a
  non-leader by itself). A leader whose timer comes late, or who receives a message after its lease is over,
  steps down **before** it does anything else.
- **Takeover.** A follower claims after `timeoutMs` without hearing anything. A new tab starts as such a
  follower, so the first tab leads after about `timeoutMs + delayMs`. A claim carries the time; the best
  claim is the smallest `(time, id)`. A candidate that hears a better claim, or a beat, becomes a follower;
  a candidate that has waited `delayMs` without hearing either becomes the leader and beats at once. A
  leader answers a claim with a beat. A follower that hears a claim remembers it (`claimHeard`) and does not
  make a second claim on a later `bye`.
- **Release.** A leader sends `bye`, loses at once and its lease is void. The followers claim at once.

**Assumptions** (the proof sketch is in the head of `leader.ts`; the simulation tests it): all tabs read the
same clock; a message reaches every tab within `delayMs` and messages of one sender arrive in order; a
timer runs at most `lateMs` late; the ids are unique. The configuration is refused (`bad-config`) unless
`timeoutMs > heartbeatMs + delayMs + lateMs` and `timeoutMs > 2 * delayMs + lateMs`. Under them there are
never two leaders at the same instant, as `isLeader()` sees it. The result:

| Event                             | Replacement                                                |
| --------------------------------- | ---------------------------------------------------------- |
| released leader                   | a new leader within `2 * delayMs + lateMs`                 |
| crashed leader (no more messages) | a new leader within `timeoutMs + 2 * delayMs + 2 * lateMs` |
| first tab of an app               | leader after `timeoutMs + delayMs + 2 * lateMs` at most    |

The tests run seeded simulations (joins, crashes, releases, pauses of 0 to 9 s, timers first or messages
first on resume, delays at 0, at the bound and in between): 400 schedules for each of three variants, plus
targeted cases, and show that the simulation sees a violation when the network is slower than the stated
bounds.

**What it does not do.** A tab paused for longer than the bounds (for example a background tab whose timers
the browser throttles to one a minute) can lose the lead and win it back later: safe, but the app sees
`onLose` and `onGain`. Tabs with wrong clocks or a delay beyond `delayMs` break the assumptions; two tabs with
the same id break the order of claims. A clock that **steps back** is handled only
where it can be seen: a leader whose lease starts after `now` has no valid lease (`isLeader()` is false), steps
down at its next tick or message before it answers anything, and a candidate whose claim lies in the future drops
it, a follower counts silence from `min(lastSeen, now)`; so a stale leader (a clock one day back) never overlaps a
new tab and no timer is set a day ahead. A step back that leaves the lease start at or before `now` is not seen (the machine keeps no
earlier clock reading): that lease is believed for up to the size of the step longer than `timeoutMs`. **A clock that is not a finite number is unusable**: the machine ignores such a reading (no claim, no beat, no state change; a start gives a follower whose silence counts from the first usable reading), `isLeader()` is false, and the listener asks again after one heartbeat. Timer delays are clamped to 1 ms up to 2^31-1 ms (in the transfer layer's direct connection `Infinity` is the maximum, `-Infinity` 1 ms, NaN and a non-number the default), so a huge or negative clock difference cannot make a timer storm. Both listener paths clamp their delays (the lock path's `retryMs`/`maxRetryMs` too), and so do the camera polling interval and the direct connection's deadline and `receive` timers in the transfer layer (a delay over 2^31-1 ms would fire at once and spin). A fractional clock reading (`performance.timeOrigin + performance.now()`) is usable: the machine floors it to whole milliseconds before it is used in a claim or a lease comparison, since claims carry safe integers. A follower whose clock stepped back keeps the lower reading as `lastSeen` and takes over `timeoutMs` after it. While the clock is unusable `onGain`/`onLose` may lag (the machine does nothing until a usable reading comes), so an app must act only on `isLeader()`, which is false for such a reading, never on the callbacks alone. Prefer Web Locks; this is the fallback. A new tab does not ask "is
there a leader": a paused leader would not answer while its lease still ran.

## Camera and audio

`CameraSource.start(onFrame)` and `AudioSource.start(onSamples)` resolve to `{ ok: true }` or a code;
`stop()` ends everything. Nothing here encodes or decodes a QR code or a tone.

`streamSource` is the one adapter under both: it asks `getUserMedia`, hands the stream to an `attach`
function the caller gives (a video element and a canvas, an audio graph) and always stops every track: on
`stop`, when `attach` throws, and when `stop` came before the permission prompt was answered (the stream
that arrives late is stopped at once and the start answers `stopped`). A camera frame reader or frame handler
that throws never escapes the timer callback (the optional `onProblem` callback is told) and does not end the polling: the next frame is scheduled even then (in a `finally`, after the reader and the handler ran). A track that throws on `stop` does
not keep the others running. `mediaErrorCode` reads only the `name` of the error and maps it:
`NotAllowedError`, `PermissionDeniedError`, `SecurityError` to `denied`; `NotFoundError`, `DevicesNotFoundError`, `OverconstrainedError` to `not-found`;
`NotReadableError`, `TrackStartError`, `AbortError` to `in-use`; anything else to `failed`. A missing
`mediaDevices` or `getUserMedia` is `unsupported`.

`cameraSource` polls a `FrameReader` supplied by the app at `intervalMs` (default 100, at least 10) and
passes on only frames that `readCameraFrame` accepts: integer `width` and `height` from 1 to 4 096 and
exactly `width * height * 4` bytes in a `Uint8ClampedArray`. A frame reader or frame handler that throws never escapes the timer callback and never stops the polling; the optional `onProblem` callback is told `read-failed` or `handler-failed` (not a start result). `readSamples` returns a copy of the buffer it accepts. `microphoneSource` contains a throwing `onSamples` the same way (its optional `onProblem` is told `handler-failed`; the throw never reaches the audio graph) and passes on only buffers that
`readSamples` accepts: a `Float32Array` of 1 to 1 048 576 finite values in [-1, 1] at 8 000 to 192 000 Hz.

Permissions and secure contexts: `getUserMedia` needs HTTPS (or localhost); the prompt and its text belong to
the browser. A page that is not in a secure context gets `undefined` for `mediaDevices`: `unsupported`.

A group state stored under the old record name (before the hash input of `groupStateRecordName` was
length-prefixed) is silently ignored: the reader looks only under the new name, so no state is found and the app asks
for grants again. There is no migration at 0.0.0.

## What is NOT covered

- **Not run in a real browser, except the opt-in real-Chromium suite.** IndexedDB transaction timing, `onversionchange` ordering, structured clone
  of `CryptoKey` in every browser (Node 24 was used for the tests), Web Locks behaviour for frozen or
  back-forward-cached pages, `BroadcastChannel` delivery, `getUserMedia` error names in every browser: all
  per specification, none observed.
- The fake IndexedDB is small (one tick per event, last commit wins between overlapping transactions); it
  checks the cases in `tests/browser/fake-idb.test.ts`, not every rule of the specification.
- No encryption at rest (except the group state), no key backup, no persistent-storage request, no migration of other schemas
  (a database of another version is refused, not converted).
- The credential is stored as text; the layer does not look inside.

## Limits

| Name                 | Value      |
| -------------------- | ---------- |
| `nameMax`            | 100        |
| `textMax`            | 8_192      |
| `schemaVersion`      | 1          |
| `recordVersion`      | 1          |
| `sealedMax`          | 16_777_216 |
| `frameSideMax`       | 4_096      |
| `samplesMax`         | 1_048_576  |
| `frameIntervalMinMs` | 10         |

## Leader defaults

| Name          | Value (ms) |
| ------------- | ---------- |
| `heartbeatMs` | 1_000      |
| `timeoutMs`   | 4_000      |
| `delayMs`     | 1_000      |
| `lateMs`      | 1_000      |

The defaults satisfy both conditions on the timing (4 000 is above 3 000 for each).

## Codes

Each code is a `reason` (or a code of `onError`). The test checks that every code listed here exists in the
source and every code the source writes is listed.

| Function                            | Codes                                                                                                                                       |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `openKeyStore`                      | `bad-name` `unavailable` `blocked` `quota` `unsupported-version` `aborted` `closed` `bad-value` `foreign-database` `failed`                 |
| `KeyStore` (every method)           | `bad-name` `bad-value` `extractable-private-key` `corrupt` `wrong-kind` `unsupported-version` `quota` `aborted` `closed` `blocked` `failed` |
| `createSingleListener`              | `bad-config` `no-mechanism` `locks-failed`                                                                                                  |
| `onError` of the listener           | `locks-failed` `channel-failed` `callback-threw`                                                                                            |
| `leaderConfigProblem`               | `bad-config`                                                                                                                                |
| `generateWrapKey`                   | `unsupported` `failed`                                                                                                                      |
| `putGroupState`, `getGroupState`    | every `KeyStore` code, and the sealing codes of `docs/group.md` (not `quota`-specific)                                                      |
| `start` of a camera or audio source | `denied` `not-found` `in-use` `unsupported` `failed` `stopped` `bad-config`                                                                 |
