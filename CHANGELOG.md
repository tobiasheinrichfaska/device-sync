# Changelog

## 0.0.0 (unreleased)

Not published to npm and not security-reviewed by a human. First extraction of the shared
device-to-device sync technology. Layers:

- `core`: canonical JSON, check values, device keys, low-s signatures, end-to-end session, encrypted
  file, sealed envelope for several readers, key export
- `log`: signed gapless change log with hash chain, merge, strict parsers, partial exchange sessions,
  snapshots and catch-up, hold-back approval, derived office review, stored replica reader
- `trust`: device list, derived trust, meeting code, invitation, removal notice
- `post`: mailbox, per-day exchange, receipts
- `relay`: client for protocol version 1 and revision 2 (admission), strict readers, framing, protocol
  document and language-neutral conformance cases (`device-sync/conformance`)
- `transfer`: fountain QR frames, tone messages, direct connection by exchanged texts
- `push`: ring request, Web Push encryption, VAPID, service worker template
- `browser`: IndexedDB key store, credential store, one listener per tab, camera and audio interfaces
- `group`, `lock`, `sync`, `channel`: group keys, device lock, sync driver over the relay, channel glue

### Behaviour and format changes since the first extraction (still 0.0.0, nothing released)

Anything built against an earlier checkout must be checked against these.

- **`checkReply` last parameter:** it was the inviter's `status` (a `DeviceStatus`), it is now
  `own: { selfRemoved: boolean }`. A TypeScript caller gets a compile error; an untyped JavaScript caller that
  still passes a `DeviceStatus` is refused as `inviter-not-trusted` (it used to be silently not checked).
- **Hooks and guards:** a rejected Promise from `allowFinalDelete`, `fieldRules` or a rights hook is
  swallowed and refused as `invalid-rule-answer` (no unhandled rejection); `allowFinalDelete` that throws
  refuses; `readChanges` of a non-array reads nothing; `recordLockContact` of an unusable state is
  `not-a-state` and a malformed `info` is `bad-input`; camera polling and direct-connection timers clamp their
  delays to 1 ms up to 2^31-1 ms.
- **Gating hooks answer exactly `true`:** `quota` and the `deviceId` predicate (parsers and packet reader) now
  refuse a truthy non-boolean answer such as a `RegExp` match result or a string; return a boolean
  (`=== true`, or `re.test(id)`). The same rule now holds for `roleCounts`, `ApproveAllOptions.select`, the
  function form of the channel selector `channels` and the packet reader's `expectSnapshot`; a throw or a
  Promise from any of them refuses (before, a throwing `roleCounts`, `select` or `channels` threw out of
  the call and a throwing `expectSnapshot` made `readPacket` return `undefined` for the whole packet).
- **Numeric options are clamped:** the relay client's `timeoutMs`, `maxAttempts`, `backoffBaseMs`,
  `backoffCapMs` and `poll` cadence take the default for NaN or an infinite value (`maxAttempts: NaN` used to
  retry without bound) and are clamped to their ranges (timers at most 2^31-1 ms). `resolveFramingLimits`
  takes only safe positive integers (a fractional `partBytes` made frames no assembler took) and
  `resolveLimits` (log) takes only own, safe, non-negative integers like the other layers (a fraction, a
  negative or an inherited member used to be taken).
- **Mailbox cut by day:** when `maxSend` cuts what a peer lacks, the newest days go first (was: the last
  arrived envelopes).
- **`syncOnce` and a hostile relay object:** a throwing or rejecting `collectAll`/`drop`/`deviceId`, a
  non-result or a success of the wrong shape is the failure kind `malformed` in `report.relay` (or
  `not-enrolled` for `deviceId`) instead of a rejection.
- **Invitations:** `checkReply` now requires the inviter's current entry and a voucher (`no-inviter`) and
  takes an `InvitationLedger` of used invitations (`already-used`, `invitationId`); it keeps no state.
- **Hash chain:** the link behind `prev` and the `stand` tips is a hash of the whole signed head (was the
  content check value); the signed text is unchanged; `tests/vectors/chain.json` was extended.
- **Envelope format version 3:** key commitment `kc` in the id, 128-bit day check values, new header and
  slot info texts; version-2 envelopes and earlier implementations' bytes are not readable
  (`key-mismatch` for a slot with another key).
- **Group format version 3:** grants and rotation requests are signed (`gkey`, `greq`); same-key entries
  merge (lowest author, united audience); `usable` predicate.
- **Divergence:** `diverged` is reported by exchange-file take and by `SyncReport` (`Divergence`,
  `isDivergenceRefusal`); removing a device does not heal it, rebuilding the replica from the admin's log
  does (`docs/sync.md`). No check was weakened.
- **Lock:** `lockStart` takes `opFloor` so an old operator order cannot be replayed after a restart; new
  codes `created-in-future` and `counter-ahead`; the contact deadline lives only in the lock layer.
- **Push:** VAPID tokens are low-s only (`buildVapid` normalises, `checkVapid` refuses high-s); push body
  cap 4096.
- **Clock:** rate-limit and snapshot windows and the framing sweep survive a clock step back
  (`elapsed()`); the direct handshake still needs a clock that does not jump back.
- **Relay:** kinds `superseded` and `block-rate-limited` added; a redirected answer is refused;
  `storeIfStill` so a renewal never overwrites a newer credential state.
- **Sync driver:** snapshot catch-up (`SyncConfig.snapshot`, `snapshotCadenceMs`,
  `snapshotBackoffMaxMs`, code `snapshot-blocked`); a removal in the middle of a step is no longer
  served; removed devices get one removal notice; `unknown-set` for unregistered sets.
- **Other:** channel names without prototype, fountain `too-many-useless-frames`, `seal-failed`, trust
  removal derivation near-linear for equal-rank targets, new vectors (`session-multibyte`,
  `envelope-random`, `push-extra`), `SECURITY.md`, this file, an API-surface test and a consumer smoke test
  of the packed tarball in CI. `docs/getting-started.md` is a runnable three-device walk-through.
- **Packaging:** `SECURITY.md`, `CHANGELOG.md` and `CONTRIBUTING.md` are in the package; the tests and
  the reference relay server are not (they live in the repository checkout).

Known gaps are listed in [docs/threat-model.md](docs/threat-model.md), [docs/review-guide.md](docs/review-guide.md) and the other documents in `docs/`.
