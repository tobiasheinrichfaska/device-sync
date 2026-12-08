# Changelog

## 0.0.0 (unreleased)

- trust (audit 67): authority to remove and to cause a key conflict comes from the trust after the removals, not from the potential trust P: a device acts in the rank-by-rank removals only when it is reachable from the roots by a chain that passes no device removed by a lower rank (and the removal counts only when the remover is reachable avoiding the target and those devices), and the key-consistency rule counts only writers that vouch in T0 (rule 1 run again without the removed devices); a puppet a compromised voucher entered can no longer remove an honest device (even one met in person) or make it `key-conflict` once the voucher is removed by a lower rank; a voucher that was not removed vouching for it again gives the authority back; kept: rank-by-rank removal without id tie-break, removals persisting after the remover's removal by the same or a higher rank, removed devices checkable, P only grows (`docs/wire-format.md` rules 3 and 4, `docs/threat-model.md`, `docs/sync.md`); the independent reference in `tests/trust/reference.test.ts` follows the new rule text; `tests/trust/audit67.test.ts`
- relay/transfer (audit 67): the retry hint of an error kind is a floor: `backoffCapMs` bounds only the exponential backoff, so a low cap no longer makes the client retry faster than the kind's hint (`docs/relay-protocol.md`); `DirectConnection.send` copies the message when called (the queued send used to read the caller's buffer later, so a buffer reused right after the call sent other bytes); `tests/relay/audit67.test.ts`, `tests/transfer/audit67.test.ts`
- sync/browser (audit 66): a snapshot packet received while `SyncConfig.snapshot` is unset is noted as `snapshot-disabled` as the docs say (it was `stale-round`, because no snapshot is awaited); `microphoneSource` (any `streamSource`) no longer passes values emitted after `stop()` to the handler; `tests/sync/audit66.test.ts`, `tests/browser/audit66.test.ts`
- log/trust/channel/docs (audit 65): `catchUp` puts the changes it takes into causal order (`causalOrder`, `mergeRetained(..., keepOrder)`), so a live caught-up replica answers a change whose `knew` names a device sorting later in one session (before, `pruneAnswer` held it and the rest of its author back, one session per device of the chain); `removeDevice` writes the removal into a hidden (soft-deleted) entry too (the derivation ignores hiding; `renameDevice`/`setDevicePrivate` still answer `not-entered` there, documented, and `listDevices` hides entries that may still be trusted); the default `relayId` predicate refuses lone surrogates and `addDevice` answers `bad-relay-id` for a value the log would refuse (lone surrogate, over 2000 characters) instead of `write-refused`; `sealChannel` counts the whole stand in the size budget and answers the new code `stand-too-large` when the stand leaves no room (about 80 to 140 devices at the default limit; the stand is not cut down because the reader reports it as the author's stand); docs: the lock `clock-differs` check compares the peer's clock with the server time for a `remote` lock, `ignored-message` also counts an unservable `want`; `tests/log/audit65.test.ts`, `tests/trust/audit65.test.ts`, `tests/channel/audit65.test.ts`
- log (audit 64): the per-field last write of a device is the one with the highest `seq`, not the last in log order (`IndexEditor.addSet`, `condense`), so a stored replica with a `base` whose log order is not seq order gives the same notices, `knew` and condense output as the live replica; `needsSnapshot`/`servableTo` block a peer only when it lacks a change below the base (`seen + 1 < base`; the change at the base is held and served); comments on `Change.prev` and stand tips say "link"; `tests/log/audit64.test.ts`
- sync (audit 63): `makeExchangeFile` looks the stand memory up by own members only (`ownEntry`), so a memory read back with plain `JSON.parse` and a data set named like an `Object.prototype` member (`constructor`, `toString`) no longer makes it throw; `tests/sync/audit63.test.ts`
- relay/sync/group (audit 62): `possessionValue` returns undefined (local kind `signer-failed`, nothing sent) when the time in seconds has more than 12 digits (a clock in microseconds or beyond; the relay answered fatal); `purge` in the sync step notes `recipient-not-trusted` for a file queued to a device that left the roster also when the device had peer state (the peer loop used to delete the outbox silently; a notice for a device that may be told is now kept in that case too); `maxGrantChars` covers four ids full of escapes outside the audience (`4 * (2 * MAX_DEVICE_ID + 2)` plus 400 framing), so `parseGrant` reads every grant `rotateGroup` makes under custom limits; `tests/relay/audit62.test.ts`, `tests/sync/audit62.test.ts`, `tests/group/audit62.test.ts`
- group/sync/docs (audit 61): `issueGrants` no longer forwards a key whose author is removed (`acceptGrant` refuses it as `author-removed`; the audience used to grow, so the recipient was never reported as missing); the recipients are answered in `skipped` and the call grants nothing, rotate instead; `rotateAfterRemoval` on a state without any key answers `no-key` (was `not-lead`); `copyList` comment says it cuts a long list; `tests/group/audit61.test.ts`
- relay (audit 60): `FrameAssembler` completes a single-part payload at once without touching the sender, buffer and eviction limits (before, such a payload could push out another sender's incomplete transfer, be refused `buffer-full` when the buffer was full, or `sender-full` at the sender's own cap); `tests/relay/audit60.test.ts`
- lock/trust/docs (audit 59): a `remote` lock needs the device-clock reading (`lockStart` without `local` and `recordLockContact` for the lock's own source without `local` answer `bad-input`; the server's time was taken for the device clock, so a server clock ahead gave a false `clock` lock); `createInvitation` answers `too-large` when the link would pass the reader's cap, `invitationLink`/`replyText`/`signMeetingCode` throw for text/bytes the readers refuse for size; `addDevice` answers `bad-keys` (not `bad-name`) for malformed or equal keys; `tests/lock/audit59.test.ts`, `tests/trust/audit59.test.ts`
- lock/trust/docs (audit 58): `readLockOrder` requires `sig` to be the canonical base64url of 64 bytes, so a signature of the right length but wrong characters is refused by the reader before `applyLockOrder` asks the app's keys; `rememberDevice` validates the met introduction (`bad-name`, `bad-introduction`) and `renameKnown` leaves the list unchanged for a name the list reader would refuse; lock: a tighter check against a held-back answer with a clock set back to match its lag breaks pinned recovery tests, so NOT changed, documented in `docs/lock.md` and `docs/threat-model.md` and pinned; `docs/sync.md` `maxMessagesPerStep` wording; `tests/lock/audit58.test.ts`, `tests/trust/audit58.test.ts`
- log/docs (audit 57): the erased change of a rejected write is withheld by `answerFor` whether or not `Replica.approval` is set (a stored and read replica drops an empty approval state, and the change used to be forwarded, so receivers refused the session as `redacted-without-deletion`), and `missingFor` (used by `sealChannel`) leaves it and everything later of its author out; `docs/review-guide.md`, `docs/browser.md`, `docs/channel.md` brought in line with the transfer, group, sync, revision 2 and real-Chromium state; `tests/log/audit57.test.ts`
- log/channel/relay/docs (audit 56): `readReplica` with a `base` puts the stored log into causal order before `mergeRetained` (new optional `keepOrder` argument; the device-sorted log made `pruneAnswer` hold back dependent changes, a chain of N devices needed N sessions), `openChannel` reports the real envelope id of a text envelope in `waiting`/`rejected` and takes `limits` (raised envelope limits round trip with `sealChannel`; docs say the receiver's `log.maxChanges` is a separate cap), `repeatBlocks().open` counts every due entry (not capped at `perRound`), conformance: cases for the proof time (360/361), founder ticket time (3660/3661), push endpoint (900/901), authorisation header (1024/1025) and encrypted push (4096/4097) with a new step member `request.alignMs`; 81 version-1 cases (41 broken variants of the reference server) and 59 revision-2 cases (17); the per-hour limits are not pinned; the real relay passes all of them; `tests/audit56.test.ts`
- channel/push/relay/lock/docs (audit 55): `sealChannel` checks the channel name (`bad-channel`, same text rule as `sealEnvelope`) and the day (`bad-day`) before anything is signed, so a refused call leaves the replica unsigned; `vapidAudience` refuses a host whose last label is all digits or `0x` hex (a URL parser reads it as an IPv4 address) and any endpoint whose parsed origin differs from the audience; `poll` cleans the list an `ask` hook answers (valid distinct ids, the first 200) instead of ending with a fatal `bad-argument`; docs: group request payload bound 1512 (`MAX_REQUEST_CHARS`), a framing repeat is ignored only while the transfer is incomplete, a counted contact does not lift a clock lock of a `device` lock with `revive` while the clock reads below the high-water mark (fails safe, pinned); `tests/*/audit55.test.ts`
- sync/browser/transfer/trust/core/log/docs (audit 54): the sync report is no longer `busy` for ever because of a peer that is absent: `again` (a follow-up ask is wanted) counts only for a peer the relay says is present now (the next ask waits for its return anyway), so after a timed-out round to an absent peer the step recommends the idle cadence; `rememberStand` with `maxPeers` below 1 returns the memory unchanged (a memory read with the same bound is accepted); `KeyStore.wipe()` on a store closed before (by `close()` or a version change) goes straight to deleting the database instead of answering `closed`, so no record stays; `handshakeConfigProblem` requires `setupMs` of at least 2 (the candidate wait must stay below it; `createDirect` and the machine agree); `openSession` answers `bad-own` for an ephemeral pair whose public point cannot be read (before: `own-hello-mismatch`); `createInvitation` answers `bad-time` when `now` plus 24 h is no count; a final deletion counts the heads of all fields of the record against `maxDevices` (kept, documented in `docs/wire-format.md` and pinned by a test: naming fewer would let a deletion erase writes it did not know); docs: mailbox pruning wording and `maxExchangeEnvelopes` (sends the newest N the peer lacks, announces the ids of the whole mailbox) in `docs/sync.md` and `src/sync/limits.ts`, review rule 7, the stale count of review rounds in README, SECURITY and review guide; `tests/sync/audit54.test.ts`, `tests/browser/audit54.test.ts`, `tests/transfer/audit54.test.ts`, `tests/trust/audit54.test.ts`, `tests/core/audit54.test.ts`, `tests/log/audit54.test.ts`, `tests/sync/audit54-stand.test.ts`
- log/lock/group/relay/transfer/browser/docs (audit 53): a device's `clock` must rise with its number: judging refuses a change whose clock is not above its predecessor's (`bad-clock`, held or earlier in the batch; also an unreadable snapshot with non-rising retained clocks and a stored replica that is not read) - chosen over making `condense`/`review` use the (clock, device) winner because honest clocks (`max seen + 1`) always rise, no vector or test needed more, and it also stops a checkable device from blocking snapshot onboarding; `write` measures the signed change (check value and signature) against `maxMessageChars`; `recordLockContact` for another source without an explicit `local` takes no clock reading from the peer-claimed time; `rotateGroup` seals first and names only the recipients that really got a grant in the audience (like `issueGrants`), `bad-own`/`too-large` refuse the whole `rotateGroup`/`issueGrants` call (`too-large` is a new code), `acceptGrant` answers `self-removed` for a removed device; `FrameAssembler` refuses a first part over `maxPayloadBytes` (`too-large`); the default `gatherWaitMs` of `createDirect` stays below a short `setupMs`; `microphoneSource` contains a throwing `onSamples` (`onProblem('handler-failed')`); `tests/audit53.test.ts`, `tests/group/audit53.test.ts`
- log/trust/group/push/docs (audit 52): `Replica.base` and the stored-approval filter use `own` lookups and `mergeRetained` builds `base` prototype-less (a held approval of a device named `toString` was dropped on store and read); `rememberDevice` answers `bad-since`/`bad-check-code` for a new entry the list reader would drop; `createInvitation` and `signMeetingCode` floor a finite fractional clock, `createInvitation` answers `bad-time` for an invalid one; `issueGrants` names only recipients that really got a grant in the key audience (a skipped one stays in `needsRotation.missing`); `buildRingRequest` answers `subject` when a long subject makes the VAPID header too long; docs: equivocation is a divergence, not a strike, `openKeyStore` codes; `tests/audit52.test.ts`
- sync/group/transfer/log/relay/docs (audit 51): `makeExchangeFile` answers `too-large` instead of making a file `takeExchangeFile` always refuses as `bad-payload` (a set needing more than 64 pieces, e.g. a record written thousands of times and then finally deleted); `decryptGroup` takes the same optional `trust` and `usable` as `encryptGroup` and computes `current` with the same chooser; `readDirectText` refuses a byte order mark in front of the description (`ignoreBOM`), `sendTimeoutMs` is clamped like every other timer delay, `addressKind` no longer trims, `readSnapshot` refuses the producer names `constructor`, `__proto__`, `prototype`, a stored v1 credential text must carry the end day of its access as v2 does (`until`); docs: smallest envelope is about 1000 characters, not 1028; tests for `allowFinalDelete` and `receiveJudged` with a key learned inside the batch; `tests/*/audit51.test.ts`
- log/group/relay/trust/sync/transfer/lock/docs (audit 50): rule hooks (`mayWrite`, `allowFinalDelete`, `fieldRules`) see the state before the batch also for changes that waited for a key (before: the half merged batch); `issueGrants` gives every recipient one audience naming all recipients; `readUpgradeAnswer` and the access readers refuse an end that is no calendar day instead of storing it (or throwing); `invite({ role })` refuses an `e2` carrying another role; `parseMeetingCode` and the other trust parsers refuse a leading byte order mark; `makeExchangeFile` chooses envelopes like the relay exchange; `acceptOffer`/`acceptAnswer` after `close()` or a failure answer the closed/failed reason before touching the peer; `applyLockOrder` uses the full state guard (`not-a-state`); docs: `openSession` throws an `Error` for an invalid app id, browser record names and camera loop text, sync rate windows; `tests/*/audit50.test.ts`
- trust/transfer/group/docs (audit 47): `checkReply` answers `bad-proof` for an invalid `appId` before any hook or ledger is asked (before: threw); tone plans need `amplitude <= 1` and finite non-negative `minSnr`/`minPower` (`bad-rate`); the contract sentences list every driver that answers a code for an invalid app id; comment and docs of `issueGrants` `which: 'current'` made exact; `tests/audit47.test.ts`
- channel/relay/transfer/docs (audit 46): `sealChannel` answers `bad-input` for an invalid `appId` (before: `crypto-failure` when something had to be signed, ok otherwise); `noteBlock` at `9999-12-31` no longer stores an unreadable `until` (day arithmetic clamps at the last day); tone plans with `amplitude <= 0` are `bad-rate`; docs: 31 broken conformance variants (19 faults, 12 wrong limits), handover state numbers; `tests/audit46.test.ts`
- group/log/relay/transfer (audit 45): `acceptGrant`, `openRotationRequest`, `sealRotationRequest` and `issueGrants` answer `bad-input` for an invalid `appId` (before: rejection, or `bad-own` for `issueGrants`); `snapshot()` answers `bad-input` for an unusable `signingKey` instead of rejecting; `RelayClient.enrol(non-object)` and `upgrade(null)` answer `bad-argument`; the tone encoder requires a tone of at least two analysis frames (`2 * frameSizeFor(rate)`, about 43 ms, else `bad-samples`) so what it makes is found by `decodeToneMessage` (the old 16-sample floor was too low); `tests/group/audit45.test.ts`, `tests/log/audit45.test.ts`, `tests/relay/audit45.test.ts`, `tests/transfer/audit45.test.ts`
- lock/transfer/docs (audit 44): lock: NOT changed, documented as an accepted limit (a corrected forward jump and a set-back clock cannot be told apart; the existing boundary test `tests/lock/threat-audit.test.ts` pins a day of tolerance); `synthesizeByte` checks the sample budget like `encodeToneMessage` (`bad-samples`, never a `RangeError`), both refuse a tone under 16 samples; `docs/group.md` states when `parseGrant`, `parseRequest` and `readGroupState` throw `invalid appId` (only for a well-formed text); `tests/transfer/audit44.test.ts`, `tests/group/bad-appid-readers.test.ts`
- transfer/log (audit 43): tone plans with `gapMs: 0` or `fadeMs: 0` are valid again (the audit 42 plan check wrongly required them positive) and the `repeats` cap is 1000 (`TONE_REPEATS_MAX`, was 16), `bad-rate` documented to cover an unusable plan; `snapshot()` answers `bad-input` for an invalid `appId` or `dataSet` instead of rejecting; docs scope the "never throws on an invalid app id" sentence to drivers and predicates (low-level readers and writers throw); `tests/transfer/tone-plans.test.ts`, `tests/log/snapshot-input.test.ts`
- sync/channel/trust (audit 42): `syncOnce`, `makeExchangeFile` and `takeExchangeFile` answer `bad-input` for an invalid `trust.appId` or `trust.dataSet` (state untouched) instead of throwing, `openChannel` skips every envelope for an invalid `appId` and rejects an empty channel name as `bad-body`, `looksLikePacket` and `looksLikeRemovalNotice` return false and `checkMeetingCode` answers `changed` for an invalid app id; writers still throw (documented in `docs/sync.md`, `docs/channel.md`); `tests/sync/bad-names.test.ts`
- transfer/relay (audit 42): `encodeToneMessage`, `synthesizeByte` and the tone readers answer `bad-rate` for a plan with a non-positive or non-finite number (`repeats` 0 or fractional, tone/gap/fade length, steps; before: `RangeError`), `mixOf` returns the empty set for arguments that are no counts instead of throwing; the local relay kinds `network` and `no-credentials` are documented and every `LOCAL_KINDS` entry is guarded by `tests/relay/local-kinds-docs.test.ts`; `tests/transfer/audit42.test.ts`
- group: `rotateGroup` answers `bad-input` for an invalid `appId` instead of throwing (like `encryptGroup`); `tests/group/rotate-appid.test.ts`
- channel/push (audit 40): `sealChannel` answers `bad-author` for a signing key that is no ECDSA private signing key (public key, agreement key, `{}`, `undefined`) before signing, and `crypto-failure` if signing still fails, instead of throwing; `buildRingRequest` answers `endpoint` (not `internal`) when a very long endpoint host makes the VAPID header exceed `ringVapidMax`; `tests/channel/badauthor.test.ts`, `tests/push/ring.test.ts`
- relay conformance runner: a string longer than its `maxLength` fails the step, and the step that sends exactly the documented limit (6291448) no longer accepts a closed connection (only the over-limit steps may close it); log: `rehome` refuses the reserved names `__proto__`, `constructor`, `prototype` as `bad-device` (writing refuses them too)
- relay conformance runner: an empty answer body no longer passes a step that expects a body, and an extra answer member named like an `Object.prototype` member (`constructor`) is flagged as not in the protocol (own-property checks); `tests/relay/conformance.test.ts`
- transfer: the callee of a direct connection waits `answerMs` + `connectMs` (not only `connectMs`) after it made its answer text, so a person who carries the text for more than 15 s no longer finds the callee already failed while the caller still waits
- log/snapshot: `catchUp` also applies an absolute ceiling `SNAPSHOT_COUNTER_MAX` (2^40) to the snapshot clock, retained change clocks (`clock-jump`) and vector entries and retained change numbers (new code `counter-limit`); tests: `tests/log/snapshot-ceiling.test.ts`
- log/snapshot: `catchUp` refuses a snapshot whose clock is more than `MAX_CLOCK_JUMP` past the replica's clock and the highest retained change clock (`clock-jump`); a trusted producer could claim `MAX_SAFE_INTEGER` and make every later local write fail `clock-overflow`; `tests/log/snapshot-clock.test.ts`
- sync: registered data set names that are `Object.prototype` members (`constructor`, `toString`, `valueOf`, ...) no longer find an inherited function as a held replica or set rule (`takeExchangeFile` threw a `TypeError`); registry reads go through `ownEntry`; `tests/sync/proto-setnames.test.ts`
- lock: a contact from another source than the configured one now also runs the clock guard (`lockObserve`), so a set-back clock is recorded in the returned state (`tests/lock/audit7.test.ts`)
- sync: an exchange file whose data set names look like integers (`'7'`, `'2024'`) was refused by its own reader as `bad-payload`; the payload now writes the sets with one `JSON.stringify` (the order `JSON.parse` yields); `tests/sync/file-setnames.test.ts`
- lock/trust (wave 38 follow-up): a remote answer delivered with a device clock set back below the last contact must keep up with the elapsed time the clock guard already saw, else `time-stale` (a held-back old answer can no longer extend a `revive` lock; a corrected forward jump still recovers); `parseKnownList` keeps ONE entry (the smallest canonical spelling) when same-id entries agree on the keys and differ only in role, name, relay id, check code or date, and drops the id only when the keys differ.
- post/trust/relay (wave 38): a mailbox `delivered` record dated more than `FUTURE_DAYS` ahead (a clock that was wrong once) no longer makes the per-day quota permanent, and acknowledgement trimming drops far-future entries first; `parseKnownList` drops a device id whose entries differ in any field (order-independent); `takeInviteReplies` marks a window slide (`slid`) so a second far-ahead call in a row forgets the memory (it used to survive for ever); `repeatBlocks` with a `today` more than 366 days past the plan's newest day counts only 7 days past it instead of erasing the plan
- channel/lock/group/docs (audit 27): `openChannel` pass 1 no longer drops an envelope for `redacted-without-deletion` while a state-refused envelope may carry the deletion (a final deletion behind a grant is taken in every order; `tests/channel/all-orders.test.ts`); a counted `remote` lock contact restarts `local`/`high` from the real clock reading so a `revive` lock recovers after a corrected forward jump (`tests/lock/audit7.test.ts`); group docs state that `encryptGroup` does not refuse after a demotion and `needsRotation` names the removed holders; threat model: exchange-file stand memory is replaced, bounded by `maxRememberedPeers`
- transfer/docs: `DirectConnection.closeReason()` is `peer-closed` only when the channel closes while the connection is open (a close before that is the failure `channel-closed`, no reason); threat model and SECURITY state that callers are trusted code (hostile in-process objects out of scope); `.gitattributes` header neutral
- group (wave 36 follow-up): `issueGrants` no longer adds the issuer to the signers of a key it forwards (a forward is not an endorsement) and `which: 'all'` skips keys only removed devices delivered, so a key planted by a removed signer cannot become preferred through an honest device's re-issue; delivery-path residual documented in `docs/group.md`; `tests/group/reissue.test.ts`
- channel: the `openChannel` retry is a joint fixpoint (gap-waiting envelopes judged together, state-refused ones one by one, repeated together until neither makes progress); it no longer stops when the stateless pass is merely pending, so a gap behind a state-refused envelope is taken in every order; `tests/channel/all-orders.test.ts` (all permutations of both repros)
- relay: `takeInviteReplies` clamps remembered entries from the future to the clock reading and slides the window by less than one window per call (a wrong clock no longer locks a sender out or wipes the per-sender memory); the signer failure counter counts a burst of concurrent calls once; `renew()` after `forget()` starts its own flight; `tests/relay/review6.test.ts`
- trust/log: `parseKnownList` keeps one entry per device id (exact repeats collapse, an id that appears with different keys loses every entry), so trust no longer depends on the list order; `mergeApproved` treats a non-list as no changes and skips entries that are no change, like `merge`; `tests/trust/ids-known.test.ts`, `tests/log/approval.test.ts`
- group: retain for decrypting, prefer for encrypting: `acceptGrant` no longer deletes held keys above an incoming epoch (an honest device removed later loses no data); `dropRemovedSigners` runs only as the last resort when an add or rotation would fail (`too-many-keys`, `epoch-full`, `epoch-jump`); new `preferredKeyFor(state, trust)` (keys with a non-removed signer, else all) used by `needsRotation`, `isRotationLead`, `issueGrants`, the epoch `rotateGroup` continues from and `encryptGroup({ trust })`; `tests/group/retain.test.ts`
- channel/transfer/docs: `openChannel` repeats the state-refused retry while it makes progress (envelopes judged one by one against the growing state, one pass per envelope at most), so a chain of grants gives the same result in every delivery order; `decodeToneMessage`/`createToneListener`/`synthesizeByte` with a plan that is not an object answer `bad-rate` instead of throwing; review guide and threat model name `claimEphemeral` instead of the removed `usedEphemerals`; `tests/channel/chain.test.ts`
- trust/log (hostile in-process input): every strict reader of `src/trust` (`parseIntroduction`, `parseKnownList` (a throwing entry is dropped alone), `parseOpenInvitation`, `readRemovalNotice`, and `isPlain`) never throws on a throwing Proxy, getter or revoked proxy (shared `guarded` in `core/hook.ts`); `write` with a hostile `fields` answers `invalid-value`, `merge` of a non-list or a list of non-objects changes nothing (same pass, no extra loop), `missingFor` of a non-object stand returns `[]`; `tests/trust/hostile-input.test.ts`
- relay (wave 36): the `signer-failed` escalation counts one failure per CALL (after its retry loop), not per attempt, so a short signer or clock hiccup no longer makes the second call fatal; `collect`/`collectAll` copy `ask` once with an index loop and require strings (a sparse array no longer passes) and a hostile `ask` getter or proxy gives `bad-argument` instead of throwing
- core/post (wave 37): `HELD_AHEAD_DAYS` removed again: held items and acknowledgements are never dropped for being dated ahead (a clock reset to 1970 destroyed all carried mail), they expire by their own day plus `postDays`, and items beyond `FUTURE_DAYS` sort last so the caps evict them first; `postStart` carries at most `maxDays` days (current first) so a mailbox of more days no longer makes `readPostMessage` refuse; `keepNewest`, `storeMailbox` and `postStep` `maxSend` use the same order (optional `today` parameter, `prioritisedDays` exported); `base64url` accepts a `Uint8Array` of another realm
- core/post (round 8): `base64url` throws `TypeError` for anything but a `Uint8Array` (a table-driven version had masked numbers silently); mailbox trimming treats items dated up to `FUTURE_DAYS` ahead as current (a peer in a timezone ahead no longer loses against old mail), only items dated further ahead sort last; wire-format and changelog state that envelopes sealed before the slot-list additional-data change (wave 33) are unreadable (`damaged`) though the marker stays `:3`
- relay/transfer (audit): `blockAndNote` with a `today` that is no day is refused as `bad-argument` BEFORE the block is sent (it used to send and silently never plan the repetition), `dueBlocks`/`planFromReports` with a bad `today` do nothing; a signer that fails 5 times in a row (`signer-failed`, reset by a signature that worked) answers class `fatal` so `poll` ends and the app is told, the `reenrol` hook still never runs for it; `DirectConnection.close()` after a failure or an end no longer sets `closeReason()` to `cancelled`
- channel/transfer: `openChannel` judges and merges the envelopes that wait on a gap or a deletion before it retries the `not-allowed` ones (a right granted in a held envelope of the same call gives the same result in every delivery order; refused for good only if the second pass still refuses) and skips copies of one envelope id before the key agreement; `DirectConnection.closeReason()` stays unset after a failed connection (the shutdown's own channel close is not `peer-closed`).
- group/lock (round 7): `acceptGrant` drops removed signers' higher keys only for a key new to the state (a replayed grant of a held key evicts nothing); the lock's `time-stale` check measures against the observed device clock since the last contact, not the clock guard's inflated high-water mark (a `revive` lock recovers after a fixed forward jump).
- relay: `poll` never overlaps `onBatch` handlers (the next collect waits for the previous handler; only the abort ends the wait); `enrol`/`renew` with an already aborted signal answer `aborted` before starting a new flight (no one-time proof burnt); `takeInviteReplies` with an unusable clock returns the reply messages in `rest` instead of consuming them
- log/approval: `mergeApproved` no longer parks an erased change behind a held deletion when another deletion of the same record applies (same call, or a later call where that deletion waits behind the parked change), so the result no longer depends on how a batch was cut; seeded property test over 300 schedules
- post/core (round 7): held mailbox items and acknowledgements dated more than `HELD_AHEAD_DAYS` (365) ahead are dropped on pruning (the wave-33 rule that a wrong clock destroys nothing holds for ordinary skews), and trimming puts items dated after today last so they never evict current mail; `fromBase64url` throws `TypeError` for a non-string again
- relay: a signer that throws or rejects, a signature of the wrong size or an unusable clock is the local kind `signer-failed` (class `retry`) instead of `key-missing`, so the `reenrol` hook no longer burns a one-time proof for a passing fault; `enrol`/`renew` shared flights no longer carry the first caller's abort; `poll` ends on abort when `onBatch` never settles; `invite`, `collectAll` options, `takeInviteReplies`, `planDay` and `repeatBlocks` validate their arguments and never throw
- sync: an asker keeps its asks to one peer below the answerer's `maxAsksPerWindow` (margin 2), so busy honest devices no longer lose rounds to silent `ask-rate-limited` drops; channel: `openChannel` retries an order-dependent `not-allowed` after the other envelopes of the call are merged and takes the same envelope once per call
- core/post (round 6): the "one pair, one session" guard is keyed by the ephemeral public point in a bounded process-wide set (a `structuredClone` of the same private key is refused as `ephemeral-reused`; `src/core/ephemerals.ts`); the envelope content is now bound to the whole slot list (AES-GCM additional data = header, `|`, SHA-256 digest of the slots in wire order; format change at 0.0.0, version marker stays `:3`, vectors `envelope.json` and `envelope-random.json` regenerated, reference updated), so a keyless carrier overwriting, adding, dropping or reordering a slot gets `damaged` for every untouched reader instead of a valid copy under a new id; `base64url`/`fromBase64url` are table driven and linear (32 MiB in about 0.1 to 0.2 s instead of 4 to 6 s, same strictness); `applyReceipts` cap keeps the freshest acknowledgements; `pruneMailbox`/`postStart` no longer drop held items dated ahead (a wrong clock is not destructive, intake still refuses them); an acknowledgement day is clamped to `9999-12-31`; an unusable `postStep` `maxSend` sends nothing; wire-format doc: a clock step-back does not restart the supplier quota
- lock: a `remote` answer whose server time lags more than a day (or `skewMs`) behind the device clock's elapsed time since the last contact is refused as `time-stale` (a kept-back genuine answer no longer renews the deadline); group: `dropRemovedSigners` drops keys only removed devices delivered, `rotateGroup` and `acceptGrant` use it when the state is full (a compromised signer's planted epochs no longer block the rotation after its removal); browser: a pending media start ended by `stop()` is `stopped` also when the browser refuses, a non-stream answer is `failed`; push: the service worker template refuses a host with an empty label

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

- **Log exchange:** the answer to a stand (`prune` in `src/log/protocol.ts`, now exported as `pruneAnswer`) cuts a
  chain of erased changes and deletions in linear time (a worklist with per-record deletion counts and a
  per-device cut position) instead of one full pass per link (8000 crafted changes: seconds before, tens of
  milliseconds now); which changes are sent is unchanged (`tests/log/prune.test.ts` compares it with the old
  passes on 30000 random logs).
- **Relay client:** every awaited external step of a public call (`store.get`/`set`/`remove`, the signer's
  `sign`, the `reenrol` and `onBlocked` hooks, a custom `sleep`) is raced against the caller's abort signal and
  one shared budget of `timeoutMs` per call, so a step that never settles ends the call with `timeout`,
  `aborted`, `storage` or `key-missing` instead of hanging it; the store write queue abandons a write after
  `timeoutMs` so later writes are not blocked for ever (the abandoned call may still complete later). A
  `signal` option that is not an abort signal (`'x'`, `{}`, `5`, `{ aborted: false }`) is `bad-argument`
  for every call including `poll`, no longer a `TypeError`.
- **Relay client, late store writes:** the compensating write for a store write that landed after the call
  gave up on it (wave 30) is removed again: it could resurrect credentials after a returned `forget()`, was
  never retried, and in several tabs could delete another tab's newer credentials. Back to the bounded queue:
  an abandoned write may land later and the client does not compensate; no guarantee after an abandoned
  write. An app that needs one serialises its store access itself or uses a store with transactions (the
  shipped IndexedDB store orders its transactions; only custom stores that settle writes late are affected).
  `hasUnsavedCredentials()`/`saveCredentials()` unchanged. Test `tests/relay/client-late-write.test.ts`
  pins this.
- **Sync driver, refused peers:** a peer and set whose rounds are refused as `forged` (anything but
  `forged:own-history`) twice in a row are asked again only after a doubling wait (`refusedFreeRounds` 2,
  `refusedBackoffMs` 10 s, `refusedBackoffMaxMs` 10 min); a round without refusal clears it. New limits.
- **Sync driver, refused-round back-off:** a strike is counted for every integrity refusal (`bad-check`,
  `bad-signature`, `bad-prev`, `unsigned`, `unknown-member`, `equivocation`) whoever the change claims to be
  from (the named device is only the claimed author, so a peer that tampers with a genuine change of a third
  device is still struck). A policy refusal (`not-allowed`, `delete-not-allowed`, `never-erase`, `field-rules`,
  `redacted-without-deletion`) that names a third device costs the relaying peer no strike. The back-off holds
  back the ordinary ask only; a wanted snapshot is not delayed by it. `docs/sync.md`, tests in
  `tests/sync/refused-backoff.test.ts`.
- **Transfer, `drain()`:** a channel that is not open with unsent data (`bufferedAmount` above 0), or a queued
  send that failed because the connection closed or the send threw, now answers `closed` / `send-failed` instead
  of `ok`; a closed channel with nothing unsent stays `ok`. Tests in `tests/transfer/direct.test.ts`.
- **Docs:** the reason codes `wrong-keys`, `session-changes`, `session-chars`, `count-mismatch`,
  `conflicting-duplicate`, `too-many-senders`, `bad-app`, `same-network`, `translated`, `not-removed`,
  `not-lead`, `not-needed`, `stale-snapshot` and the trust codes `bad-introduction`, `bad-inviter`, `bad-proof`,
  `bad-relay-id`, `bad-relay-invitation`, `no-invitation`, `own-device`, `private-role`, `write-refused`,
  `wrong-inviter` are documented (`docs/wire-format.md`, `docs/sync.md`, `docs/transfer.md`, `docs/group.md`),
  held to the docs by `tests/reason-codes-docs.test.ts`. `docs/group.md` and `docs/browser.md` state that a group
  state stored under the old record name is silently ignored (no migration at 0.0.0).
- **Sync driver, replay cost:** investigated a step time that rose under a relay replaying old messages: no
  state grows (bounded `answered`, ask rate limit, bounded buffer); the cost follows the bytes of the replayed
  messages. Documented in `docs/sync.md` and guarded by `tests/sync/replay-cost.test.ts` (600 steps, flat
  cost, bounded state). No code change.
- **Docs:** the mailbox quota is per delivering device, so a hostile trusted device can fill an honest
  carrier's quota at the next hop (residual risk and app mitigations in `docs/sync.md`,
  `docs/threat-model.md`); passive-observer size leaks of envelopes and sync packets named
  (`docs/wire-format.md`, `docs/threat-model.md`).
- **Trust:** `checkable` for a device whose only vouching writer was removed no longer treats a signing
  key written by a removed voucher as an ambiguity: the entry is ambiguous (not checkable) only when the
  vouching writes of potential trust as it ends name more than one signing key (found by the differential
  test with new seeds; the reference test now also covers pools of 12 and 16 devices).
- **Mailbox:** an acknowledgement of an id that was not held is noted two days ahead (`FUTURE_DAYS`) and
  one of a held envelope keeps the envelope's day, so a receipt that arrived before an envelope with a
  day up to two days ahead no longer expires while the envelope can still be accepted; the per-device
  quota record never restarts on a clock stepped back (it continues in the record of the latest day seen);
  stored `acknowledged` days of unheld ids are therefore two days later than before.
- **Lock:** a state with a wrongly typed member (or one that throws when read) is unusable for every lock
  function, and `storeLockState` answers `''` for it instead of throwing.
- **Docs:** conformance coverage note in `docs/handover.md` (the two case sets each miss some mutants alone).
- **`checkReply` last parameter:** it was the inviter's `status` (a `DeviceStatus`), it is now
  `own: { selfRemoved: boolean }`. A TypeScript caller gets a compile error; an untyped JavaScript caller that
  still passes a `DeviceStatus` is refused as `inviter-not-trusted` (it used to be silently not checked).
- **Hooks and guards:** a rejected Promise from `allowFinalDelete`, `fieldRules` or a rights hook is
  swallowed and refused as `invalid-rule-answer` (no unhandled rejection); `allowFinalDelete` that throws
  refuses; `readChanges` of a non-array reads nothing; `recordLockContact` of an unusable state is
  `not-a-state` and a malformed `info` is `bad-input`; camera polling and direct-connection timers clamp their
  delays to 1 ms up to 2^31-1 ms.
- **Audit batch (transfer, push, core, browser):** inputs are copied with `new Uint8Array(x)` instead of
  `.slice()` (a Node `Buffer`'s `slice` is a view): fountain sender payload and parsed frame data, `readChunk`
  data, `ChunkAssembler` parts and the payload handed out; `DirectConnection.drain()` waits for sends queued
  before it and until the buffer is 0, sends and `drain` share the channel threshold without stranding each
  other (lowest target, re-read on every event and each second); a throwing `clock` in `createDirect` is a
  `bad-time` reading, not a rejection; `buildServiceWorkerSource` refuses (`url`) URLs the URL parser
  rewrites or rejects (bad host or port, `..`, `%2e%2e`, `/./`, default port, upper-case host);
  `buildVapid` refuses (`time`) an expiry that is not a safe integer; `importDeviceKeys` accepts only the exact
  compact text `exportDeviceKeys` writes, fails closed (`wrong-keys`) for an explicit `expect` that is not a
  pair of strings, and its doc now says a private half that does not match is `bad-key` and that swapped
  signing/agreement keys import; `fromBase64url` refuses non-canonical spare bits; **format change:**
  `groupStateRecordName` hashes a length-prefixed input, so stored record names of group state change (an
  old sealed state is not found: ask the other devices for grants again; unpublished, nothing migrated).
- **Gating hooks answer exactly `true`:** `quota` and the `deviceId` predicate (parsers and packet reader) now
  refuse a truthy non-boolean answer such as a `RegExp` match result or a string; return a boolean
  (`=== true`, or `re.test(id)`). The same rule now holds for `roleCounts`, `ApproveAllOptions.select`, the
  function form of the channel selector `channels` and the packet reader's `expectSnapshot`; a throw or a
  Promise from any of them refuses (before, a throwing `roleCounts`, `select` or `channels` threw out of
  the call and a throwing `expectSnapshot` made `readPacket` return `undefined` for the whole packet).
- **All gating hooks allow only exactly `true`:** plain `mayWrite` (log, channel), `mayInvite`, `canVouch`,
  `mayOperate`, the approval hook, `quota`, `mayAcknowledge`, `mayExchange`, `mayCarry`, `trustProducer`,
  group `usable` and the `deviceId` predicates. A truthy non-boolean (`1`, a string, a match array), a
  Promise or other thenable (its rejection is swallowed) and a throw refuse. Return a real boolean.
- **`JudgeOptions.special` fails closed (was: open):** only exactly `'checked'`, `'pending'`, `'false'` or
  `undefined` mean something. Before, any truthy answer (`true`, `1`, a string, a Promise) accepted an
  unsigned change, a rejected Promise left an unhandled rejection and a throw rejected `readChanges`. Now
  any other value, a thenable or a throw refuses the change as `not-allowed` (the same holds through
  `syncOnce` `judge.special`, the sets' judge hooks and `openChannel`'s `judge()` result).
- **`KeySource.keyFor` that throws or rejects** (also the trust layer's key source when `direct()` or a
  hook throws) means "no key": the author is unknown and the change waits; `readChanges`, `catchUp` and
  `openChannel` no longer reject.
- **`openChannel` hooks:** a throwing or rejecting `judge(channel)` counts as no extra hooks, `already.has`
  that throws counts as "not taken before"; nothing makes `openChannel` reject. The waiting envelopes of
  a channel are judged together, so a final deletion cut across envelopes is taken (an envelope faulty
  only by `redacted-without-deletion` waits instead of being rejected).
- **`syncOnce` and its config:** the answers of `collectAll` and `drop` are copied once into locals (a
  sparse array, a Proxy, a throwing or flipping getter is `relay.kind: malformed` or a refused recipient,
  never an exception; a non-object `interrupted` such as `true` is `malformed`); `SyncConfig.direct` that
  throws or gives no list, and a `random` that throws or returns other than `n` bytes, make the step
  `{ ok: false, reason: 'bad-input' }` (also `queueFile`).
- **Group data and an invalid `appId`:** `encryptGroup` and `decryptGroup` answer `bad-input` and
  `readGroupDataHeader` answers `undefined` (before: `crypto-failure`, or a throw). `parseGrant`,
  `parseRequest`, `readGroupState`, `storeGroupState` and `readMailbox` still throw `invalid appId`.
- **`keepNewest(Infinity)`** keeps everything (was: an empty mailbox).
- **Clock:** a finite fractional `now` is floored (lock, reply, leader) instead of refused. An unusable
  `now` fails closed: `lockStatus`/`lockCheck` answer locked with reason `unreadable` and never hand out the
  wipe, `checkMeetingCode` answers `expired`, the relay client skips renewal and marks a block with day
  `1970-01-01`, the leader and the listener ignore an unusable clock.
- **`CredentialStore` writes are serialised** (`createWriteQueue`): `set`/`remove` must settle and must
  not call back into the client (it would wait for itself).
- **`readSdp`** requires the exact fingerprint length of its hash (32, 48 or 64 octets).
- **`removeDevice` of the own id** is refused as `self`; of an unknown id as `not-entered`.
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
- **Hooks fail closed (wave 28):** a `judge(channel)` of `openChannel` that throws, answers async or a
  non-object leaves the envelope waiting as `judge-failed` (was: no extra hooks); `syncOnce` processes every
  message a collect call returned (`maxMessagesPerStep` only stops further calls); `random` may answer a longer
  byte view (first `n` bytes, cross-realm ok); `makeExchangeFile`/`takeExchangeFile` refuse a bad `direct` or
  `random` as `bad-input`; `currentRoster` now returns `{ ok, ... }` and `{ ok: false, reason: 'bad-input' }` for
  a bad `direct`; relay client `poll`/`collect`/`collectAll`/`devices` never reject on bad hooks or arguments, a
  `reenrol` answering a non-object means no enrolment, thenables of `fetch`/`store.get`/`clock` leave no unhandled
  rejection; listener callbacks, `onError` and `clock` never escape; `lockCheck` survives a throwing `onLocked`;
  `checkReply` refuses (`already-used`) when the ledger's `has` throws or answers anything but `false`.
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
