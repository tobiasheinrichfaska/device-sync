# Device lock: days without contact, operator orders, wipe instruction

**New, not yet reviewed.** `src/lock/` is a pure state machine over a plain storable value. It has no clock,
no storage and no deletion: times come in as parameters, the state goes out as a text the app stores, and
what a locked device must erase is the answer of an app hook that the app carries out itself. This document
is held to the code by `tests/lock/docs.test.ts`.

## What it does

A device works for `maxDays` days after its last counted contact. From `warnDays` elapsed days the status is
`warn`, after `maxDays` it is `locked`. Exactly `maxDays` still works; one millisecond more locks (as in the
earlier implementation). Two variants are two configurations of the same machine:

| Variant         | `source` / `kind`   | What counts as contact                              | Typical settings                                 |
| --------------- | ------------------- | --------------------------------------------------- | ------------------------------------------------ |
| Peer deadline   | `peer` / `device`   | a file of a trusted other device (the device clock) | 10 days, `revive`, `distinct`, `skewMs` one day  |
| Server deadline | `server` / `remote` | an answer of the server (the server's time)         | 10 days, warning from day 7, `wipeOn: 'contact'` |

Functions (names as exported from the package; the internal module `lock/state` declares `recordContact`, exported as `recordLockContact`): `lockStart`, `recordLockContact`, `lockStatus`, `lockObserve`, `lockCheck`, `lockMarkWiped`,
`lockRemoved`, `lockRemovedBy`, `lockSetDays`, `storeLockState`, `readLockState`, `signLockOrder`, `readLockOrder`,
`applyLockOrder`.

## Sources of time

For kind `remote` the device-clock reading `local` is REQUIRED (audit 59): `lockStart(config, at, local)` and `recordLockContact(state, source, at, local)` for the lock's own source answer `bad-input` without it, because the server's time is not a reading of the device clock (a server clock ahead of the device would put itself into `local`/`high` and lock the device as `clock` at once). For kind `device` and for contacts from another source `local` stays optional.

The state names the one `source` whose contacts move the deadline. A contact from another source is only
noted (`others`, at most 7 names, information only), so a server lock is never advanced by a time a peer
claims: a contact from another source without an explicit device-clock reading `local` (which then defaults to the
claimed time) takes no clock reading at all, only with `local` given is the device clock guard (`lockObserve`) run. For kind `remote` the state keeps the server's time `at` next to the device clock reading `local` of
that contact; elapsed time is always measured on the device clock from `local` (offline there is nothing
else), and a server time lower than the last one is refused (`time-went-back`: an old answer replayed). An
answer whose server time EQUALS the last counted one is the same answer again: it is not refused but does not
renew (`counted: false`, `old`), so replaying the last answer later buys no time (two genuine answers in one
time unit lose nothing: the first already renewed). A server time that runs ahead of what the device clock
measured since the last contact by more than a day (or `skewMs`, when larger) is refused (`time-ahead`):
otherwise one answer a year ahead, from a hostile or confused time source, would be remembered as the last
time and every later genuine answer would be `time-went-back`. The tolerance is per contact, not summed: a time source that runs a little ahead at every contact (just under the tolerance each time) moves the remembered time ahead of real time without limit, and a genuine time afterwards is `time-went-back` until real time catches up. The time source of a `remote` lock is trusted (a server with a wrong clock can lock the devices it talks to, as it can by an order), and `skewMs` should stay well below `maxDays`. The same tolerance holds the other way: a server time
that lags behind the device clock's elapsed time since the last contact by more than a day (or `skewMs`, when
larger) is refused (`time-stale`), because a genuine old answer kept back by a network attacker or a thief would
otherwise renew the deadline for a whole period. The lag is measured against the device clock as observed since the last contact (`local`), not against the clock guard's inflated high-water mark, so a forward clock jump that was set right again does not make every genuine answer `time-stale` (a `revive` lock can take the next answer). When the device clock reads earlier than at the last contact (set back), the answer must also keep up with the elapsed time the guard saw (`high` minus that contact's clock reading, less the same tolerance), else `time-stale`: a held-back old answer cannot restart the guard from the set-back reading. Known limit (accepted, audit 44): a `revive` lock in the clock state cannot tell a corrected forward jump from a clock set back, so a genuine answer held back for up to the tolerance (a day, or `skewMs`) and delivered after the clock was flagged is counted and ends the clock state; the fresh deadline then starts from the real device clock reading, so the gain is bounded by one tolerance of age ONLY while the device clock keeps running forward. Correction (audit 58): a held-back genuine answer of ANY age can be counted when the device clock is set back so that the time since the last contact equals the answer's lag (observe 20 days, then a contact at 1 day with an answer from day 1 is counted and ends the clock state; probe pinned in `tests/lock/audit58.test.ts`). A tighter check was tried and breaks the corrected-forward-jump recovery of a `revive` lock (`tests/lock/threat-audit.test.ts`, `tests/lock/audit7.test.ts`), because the two cases look the same to the device; so the age of a remote answer is unbounded in that case, and only a server lock (counters, server time) catches it. Known limit (fails safe, ends by itself): after a large forward jump was observed and the clock was then set back below the last contact, a genuine answer can be refused as `time-stale` until the device clock reads at least the last contact again. A slow server clock stays accepted up to that tolerance per
contact; an answer delivered less than a day late can still be used (the delay is bounded by the tolerance). The first contact is measured from the
enrolment time passed to `lockStart`, which the app must take from a source it believes. A device clock set back by
more than that allowance while offline sees its next genuine answer refused (it stays locked by time: the safe
direction). For kind `device` the contact time is the device clock (`at` equals `local`).

## Clock guard

`high` is the highest device clock ever seen. Elapsed time is measured to `max(now, high)`, so a clock set
back never lowers it. A clock that stands before `high` by more than `slackMs` (default 10 minutes) gives the
reason `clock` (stored by `lockObserve`; shown by `lockStatus` at once). Expiry is kept once seen (`expired`),
also when the clock is turned back later. **Limits:** the guard only knows what the app showed it. The app
must call `lockObserve` (or `lockCheck`) at every start and whenever it comes to the front and store the
result. A device whose owner sets the clock back offline BEFORE the app ever looks again, or who restores an
old stored state, cannot be stopped by any pure code; a server lock catches it at the next contact. A clock
jumping forward locks early (the safe direction); a counted contact restores it, except that on a `device` lock with `revive` a counted contact does NOT lift a clock lock while the clock reads below the stored high-water mark (the clock was set back or corrected below `high`): the lock holds until real time reaches `high` again. This fails safe; resetting `high` at a contact would let a thief who sets the clock back be revived (`tests/lock/audit55.test.ts`). A counted `remote` answer restarts the clock guard from the real device-clock reading (`local` and `high` are that reading, not the inflated high-water mark), so a `revive` lock is `ok` again at once after a forward jump that was set right (`tests/lock/audit7.test.ts`); a `device` lock keeps its high-water mark.

## Contacts that do not count

`recordLockContact(state, source, at, local, info)` answers `counted: false` with a reason `why`:
`other-source`, `removed`, `locked` (expired or clock lock and no `revive`), `same-peer` (state `distinct`:
the peer of the last counted contact again; two stolen devices cannot keep each other alive), `old` (`info.created`, the
peer's clock when it made its file, is not newer than the last one; for a `remote` lock, a server time not newer than the last counted one), `clock-differs` (that clock differs from
the time of the contact by more than `skewMs`; for a device or clock lock this is the device clock, for a `remote` lock it is the SERVER time `at` of the answer, not the device clock, so a peer file is compared with the server's time; `created-in-future` below still compares with the device clock), `created-in-future` (that clock is more than 10 minutes, or `skewMs` when larger, ahead of the device clock: otherwise one peer could pin the memory far ahead and every honest file would be `old`). A contact without `created` keeps the remembered one. Whether the peer is trusted and whether the data show this device removed
is the caller's check (trust layer: `deviceStatus`); it only passes a contact it accepts and calls
`lockRemoved` otherwise. With `revive` a counted contact lifts an expiry or clock lock (not a clock lock whose clock still reads below the high-water mark, see above); without it
only a new `lockStart` does (the server variant: a locked device is wiped at its next contact). A lifted lock (a counted `revive` contact, an `unlock` order, with no other lock left: not removed, no operator hold, no expiry or clock lock) also clears the `wiped` mark, so the next lock hands out the wipe again.

## Starting again after a final lock

`lockStart` begins with `opN` 0 unless `LockConfig.opFloor` is given. A device that starts again after a final lock
(`removed`, or an expiry without `revive`) must pass the old state's `opN` as `opFloor` (the state is still
readable: store it, do not delete it); otherwise an operator order recorded earlier (a lock with a high counter)
would be applied again and lock the new start. The floor is not lowered by anything; an `opFloor` that is not a
time is `bad-config`. The stored-state format is unchanged (`opN` was always stored). With a counter taken from the
operator's millisecond clock, `opFloor: Date.now()` at the start is also safe.

## Changing the limit

`lockSetDays(state, maxDays, warnDays, now?)` changes this device's own limit. A longer limit set before the app
looked at the clock again would undo an expiry that had already happened, so pass `now`: the old limit is then
observed first (`lockObserve`) and the expiry or clock lock stays. Without `now` the caller must have stored
`lockObserve`'s state just before. A `now` that is not a time is refused (`bad-input`). `lockObserve` and `recordLockContact`
fail closed on a `now` that is not a usable time (nothing is renewed or lifted).

## Policy

`lockPolicy({ standardDays, privateDays?, noLimitRoles?, roleDays? })` (`src/lock/policy.ts`) maps a device's role and
private flag to its limit in whole days (1 to 3650) for `LockConfig.maxDays` / `lockSetDays`, or to `null` for a role the
app exempts (the app then starts no lock). A private device never gets the exemption of its role. A limit out of bounds
throws `RangeError`. The package knows no role and no duration.

## Removal

`lockRemoved(state)` locks the device for good with the reason `removed`: only a new `lockStart` helps. The
caller decides what shows this device removed. The sync driver's removal notice is the proof for a device
that was removed while it did not know: `lockRemovedBy(state, verdict)` takes the verdict of
`judgeRemovalNotice` (or `SyncReport.notice`, `docs/sync.md`, "Removal notice") by its shape,
`{ selfRemoved: true }`, and calls `lockRemoved` for a proven removal only; any other verdict, a refused or
partial notice, a notice about another device, or no verdict leaves the state as it is. The lock layer
knows nothing of the trust layer; it never sees the notice itself. Store the returned state at once: the
driver keeps the proof in RAM only, so after a restart the stored lock state is what keeps the device shut.

On an unusable state the proof is dropped: `storeLockState` of an unusable value answers `''` (nothing to
store) and `lockRemovedBy(undefined, { selfRemoved: true })` answers `undefined`, so a verdict that arrives
while the stored state is unreadable leaves no trace in the lock layer. The app must keep the removal verdict
itself (and treat the device as removed) and must not repair an unreadable state with a fresh `lockStart`,
which would lose it.

## Operator orders

One signed text per order, for one target device. Compact JSON, members in this order, one spelling:
`{"k":"<app>-lockorder:1","to":"<device>","from":"<device>","op":"lock"|"unlock","n":<counter>,"sig":"<base64url>"}`.
The signature (ECDSA P-256, low-s, `signText`) is over `<marker>|<len>:<to><len>:<from><op>|<n>`, where `<marker>` is the full
`<app>-lockorder:1`, `<len>:<to>` and `<len>:<from>` are length-prefixed (no separator between `<to>`, `<from>` and `<op>`; the only `|`
are the two shown) and `<n>` is decimal, so no field can shift into another. `n` must be a positive integer (at most 2^53 - 1; `n = 0`,
a negative, fractional or non-numeric `n` makes the text `not-an-order`, not `replayed`). `applyLockOrder` checks, cheap first: text, target equals `self`,
`from` is not `self` and `mayOperate(from)` (required, no default; use the trust layer's status and your
roles), counter above `opN` (else `replayed`; replay and reorder protection, **only as far as `opN` is kept**: the check is against the state passed in, so an app that does not store the returned state, or starts again from a fresh `lockStart` without `opFloor`, accepts an old order again), then the counter ceiling (`counter-ahead`: above 2^47, or with `now` more than a day ahead of it; this check is made BEFORE the key lookup and the signature), the key from `keys(from)` (for example
`deviceKeySource`; none is `unknown-key`), the signature (`bad-signature`). `n` must grow per target: use the operator's clock in ms. Pass `now` (the device clock; a `now` that is not a finite number is refused as `bad-input`, never ignored): a counter more than a day ahead of it, or above 2^47 without `now`, is `counter-ahead`, because one such order would ratchet `opN` and make every later order `replayed`. A lock sets the
operator lock (`held`, `by`), an unlock clears only that; it does not lift expiry (a contact does) and never
`removed`. **Not protected:** a carrier can drop or delay an order (the device then locks only by time); two
operators whose counters collide see the second refused as `replayed`; the order does not hide who it is for.

## Wipe hook

`lockCheck(state, now, { onLocked }, atContact)` returns `{ status, state, wipe }`. `wipe` is whatever
`onLocked({ reason, by })` returned, while the device is locked and the app has not called `lockMarkWiped`
(so a crash before erasing repeats the instruction). With `wipeOn: 'contact'` it is given only when
`atContact` is true. The package never deletes. `onLocked` is a notifier: a throw is caught (the observed state
and the status stand, no wipe is handed out) and a Promise or thenable it returns has its rejection swallowed.

## State text

`storeLockState` writes compact JSON with a fixed member order; `readLockState` accepts nothing else (one
spelling, consistent values, bounded) and answers undefined otherwise, never throws. A caller that cannot
read the stored state must treat the device as locked, never as open: `lockStatus`, `lockCheck` (and
`lockObserve`) given `undefined` (what `readLockState` answers) or any unusable value never throw (unusable includes a state with any wrongly typed member, for instance `others` that is not a list of `[source, time]` pairs, or a value whose members throw when read; `storeLockState` answers `''` for it). `lockStatus` answers
`locked` with the reason `unreadable`; `lockCheck` does the same with `state: undefined` (nothing to store) and never
hands the wipe instruction out, not even at a contact (a failed read alone must not erase; without a state there is
no `wipeOn` and no `wiped` mark; the app reads the state again, and a readable locked state hands it out as usual); `recordLockContact`, `lockSetDays` and `applyLockOrder` answer `not-a-state`.
A clock reading may be fractional (`performance.timeOrigin + performance.now()`): every function that takes a time (`lockStart`, `recordLockContact`, `lockStatus`, `lockObserve`, `lockCheck`, `lockSetDays`, `ContactInfo.created`) floors a finite non-negative number to whole milliseconds first; `applyLockOrder` compares a finite `now` as it is. A `now` that is not a usable time (NaN, infinite, negative, not a safe integer even after flooring) is treated the same way by `lockStatus` and `lockCheck`: locked (a reason the state already holds, `removed`, `operator`, `clock` or `expired`, is kept; otherwise `unreadable`), `lockCheck` returns the state unchanged and never hands out the wipe (a bad clock reading alone must not erase). `lockObserve` returns the state unchanged for such a `now` (it observes nothing), so it stays consistent: the next valid reading is judged against the stored `high`.

## Limits

| Limit                   | Value                                          |
| ----------------------- | ---------------------------------------------- |
| `maxDays` ceiling       | 3650                                           |
| Other sources per state | 7 (`maxSources` 8 counts the main)             |
| Source name             | `[a-z][a-z0-9:_-]{0,39}` (`maxSourceChars` 40) |
| State text              | at most 2 000 characters                       |
| Order text              | at most 1 200 characters                       |
| `slackMs`               | 0 to 86 400 000 (default 600 000)              |
| `skewMs`                | 0 to 2 592 000 000 (default 0: off)            |

## Codes

| Code               | Meaning                                                                                |
| ------------------ | -------------------------------------------------------------------------------------- |
| `bad-input`        | a value is not a time, a name or an id of the allowed shape                            |
| `bad-config`       | days out of range, `warnDays` above `maxDays`, unknown kind or option                  |
| `time-went-back`   | a `remote` time lower than the last one                                                |
| `time-ahead`       | a `remote` time more than a day (or `skewMs`) ahead of the device clock's elapsed time |
| `time-stale`       | a `remote` time more than a day (or `skewMs`) behind the device clock's elapsed time   |
| `too-many-sources` | an eighth source name                                                                  |
| `not-an-order`     | text is not exactly an order of this app                                               |
| `wrong-device`     | the order is for another device                                                        |
| `not-allowed`      | `from` is this device or `mayOperate` said no                                          |
| `unknown-key`      | `keys(from)` gave nothing or threw                                                     |
| `bad-signature`    | the signature does not check                                                           |
| `replayed`         | counter not above the highest applied                                                  |
| `counter-ahead`    | counter above 2^47, or (with `now`) more than a day ahead of the device clock          |
| `not-a-state`      | the state given is missing or unusable (what `readLockState` answers for a bad text)   |

Status reasons: `removed`, `operator`, `clock`, `expired`, `unreadable`. Not-counted reasons: `other-source`, `removed`,
`locked`, `same-peer`, `old`, `clock-differs`, `created-in-future`.
