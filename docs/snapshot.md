# Snapshot and catch-up (log layer)

A device that joins late would have to fetch the whole change log of every device. A snapshot is a
condensed state a device that holds a lot can hand over, so the late device starts from it and
only fetches what came after. The mechanism is `snapshot` (make one), `catchUp` (start from one) and
the strict readers `parseSnapshot` / `parseSnapshotText`, in `src/log/snapshot.ts`. Which device
makes snapshots, and which producer a receiver believes, are the app's decisions.

## What a snapshot holds

```ts
interface Snapshot {
  v: 1; // SNAPSHOT_VERSION
  set: string; // data set, as in a change signature
  producer: DeviceId; // the device that made it and signed it
  clock: number; // the producer's Lamport clock
  vector: VersionVector; // what the snapshot stands for: per device the highest number
  fingerprint: string; // the producer's fingerprint of its data
  changes: Change[]; // the retained changes, real and signed, ordered by device and number
  sig: string; // the producer's signature
}
```

The **retained changes** are real changes with their own signatures, not summaries. Per record that
is not deleted, and per field: the last write of every device, and for each of those the write with
the highest `knew` of that device when it covers the last write (what settles a conflict). Of a
deleted record: the first final deletion. Of every device: the change at its number in the vector
(the tail). Everything a replica derives from its log is the same from the retained changes as from
the whole log: the values, the winner of each field, the conflict notices, and what a later change's
shortened `knew` names (tests: `tests/log/snapshot.test.ts`, seeded schedules against full-log
devices). The derived office review (`docs/review.md`) reads, per field, only the last write of every device
and who knew which of them, so for a field written by two or more devices the retained changes also
hold what keeps those relations: for the last writes that no other device's last write knew (the
frontier) the write of the same device before and, per device, the newest write each knew (a
settlement reads them; which devices are approvers is the app's, so none is left out), and, for every
retained write, as many earlier writes as it takes to know exactly the RETAINED writes of other devices
that it knows in the whole log (one shared chain through the past, not one per pair). Older writes that
no retained write needs are dropped: the size is a small multiple of the writing devices, not the
history of the field (`reviewRetention`; measured: two devices alternating 500 writes each keep 3 of
1000, 25 devices writing concurrently in 8 rounds keep 50 of 200, 200 devices over 30 rounds keep 260
of 1200; the tests bound it by 3 x devices). Guarantee for a caught-up replica at the moment of catch-up
(`tests/log/snapshot-review.test.ts`, 300 seeded schedules with real signatures): `reviewRequests`,
`reviewConflicts` and `reviewView` (the approved view) are identical to those of the full-log replica,
and so are the settlements of frontier writes. The settlement of an approver write that another
device's last write already knew is only a hint about a clash that a newer write has seen; the caught-up
replica may omit it or show another set of rivals for it. Not covered either: a LATER change that names
an older head than the retained write of that device (written concurrently before it saw the later
write) is read against the nearest retained earlier write, which may know less than the dropped one, so
such a request can show as concurrent where the full log shows it as known.
What is lost is the history: `historyOf`, `fieldHistory` and `undo` see only retained writes.

The tail is what lets later changes chain and verify: the next change of a device carries `prev` =
the link of the tail, and a `stand` names the link of the tail as its tip.

The **signed text** is the marker (`<app>-snapshot:1`) and the canonical form of version, data set,
producer, clock, vector, fingerprint and a digest of the links of the retained changes (a link is a
hash of a change's whole signed head). A forwarder can therefore neither add nor leave out a change
nor change the vector.

## Wire form and limits

A snapshot is one JSON text (`JSON.stringify(snapshot)`), possibly many megabytes. A transport cuts
it into frames itself (the relay layer's `splitPayload` serves); this layer does not frame.

| Limit                | Default   | Meaning                                                              |
| -------------------- | --------- | -------------------------------------------------------------------- |
| `maxSnapshotChanges` | 400000    | retained changes; more is refused (`unreadable`), never cut          |
| `maxSnapshotChars`   | 128000000 | the snapshot as JSON (UTF-16 units); a text over twice it is refused |

The reader (`parseSnapshot`, `parseSnapshotText`, never throws) is strict: exactly the members above,
every change read by `parseChange` and carrying `sig` and `check`, strictly increasing by (device,
number), no number above the vector, no clock above the snapshot's, no `knew` beyond the vector, the
tail of every device present, consecutive retained numbers of one device chained (`prev` = link of the
earlier), an erased change only beside the deletion of its record, no key twice in the text.

## Making one

`snapshot(replica, { appId, dataSet, signingKey })` is async. Every change of the log must be signed
already (`signOwnChanges`, `insertSignatures`). Any device can make one, also one that itself started
from a snapshot. It returns `{ ok: false, reason }` with the codes below.

| Code                      | Meaning                                                                                                                     |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `unsigned`                | a change of the log has no signature yet                                                                                    |
| `missing-history`         | the log lacks the change at a device's number in the vector                                                                 |
| `erased-without-deletion` | an erased change whose record's deletion is not in the log                                                                  |
| `too-large`               | over `maxSnapshotChanges` or `maxSnapshotChars`, or a vector of more than `maxStandDevices` devices (the reader refuses it) |
| `bad-input`               | `appId` or `dataSet` is not a valid name, or `signingKey` is not a usable signing key (never a rejection)                   |

## Starting from one

```ts
const result = await catchUp(replica, snapshotTextOrObject, {
  judge, // appId, dataSet, keys, ownDevice, mayWrite, allowFinalDelete, fieldRules ...
  trustProducer: (producer, info, replica) => boolean, // REQUIRED, no default
});
// { ok: true, replica, added, fingerprintChecked } | { ok: false, reason, rejection? }
```

`catchUp` takes nothing unless the whole snapshot passes; the caller keeps the old replica on a
failure. Order of the checks: strict reading; the app's trust hook (sees only the head: data set,
clock, vector, fingerprint, number of changes); the producer's key and signature; every retained
change judged like a received one (signature, check value, hash chain against what is held,
`own-history`, `mayWrite`, `allowFinalDelete`, `fieldRules`); at last, for a replica that held
nothing, the result against the signed fingerprint. The replica may be empty or already hold changes:
the snapshot adds the retained changes above what it holds, raises the vector and keeps the rest.
With a key source that is `selfVerifying` (the trust layer's), the device list inside the snapshot may
make the authors and the producer known.

| Code                     | Meaning                                                                                                                                      |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `unreadable`             | not a snapshot (shape, limits, order, tails, links)                                                                                          |
| `untrusted-producer`     | the hook said no (or threw)                                                                                                                  |
| `unknown-producer`       | no key for the producer                                                                                                                      |
| `bad-producer-signature` | the signature, data set or app does not match                                                                                                |
| `forged`                 | a retained change is false; `rejection` names it and the reason (as in a session)                                                            |
| `unknown-author`         | no key for the author of a retained change                                                                                                   |
| `inconsistent`           | an empty replica does not end with the data the producer signed                                                                              |
| `held-change`            | the replica holds a change back (`Replica.approval`) that the stand would cover                                                              |
| `clock-jump`             | the snapshot's clock is more than `MAX_CLOCK_JUMP` (10 000 000) past the larger of the replica's clock and the highest retained change clock |
| `counter-limit`          | a vector entry or a retained change's number is above `SNAPSHOT_COUNTER_MAX` (2^40)                                                          |
| `not-approved`           | the app's `approval` hook did not answer `apply` for a retained change                                                                       |

**Absolute ceiling.** Besides the relative clock check, `SNAPSHOT_COUNTER_MAX` (2^40, exported from
`snapshot.ts`) bounds the snapshot's clock and every retained change's clock (`clock-jump`) and every vector
entry and retained change number (`counter-limit`); a condensed snapshot may legitimately raise vectors far
above what the replica holds, so no relative bound applies to them. Within the ceiling a trusted producer is
still believed on its word (it can claim a high vector for its own device and block that device's later
changes); this belongs to the limitation "the condensed part is believed on the producer's word".

**Hold-back.** A change held by the approval layer (`docs/approval.md`) lives outside `vector`. A snapshot
raises the stand over what it condenses, so a held change under that stand would be dropped silently at the
next approval-aware call (its number counts as seen). `catchUp` therefore refuses with `held-change` while an
entry of `Replica.approval` (held, approved or rejected but not yet applied) lies under the stand the snapshot
would reach: decide it first (`approve`, `reject`), then catch up. A replica that uses hold-back also passes
the same hook as `CatchUpOptions.approval`: every retained change new to the replica (`set` or `delete`) is
asked, and any answer but `apply` refuses the snapshot with `not-approved`. A snapshot never holds or rejects
a change itself (it must raise the stand over the whole condensed part), so the app gets the whole snapshot or
none of it. Without the hook the retained changes are taken without being asked.

`not-approved` holds nothing: no change is kept back, nothing is rejected, the replica stays as it was, and the
result names the first change that was refused (`refusedChange: { device, seq }`), so the app can decide. The way out is the hook: it must answer `apply` for every
retained change that is new to the replica (the app decides from the change alone, as for any hook), then
`catchUp` is called again. `held-change` is different: an entry of `Replica.approval` already lies under the stand,
and the way out is to decide that entry (`approve` or `reject`) and call `catchUp` again.

`Replica.base` (new, optional, plain JSON) remembers per device the number up to which the log is
condensed. It is why a caught-up replica behaves a little differently as a sender: it can hand out
only what lies above its base. A peer whose stand is more than one below it for some device (it lacks a change below the base;
the change AT the base is held) gets nothing of that
device (`Session.withheld` counts it, `needsSnapshot(replica, stand)` names the devices): that peer
must start from a snapshot too, or exchange with a device that holds the whole log. `missingFor`
leaves such changes out the same way.

The changes `catchUp` takes are put into the log in causal order (each change after its predecessor and after the changes its `knew` names), not sorted by device: an answer to a stand is cut at the first change whose `knew` is not sent with it, so a device-sorted log would hold back a change that depends on a device sorting later, with the rest of its author's changes, until another session.

## What a snapshot cannot prove

**The condensed part is believed on its producer's word.** The retained changes are each true (signed
by their authors, judged by the receiver's rules). What no receiver can check is that the set is
complete and the stand honest:

- a producer can leave out a write, a deletion or a whole record (the receiver then lacks it, and
  because the vector says the number is covered, no later session brings it back);
- a producer can claim a vector that is higher than what it holds (a gap that is never filled), or
  lower (harmless: the receiver fetches more);
- it cannot invent a write, change one, move one to another author, or make a change chain to a
  history other than the signed one: those fail the signatures.

The fingerprint catches a producer that was careless or buggy (a receiver that starts empty ends with
other data than the one the producer signed: `inconsistent`). It does not catch a producer that
leaves something out and signs a fingerprint of what it shows; tests pin both.

What an app does:

1. Accept snapshots only from producers it trusts for the data (`trustProducer`): a device a person
   met, an office device, never "whoever answers". A removed or untrusted device is refused here.
2. After catching up, exchange with a device that holds the whole log (or another producer). A
   session that is `complete` with equal vectors but unequal fingerprints (`Outcome.equal` false)
   means the condensed part differs: drop the replica and start again from another producer. A
   snapshot of a snapshot passes the same doubt on; an app that wants certainty keeps one full-log
   device.
3. Keep a device that makes snapshots full-log or itself checked; the producer is the one place where
   an honest majority does not protect.
4. A device that restores an old backup of ITS OWN id is refused (`own-history`): it enrols with a
   new device id (as everywhere in this package).

Also not covered: two versions of one number below the base are never seen (the changes are not
held), the history of old writes (see above), and a snapshot is a point in time: it is neither
revoked nor refreshed, a receiver that takes an old one only fetches more afterwards.

## Cost

Producing is linear in the log (one pass; memory per record, field and writing device). Starting from
one costs one signature check per retained change (about 2 s per 12000 on a laptop; most of it) and a
linear merge. The retained changes are the current state plus the last write per device and field:
for 3000 records written four times each the 12000 changes become about 3000 (`tests/log/snapshot.test.ts`).

## Format

Version 1. The format of a change is unchanged; `Replica.base` is optional, so stored replicas stay
readable. The limits table in `docs/wire-format.md` lists the two new limits.

Hooks (`isApprover`, `reviewed`, `trustProducer`, the approval hook, `mayInvite`, `canVouch`) are synchronous and allow only by answering exactly `true`; a Promise or a throw refuses ([rights.md](rights.md#every-gating-hook-is-synchronous-and-answers-exactly-true)).
