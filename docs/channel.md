# Channels, replica at rest, rehome, key export (`src/channel/`, `src/log/readReplica.ts`, `src/log/rehome.ts`, `src/core/keyExport.ts`, `src/post/receipts.ts`)

Glue between the log, trust and post layers for content that travels as sealed envelopes through third
devices, and the small pieces an app needs around it. Pure: every function takes its clock, randomness and
keys as parameters and never throws on foreign input; refusals are codes. Contract: writers and the low-level strict wire readers of the other layers throw `invalid appId` on an invalid app id (a programming error, see `docs/wire-format.md`); only the drivers (`syncOnce`, `makeExchangeFile`, `takeExchangeFile`, `openChannel`, `snapshot`, `checkReply`, `checkMeetingCode`, `rotateGroup`, `issueGrants`, `acceptGrant`, `sealRotationRequest`, `openRotationRequest`, `encryptGroup`, `decryptGroup`, `sealChannel`, `sealGroupState`, `openGroupState`) and the predicates (`looksLike*`) answer a code or `false`. `openChannel` for an invalid `appId` takes nothing and counts every envelope as `skipped` (no envelope is for this app; the result has no code for the caller's mistake), and an envelope with an empty channel name is `rejected` as `bad-body`.

**Not security-reviewed by a human.** New; tested with real keys and signatures and the repository's reference
relay, never run in a real browser (the group state at rest was verified in the in-memory IndexedDB and in real Chromium).

## What a channel is

A **channel** is a data set whose changes travel sealed for named readers, not open to every device. Its
name is also the name of the data set the changes are signed for (`docs/wire-format.md`), so one name is one
replica and one signing context; a set can be exchanged open between devices (`docs/sync.md`, "Data sets") or
as a channel. Which role may write which channel, who the readers are and what the entries mean are the
app's: hooks and parameters, nothing is hard-wired.

### `sealChannel`

```ts
sealChannel({ appId, author: { device, signing }, channel, replica, readers: [dh, ...], known?, onlyOwn?, day, random })
// -> { ok: true, replica /* own changes signed */, envelopes, changes } | { ok: false, reason, replica }
```

Signs the author's own unsigned changes of the channel, takes what the readers lack (`missingFor(replica,
known)`: nothing known, everything), and seals it into as many envelopes as the envelope limit needs: one
JSON body per envelope, `{"v":1,"stand":<vector>,"changes":[...]}` (`readChannelBody` is the strict reader),
cut by size (first guess from the fan, a part that does not fit is halved again). Every envelope is sealed
for all readers at once and signed by the author inside (`docs/wire-format.md`, "Envelope"). `readers` are the
agreement keys of the devices that may read it, as the trust layer verified them (the app chooses by role).

| Code               | Meaning                                                                             |
| ------------------ | ----------------------------------------------------------------------------------- |
| `no-reader`        | there is something to send but the list of readers is empty: said, not silent       |
| `too-many-readers` | more readers than the envelope's fan holds (`maxFans`, 64)                          |
| `bad-reader`       | a reader that is no agreement key                                                   |
| `bad-author`       | the signing key is no ECDSA private key (checked before anything is signed)         |
| `bad-channel`      | the channel is empty or not a device-like text                                      |
| `bad-day`          | the day is not `YYYY-MM-DD`                                                         |
| `bad-input`        | readers is not a list, or `appId` is not a valid app id                             |
| `wrong-device`     | the replica belongs to another device than the author                               |
| `change-too-large` | one change alone does not fit an envelope                                           |
| `stand-too-large`  | the stand (the whole version vector, in every envelope) leaves no room for a change |
| `crypto-failure`   | WebCrypto failed                                                                    |

The stand is written whole into every envelope and counted in the size budget; the reader reports it as the author's stand, so it is never cut down to a part. From about 80 to 140 devices in the replica's vector at the default `maxEnvelopeBytes` (11000; the fan of readers takes room too) every seal answers `stand-too-large` instead of `change-too-large`. A single change that does not fit is decided by sealing it alone with an empty stand: `stand-too-large` only when that fits, else `change-too-large` (the envelope overhead and the UTF-8 size of the text count). Raise `maxEnvelopeBytes` (the receiver's limits too) or keep a channel's device count below that.

Nothing to send (the readers lack nothing) is `{ ok: true, envelopes: [] }`. The caller keeps the returned
`replica` (its own changes are signed now) and remembers the stand the reader reports (`ChannelEntry.stand`
of what it took) so the next call, with `known`, carries only what is new.

**Limit**: a channel is meant for soft deletion. A final deletion erases earlier changes of its record; those
and their deletion are one indivisible group, and `sealChannel` may cut between two envelopes (the numbering
of one author is gapless, so the group can span several). `openChannel` handles this: an envelope whose only
fault is an erased change without its deletion is **waiting** (`pending`, detail `redacted-without-deletion`),
never rejected, and at the end of a call the waiting envelopes of one channel are judged together, so the group
is taken in one call when all its envelopes are in hand (in any order); an envelope the joint judgement refuses
stays waiting and is left out of the next try, so one forged envelope cannot hold back honest ones. A forged
erased change with no deletion anywhere therefore waits until the mailbox drops it. Both stay in the mailbox
and are tried again, so nothing is lost, but the app should not rely on final deletions in a channel. A forged
envelope that waits for ever costs up to 4 judging attempts per round (signatures are not cached across the
attempts); the cost is bounded by the mailbox limits.

### `openChannel`

```ts
openChannel({ appId, own: { device, agreements: [pair, ...] }, envelopes, replicas?, channels?, already?,
              authorKey, keys, mayWrite, judge?, log?, limits? })
// -> { replicas, taken: ChannelEntry[], rejected, waiting, skipped, applied }
```

Per envelope, in this order:

1. in `already`: skipped without opening;
2. opened with one of the device's agreement pairs, **tried in order** (an archive identity's keys first, then
   the device's own): not for any of them is `skipped`;
3. the envelope layer checks the author's signature against `authorKey(device)` (the author's signing point
   from the trust layer, `channelKeys(trust).authorKey`); an author the device list does not know yet is
   **waiting** (`unknown-author`: keep the envelope, try again after the device list grew);
4. the channel is wanted (`channels`), else skipped;
5. `mayWrite(author, channel)`: the app's role rule for the envelope's author, else `author-not-allowed`;
6. the body is read strictly, else `bad-body`;
7. every NEW change (those the replica does not hold) is judged by `readChanges`: signature against
   `keys` (`channelKeys(trust).keys`), the hash chain, `mayWrite` again for the author of EACH change, and the
   per-channel hooks of `judge(channel)` (`allowFinalDelete`, `quota`, `special`, `fieldRules`, `mayWrite`).
   One false change drops the whole envelope: `bad-change` with the log's reason in `detail`. A refusal
   `not-allowed` may depend on the state another envelope of the same call brings (a right granted in it), so
   it waits first (`pending`, detail `not-allowed`) and is retried at the end of the call after the others are
   merged. The retry repeats while it makes progress: the passes (envelopes waiting on a gap judged jointly,
   state-refused ones judged one by one against the growing state) run together until none takes anything, so a
   chain of grants, or a gap behind a state-refused envelope, gives the same result in every order (bounded by the
   number of envelopes in the call); only
   an envelope still refused when a pass takes nothing becomes `bad-change:not-allowed`. The same envelope twice in one call
   is taken once (the second is `skipped`). A change that
   cannot be checked yet (`pending`) or a gap makes the envelope wait (`pending`, `held`);
8. merged; the envelope is **taken** (`ChannelEntry`: id, day, channel, author, the author's stand, changes
   applied).

`limits` (`Partial<EnvelopeLimits>`, as `sealChannel` takes it) reaches the envelope layer on opening; the same raised
limits must be given on both sides. Note that `sealChannel` does not cap the number of changes of a body by the
receiver's `log.maxChanges` (default of `readChannelBody`): a sender that raises `maxEnvelopeBytes` must make sure
the receiver's `log` limits take as many changes, or the envelope is `rejected` as `bad-body`. An envelope handed in
as text reports its real id in `waiting` and `rejected` (read before it is opened); only a text that is no envelope
at all has the empty id.

One bad envelope never costs the others: they are judged one by one, each against the replica as the earlier
ones left it. A hook that throws counts as "no". A `judge(channel)` that throws, answers with a Promise or other
thenable, or answers anything but an object is **fail closed**: the envelope waits as `judge-failed`, is not
in `taken` (no receipt) and is tried again on the next call. An envelope that waits is not in `taken`, so no receipt
covers it and carriers keep it.

| Code                 | Where    | Meaning                                                                                   |
| -------------------- | -------- | ----------------------------------------------------------------------------------------- |
| `unknown-author`     | waiting  | the author is not in the (checkable) device list yet                                      |
| `bad-signature`      | rejected | the envelope's signature does not verify (also: a forged claim of who wrote it)           |
| `damaged`            | rejected | the content does not decrypt (changed in transit)                                         |
| `key-mismatch`       | rejected | the key commitment does not match                                                         |
| `bad-point`          | rejected | the envelope's ephemeral key is no point                                                  |
| `not-an-envelope`    | rejected | not an envelope of this app                                                               |
| `author-not-allowed` | rejected | the role rule refuses the author for this channel                                         |
| `bad-body`           | rejected | the content is no channel body                                                            |
| `bad-change`         | rejected | a change failed (`detail`: the log's reason, e.g. `bad-signature`, `not-allowed`)         |
| `pending`            | waiting  | a change's author cannot be checked yet, or (`detail`) it waits for a deletion or a right |
| `held`               | waiting  | a change waits for an earlier one (a gap)                                                 |
| `judge-failed`       | waiting  | the app's `judge(channel)` hook threw, was async or answered a non-object                 |

### Receipts

The device that took envelopes in writes a **receipt record** into data the carriers hold
(`writeReceiptRecord(replica, taken, today, origin)`, `src/post/receipts.ts`): one record per writing device in
a collection (default `receipt`), one field per DAY of the carried window with the sorted ids of that day
(at most 200 with the default log limits), days that left the window cleared (`null`), nothing written when it
stands so. `receiptsOf(replica)` reads them back in the shape `applyReceipts` takes, with `by` = **the device that
signed the write of the field**, never a name in the data, and only from that device's OWN records (`device`,
`device~k`): a field another device wrote into a record named after it is no receipt of anybody, and
`writeReceiptRecord` carries forward only ids of fields whose newest write is this device's own (a field another
device planted is treated as empty and replaced), so planted ids are never signed again by the acknowledging
device (audit 75, receipt laundering). Which devices may acknowledge is the app's
(`mayAcknowledge`): a compromised allowed device can make carriers drop early, nothing worse
(`docs/wire-format.md`, "Mailbox"). The sync driver applies receipts itself (`docs/sync.md`).

### The archive as an identity of its own

An app that keeps a writer's data inside an encrypted store (an archive that signs and seals a channel) gives
that archive a **device identity of its own**: its own id and key pairs, entered into the device list by a
vouching device like any device. The keys come from `generateExportableDeviceKeys()` and are kept as the
text `exportDeviceKeys(keys)` makes; `importDeviceKeys(text, { expect })` makes non-extractable keys again and
checks they belong together and match `expect` (the public keys the device list names). Pass the identity's
agreement pair FIRST in `own.agreements`, so envelopes sealed for the archive open with its key while the
device's own key still opens what was sealed for the device.

**Decision and risk: the export is not encrypted here.** It is one plain JSON text of private keys (`v`, `sig`,
`dh`, each a JWK with `kty`, `crv`, `x`, `y`, `d`); the app wraps it with whatever its encrypted store offers (a
passphrase, a key it already holds), because only the app knows what protects the store around it and a second,
weaker wrapper in this package would be a false comfort. Whoever reads the text owns the identity: it can sign
as the archive and open everything sealed for it. Keys made by `generateDeviceKeys` are never extractable and
`exportDeviceKeys` refuses them (`not-extractable`); a device's own keys must stay that way.

## Replica at rest

`readReplica(raw, { device, limits?, deviceId?, maxChanges?, maxChars? })` reads what `replicaToStored(replica)`
wrote (`JSON.stringify` of it is the stored text; `readReplicaText` takes the text). The stored form is
`{ "v":1, "device", "clock", "vector", "log", "base"?, "approval"? }`: the collections and the conflict notices
are **rebuilt from the log** on reading, so a stored value that disagrees with its log cannot exist.

- exactly these members, no prototype keys, no duplicate keys, version 1, `device` = the reading device
  (`wrong-device`);
- every change read by the log's strict parser (`bad-change`), none twice (`duplicate-change`), at most
  `maxChanges` (1 000 000, `too-many-changes`), the text at most `maxChars` (256 000 000, `too-large`);
- **this device's own numbers run 1 to n without a gap and the stored vector names exactly n**
  (`own-numbers`): the guard against writing a number twice after a half-restored store; other devices'
  numbers must be gapless too (`gap`) and the vector must equal the one the log makes (`vector-mismatch`);
- the clock is a whole number not below any change (`bad-clock`);
- with a snapshot `base` (`docs/snapshot.md`): a vector of whole numbers, naming only devices the vector names, no
  number above the vector, the tail change at each base number present, the numbers above it gapless
  (`bad-base`); the stored log is put into causal order on reading (every change after its predecessor and the changes its `knew` names, stable, a cycle appended as stored), so an answer to a stand sends dependent changes together (audit 56);
- the approval state by `readApprovalState` (`bad-approval`), none of its changes already in the log
  (`approval-overlap`).

Signatures are **not** checked again: this is local state that was judged before it was stored, and a store an
attacker can write to is not protected here. `storeReplica(write, replica, { maxChars })` writes the text and
answers `{ ok, chars }`, `too-large` (also for a vector or base of more than `maxStandDevices` devices, which `readReplica` would refuse as `bad-vector`; nothing is written; the replica is never halved, it is somebody's data)
or `write-failed` (a full store: the old stored state stays). The app decides what to do with a replica that is
too large for its store (a snapshot and a new device id, `rehome`).

| Code               | Meaning                                                                 |
| ------------------ | ----------------------------------------------------------------------- |
| `not-an-object`    | not a plain object (or not JSON)                                        |
| `unknown-member`   | a member missing or too many, or a duplicate key                        |
| `bad-version`      | not version 1                                                           |
| `wrong-device`     | the store belongs to another device                                     |
| `bad-clock`        | not a whole number, or below a change's clock                           |
| `bad-vector`       | not a vector of whole numbers within the limit                          |
| `bad-base`         | the snapshot base is inconsistent                                       |
| `bad-log`          | the log is no list (or reading failed)                                  |
| `too-many-changes` | over `maxChanges`                                                       |
| `too-large`        | the text is over `maxChars`                                             |
| `bad-change`       | a change the parser refuses                                             |
| `duplicate-change` | a number twice                                                          |
| `gap`              | a number of another device missing                                      |
| `own-numbers`      | this device's own numbers are not 1 to n, or the vector does not name n |
| `vector-mismatch`  | the vector differs from the log's                                       |
| `bad-approval`     | the approval state is unreadable                                        |
| `approval-overlap` | a change is both held for approval and in the log                       |

### One writer at a time

`storeReplica` takes a snapshot of the replica value and then awaits the caller's `write`. Two overlapping
calls can finish in the wrong order: the older value is written last, an own-change number is rolled back
and used again after a restart (`forged:own-history` at the peers). The same holds for `storeMailbox`
(its halving retry can overwrite a newer mailbox). **The caller must serialise writes to one target** and
take the value inside the job. `createWriteQueue()` (core, exported) does this inside one tab; two tabs need
a lock (`createSingleListener`) so that only one of them writes.

```ts
const queue = createWriteQueue();
const save = () => queue.enqueue(() => storeReplica(write, currentReplica()));
```

A plain promise chain (`tail = tail.then(job, job)`) works as well.

## Rehome

`rehome(replica, newDevice)`: the same data, writing as `newDevice` from now on (a new device id means new
keys and a new entry in the device list, the app's part). Refused when the new id is no device id
(`bad-device`), when it already wrote (a number in the vector, a change in the log or in the approval state:
`already-wrote`), or when the old id has unsigned changes (`unsigned-changes`: they could never be signed under
the old id again, which would leave a gap; sign them first). The clock goes on, the old id stays an author in
the log. Re-admission after a removal is a new id (`docs/sync.md`, "Re-admission").
