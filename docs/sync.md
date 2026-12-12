# Sync driver (`src/sync/`)

Wires the log, trust, core and relay layers into an exchange over the relay: devices that are online at
the same time hand each other what the other lacks, sealed for that one device, without any direct
contact. A pure-ish layer: it takes the clock, randomness, the relay client and the app's hooks as
parameters, keeps no timer and never loops. The app calls `syncOnce` when it likes and waits
`report.nextMs` (the cadence of the relay layer) before the next call.

**Not security-reviewed by a human.** New; never run against a real relay (tests use the repository's
reference server with real keys, real signatures and the real trust derivation).

## What the relay is, and what that decides

The relay (`docs/relay-protocol.md`) keeps a message at most 30 seconds, in RAM, and hands it to the
named device once. It is a rendezvous, not a mailbox: two devices must be online within 30 s of each
other. The data sets therefore travel as short pull rounds (below). What a rendezvous cannot do, the
post layer's store-and-forward does: **envelopes** (content sealed for named readers, carried by any trusted
device, see "Envelopes and the mailbox") travel with the sync, so a third device can carry content for
an offline one. An envelope hides sender and readers from a carrier, but not from the relay (it is both
carrier and delivery party), and one envelope holds under 8.3 kB, so the log's own exchange does not use
envelopes: it uses what fits a rendezvous.

- **Content**: the log's own exchange messages (`docs/wire-format.md`, "Exchange"): a `stand` asks, `changes`
  pieces answer. The changes carry the authors' signatures, which the log layer judges (`receiveJudged`).
- **Packet**: one message in a small frame of JSON, five shapes (one spelling each, other members refused; the
  three snapshot shapes are in "Snapshot catch-up"):
  `{"m":"<app>-sync:2","r":"<16 hex>","s":"<set>","msg":{...}}` for the log's exchange of the data set `<set>`
  and `{"m":"<app>-sync:2","r":"<16 hex>","post":"<message text>"}` for the mailbox exchange.
  `r` names the round. The snapshot shapes keep the marker `sync:2`: `{"m":"<app>-sync:2","r":"<16 hex>","s":"<set>","behind":[<device>,...]}`,
  `{"m":"<app>-sync:2","r":"<16 hex>","s":"<set>","want":{<version vector>}}` and
  `{"m":"<app>-sync:2","r":"<16 hex>","s":"<set>","snap":{<snapshot>}}`. The version of the packet marker is 2 since the set name (`s`) and the mailbox shape.
- **Seal**: the packet is an encrypted file for ONE device (`sealFile`: the static keys of both devices go
  into the key, so only those two can make or open it).
- **Frames**: the sealed file is cut by `splitPayload` (40 000 bytes per part, so a frame stays under the
  relay's 65 536) and put together by the `FrameAssembler`.

**Pull rounds, not sessions.** A session of the log expects both sides to stay in step, which a 30-second
rendezvous with lost messages cannot promise. Here the asker sends a `stand`; the answerer holds no state
and answers it from its current log (`changes` pieces, cut at the answer budget, `more` when cut); the
asker feeds the pieces into one log session and merges when the last arrives. Two devices pull from each
other: an ask whose vector is ahead of the receiver makes the receiver pull back, and a device that merged
something asks its peers again (so data goes A to B to C when A and C never meet). A lost message costs
one round timeout, never a corrupt replica; the next ask starts from the log's vector. Nothing is
resumed and nothing is stored: `SyncState` lives in RAM.

**`SyncState` must live across steps.** An ask is answered in a LATER step (the answer is collected by the
next `syncOnce`), and the open round is looked up in the state by its id. An app that makes a fresh
`newSyncState()` for every step therefore never receives anything: every answer is dropped as `stale-round`
(the one sign in the report's `events`; many of them with no `applied` is this mistake). Only a restart of
the app may lose the state; that costs about one round per peer, as the state is made again once and then
kept. Create it once per data set and device and pass the same object to every call.

Peers are asked only when the relay says they are **present** (collected within 30 s); answers go back
without that check. A peer that is in sync is asked again every `idleRoundMs`.

## Who gets content, who is heard (what the package enforces)

| Rule                                                                                                                                                                                                                                                                                                                             | Where                                           |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| Recipients are derived from the trust layer (`Trust.trusted` of the replica as it stands), never given by the caller. Removed, merely known and unknown devices are not peers.                                                                                                                                                   | `buildRoster`                                   |
| A trusted device is reachable only with a relay id in its (vouched) entry that no other trusted device names.                                                                                                                                                                                                                    | `buildRoster` (`no-relay-id`, `relay-id-clash`) |
| A removal counts at once for outbound: the next step derives the roster again, drops every queued message for the device (`recipient-not-trusted`) and forgets its rounds. A grant or file queued with `queueFile` is checked at drop time, not at queueing.                                                                     | `syncOnce`, `queueFile`                         |
| Inbound is filtered at the transport, before assembling and before any merge: the relay id must be a peer's (else `unknown-sender` / `removed-sender`); the assembled file must be addressed to this device, name the same device as the relay id (`sender-mismatch`) and open with that device's agreement key (`cannot-open`). | `takeIn`                                        |
| **The sender is the device whose key opens the file, never the relay's `from`.** `from` only bounds what is assembled and is checked against the file. A relay that forges it makes messages drop, nothing more. The data inside is judged by its authors' signatures.                                                           | `takeFile`                                      |
| A device that finds itself removed does nothing: no collect, no sending (`self-removed`).                                                                                                                                                                                                                                        | `syncOnce`                                      |
| A removed device is sent exactly one thing: the removal notice (see below), once, never a sync packet or a queued file.                                                                                                                                                                                                          | `syncOnce` (`purge`, `drain`)                   |
| After a removal the report says so (`newlyRemoved`, `trust`); the group key is checked through the adapter: `rotationStatus` (`needsRotation` and the lead hint), `rotateAfterRemoval` (a new epoch for the trusted devices only), `grantToMissing`. The grants go out through `queueFile`.                                      | `groupAdapter.ts`                               |

**Stays the app's job** (hooks and decisions the package does not take):

- _Who may write._ `judge: { mayWrite, allowFinalDelete, quota, special, rights }` are passed to the log layer
  unchanged (`rights` sees the batch and the author's role: `docs/rights.md`). A removed device stays _checkable_: its signed changes, earlier and later, verify, and a
  trusted device that holds them can pass them on. The package cuts a removed device off at the transport,
  not in the log (a device-local write cut-off made honest devices disagree, see `docs/threat-model.md`, trust).
- _Who may vouch_: the `Voucher` strategy of the trust options. _Hold back until approved_: `approval`.
- _Retention_ of old group keys (`pruneGroup`), of the log, of what a removed device may still read.
- _What a removed device does with the news_: the report carries the verdict of a removal notice
  (`report.notice`); the app feeds it to the lock (`lockRemovedBy`, `docs/lock.md`) and stops using the
  copy (see "Removal notice").
- _Presentation_: data authored by removed devices is shown as untrusted (`deviceStatus`).
- _Re-admission_: a removed id stays removed; a returning device enrols with a new id.
- The relay id of a device must be written into its entry (`addDevice(..., { relayId })`) by a vouching
  device; the package never learns a relay id from the relay. A relay id may change (re-enrolment at the
  relay): the vouching device writes the new one with `addDevice` again and its newest write counts; only
  vouchers whose newest ids differ make the id `relay-conflict` (dropped, the device cannot be addressed).

## Data sets

The driver carries SEVERAL data sets. The **main set** (`trust.dataSet`) is the one the device list lives
in; every other set is registered in `SyncConfig.sets` by name, with the app's rules for it:

```ts
sets: { 'times:p1': { mayExchange: (peer, trust) => ..., judge: { mayWrite, allowFinalDelete, fieldRules }, approval } }
syncOnce(config, state, mainReplica, nowMs, { sets: { 'times:p1': replica }, mailbox })
// -> { replica, sets: { 'times:p1': replica' }, mailbox, report }
```

The caller holds the replicas (it stores them with `storeReplica`, `docs/channel.md`) and gets them back
changed; a registered set that is not in `held.sets` starts empty under this device's id. A set name is
1 to 80 of letters, digits and `:._-`, not the main set's name (`bad-input`), at most `maxSets` of them.

- Every exchange message names its set (`s`). A set that is not registered here is dropped (`unknown-set`).
- One round per peer and set; asks, answers, rates and pieces are counted per set, so a quiet set costs no
  asks and a busy one cannot starve the others.
- Signatures name the set (`docs/wire-format.md`): a change signed for one set never verifies in another.
  The keys of every set come from the same trust, derived from the main set's device list
  (`channelKeys(trust)`): a removed device stays checkable, who may write is the set's `judge.mayWrite`.
- **Who may read a set** is `mayExchange(peer, trust)`: asked for every ask this device makes, every ask it
  answers and every answer it takes. A set that only some roles may read is never sent to, asked of or taken
  from the others (`set-not-allowed`). A throwing hook counts as "no". Default: every trusted peer.

## Envelopes and the mailbox

With `SyncConfig.post` the mailbox (`docs/wire-format.md`, "Mailbox") travels with the sync:

- The mailbox comes in `held.mailbox` and goes out in `SyncResult.mailbox` (pruned: too old, acknowledged; items dated
  ahead are refused on intake, not pruned; at most 2000 envelopes). The app puts its own envelopes in with `addEnvelopes` (no `from`) and
  opens the ones addressed to it with `openChannel` (`docs/channel.md`); `report.received` lists what came in at
  this step.
- Per peer and step one mailbox exchange (`postStart` / `postStep`: a check value per day, the ids of the days
  that differ, the envelopes the other lacks), carried as `post` packets of one round. The exchange is
  symmetric: both sides send what the other lacks in the same round. Two exchanges opened at once: the smaller
  round id wins. A message out of order or over a limit ends the exchange (`post-refused`, nothing changes in
  the mailbox) and the next step starts a new one. A peer is asked again when the mailbox changed since the last
  ask, or after `idleRoundMs`; a settled mailbox costs nothing.
- **Bounded**: an exchange announces the day check values and the ids of the whole (pruned) mailbox, so the view
  slides past what the peer already holds, but SENDS at most `maxExchangeEnvelopes` (100) envelopes per exchange:
  the newest of those the peer's ids showed it lacks (`postStep`'s `maxSend`, not a wire member). A hostile peer
  that claims to miss everything gets 100 envelopes a round, no more. Every message of the exchange is sealed as
  its own file (at least one frame), so when the reply would need more than `maxFramesPerAnswer` (60) frames the
  cap is halved (newest first as before, down to one envelope) until it fits: large envelopes (over about half of
  `pieceChars` each) move about 50 a round, never none. A larger difference moves over several
  exchanges, newest first, until the peer holds everything (150 over 10 days and 2000 of one day are tested; the
  receiver's quota `maxPerSupplier` of 400 a day from one device still applies, so a backlog of one day beyond
  that moves over several days unless the app raises it). The ids announced are bounded by `maxTheirIds`
  (4000) and `maxEnvelopes` (2000).
- The quota of the mailbox applies to whoever DELIVERS an envelope to this device (400 a day from one device,
  256 devices a day), not to whoever wrote it. A flooding peer fills its own quota, and a hostile trusted device M
  can also fill the quota of an honest carrier A at the next hop: M floods A, A (honestly) forwards the junk to B
  and uses up A's 400 a day at B, so genuine envelopes that A brings B later the same day are refused until the
  next day (the junk lives 30 days, and M can repeat it every day). The "newest days first" choice does not help:
  an author chooses the day of its envelope up to `FUTURE_DAYS` (2) ahead. The quota cannot tell junk from a
  genuine envelope (the content is sealed), so there is no cheap sound fix in the package. Mitigations that are the
  app's: `PostConfig.mayCarry` with a policy per origin (carry only for devices that may send at all, and keep
  such devices out of the carried roles), `mayWrite`/`rights` and removal of the flooding device (a removed device
  is no longer carried for), and a larger `maxPerSupplier` where the carrier is the one real path.
- `PostConfig.mayCarry(peer, trust)` limits who this device carries for (default every peer). Without
  `cfg.post` a mailbox packet is dropped (`post-disabled`) and the mailbox is untouched.
- **Receipts clear envelopes.** `PostConfig.receipts(sets)` returns the receipts the app's data holds
  (`receiptsOf(replica)`; written with `writeReceiptRecord`), read strictly each step, and
  `PostConfig.mayAcknowledge(by, trust)` says who may acknowledge (default nobody). An envelope covered by an
  allowed receipt is dropped and its id is remembered, so a neighbour that still holds it cannot hand it back
  (`report.acknowledged`). The receipt record is ordinary data of a set the carriers hold: it travels like any
  other change, and every carrier that has it drops the envelope.
- What an envelope protects and what not: unchanged (`docs/wire-format.md`). The relay sees that a mailbox
  exchange happens and its sizes; a carrier sees size, day, id and the carrier path of an envelope.

Over a relay that keeps a message 30 s, two devices that are never online together converge through a
third: A seals an envelope for C, A and B meet and B stores it, B and C meet and C opens it, C writes a
receipt into a shared set, B and then A learn it and drop their copies
(`tests/sync/sets-post.test.ts`, with the repository's reference relay and the clock moved past 30 s
between the meetings).

## Exchange by file

`makeExchangeFile(cfg, { to, replica, held, memory, notice, nowMs })` and `takeExchangeFile(cfg, { file,
replica, held, memory, nowMs })` (`src/sync/file.ts`) hand data over WITHOUT a relay and without the other
being online: any carrier (a QR run, a mail, a memory stick, a direct connection, or the relay as an
ordinary file that `report.passed` hands to the app).

**Decision: built, because it adds something over the pull rounds.** A pull round needs a round trip and both
devices online within 30 s; a file is one way, asynchronous and carrier-free, and a device that remembers
the other's last stand sends only what is missing. Everything else the file does, the pull rounds and the
mailbox exchange also do (the same log protocol, the same strict readers, the same judging), so the file is
a transport of the same content, not a second protocol.

The file is sealed for ONE device (`sealFile`) and its payload is one compact JSON text, members in this order:
`{"m":"<app>-xfile:1","sets":{"<set>":{"stand":<stand>,"pieces":[<changes>,...]},...},"post":[<envelope>,...],"notice":<text or null>}`.

- `stand` is this device's own stand of the set (the other answers with a file of its own); `pieces` are the
  changes the other lacks according to `memory` (the answer of the log protocol to a stand, cut at the answer
  budget, `more` when cut), signed, gapless per device, an erased change with its deletion.
- `post` is at most `maxExchangeEnvelopes` envelopes of the mailbox, chosen as in the relay exchange (current days first, newest within a day); `notice` is an opaque text of at most
  `maxNoticeChars` that the package never reads (a slot for an app message, for example about a removal).
- **Stand memory** (`StandMemory`, `rememberStand`, `readStandMemory`, which takes the app's `deviceId` predicate as `takeExchangeFile` does): per peer and set the last stand heard.
  Only stands received are remembered, never "what I sent" (a file may be lost). A newly received stand replaces
  the one remembered (a peer restored from an older backup gets the numbers it lacks), holds at most
  `maxRememberedPeers` peers (the one touched earliest goes), and costs a wrong memory one gap that the next
  file fills. A device that forgot sends everything again.
- **Taking** is exactly as strict as the relay path: the sender is the trusted device whose key opens the file,
  the payload is read by `readExchangePayload` (one spelling, duplicate keys refused, bounded), every change is
  judged by its signature and the app's rights, a set that fails (the log's refusal, by code in `refused`) is
  left out whole and the others still count, a set that is not registered or that `mayExchange` refuses is
  dropped (`dropped`), envelopes pass the mailbox's quota. A file has no replay protection: taking one twice is
  harmless (idempotent).
- A set the recipient may not read (`mayExchange`) is not put into the file at all.
- **A file the reader would refuse is not made.** The reader takes at most 64 pieces per set. An indivisible
  group (an erased change, its author's earlier numbers and the deletion) larger than that many pieces cannot
  be cut; `makeExchangeFile` halves the answer budget as for the file size and, when a set still needs more
  than 64 pieces, answers `too-large` (the relay path says `answer-too-large` for the same answer).
- **Removed recipient**: a file for a device whose removal counts is the removal notice (the sealed payload of
  `docs/sync.md`, "Removal notice"), nothing else (`removalNotice: true`; no data, no envelopes, and the `notice`
  slot stays for trusted recipients). `takeExchangeFile` recognises a notice payload, judges it apart on a
  throw-away copy and answers `removal` (the verdict, `selfRemoved`); nothing is merged. The notice is not a
  packet, so it is independent of the `sync:2` marker.

## What a step sends

A step queues, per peer, the asks and answers of every set and the mailbox exchange, seals each for the peer
(`sealFile`) and cuts it into frames of at most 40 000 bytes (`splitPayload`). `drain` then drops at most
`maxDropsPerStep` times; each call carries **one frame per recipient, at most 50 recipients** (the relay's
limit), a device is a recipient once per call, the own relay id is never one (a roster never contains it), and
a message larger than a megabyte (`queueFile`) simply takes more calls (`tests/sync/drop-split.test.ts`).

## Snapshot catch-up

A device that joins late, or is far behind, cannot be served by peers that pruned their logs: a replica
that started from a snapshot (`Replica.base`) hands out only what lies above its base (`needsSnapshot`).
With `SyncConfig.snapshot = { trustProducer }` (REQUIRED hook, no default: **without it the feature is off**,
nothing is made, asked for or taken, and a snapshot packet is dropped as `snapshot-disabled`) the driver
catches such a device up through `syncOnce`, in three packets of `docs/snapshot.md`'s snapshot:

1. **`behind`**: the answerer of a normal ask sees `needsSnapshot(replica, ask.vector)` is not empty and puts
   the devices into the answer's round. The asker believes it only for its own last ask of that set and peer.
2. **`want`**: the asker, when its window allows (one `want` per peer and set per `snapshotWindowMs`, a
   refused snapshot counts), sends its stand in a new round.
3. **`snap`**: the answerer makes `snapshot(replica)` only for a trusted peer (a roster peer that `mayExchange`
   allows), only when the stand in the `want` really is below its base, and at most once per
   `snapshotWindowMs` per peer and set (`snapshot-rate-limited`). A snapshot over `maxSnapshotChars` or
   `maxSnapshotChanges` is not made (`snapshot-too-large`); one over `maxSnapshotFrames` is not queued
   (`answer-too-large`). The full window is charged only for a snapshot that was queued (a refused or unqueued
   one, for example `outbox-full`, does not use it up). Signing costs O(retained), so every attempt, made or
   not, is charged a short retry window of `askWindowMs` (10 s): a peer that sends a fresh `want` every step
   while the answer cannot be queued makes us sign at most once per 10 s (`snapshot-rate-limited`, detail `retry`).

**Cadence requirement.** Small messages go before a queued snapshot, but only within a budget: of the
`maxDropsPerStep` frames a step sends to one peer, at least `max(1, floor(maxDropsPerStep / 2))` (the bulk rate,
6 at the default 12) go to the snapshot, whatever small traffic is queued; small messages use the rest (and
everything when no snapshot is queued). A snapshot of N frames therefore needs at most `ceil(N / bulk rate)`
steps. Its queued frames live `max(outboxMs, steps * snapshotCadenceMs)`, where `steps` also counts the frames of
snapshots queued ahead of it for the same peer (a second data set's snapshot waits behind the first in one FIFO and
is not charged for that wait twice), and the asker waits that long for the largest snapshot plus `roundMs`. Small
messages queued while a snapshot is queued for the peer get only the rest of each step's drops, so their time to
live is stretched the same way: `max(outboxMs, ceil(small frames up to and including it / (maxDropsPerStep - bulk
rate)) * snapshotCadenceMs)`, at most `holdMs` minus one cadence (a longer one is dropped by the receiver anyway).
It completes when the app steps at
least every `snapshotCadenceMs` (10 s), also under steady small traffic. The sender's expiry counts from
queueing and the receiver's hold from the first frame, which goes out in the same step. The receiver sweeps an
unfinished transfer at `>=` `holdMs` (120 s) after its first frame and the last frame can come one cadence late, so
a snapshot whose own span (`ceil(frames / bulk rate) * snapshotCadenceMs`) reaches `holdMs` is not made:
`answer-too-large` with detail `cadence` (the default
`maxSnapshotFrames` is 60 = 10 steps at 6 frames = 100 s; with `maxDropsPerStep` 2 the bulk rate is 1 and at
most 11 frames fit).

Both sides must run with the same limits: the asker computes how long it waits (an internal value, not a configuration member) from its own
`maxSnapshotFrames`, `maxDropsPerStep`, `snapshotCadenceMs` and `roundMs`, the sender its expiry and its refusal from
its own; a sender with a slower cadence or a larger limit than the asker assumes can send a snapshot the asker has
stopped waiting for (`round-timeout`, detail `snapshot`).

The receiver takes a snapshot only in the round of its own `want` (`stale-round` otherwise, decided before the
snapshot is strictly read), only from the
peer that made it (`producer` is the peer, else `snapshot-refused` with detail `wrong-producer`), at most
`maxSnapshotsPerStep` per step (one over the cap is kept, one per peer and set, and judged first in a later step; the wait stays open and ends with the usual `round-timeout`), and only through `catchUp`: the hook `trustProducer`, the producer's
signature, every retained change judged individually (signature, chain, `mayWrite`, `allowFinalDelete`,
`fieldRules`, `rights` are the set's judge options), and the set's approval hook as `CatchUpOptions.approval`
(`not-approved`, and `held-change` while the replica holds a change back under the snapshot's stand). **One
refusal refuses the whole snapshot: the replica is unchanged**, the step reports `snapshot-refused` with the
`catchUp` reason as detail and does not ask again within the window. For the two approval reasons
(`not-approved`, `held-change`) the asker also reports `snapshot-blocked` (detail the reason) and backs off per
peer and set: the next `want` waits `snapshotWindowMs`, then twice, four times ... at most
`snapshotBackoffMaxMs`, and is held back (`snapshot-blocked`, detail `approval`, at each step that would have
asked) until that delay has passed or the replica's approval state changed (a decision, a new held change).
The backoff key covers only `replica.approval`: an approval hook that depends on other app state (a setting, a
role) can change its answer without the key changing, and the snapshot then stays blocked until the delay
(at most `snapshotBackoffMaxMs`) has passed.
The app acts by deciding the held change; a taken snapshot clears the backoff, nothing else does: the strikes are reset only when a snapshot is taken. The backoff recognises the approval state by a 32-bit FNV hash of the held entries (an internal function, not exported): a stream of unrelated approval changes (any change of the state changes the key) lifts the block each time, so it defeats the backoff, and a collision hides a change. The state is a few numbers in RAM.

**Queue priority.** A queued snapshot does not block the peer's other messages: at each drop call the next
message of the peer is the oldest queued non-snapshot message while the step's small budget
(`maxDropsPerStep` minus the bulk rate) lasts, then the snapshot. A frame counts against the budget only when the
relay took it; a frame the relay refuses ends exactly that message (the one tried in that call), nobody else's. One
failed `drop` call is different: whatever the error class (also `retry`), every message tried in that call is
discarded (`drop-failed`), a snapshot among them, which then costs up to a new `want` and a new snapshot (a window
later at the earliest). This is not softened.
Each message keeps its frames in order and its own expiry. A snapshot taken is listed in
`report.caughtUp` (`set`, `from`, `added`), counts in `applied`, and the next ask pulls what lies above the
base. Taking the same snapshot again adds nothing (`added` 0). Everything in "What a snapshot cannot prove"
of `docs/snapshot.md` holds: the condensed part is believed on the producer's word. No timer runs and
nothing is persisted: the state of a `want` lives in `SyncState` (RAM).

## Removal notice

A removed device is sent nothing, so without this it would work on its old copy for ever and would never
learn that it was removed. The notice is the one thing it is sent. It is **proof, not an order**: the
receiver does not obey it, it checks it.

**Sending.** A trusted device whose replica shows a removal that counts (`Trust.removed`) addresses the
removed device by the relay id in its entry (the entry as the vouchers wrote it; a relay id that a trusted
peer also names is not used), asks the relay for its presence in the same call as the peers' (at most
`maxNoticeTargets` removed devices at a time, those asked longest ago first, so removed devices that are never present do not block the others), and sends it the notice when it is present: `removalNotice`
of the trust layer, sealed for that one device like any file, framed like any file. The device is
remembered as told (`SyncState.told`, RAM only, at most `rememberedNotices`, oldest forgotten first) when
the relay has taken every frame. A told device is told again in two cases: it is still present `retellMs`
later (a message the relay lost is never noticed; a device that learned stops collecting and is not present
again), or its presence **lapsed** after it was told (it was not reported present at some step, because the
relay's 30 s presence window had only been the memory of an earlier collect and the notice expired unread,
or because it came back) and it is present again `retellMinMs` after the telling. For this the told devices
are asked for presence too (within `maxNoticeTargets`). A device that learned and stopped collecting is not
present again, so it is not told again; one that flaps is told at most once per `retellMinMs` and sender,
and the per-step notice ceilings still apply.
A queued file of any other kind for a removed device is dropped at the step, as before. Every trusted
device that sees the removal sends the notice; there is no election.

> **WARNING: removing a middle voucher strands the devices downstream of it.** Take the chain
> A -> B -> C -> D (A entered B, B entered C, C entered D) and let A remove B. In A's view B's vouching
> ends, and C and D lose their trust through B: A trusts nobody, has **0 peers**, so it cannot send the
> removal (or anything else) to C and D. C and D still trust B and never see the removal. After
> the removal, `rotateAfterRemoval` makes the new group key for **0 devices** (`grants` is empty): the key is
> NOT rotated for C and D, and B keeps working with them. The same happens when B removes its inviter A
> and only a B-introduced device sits in between. Nothing is wrong with the derivation; the
> removal simply cuts off what hung from the removed voucher. In A's view C and D also lose the
> authority to remove devices and to write conflicting keys (they hang only from B) until A vouches
> for them again.
> **What the app must do:** before (or right after) removing a voucher that introduced others, run
> `addDevice` on the removing device for each device downstream (C and D, with their `Introduction`s
> and roles; ask the devices or read them from `listDevices`), sign and let it sync. Then A trusts C
> and D (they are vouched by A) and `rotateAfterRemoval` returns grants for [C, D].
> **This only works if C and D can trust A.** A device decides by its own viewpoint: C and D must have A
> among their met-in-person devices (`direct`) or a chain they already trust that reaches A. If they only
> met B (and D only C), A is trusted by nobody downstream: C and D still trust B, A's removal and its
> data are not accepted, and A's grants and messages are dropped as `unknown-sender`. So the
> corrected recipe is: (1) C and D meet A in person (or A is added to their `direct` list in another way
> they already trust), (2) A runs `addDevice` for C and D, (3) A removes B, (4) A rotates the group key.
> Only then do C and D see B removed. There is no alternative in removing D, then C, then B: that removes
> all three and leaves A alone. Check `Trust.removed` and the number of
> `peers` after every removal; a removal that leaves the group with fewer peers than you expect is this
> case. Pinned by `tests/trust/lifecycle-audit.test.ts` (F1).

> **Concurrent mutual removal at transport level.** The derivation says two equal-rank admins that remove
> each other are both removed, and with ALL removal records in hand every device derives exactly that.
> But the transport stops exchanging with a device as soon as it is removed in the sender's view. If A
> learns B's removal of C first, A cuts C off and never receives C's removal of B: then A, B and D trust
> each other with C removed, while C trusts A and D with B removed. The outcome depends on which
> removal reaches which viewer first. C is sent the notice but it judges `selfRemoved: false, reason:
'no-proof'` (the signer of the proof, B, was removed by C itself), so C is **never locked**. An
> app must treat `no-proof` while this device itself removed a device as a SPLIT, not as "not removed":
> resolve it by hand (remove one side explicitly from a device both sides trust) or by re-enrolling. Pinned
> by `tests/trust/lifecycle-audit.test.ts` (F2: the full-exchange and the cut-off outcome).

**The notice** is one compact JSON text, members in this order, one spelling:
`{"m":"<app>-removal:1","changes":[<change>,...]}`. The changes are the signed `set` writes to the device
list found backwards from the removed device's entry: the writes into it (the removal itself and the entry
of its introduction), then the writes into the entries of the devices that wrote those, and so on, down to
the devices the receiver can know in person. Per entry, writer and field only the writes the trust
derivation can count are taken: the newest write whose value the derivation accepts (for `sig`/`dh` the
newest 8 distinct keys, `MAX_CANDIDATE_KEYS`; for `removed` the newest `true`), plus the newest write per writer and
identity field even when its value is refused (the derivation counts any verified identity write of a voucher as an
edge of the vouching graph, audit 77); older writes of the same writer never decide anything and stay out (audit 75: before, a plain member that renamed the
target 2100 times made the notice `too-large`, so the device was never told). The removed device's own
writes into its own entry and the entries of devices that are not in that chain are left out. They are **sparse** (the earlier numbers of their devices are not
sent), ascending by device and number without a repeat. The reader (`readRemovalNotice`) is strict: the
text is exactly what `JSON.stringify` writes, every change goes through the log's strict change parser,
only signed `set` writes to the device list are accepted, at most 2000 changes and 1 000 000 bytes
(`REMOVAL_LIMITS`; a longer chain is not sent: `notice-too-large`). The notice carries no planning, no
stand and no envelope.

**Judging** (`judgeRemovalNotice`, called by the step for a notice that arrives from a peer). Nothing is
merged into the replica: the changes are applied only to a throw-away copy (`mergeSparse`), which is never
stored or sent on. Every signature must check against keys the receiver can vouch for (its met devices,
then the entries the changes themselves prove, checked by the trust derivation's own signature checks);
**one wrong signature refuses the whole notice** (`notice-refused`). A change nobody can check counts for
nothing, and so do the writes of this device itself that it does not hold. The verdict is
`selfRemoved: true` only when, on the copy, a removal of THIS device counts (a trusted device removed it,
by the derivation's rank rules); then `reason` is `removed`, the step stops for good (`self-removed`, no
collect, no sending, the queues are dropped) and `report.notice` is the verdict. A notice that names
another device, comes from a device the receiver does not trust, is partial (the removal without the
entries that vouch for the remover) or is changed gives `no-proof` (`notice-no-proof`) or is refused; none
of them changes anything. At most `maxNoticesPerStep` notices are judged per step and peer and `maxNoticesPerStepTotal` over all peers
together (`notice-rate-limited`): a notice costs up to 2000 signature checks, so the work of one step is bounded
whatever the number of peers; one peer reaches only its own share, so it cannot use up the allowance of every other.
A notice is only taken from a peer (the transport filter above); a relay or a stranger that forges one
gets `unknown-sender` before anything is read.

**Limits of the proof.** (1) Repeated writes into an entry (renames, by a voucher or by any device whose
writes are in the log) add at most one write per writer and field to the notice, so they cannot make it
`notice-too-large` (`tests/trust/removal.test.ts` N1, `tests/trust/audit75.test.ts`); only a chain of more than
about 2000 distinct writers and fields is too large, and then the removed device learns of its removal only
through the app's lock by time. Leaving out an older write of a writer can only hide a key conflict the
sender saw (an older `sig` beyond the newest 8): the receiver may then trust a little more than the sender,
which a sparse notice already allows (a sender chooses what it sends). (2) The
notice is judged against the receiver's own replica plus the notice: a notice that was true when it was sent
can say `no-proof` at a receiver whose replica holds later writes that change the outcome (a stale notice),
and it never overrides what the receiver's replica shows. Every trusted device that sees the removal sends
it again at `retellMs`, so a stale one is followed by a current one.

**The app** feeds `report.notice` to the lock: `lockRemovedBy(lockState, report.notice)` locks the device
for good with the reason `removed`. The step keeps the proof in RAM only: after a restart, the stored lock
state is what keeps the device shut, so an app that cannot read it must treat the device as locked. The
removed device keeps what it already has; the notice protects nothing it holds, it only tells it.

**Not protected.** A relay can drop, delay or withhold the notice (the device then locks only by time, if
the app has a lock); a compromised trusted device can send a true notice early (it proves a real removal
and nothing else) but cannot forge one; a removed device that never collects is never told; the notice
shows a removed device the entries of the devices that vouch for it (names, roles, keys, relay ids), which
it could already see while it was a member.

## Restored device

A device restored from an old backup holds fewer of its own numbers than its peers do. Every answer that
carries its own signed changes is refused as `forged:own-history` (detail of the `round-refused` event), and
no later session can fix that: the device itself is the problem. It must re-enrol with a NEW device id.
Meanwhile the driver does not retry at full cadence: after such a refusal that peer and set are not asked
again for `ownHistoryBackoffMs`, doubling per refusal in a row up to `ownHistoryBackoffMaxMs`. Only exactly
`forged:own-history` backs off; every other refusal (and `diverged`) retries as before, and a round that
ends without refusal clears the backoff. Asks FROM the peer are still answered. No check is relaxed.
`SyncReport.restored` (`{ peer, set, strikes }`, every step while the backoff stands) tells the app to ask
the user to re-enrol.

## A relay that replays old messages

A relay can hand a device old messages again (and relabel `from`). Each replayed file is opened (decryption and
parsing) before the driver can see that its round is over, so a step costs work in proportion to the BYTES the
relay makes the device read, up to the bounds of the collect (`maxMessagesPerStep`, `maxCollectBytes`); a pool of
ever larger old messages makes steps slower in that proportion and nothing else. The memory does not grow with
what is replayed: ids of answered asks are capped (`rememberedAsks`), replays of asks hit the ask rate limit,
pieces of an ended round are `stale-round`, and the frame buffer is bounded. Measured: 600 steps of a relay
replaying a fixed pool of 30 messages keep the step time flat (ratio of the medians of the last and first 100
steps under 2) and the number of entries in the state constant (`tests/sync/replay-cost.test.ts`); a growing
slowdown seen with a pool that collected EVERY message was the pool's average message size growing about
7-fold with the log (25 KB to 4.4 MB for 27 to 582 messages), not state in the driver.

## Peer whose answers are refused

A peer whose answers are refused as `forged` (a bad signature, a change the rules refuse; anything but
`forged:own-history` and `diverged`) used to be asked again at every step, which costs the signature checks of
its answer each time (about 290 per honest step in a measured case). After `refusedFreeRounds` (2) such refusals
in a row with one peer and set, the next ask waits `refusedBackoffMs`, doubling per further refusal up to
`refusedBackoffMaxMs`. A round that ends without refusal clears it, so an honest peer that was refused once
(for example after a rule changed) is back at full cadence with its first good round; the asks FROM that peer
are still answered, and nothing in the checks is relaxed. A hostile peer therefore costs a bounded, falling
amount of work, and it cannot slow the rounds with any other peer (the memory is per peer and set).
A strike is counted for every integrity refusal (`bad-check`, `bad-signature`, `bad-prev`, `bad-clock`, `unsigned`, `unknown-member`)
whoever the change claims to be from, because the named device is only the CLAIMED author: a hostile
peer that alters a genuine change of a third device (signature kept) is refused with that device as culprit and is
still struck. A refusal that is a divergence (`forged:equivocation`, `diverged`) is reported as `diverged` and gets no
strike: such a peer is asked again as before. A POLICY refusal (`not-allowed`, `delete-not-allowed`, `never-erase`, `field-rules`,
`redacted-without-deletion`) that names a third device gets no strike: that is a valid, signed change an honest peer
merely relayed, and the peer recovers with its first good round once the hook allows that device. The wait holds
back the ordinary ask only; a wanted snapshot (`SyncConfig.snapshot`) is requested at its own pace (the snapshot
window and snapshot back-off), so a back-off never delays a catch-up. Honest disagreement (two devices with different `mayWrite` answers) backs off the same way and ends only with a
round that ends without refusal.

## Diverged

When two honest devices hold different versions of one change number of a third device (for example a
device restored from a backup writes number 2 again with other content, and B took the first version, C the
second), every later exchange between B and C is refused by the strict checks: a `stand` whose tips name
another version ends the round as `diverged:tip-mismatch`, a file or piece that carries the other version
as `forged:equivocation`. Nothing is taken, and it repeats for good, so B's new data never reaches C.

This is by design (a tip is an unproven claim; no check is relaxed), but it is never silent:

- `takeExchangeFile` returns `diverged: Divergence[]` (`{ peer, set, reason, subject? }`) next to `refused`,
  even though the call is `ok: true` with `applied: 0`.
- `SyncReport.diverged` lists the same for relay rounds (asked or answered), and one `diverged` event per case. It is **per step**: the next `syncOnce` starts with an empty list, so an app must collect the entries over all steps (or act on the `diverged` events) and not read only the last report.
- `isDivergenceRefusal(text)` tells the two refusal texts.

The app should show it and act on it. Recipe:

1. Find the culprit. `subject` (when present) is the device whose history differs, NOT a verdict. Otherwise
   look for a device that is the author of a change number both sides hold in different versions.
2. Prove it, only with signed changes in hand: take `changeAt(replica, device, seq)` from the device that
   holds each version (ask it to send that one change), then `proveEquivocation(a, b, publicKey, appId,
dataSet)` with the culprit's signing key from the trust layer. Only a `true` answer may be acted on.
3. Removing the culprit (`removeDevice`, signed by a trusted device; a restored device re-enrols with a NEW
   device id, a removed id stays removed) does NOT heal the cut-off. A removed device stays checkable and its
   signed changes stay in both logs, so both versions stay held and the exchange between B and C is still
   refused and still reported as `diverged` (`tests/sync/diverged.test.ts`). The removal only stops new
   exchange with the culprit and is what rotation and the lock react to.
4. What does heal, verified: one of the two devices (C, say) drops its replica, keeps the
   device list (a merge of a trusted device's log) and is rebuilt from the other device's log, which holds
   one version only. Writes only that device held are lost. Until then B and C stay cut off from each other
   for that set. Data still flows between each of them and
   any device that holds neither version. Nothing is repaired automatically: that would mean trusting an
   unproven tip.

## Cutting and limits

An answer is cut by the log layer at `answerChanges` changes or `answerChars` characters, always keeping a
gapless prefix and at least one applicable group (progress guarantee). If its frames would exceed
`maxFramesPerAnswer` the budget is halved until it fits; a group that does not fit even then is not sent
(`answer-too-large`; raise the limits). A cut answer says `more` and the asker pulls again at once. At
most `maxDropsPerStep` relay calls are made per step, one frame per recipient per call; the rest of the
queue waits for the next step. Every message dropped is at most the relay's `maxContentBytes` (a test
watches every drop).

A cut answer is the same prefix of the sender's log for the same stand: when the receiver refuses or cannot
take that prefix (a hook that does not apply it, a limit of its own, a hostile piece), the next round asks the
same question and gets the same prefix again, so a refused prefix can be refused repeatedly (bounded by
`maxAsksPerWindow` and the round limits, never by progress). The app decides what to do with a peer whose
prefix is refused again and again (stop exchanging with it, raise the receiver's limits).

| Limit                    | Default   | Meaning                                                                                                                                |
| ------------------------ | --------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `roundMs`                | 30_000    | a pull round waits this long for its answer, then it is dropped and asked again                                                        |
| `idleRoundMs`            | 30_000    | a peer that is in sync is asked again after this long (finds what a lost message left behind)                                          |
| `outboxMs`               | 25_000    | a queued message the relay did not take within this time is dropped (the relay keeps one 30 s)                                         |
| `maxQueuedFrames`        | 200       | frames waiting for one peer; a message that does not fit is dropped (`outbox-full`)                                                    |
| `maxDropsPerStep`        | 12        | `drop` calls of one step (each carries one frame per recipient, at most 50 recipients)                                                 |
| `maxCollectCalls`        | 5         | `collect` calls of one step                                                                                                            |
| `maxMessagesPerStep`     | 500       | messages one step takes in: stops further collect calls; one relay answer of up to 100 messages per call is still processed in full    |
| `maxCollectBytes`        | 8_388_608 | content bytes one step takes in                                                                                                        |
| `maxPiecesPerRound`      | 200       | pieces one round takes before it is ended as hostile (`round-overflow`)                                                                |
| `maxAsksPerWindow`       | 8         | asks of one peer answered per window; more are dropped (`ask-rate-limited`)                                                            |
| `askWindowMs`            | 10_000    | the window of the line above                                                                                                           |
| `rememberedAsks`         | 16        | round ids of answered asks remembered per peer (`duplicate-ask`)                                                                       |
| `answerChanges`          | 400       | budget of one answer, in changes (a cut answer says `more`; the next round continues)                                                  |
| `answerChars`            | 240_000   | budget of one answer, in JSON characters                                                                                               |
| `maxFramesPerAnswer`     | 60        | frames of one answer; the budget is halved until it fits, else `answer-too-large`                                                      |
| `maxSets`                | 16        | data sets a registry may hold besides the main one                                                                                     |
| `maxExchangeEnvelopes`   | 100       | most envelopes one mailbox exchange (or file) sends, the newest the peer lacks (the ids of the whole pruned mailbox are announced)     |
| `maxExchangeFileBytes`   | 8_000_000 | payload bytes of an exchange file; the answer budget is halved until it fits                                                           |
| `maxNoticeChars`         | 8000      | characters of the notice slot of an exchange file                                                                                      |
| `maxRememberedPeers`     | 256       | peers the stand memory of an exchange file remembers                                                                                   |
| `maxPassedPerStep`       | 16        | files of trusted devices that are not sync packets (key grants) handed to the app per step                                             |
| `maxSnapshotChars`       | 3_000_000 | JSON characters of one snapshot made or taken (`snapshot-too-large`)                                                                   |
| `maxSnapshotChanges`     | 5_000     | retained changes of one snapshot made or taken                                                                                         |
| `maxSnapshotFrames`      | 60        | frames of one snapshot; a larger one is not queued (`answer-too-large`)                                                                |
| `snapshotCadenceMs`      | 10_000    | the slowest step cadence a snapshot completes at: scales its outbox expiry and the asker's wait (bulk rate: half of `maxDropsPerStep`) |
| `snapshotWindowMs`       | 300_000   | one snapshot made, and one asked for, per peer and set per window (`snapshot-rate-limited`)                                            |
| `snapshotBackoffMaxMs`   | 3_600_000 | longest wait before a snapshot refused for approval is asked for again (`snapshot-blocked`)                                            |
| `ownHistoryBackoffMs`    | 60_000    | wait before a peer and set are asked again after a round was refused as `forged:own-history`; doubles per refusal in a row             |
| `ownHistoryBackoffMaxMs` | 3_600_000 | longest of those waits                                                                                                                 |
| `refusedFreeRounds`      | 2         | rounds with one peer and set refused as `forged` (any reason but `own-history`) in a row before the asks back off                      |
| `refusedBackoffMs`       | 10_000    | after more such refusals in a row the next ask of that peer and set waits this long, doubling per refusal                              |
| `refusedBackoffMaxMs`    | 600_000   | longest of those waits                                                                                                                 |
| `maxSnapshotsPerStep`    | 1         | snapshots judged per step over all peers (each costs a signature check per retained change)                                            |
| `maxEvents`              | 50        | events listed in one report                                                                                                            |
| `busyHoldMs`             | 30_000    | after a frame came or went the step stays "busy" (fast cadence) this long                                                              |
| `failureBaseMs`          | 2_000     | pause after a failed collect, doubled for every failure in a row                                                                       |
| `failureCapMs`           | 60_000    | longest such pause                                                                                                                     |
| `maxNoticeTargets`       | 20        | removed devices asked for presence at once, to tell them of their removal                                                              |
| `retellMs`               | 600_000   | a removed device still present this long after it was told is told again                                                               |
| `retellMinMs`            | 60_000    | a removed device whose presence lapsed after it was told is told again this long after the telling, when it is present again           |
| `maxNoticesPerStep`      | 2         | removal notices judged per step and peer; more are dropped (`notice-rate-limited`)                                                     |
| `maxNoticesPerStepTotal` | 4         | removal notices judged per step over all peers together; more are dropped (`notice-rate-limited`)                                      |
| `rememberedNotices`      | 200       | devices remembered as told (RAM only; the oldest is forgotten first)                                                                   |

An asker keeps its own asks to one peer and set below `maxAsksPerWindow - 2` per `askWindowMs` (it asks a little later instead of having an ask dropped silently and its round stay open for `roundMs`), so honest devices writing every second converge in a few seconds; a peer that ignores this is still limited by the answerer.

(The `## Limits` table is read by `tests/sync/docs.test.ts`: it lists exactly `SYNC_LIMITS`.)

## Idempotence and misbehaving relays

A replayed ask is answered once (`duplicate-ask`) and at most `maxAsksPerWindow` times per window; a
replayed piece is ignored (`duplicate-piece`, by the transfer id of its frames); an answer for no open
round is dropped (`stale-round`); duplicates of a frame are ignored (`duplicate-frame`); reordered
non-last pieces are fine and an early last piece takes what it can (what stays missing is asked again by
the vector); a collect answer that is lost has already deleted its messages at the relay, so the round
times out and is asked again. A dropped or lost message never leaves a gap in a replica: merging holds
changes behind a gap and the next round fills it. `tests/sync/fullstack.test.ts` runs 120 seeded schedules
with losses, duplicates, reordering, lost collect answers, forged `from` and clock jumps past 30 s, and
asserts that the three devices converge, with no refusals.

A clock set back ends a wait instead of stalling it: an ask window (`askWindowMs`), a snapshot window or approval backoff (`snapshotWindowMs`, `snapBlock`), a framing transfer (`holdMs`; a step back of at most `clockStepBackMs` is jitter and drops nothing, see `docs/relay-protocol.md`), a round, a snapshot wait, an idle pause and the
`retellMs` delay that began in the future of the clock count as over (`elapsed` in `notice.ts`; a time that is not a finite number counts as over as well, so a removed device is told again), and so
does a queued frame whose queue time lies in the future of the clock (it expires as `outbox-expired`, so
it does not count against the outbox bound for ever). The
rate windows (asks, snapshot attempts) end the same way (`elapsed()` counts a clock set back as over). A device removed while a step runs gets
only the notice from that step's drain, never queued sync content. In an exchange file the main part is
taken first and the trust is derived again from it, so a set part signed by a device the same file
introduces is taken in the same file. The stand memory forgets the peer touched earliest, also for
device ids that look like integers (the touch order is kept beside the object; a memory read back from
storage has the object's own order).

## Report and codes

`syncOnce(config, state, replica, nowMs)` returns `{ ok: true, replica, report }` or `{ ok: false, reason }`
(`busy`, `not-enrolled`, `bad-input`; `bad-input` also covers a `direct` that throws or gives no list and a
`random` that throws or gives fewer bytes than asked; a longer answer, also a `Uint8Array` or `Buffer` of another realm, is accepted and its first `n` bytes are copied; the same holds for `makeExchangeFile`/`takeExchangeFile`, which refuse a throwing, rejecting or invalid `direct` or `random` as `bad-input` and never throw). All three also answer `bad-input` for an invalid `trust.appId` (it must match `^[a-z][a-z0-9]{1,15}$`) or `trust.dataSet` (a set name as above), before anything is touched (`SyncState` stays as it was). Contract: writers (`writePacket`, `writePostPacket`, `writeBehindPacket`, `writeWantPacket`, `writeSnapshotPacket`, `writeRemovalNotice`, `invitationProof`) throw on an invalid app id, a programming error, as do the low-level strict wire readers of the other layers (`docs/wire-format.md`); only the drivers (`syncOnce`, `makeExchangeFile`, `takeExchangeFile`, `openChannel`, `snapshot`, `checkReply`, `checkMeetingCode`, `rotateGroup`, `issueGrants`, `acceptGrant`, `sealRotationRequest`, `openRotationRequest`, `encryptGroup`, `decryptGroup`, `sealChannel`, `sealGroupState`, `openGroupState`) and the predicates (`looksLikePacket`, `looksLikeRemovalNotice`) answer a code or `false`. `direct` is read ONCE per step (`directNow` is a per-step snapshot: a device met in person during a step counts from the next step). `currentRoster` answers `{ ok: true, trust, roster }` or `{ ok: false, reason: 'bad-input' }` for a `direct` that throws or gives no list (an empty roster would show everybody as distrusted). `maxMessagesPerStep` only stops further `collect` calls of a step: the relay deletes what a call returned, so every message of the last call (at most 100 per call, `maxCollectCalls` calls) is processed, none is cut. A relay object that misbehaves (a throw, a sparse
array, a Proxy, a throwing or wrong-typed member, an `interrupted` that is not a failure) is `report.relay.kind: malformed`,
never an exception; `judge.special` answers only `'checked'`, `'pending'`, `'false'` or `undefined`, anything else refuses. The report holds the derived `trust`, `newlyRemoved`, `peers`,
`present`, `collected`, `applied`, `framesSent`, `messagesSent`, `dropped` (by code, this step), `passed`
(files of trusted devices that are not sync packets, for example key grants: hand them to `acceptGrant`),
`caughtUp` (snapshots taken at this step), `events`, `busy` and `nextMs`. Totals since the state was made: `totals(state)`. The cadence: fast
(`RECOMMENDED_POLL.busyMs`) while a round or queued frames exist or for `busyHoldMs` after a frame came or
went, slow (`idleMs`) otherwise, and after a failed collect 2, 4, 8 ... seconds up to a minute.

## Codes

| Code                    | Kind     | Meaning                                                                                                                                                                     |
| ----------------------- | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `unknown-sender`        | inbound  | the relay id is no trusted peer's (not on the list, or no relay id in the entry)                                                                                            |
| `removed-sender`        | inbound  | the relay id belongs to a device whose removal counts                                                                                                                       |
| `frame-refused`         | inbound  | the frame is malformed or over the framing limits                                                                                                                           |
| `duplicate-frame`       | inbound  | a frame that was already taken (counted, not an error)                                                                                                                      |
| `not-a-file`            | inbound  | the assembled bytes are not exactly a file of this app                                                                                                                      |
| `wrong-recipient`       | inbound  | the file is addressed to another device                                                                                                                                     |
| `sender-mismatch`       | inbound  | the file names another sender than the relay id says (a forged or misrouted `from`)                                                                                         |
| `sender-not-trusted`    | inbound  | the sender named in the file is no peer now                                                                                                                                 |
| `cannot-open`           | inbound  | the file does not open with the sender's agreement key (damaged, forged, wrong key)                                                                                         |
| `bad-packet`            | inbound  | the file opened but its payload is not exactly a sync packet                                                                                                                |
| `ignored-message`       | inbound  | a `done` message (never sent by this layer), or a `want` message this device cannot serve (snapshot configured, but its base is not above the asker's stand): detail `want` |
| `ask-rate-limited`      | inbound  | more asks from one peer than the window allows                                                                                                                              |
| `duplicate-ask`         | inbound  | a repeat of an ask that was answered                                                                                                                                        |
| `stale-round`           | inbound  | an answer for no round of ours (late, repeated, another peer's, or the app made a fresh `SyncState` per step)                                                               |
| `duplicate-piece`       | inbound  | a piece of the round that was already taken                                                                                                                                 |
| `unknown-set`           | inbound  | the packet names a data set that is not registered here                                                                                                                     |
| `set-not-allowed`       | inbound  | the set (or the mailbox) may not be exchanged with this peer (the app's `mayExchange` / `mayCarry`)                                                                         |
| `post-disabled`         | inbound  | a mailbox packet while no envelope traffic is configured                                                                                                                    |
| `post-refused`          | round    | a mailbox exchange ended: a message out of order, unreadable or over a limit (detail: the reason)                                                                           |
| `round-timeout`         | round    | a round got no complete answer in time; it is asked again                                                                                                                   |
| `round-overflow`        | round    | too many pieces in one round                                                                                                                                                |
| `round-refused`         | round    | the log layer refused the round (detail: refusal and reason); nothing of it was taken                                                                                       |
| `diverged`              | round    | tips contradict our log, asked or answered (no culprit named, `detail` is the device whose history differs); also in `SyncReport.diverged`                                  |
| `stand-too-large`       | round    | an ask whose vector is over the log's limit                                                                                                                                 |
| `answer-too-large`      | round    | an answer does not fit `maxFramesPerAnswer` even at the smallest budget                                                                                                     |
| `seal-failed`           | outbound | sealing or framing a message failed (detail: the reason code)                                                                                                               |
| `outbox-full`           | outbound | the peer's queue is full                                                                                                                                                    |
| `outbox-expired`        | outbound | a queued message waited longer than `outboxMs`                                                                                                                              |
| `drop-failed`           | outbound | the relay call failed (detail: kind); the message is gone, the round repeats                                                                                                |
| `drop-refused`          | outbound | the relay refused this recipient (detail: kind, e.g. `recipient-full`)                                                                                                      |
| `recipient-not-trusted` | outbound | queued for a device that is no peer any more: dropped, never sent                                                                                                           |
| `no-relay-id`           | roster   | a trusted device whose entry has no usable relay id: it cannot be reached                                                                                                   |
| `relay-id-clash`        | roster   | two trusted devices name one relay id: both are left out                                                                                                                    |
| `self-removed`          | step     | this device's own removal counts, or a notice proved it: the step does nothing else                                                                                         |
| `collect-failed`        | step     | the collect failed (detail: kind; `malformed` when the relay object threw or answered with a wrong shape)                                                                   |
| `collect-interrupted`   | step     | a later collect call failed; what was collected is used                                                                                                                     |
| `bad-notice`            | inbound  | a removal notice that does not read exactly as the format above                                                                                                             |
| `notice-refused`        | inbound  | a notice with a change that failed judgement (detail: the log's reason) or that is malformed                                                                                |
| `notice-no-proof`       | inbound  | a valid notice that does not show this device removed (about another device, partial, untrusted)                                                                            |
| `notice-rate-limited`   | inbound  | more notices in one step than `maxNoticesPerStep` (per peer) or `maxNoticesPerStepTotal` (all peers)                                                                        |
| `snapshot-disabled`     | inbound  | a snapshot packet while `SyncConfig.snapshot` is not set                                                                                                                    |
| `snapshot-refused`      | round    | a snapshot not made or not taken (detail: `catchUp` reason, `wrong-producer` or the producer's reason)                                                                      |
| `snapshot-rate-limited` | inbound  | a `want` inside `snapshotWindowMs`, or more snapshots in one step than `maxSnapshotsPerStep`                                                                                |
| `snapshot-blocked`      | round    | a snapshot refused for approval (detail: reason), or a new `want` held back for it (detail: `approval`)                                                                     |
| `snapshot-too-large`    | outbound | the snapshot is over `maxSnapshotChars` or `maxSnapshotChanges`: not made                                                                                                   |
| `notice-too-large`      | outbound | the chain that proves a removal is over the notice limits: the device cannot be told                                                                                        |

## Calling `syncOnce`: one replica, one `SyncState`, one call at a time

A replica needs exactly one `SyncState`, and calls on it must be sequential. `busy` guards only the same
`SyncState`: two calls from two different states (or the same replica value fed to two calls) each start
from that value, and the one that assigns its result last drops the changes the other applied. Keep the
newest replica in one variable, feed it to one call, assign the result, then call again; serialise
the calls and the writes to storage with `createWriteQueue()`, and see `docs/channel.md` ("One writer at a
time") for `storeReplica` and `storeMailbox`.

## Hooks

`mayExchange`, `mayCarry`, `mayAcknowledge`, `trustProducer` and the approval hook must be synchronous and
return exactly `true` to allow; a Promise, a throw or any other answer refuses (see
[rights.md](rights.md#every-gating-hook-is-synchronous-and-answers-exactly-true)).

## What is NOT protected

- The relay sees app, device ids, sizes, timing and who talks to whom. Frames and sealed files hide content,
  not that an exchange happens.
- A removed device keeps what it already has (data and keys); the package stops sending to it and
  hearing it, and offers the rotation of the group key, which protects only what is written afterwards.
- Until a device has learnt of a removal (through a trusted peer) it still answers the removed device.
  The window is the time for the removal to travel; no clock decides it. The removed device learns of its
  removal only through the notice (see above); it is not stopped by the transport until then.
- A compromised trusted device can pass on a removed device's signed changes; the log accepts them
  (the signature is valid). Restrict with `mayWrite`.
- A file is authenticated by the static agreement keys of both devices (no signature, no replay protection,
  no forward secrecy against those keys; see `docs/wire-format.md`, "Encrypted file"). The sync is
  idempotent by design.
- A relay can drop, delay, duplicate and reorder; a device that is offline for more than 30 s misses what was
  dropped meanwhile and catches up by the vector at the next meeting. There is no store-and-forward at the
  relay; the mailbox exchange between devices is the store-and-forward (an envelope sits in a mailbox for 30 days).
- A mailbox exchange sends at most the newest `maxExchangeEnvelopes` envelopes the peer lacks a round; a message lost or
  reordered by the relay ends the exchange and costs one new one. An envelope is delivered at least once to
  a reader whose carriers meet it, never exactly once: apps must be idempotent.
- Nothing is persisted by the driver: after a restart every peer is asked again. The replicas and the mailbox
  are the caller's (`storeReplica`, `storeMailbox`); the stand memory of the file flow is too.
- A trusted peer can make this device pull rounds (an ask that claims to be ahead) and spend answers; both
  are bounded per window and per round.
- Not run against a real relay; the reference server was written from the protocol document.

## Further reason codes

Reasons that appear as the detail of a code above or as a result of a helper, not as codes of their own.

| Reason                  | Where                                      | Meaning                                                                                                           |
| ----------------------- | ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------- |
| `malformed`             | `FrameAssembler` refusal (`frame-refused`) | the frame is not a frame of this app                                                                              |
| `bad-sender`            | `FrameAssembler` refusal                   | the sender is not a relay device id                                                                               |
| `bad-time`              | `FrameAssembler` refusal                   | the time given is not a finite number                                                                             |
| `count-mismatch`        | `FrameAssembler` refusal                   | a frame of a known transfer names another part count than the first one did                                       |
| `conflicting-duplicate` | `FrameAssembler` refusal                   | a part that was already held arrives again with other bytes (an identical repeat is only a duplicate)             |
| `too-many-senders`      | `FrameAssembler` refusal                   | a new sender while `maxSenders` senders are already held                                                          |
| `bad-app`               | `splitPayload`                             | the app id gives no frame marker                                                                                  |
| `bad-id`                | `splitPayload`                             | the transfer id is not 16 lower-case hex digits                                                                   |
| `empty`                 | `splitPayload`                             | the payload is empty or not a `Uint8Array`                                                                        |
| `too-large`             | `splitPayload`                             | the payload is over `maxPayloadBytes`, or would need more than `maxParts` parts                                   |
| `not-removed`           | `removalNotice`                            | the removal of the target does not count in this replica (or the target is this device): no notice can be made    |
| `stale-snapshot`        | wire packet kind, noted as `stale-round`   | a snapshot message for a round or set this device is no longer waiting for; dropped before the snapshot is parsed |
