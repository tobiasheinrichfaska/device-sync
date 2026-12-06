# Threat model

**Status: draft basis for the human security review. Not security-reviewed by a human.** This document
collects, in one place, what the package defends, against whom, under which assumptions about the
calling app, and what it explicitly does not defend. It adds no claim of its own: every statement is
taken from the repository's project notes, `docs/architecture.md`, `docs/review-guide.md`, `docs/handover.md` and the layer
documents, and was checked against the code and tests named next to it. Where no guarding test could be
found the row says **unverified**. Every repository path in backticks is checked to exist by
`tests/threat-model-docs.test.ts`.

Companion documents: `docs/review-guide.md` (reading order and questions for the reviewer),
`docs/wire-format.md` (the specification), `docs/relay-protocol.md`, and one document per layer.

## 1. Scope and assets

In scope: the TypeScript package in `src/` (layers `core`, `log`, `trust`, `post`, `relay`, `transfer`,
`push`, `browser`, `group`, `lock`, `sync`, `channel`), its wire formats and its strict readers. Out of
scope: the apps that use it, the relay server implementation, the push services, the browser and the
operating system.

| Asset                       | What must hold                                                                                         | Where it lives                                                                                   |
| --------------------------- | ------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------ |
| Device signing key (ECDSA)  | Never leaves the device; only its holder signs as the device                                           | Non-extractable `CryptoKey` in IndexedDB (`src/browser/keystore.ts`)                             |
| Device agreement key (ECDH) | Same; its holder alone opens sessions, files and envelopes for the device                              | Same                                                                                             |
| Group keys                  | Only trusted holders read data under an epoch                                                          | Raw 32-byte keys in `GroupState` (`src/group/state.ts`), optionally sealed (`src/group/rest.ts`) |
| Change log integrity        | Signed, gapless per device, hash-chained; replicas converge; no second version of a number goes unseen | `src/log/` (`signing.ts`, `chain.ts`, `merge.ts`)                                                |
| Mailbox content             | Sealed envelopes: opaque to carriers, bounded in count and size                                        | `src/post/mailbox.ts`, `src/core/envelope.ts`                                                    |
| Device trust list           | Which devices are believed as authors and vouchers; independent of arrival order                       | Records in a reserved log collection, derived in `src/trust/derive.ts`                           |
| Relay credentials           | Access token and enrolment state of a device at the relay                                              | `src/browser/credential.ts`, used by `src/relay/client.ts`                                       |
| Lock state                  | A device that lost contact or was removed locks; state cannot be silently reset                        | `src/lock/state.ts`                                                                              |
| Availability                | A hostile member or relay cannot block honest devices for ever or exhaust memory or CPU                | Limits as data (`src/log/limits.ts`, `src/post/limits.ts`, `src/relay/limits.ts`)                |
| Metadata                    | Who talks to whom, when, how much (only partly protected, see section 5)                               | Not an asset the package can guarantee                                                           |

## 2. Attacker models

| Attacker                                     | Capabilities assumed                                                                                                         | Main defences                                                                                                                                                        |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Network attacker / relay operator            | Sees app, device ids, sizes, timing, ring endpoints; drops, delays, duplicates, reorders, replaces messages; replaces hellos | End-to-end encryption, signatures, strict ordering in the session, idempotent apps, sealed files per trusted peer                                                    |
| Compromised relay (holds its signing secret) | Additionally enrols or impersonates a device at the relay                                                                    | The relay is not a trust anchor: the sender is the key that opens the file, never the relay's `from` (`src/sync/step.ts`); peers come only from the trust derivation |
| Push service                                 | Sees timing, endpoint, encrypted body size; can drop or delay                                                                | Content-free ring, RFC 8291 encryption, no payload ever read by the worker (`src/push/`)                                                                             |
| Passive observer of QR codes and tones       | Sees or records frames, hears tones, sees direct-connection texts                                                            | None for secrecy: the transfer layer carries opaque bytes; the app puts sealed data inside (`docs/transfer.md`)                                                      |
| Malicious trusted device (voucher)           | Signs any change as itself, vouches for others, removes devices it can reach, floods, relays a removed device's changes      | Derivation rules (key conflicts, removal by rank), `mayWrite`/`rights`/`quota` hooks, candidate-key cap                                                              |
| Removed device                               | Keeps signing, keeps every key it ever held, keeps data it copied                                                            | Standing as voucher ends; transport drops it; removal notice locks it; group rotation protects later data only                                                       |
| Stolen device                                | Holds the device's non-extractable keys and stored state until removed                                                       | Removal by another trusted device, lock deadline and operator orders (`src/lock/`); not defended before that                                                         |
| Malicious carrier device                     | Carries envelopes or files for others; drops, delays, multiplies, relabels, floods a neighbour's quota                       | Envelope hides sender and readers, key commitment, per-sender quota, receipts only from `mayAcknowledge` devices                                                     |
| Malicious app hook                           | A hook that lies or throws (section 3)                                                                                       | The package cannot defend: hooks are the app's decisions                                                                                                             |
| Hostile script in the app's origin (XSS)     | Uses (not exports) the non-extractable keys while the page runs; reads the relay credential                                  | Non-extractable keys only (`docs/browser.md`)                                                                                                                        |
| Hostile input at any parser                  | Malformed, oversized, deep, duplicate-key, prototype-polluting, non-canonical text                                           | One spelling per text, limits before work, never throw, fresh copies                                                                                                 |

Explicit non-goals (all from `docs/review-guide.md` and the layer documents): endpoint compromise or
malware with the browser profile, a compromised random generator, quantum attacks on P-256, hiding
traffic metadata, key backup or recovery, preventing a trusted administrator from choosing any name or
role.

## 3. Trust boundaries and what each layer assumes from the caller

The pure layers take clock and randomness as parameters, and every browser API as an injected
interface. The package cannot check the quality of what it is given. Hooks are called with attacker-influenced
input and their answers are believed.

### 3.1 Parameters

| Parameter            | Used by                                                                                                | If it lies or is weak                                                                                                                                                                         |
| -------------------- | ------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `random(n)`          | Salts, file nonces, invitation codes, device ids, fan padding (`src/core/`, `src/trust/`, `src/post/`) | Repeated salt or nonce for files and push messages breaks confidentiality of those messages; weak invitation codes are guessable; the push salt is only taken, never checked (`docs/push.md`) |
| Clock (`now`)        | Meeting code (120 s), tokens, mailbox expiry and quotas, lock, handshake deadlines, framing            | A jumping clock changes validity windows; the lock cannot detect a clock set back offline (`docs/lock.md`); the direct handshake needs a clock that does not jump back                        |
| Peer's agreement key | `openSession`, `sealFile`, `sealEnvelope`                                                              | The package does not know whose key it is: the trust layer must have verified it, else sessions open to the wrong party                                                                       |
| `appId`              | Every marker, salt, storage name                                                                       | Two apps with one id sign and derive the same bytes                                                                                                                                           |
| Limits objects       | Parsers, mailbox, relay, framing                                                                       | Too generous limits remove the bound on memory and CPU; too tight ones can make an honest history impossible (indivisible groups)                                                             |

### 3.2 Hooks and strategies

| Hook (where)                                                                                     | Decides                                                          | What breaks if it lies or is inconsistent                                                                                                                                  |
| ------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mayWrite` (`src/log/signing.ts`, `src/log/rights.ts`)                                           | Whether an author may write a change; the only write restriction | Without it a removed or untrusted device can still write validly signed changes. Hooks that look at state may answer differently on two devices and then replicas disagree |
| `allowFinalDelete` (`src/log/signing.ts`, `src/log/rights.ts`)                                   | Whether a final deletion is allowed (default: judged false)      | `true` for everybody lets a member erase history with a redaction; inconsistent answers diverge replicas                                                                   |
| `fieldRules` (`src/log/signing.ts`, `docs/field-rules.md`)                                       | App rules per field, run last                                    | A rule that depends on earlier changes of the same batch sees the state before the batch; one refused change refuses the whole session                                     |
| `rights` (`src/log/rights.ts`, `docs/rights.md`)                                                 | One stage per judged batch with a trust view and a `rank` order  | A lying answer authorises writes; a rule needing a cut-off change is refused until the next session                                                                        |
| `quota` (`src/log/signing.ts`)                                                                   | Per-author flood bound; ends the reading of a session            | Default unlimited: a trusted flooder grows the log without bound                                                                                                           |
| Approval hook (`src/log/approval.ts`, `docs/approval.md`)                                        | `apply` / `hold` / `reject` per new change                       | Must answer from the change alone or replicas do not converge; judging assumes everything applies; equivocation against a held change is not seen                          |
| `isApprover` (`src/log/review.ts`)                                                               | Who counts as approver in the derived review                     | A lying predicate lets any device approve its own requests                                                                                                                 |
| `trustProducer` (`src/log/snapshot.ts`)                                                          | Whether a snapshot producer is believed                          | The condensed part is believed on the producer's word: a producer can leave out writes or claim a too-high vector                                                          |
| `mayCarry`, `mayExchange` (`src/sync/sets.ts`)                                                   | Which peers carry or read a data set                             | A lying `mayExchange` hands a data set in plain form to a peer (there is no read scope, `docs/read-scope.md`)                                                              |
| `mayAcknowledge` (`src/post/receipts.ts`, `src/post/mailbox.ts`, `src/sync/sets.ts`)             | Which devices' receipts may clear mailbox entries                | A compromised allowed device makes carriers drop envelopes early                                                                                                           |
| `signer` (`src/relay/possession.ts`, `src/relay/client.ts`)                                      | Possession signature for relay revision 2                        | A signer using another key than the enrolled one fails; a leaked signer impersonates the device at the relay                                                               |
| Voucher strategy `canVouch` (`src/trust/voucher.ts`)                                             | Who may introduce other devices                                  | `vouchAll` lets every device introduce and remove; choose roles. Asked when a device joins and when its entry changes                                                      |
| `Validators` (`src/trust/invitation.ts`, `src/relay/invitationPart.ts`)                          | What an invitation may carry                                     | Default accepts nothing for the relay part; a permissive validator accepts a forged relay invitation                                                                       |
| Device-id pattern (`deviceId` option, `src/log/signing.ts`)                                      | Which strings are device ids                                     | Default is permissive; hostile ids reach hashes and tables                                                                                                                 |
| `mayWrite` for channels (`src/channel/open.ts`), lock `lockRemoved` wiring (`src/lock/state.ts`) | Channel author and role rule; whether removal locks              | The package deletes nothing on a wipe: the wipe is a hook result and the app must act on it                                                                                |

## 4. Per layer: threat, mitigation, test, residual risk

Test paths were verified to exist. "Unverified" means no single guarding test could be found by grep for
that claim; the claim comes from a document only. Seeded fuzzing of strict readers is in
`tests/fuzz-all.test.ts` (header lists which reader is fuzzed where).

### 4.1 Core (`src/core/`)

| Threat                                                               | Mitigation (file)                                                                           | Guarding test                                                                                                | Residual risk                                                                     |
| -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------- |
| Replayed, reordered, reflected session messages                      | Counter as nonce, strict order, one key per direction (`src/core/session.ts`)               | `tests/core/session.test.ts`                                                                                 | Dropped last message not noticed; not resumable; no padding                       |
| Impersonation by static-key theft (KCI)                              | Four DH terms incl. crossed terms (`src/core/session.ts`)                                   | `tests/core/session.test.ts`; independent derivation `tests/core/reference.ts`; `tests/vectors/session.json` | Hello is unauthenticated; ratchet absent; ephemeral pair cannot be wiped          |
| One ephemeral pair opening two sessions                              | `usedEphemerals` guard, `bad-own` refusal (`src/core/session.ts`)                           | `tests/core/review5.test.ts`                                                                                 | Guard is per process only                                                         |
| File forged "from" a sender by the recipient; wrong app or recipient | Header as salt and AAD (`src/core/file.ts`)                                                 | `tests/core/file.test.ts`; `tests/vectors/file.json`                                                         | By design the recipient's key can forge; no replay protection, no forward secrecy |
| Envelope readers/sender revealed to carrier; reader count            | Padded, shuffled slots, ephemeral per slot (`src/core/envelope.ts`)                         | `tests/core/envelope.test.ts`; reference `tests/core/envelope-reference.ts`                                  | Size, day, id visible; author not deniable; reader can re-seal                    |
| Author gives two readers different bodies under one id               | Key commitment `kc` in the id                                                               | `tests/core/envelope-commitment.test.ts`                                                                     | GCM in slots is zero-nonce under a unique key (reviewer question 2)               |
| Signature malleability, second spelling of a signature or a point    | Low-s only, one base64url spelling, `isPoint` (`src/core/signature.ts`, `src/core/keys.ts`) | `tests/core/signature.test.ts`, `tests/core/review2.test.ts`, `tests/core/secure.test.ts`                    | None known beyond reviewer question 5                                             |
| Ambiguous signed text (duplicate keys, lone surrogates, key order)   | Canonical JSON, duplicate-key scan (`src/core/canonical.ts`, `src/core/json.ts`)            | `tests/core/canonical.test.ts`; `tests/vectors/canonical.json`                                               | Cross-language agreement rests on the document and vectors only                   |
| Confusion across apps or data sets                                   | Markers and `appId` in every signed or derived text (`src/core/markers.ts`)                 | `tests/core/markers.test.ts`                                                                                 | Depends on the caller choosing distinct `appId`s                                  |
| Archive key export read by others                                    | Keys imported are non-extractable (`src/core/keyExport.ts`)                                 | `tests/core/keyexport.test.ts`                                                                               | Exported text is PLAIN; the app must wrap it                                      |

### 4.2 Log (`src/log/`)

| Threat                                                      | Mitigation (file)                                                                          | Guarding test                                                                             | Residual risk                                                                                                                                                                                                                                                                                                                                                                                               |
| ----------------------------------------------------------- | ------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Forged or altered change                                    | Signature over a text with app, data set, head, check value, `prev` (`src/log/signing.ts`) | `tests/log/signing.test.ts`; `tests/vectors/verification.json`                            | A member the signature does not cover is refused; member order inside a change is unchecked and documented as safe                                                                                                                                                                                                                                                                                          |
| Two versions of one number (equivocation)                   | Hash chain `prev`, `tips`, `proveEquivocation` (`src/log/chain.ts`, `src/log/check.ts`)    | `tests/log/review4.test.ts`, `tests/log/round4.test.ts`; `tests/vectors/chain.json`       | Not detected between replicas that never meet; a tip is an unproven claim; two honest peers holding different versions stay cut off from each other even after the culprit id is removed (removal does not drop its signed changes; a device rebuilt from the other one's log heals it), shown as `diverged` in the take result and `SyncReport` (`docs/sync.md` "Diverged"; `tests/sync/diverged.test.ts`) |
| Forwarder erases a signed write at one victim (redaction)   | Erased changes keep number and `prev`; fixpoint of valid erasures                          | `tests/log/review2.test.ts`, `tests/log/review3.test.ts`                                  | Final deletion off by default; `allowFinalDelete` is the app's                                                                                                                                                                                                                                                                                                                                              |
| Memory or CPU before a signature is checked                 | Size checks before parsing, piecewise judging (`src/log/parse.ts`, `src/log/protocol.ts`)  | `tests/log/review2.test.ts`, `tests/log/review3.test.ts`, `tests/log/performance.test.ts` | Time bounds in tests are loose; log itself unbounded without `quota`/`mayWrite`                                                                                                                                                                                                                                                                                                                             |
| Hostile names or values (`__proto__`, over-deep, oversized) | Strict parsers, prototype-less dictionaries (`src/log/validate.ts`, `src/log/parse.ts`)    | `tests/log/parse.test.ts`, `tests/log/hardening.test.ts`, `tests/log/spelling.test.ts`    | None known                                                                                                                                                                                                                                                                                                                                                                                                  |
| Partial sessions that never progress                        | Progress rule, group ceilings (`src/log/protocol.ts`, `src/log/limits.ts`)                 | `tests/log/round4.test.ts` (F3, 150-run property test)                                    | An indivisible group over `maxGroupChanges` cannot be taken until limits are raised                                                                                                                                                                                                                                                                                                                         |
| Order dependence of merge and notices                       | Derived notices, causal hold (`src/log/merge.ts`)                                          | `tests/log/properties.test.ts`, `tests/log/order.test.ts`                                 | A liar's `knew` holds its own later changes for good                                                                                                                                                                                                                                                                                                                                                        |
| Hold-back hook diverging replicas                           | Hook answers from the change alone (`src/log/approval.ts`)                                 | `tests/log/approval-property.test.ts`, `tests/log/approval.test.ts`                       | Equivocation against a held change not seen; new, unreviewed                                                                                                                                                                                                                                                                                                                                                |
| Snapshot producer omits writes                              | Retained changes verified one by one; `trustProducer` required (`src/log/snapshot.ts`)     | `tests/log/snapshot.test.ts`                                                              | Condensed part believed on the producer's word; below `Replica.base` equivocation unseen; untested with `deviceKeySource`                                                                                                                                                                                                                                                                                   |
| Stored replica tampered or malformed                        | Strict reader rebuilds derived data (`src/log/readReplica.ts`)                             | `tests/log/replica-rest.test.ts`                                                          | Local storage is the app's; rollback not detected                                                                                                                                                                                                                                                                                                                                                           |
| Derived review disagreeing between devices                  | Derivation only from the log (`src/log/review.ts`)                                         | `tests/log/review.test.ts`                                                                | `isApprover` is the app's; not reviewed by a human                                                                                                                                                                                                                                                                                                                                                          |

### 4.3 Trust (`src/trust/`)

| Threat                                               | Mitigation (file)                                                                                           | Guarding test                                                                               | Residual risk                                                                                                  |
| ---------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| Trust depending on arrival order or an id tie-break  | One order-independent engine, rank by rank (`src/trust/derive.ts`)                                          | `tests/trust/order.test.ts`, `tests/trust/reference.test.ts`, `tests/trust/round4.test.ts`  | Result depends on the viewer's devices met in person, by design                                                |
| Compromised voucher poisons other entries            | Removed vouchers carry no authority; key conflict handling                                                  | `tests/trust/review5.test.ts` (N3)                                                          | A voucher not yet removed can still cause `key-conflict` and pre-occupy ids                                    |
| Signature-check amplification by many keys per entry | `MAX_CANDIDATE_KEYS` = 8                                                                                    | `tests/trust/round4.test.ts` (F7)                                                           | More than 8 keys make that entry's own writes unverifiable until removal                                       |
| Removal neutralised, shadowed or undone              | Removals by rank, a removal persists                                                                        | `tests/trust/review4.test.ts`, `tests/trust/round4.test.ts`, `tests/trust/removal.test.ts`  | Equal-rank mutual removal removes both; any voucher can remove what it reaches                                 |
| Removed device keeps writing                         | Not prevented by design: stays `checkable`                                                                  | `tests/trust/round4.test.ts` (F1), `tests/trust/review5.test.ts`                            | App must use `mayWrite`/`rights` and the transport cut-off                                                     |
| Forged removal notice locks or fools a device        | Notice judged on a throw-away copy, one wrong signature refuses (`src/trust/removal.ts`)                    | `tests/trust/removal.test.ts`, `tests/sync/notice.test.ts`                                  | A relay can drop the notice silently; proof lives in RAM, the app must store lock state                        |
| Forged or relayed meeting code or invitation         | Signed meeting code (120 s), HMAC proof, strict parsers (`src/trust/meeting.ts`, `src/trust/invitation.ts`) | `tests/trust/meeting.test.ts`, `tests/trust/invitation.test.ts`, `tests/trust/fuzz.test.ts` | Invitation text unsigned; code has no recipient bound; single use not enforceable offline; check code ~66 bits |
| Linear-time failure on long chains                   | Indexed derivation                                                                                          | `tests/trust/chainscale.test.ts`                                                            | Timing assertions are loose                                                                                    |

### 4.4 Post (`src/post/`)

| Threat                              | Mitigation (file)                                                              | Guarding test                                              | Residual risk                                                             |
| ----------------------------------- | ------------------------------------------------------------------------------ | ---------------------------------------------------------- | ------------------------------------------------------------------------- |
| Mailbox flooding by one neighbour   | Quota per delivering device and day, 256 devices a day (`src/post/mailbox.ts`) | `tests/post/mailbox.test.ts`, `tests/post/review5.test.ts` | A neighbour can use its quota with junk and push older real envelopes out |
| Receipts clearing others' envelopes | `mayAcknowledge` predicate (`src/post/receipts.ts`)                            | `tests/post/receipts.test.ts`                              | A compromised allowed device makes carriers drop early                    |
| Unbounded or out-of-order exchange  | Immutable session, enforced order, bounds (`src/post/exchange.ts`)             | `tests/post/exchange.test.ts`                              | One lost message ends the exchange; no resume                             |
| Malformed stored mailbox            | Strict `readMailbox`                                                           | `tests/post/mailbox.test.ts`                               | Local storage is the app's                                                |

### 4.5 Relay (`src/relay/`)

| Threat                                          | Mitigation (file)                                                                    | Guarding test                                                                                                               | Residual risk                                                                            |
| ----------------------------------------------- | ------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| Hostile or odd relay answers                    | Strict readers, never throw, bounded (`src/relay/readers.ts`, `src/relay/strict.ts`) | `tests/relay/readers.test.ts`, `tests/relay/admission.test.ts`                                                              | Real servers differ in open points of `docs/relay-protocol.md`                           |
| Token leak, credentials to another origin       | `credentials: 'omit'`, redirected answer refused (`src/relay/client.ts`)             | `tests/relay/client.test.ts`, `tests/relay/round5.test.ts`                                                                  | Credentials not bound to the relay origin: one store per relay                           |
| Duplicate side effects after an unclear outcome | Retries only for safe kinds (`src/relay/kinds.ts`)                                   | `tests/relay/kinds.test.ts`, `tests/relay/client.test.ts`                                                                   | A collect whose answer is lost has already deleted its messages; apps must be idempotent |
| Frame assembly abuse                            | Versioned frames, limits, eviction rule (`src/relay/framing.ts`)                     | `tests/relay/framing.test.ts`                                                                                               | Framing is the package's own convention                                                  |
| Server not conforming to the protocol           | Conformance runner and cases (`src/relay/conformance.ts`)                            | `tests/relay/conformance.test.ts`, `tests/relay/conformance-r2.test.ts`; opt-in `tests/relay-real/conformance.real.test.ts` | Real-server runs are opt-in and not in CI; PHP port, overload, restart not verified      |
| Blocked device re-enrolling itself              | Blocked mark in the credential store (`src/relay/admission.ts`)                      | `tests/relay/client-r2.test.ts`, `tests/relay/blockplan.test.ts`                                                            | Blocks in RAM only at the server (open points 15 to 25)                                  |
| Invitation reply flooding                       | `INVITE_REPLY_LIMITS` (`src/relay/inviteReply.ts`)                                   | `tests/relay/inviteReply.test.ts`                                                                                           | None known                                                                               |

### 4.6 Sync and channel (`src/sync/`, `src/channel/`)

| Threat                                                        | Mitigation (file)                                                                                      | Guarding test                                                         | Residual risk                                                              |
| ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| Frames or files from non-peers or the relay's `from` believed | Peers from trust derivation only, sender is the opening key (`src/sync/step.ts`, `src/sync/roster.ts`) | `tests/sync/fullstack.test.ts`, `tests/sync/units.test.ts`            | Until a device learns of a removal it still answers the removed device     |
| Whole lifecycle composed wrongly                              | Integration test only                                                                                  | `tests/sync/lifecycle.test.ts`, `tests/sync/lifecycle-invite.test.ts` | Tested against the reference relay and a chaotic relay, never a real relay |
| Exchange file replay                                          | Idempotent merge (`src/sync/file.ts`)                                                                  | `tests/sync/file.test.ts`                                             | No replay protection; stand memory only grows                              |
| Hostile relay schedules                                       | Seeded schedules                                                                                       | `tests/sync/sets-post.test.ts`, `tests/sync/notice.test.ts`           | Simulated relays only                                                      |
| Channel envelope with a bad inside                            | Every change judged, one bad envelope dropped (`src/channel/open.ts`)                                  | `tests/channel/channel.test.ts`                                       | Final deletion cut between envelopes waits; not reviewed                   |

### 4.7 Group (`src/group/`)

| Threat                                             | Mitigation (file)                                                                                              | Guarding test                                                                               | Residual risk                                                             |
| -------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| Forged grant or rotation request                   | Signed by the issuer's signing key, verified against trust (`src/group/grant.ts`)                              | `tests/group/signed.test.ts`, `tests/group/tamper.test.ts`                                  | Compromised signer still issues grants; no freshness                      |
| Concurrent rotations diverging                     | Highest epoch, then lowest author, one entry per (epoch, key id) (`src/group/derive.ts`, `src/group/state.ts`) | `tests/group/convergence.test.ts`, `tests/group/review6.test.ts`, `tests/group/sim.test.ts` | Rotation window after a removal                                           |
| Resource exhaustion by epoch jumps or a full state | `maxEpochJump`, prune-first (`src/group/limits.ts`)                                                            | `tests/group/bounded.test.ts`, `tests/group/review6.test.ts`                                | A trusted device can still make the group spend work                      |
| State copied from storage                          | AES-256-GCM under a non-extractable wrap key (`src/group/rest.ts`)                                             | `tests/group/rest.test.ts`, `tests/browser/groupstore.test.ts`                              | Not against a script of the origin, malware with the profile, or rollback |
| Group ciphertext opening under two keys            | None, accepted (`src/group/data.ts`)                                                                           | `tests/group/group.test.ts` (documented non-protection: unverified as a single test)        | Holders can already write anything                                        |

### 4.8 Lock (`src/lock/`)

| Threat                                                  | Mitigation (file)                                   | Guarding test              | Residual risk                                                                         |
| ------------------------------------------------------- | --------------------------------------------------- | -------------------------- | ------------------------------------------------------------------------------------- |
| Clock set back or forward to extend or trigger the lock | Clock guard, two time sources (`src/lock/state.ts`) | `tests/lock/state.test.ts` | A clock set back offline before the app looks, or a restored old state, is not caught |
| Forged, replayed or tampered operator order             | Signed orders with a counter (`src/lock/order.ts`)  | `tests/lock/order.test.ts` | A carrier can drop or delay orders; counter collisions between operators              |
| Unreadable lock state                                   | Counts as locked (`src/lock/state.ts`)              | `tests/lock/state.test.ts` | The wipe is only a hook result; the package deletes nothing                           |

### 4.9 Push (`src/push/`)

| Threat                                                     | Mitigation (file)                                                | Guarding test                                                                      | Residual risk                                                               |
| ---------------------------------------------------------- | ---------------------------------------------------------------- | ---------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| Wrong Web Push encryption                                  | RFC 8291 / 8188 (`src/push/message.ts`)                          | `tests/push/message.test.ts`; `tests/vectors/push.json`; `tests/push/reference.ts` | Never run against a real push service; salt freshness is a caller parameter |
| Bad VAPID token                                            | RFC 8292, `exp` at most 24 h (`src/push/vapid.ts`)               | `tests/push/vapid.test.ts`                                                         | A leaked VAPID key lets others ring the subscription                        |
| Ring request not accepted or steered by a hostile endpoint | Endpoint allow-list (`src/push/endpoint.ts`, `src/push/ring.ts`) | `tests/push/ring.test.ts`, `tests/push/round5.test.ts`                             | Forged push only makes the device look at its relay                         |
| Service worker leaks or trusts push data                   | Template never reads payload, no network (`src/push/worker.ts`)  | `tests/push/worker.test.ts`                                                        | Tested in a `node:vm` sandbox; in a browser only the Chromium suite         |

### 4.10 Browser (`src/browser/`)

| Threat                                     | Mitigation (file)                                                                    | Guarding test                                                          | Residual risk                                                       |
| ------------------------------------------ | ------------------------------------------------------------------------------------ | ---------------------------------------------------------------------- | ------------------------------------------------------------------- |
| Extractable or foreign key record accepted | Strict record reader (`src/browser/keystore.ts`)                                     | `tests/browser/keystore.test.ts`                                       | Any script of the origin can use the keys                           |
| Store vanished or cleared                  | Lost-device rule: new device id, never new keys under the old id (`docs/browser.md`) | `tests/browser/keystore.test.ts`                                       | No backup, no persistent-storage request                            |
| Two tabs both listening                    | Web Locks, or channel election (`src/browser/leader.ts`, `src/browser/listener.ts`)  | `tests/browser/leader.test.ts`, `tests/browser/listener.test.ts`       | Channel fallback is a sketch tested by simulation; prefer Web Locks |
| Camera or microphone left on               | All tracks stopped (`src/browser/media.ts`)                                          | `tests/browser/media.test.ts`                                          | Real devices only in Chromium with fake devices                     |
| Real DOM objects not fitting interfaces    | Compile-time guard                                                                   | `tests/dom-types.test.ts`; opt-in `tests/real-browser/browser.real.ts` | Firefox, Safari, mobile and WebView2 not run                        |

### 4.11 Transfer (`src/transfer/`)

| Threat                                        | Mitigation (file)                                                                    | Guarding test                                                          | Residual risk                                                                                       |
| --------------------------------------------- | ------------------------------------------------------------------------------------ | ---------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| Damaged or foreign QR frames                  | CRC-32 over an app marker, payload check, padding check (`src/transfer/fountain.ts`) | `tests/transfer/fountain.test.ts`                                      | CRC-32 is not authentication; a forged frame costs only time                                        |
| Tone message misread or from another app      | Check value, two plans (`src/transfer/tone.ts`)                                      | `tests/transfer/tone.test.ts`                                          | Replayable, audible, no secrecy                                                                     |
| SDP line smuggling, several DTLS fingerprints | Strict `readSdp` (`src/transfer/direct-text.ts`)                                     | `tests/transfer/round5.test.ts`, `tests/transfer/direct-parts.test.ts` | Texts reveal IP addresses; nothing authenticates the other end unless the app binds the fingerprint |
| Inbox flooding                                | `inboxMax`, `inboxBytesMax` (`src/transfer/direct.ts`)                               | `tests/transfer/direct.test.ts`                                        | Handshake needs a clock that does not jump back                                                     |

## 5. Explicitly NOT protected

Collected and deduplicated from the "not protected" sections of the layer documents and
the repository's project notes.

**Endpoints and environment**

- Malware with the browser profile or session; any script of the app's origin (it can use, not export, the keys, and read the relay credential and group state it can open).
- A compromised random generator; quantum attacks on P-256; JavaScript cannot wipe memory.
- A cleared, vanished or rolled-back store: no key backup, a lost device re-enrols with a new device id; an older sealed group state opens again; a device restored from an old backup must re-enrol.

**Metadata**

- Sizes, timing, device ids in hellos and file headers, app id, the relay's and push service's view, the carrier path of an envelope, who talks to whom.
- Direct-connection texts carry IP addresses and a DTLS fingerprint.

**Cryptographic properties absent**

- No ratchet, no post-compromise security beyond group rotation; no forward secrecy for files, envelopes, push messages or group keys against a later key leak.
- No replay protection or freshness for files, envelopes, push messages, grants, tone messages, exchange files, operator orders (apps and the log are idempotent).
- Hello is unauthenticated; session is not resumable; a dropped last message is not noticed.
- Envelope author is not deniable; a reader can re-seal; a recipient's key can forge a file "from" anyone to it; AES-GCM in group data is not key-committing.
- CRC-32 check values of the transfer layer are not authentication.

**Trust and authority**

- A removed device keeps every key and every piece of data it held; the package does not revoke its ability to write; trusted devices can relay its signed changes.
- A compromised trusted device leaks current group keys, can vouch, remove, name and role-assign at will, and can issue grants until removed.
- Trust results depend on the viewer's devices met in person; equal-rank mutual removal removes both; a voucher can pre-occupy a future device id.
- Invitation text unsigned, meeting code relayable within 120 s with no recipient bound, single use not enforceable offline.
- A leaked invitation link stays valid until the app drops the `OpenInvitation` or it expires (24 h); anyone holding the link can prove the code. `checkReply` is stateless: two devices proving the same code both pass unless the app passes a ledger (`invitationId`, `InvitationLedger`) and records the id when it adds the device. The inviter's entry is required and re-checked with `mayInvite` (a missing one is refused as `no-inviter`); `tests/trust/invitation.test.ts`.
- Equivocation between replicas that never meet; below a snapshot base; against held changes.
- No read scope: a carrying device holds data of all devices in plain form (`docs/read-scope.md`, nothing built).
- A snapshot is believed on its producer's word.

**Availability**

- A flooding trusted member (log unbounded without `quota`/`mayWrite`); a neighbour exhausting its mailbox quota; a relay or carrier dropping, delaying, multiplying, reordering anything including removal notices and operator orders; the 30 s relay retention; an unlisted device lock that depends on contact.
- A device whose clock is set back offline cannot be stopped by pure code.

**Operational**

- Hooks that lie or answer differently on two devices; weak randomness given by the caller; permissive defaults (device-id pattern, unlimited `quota`).
- A wipe: the package only returns a hook result.

## 6. What was reviewed, and what was not

**Done (all by AI, none by a human)**

- Four adversarial AI review rounds over core primitives, log and trust (findings labelled `H*`, `M*`, `N*`, `L*`, `T*`, `IDX`, `F1` to `F7`; see `docs/review-guide.md`, section 5).
- Round 5 over session, file, envelope, post, relay, push, transfer and browser (`tests/*/round5.test.ts`, `tests/post/review5.test.ts`, `tests/core/review5.test.ts`, `tests/core/envelope-commitment.test.ts`).
- Audit waves 1 to 5 (`tests/group/review6.test.ts`, stand memory, framing eviction, notice ceiling, group same-key merge, stored replica writer).
- Seeded fuzzing of strict readers: `tests/fuzz-all.test.ts` plus fuzz blocks named in its header.
- Committed vectors for other implementations (`tests/vectors/`), and independent `node:crypto` references (`tests/core/reference.ts`, `tests/core/envelope-reference.ts`, `tests/push/reference.ts`, `tests/group/reference.ts`, `tests/group/rest-reference.ts`) plus a naive differential trust reference (`tests/trust/reference.test.ts`). Caveat: written in the same project from the same texts.
- A lifecycle integration test (`tests/sync/lifecycle.test.ts`) and 24 opt-in tests in real Chromium (`tests/real-browser/browser.real.ts`).
- Relay conformance against the real relay server (opt-in, `tests/relay-real/conformance.real.test.ts`), run once on 2026-11-22.

**Not done**

- Any human security review, independent pass or external fuzzing campaign; the README notice stays until one is done.
- Round 6 over `sync`, `channel`, `lock`, relay revision 2, rights, removal notice, snapshot, group, review and approval (`docs/handover.md`): these layers are "new, not reviewed".
- Real browsers other than Chromium (Firefox, Safari, mobile, WebView2), real push services, real QR scanning, tones over a speaker, STUN/TURN, two physical devices, a real relay deployment behind its CDN, a PHP relay port, overload and restart behaviour.
- Formal proofs of the session key schedule, the channel leader election, the trust rules or convergence.
- Cross-language implementations of the wire formats beyond the vectors.
- Composition of session or envelope with the log exchange in a real app; no app has run the package.

## 7. Checklist for the human reviewer

Priority 1: cryptography (read these first).

1. `src/core/session.ts` (`openSession`, `createHello`, `nonceFor`): transcript completeness, salt/info split, `lo`/`hi` ordering, nonce construction, `confirmed`. Compare with `docs/wire-format.md` and `tests/core/reference.ts`.
2. `src/core/file.ts` and `src/core/secure.ts`: header as salt and AAD, caller-supplied nonce under a per-file key.
3. `src/core/envelope.ts`: zero-nonce slot wrapping, key commitment `kc`, slot padding and shuffle, cost of non-readers.
4. `src/core/signature.ts`, `src/core/keys.ts`, `src/core/canonical.ts`, `src/core/json.ts`: low-s, point spelling, canonical JSON.
5. `src/push/message.ts` and `src/push/vapid.ts`: RFC 8291 / 8188 / 8292 conformance and salt handling.
6. `src/group/grant.ts`, `src/group/data.ts`, `src/group/rest.ts`: signed grants, replay, wrap-key sealing.

Priority 2: parsers and judging. 7. `src/log/parse.ts`, `src/log/validate.ts`, `src/log/signing.ts` (`judgeChanges`, `readChanges`), `src/log/check.ts`, `src/log/chain.ts`: one spelling, order of verification, what a signature covers. 8. `src/log/protocol.ts`: partial sessions, memory before verification, limits combined. 9. Every other strict reader: `src/relay/readers.ts`, `src/relay/strict.ts`, `src/relay/framing.ts`, `src/post/mailbox.ts`, `src/sync/wire.ts`, `src/transfer/direct-text.ts`, `src/transfer/fountain.ts`.

Priority 3: authority. 10. `src/trust/derive.ts`, `src/trust/devices.ts`, `src/trust/voucher.ts`: the rules as a design, per-viewer dependence, worst case of one compromised voucher. 11. `src/trust/removal.ts`, `src/sync/step.ts`, `src/lock/state.ts`, `src/lock/order.ts`: removal notice, lock, what happens before a device learns of removal. 12. `src/trust/invitation.ts`, `src/trust/meeting.ts`, `src/relay/invitationPart.ts`: invitation proof, relay part validation. 13. `src/log/rights.ts`, `src/log/approval.ts`, `src/log/snapshot.ts`: hooks seeing state before the batch, convergence requirements. 14. `src/relay/client.ts`, `src/relay/possession.ts`, `src/browser/keystore.ts`, `src/browser/credential.ts`: token handling, redirect refusal, key record strictness.

Suggested further tests (none exist yet unless listed above):

- Coverage-guided fuzzing (not only seeded mutation) of `parseChange`, `parseSyncMessageText`, `readEnvelope`, `readFileHeader`, `parseHello`, `readPacket`.
- Cost-before-signature property: for every reader that precedes a signature check, a test that counts crypto calls and bytes touched against attacker-chosen size.
- Stateful model-based test of `startSession`/`receiveJudged` with an adversarial forwarder interleaving partial sessions (reviewer question 8).
- Differential tests of the session, file and envelope against a second implementation in another language from `docs/wire-format.md`.
- Hook-inconsistency property: replicas with a state-dependent `mayWrite` or `fieldRules` fed in different orders, to measure divergence the docs only warn about.
- Mutation testing of the crypto files to show the existing tamper sweeps notice every changed check.
- Run `npm run test:browser` in Firefox and WebKit; run `tests/relay-real` against a deployed relay.
