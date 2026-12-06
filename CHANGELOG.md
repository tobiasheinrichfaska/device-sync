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

Known gaps are listed in `CLAUDE.md` ("Known Limitations") and the documents in `docs/`.
