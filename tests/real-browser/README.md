# Real-browser tests

Opt-in suite: `npm run test:browser` (config: `vitest.browser.config.ts`). It is not part of `npm test`.

- `harness.ts` bundles the library, serves it from `http://localhost` (a secure context, so WebCrypto, Web
  Locks, IndexedDB and service workers are real) and drives headless Chromium with Playwright.
- Playwright is not a dependency of this package: it is looked up where the machine has it. Do not add it.
- The files are `browser.real.ts`, `push.real.ts` and `transfer.real.ts` (24 tests together).

What it does not cover: a real camera, microphone, push service, lock screen, other browsers or real devices.
