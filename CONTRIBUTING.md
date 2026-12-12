# Contributing

Thank you for your interest in contributing!

## Contributor License Agreement

By submitting a Pull Request or other contribution to this repository, you agree to the
following terms:

> You irrevocably grant Tobias Heinrich a perpetual, worldwide, non-exclusive, royalty-free
> copyright license to reproduce, prepare derivative works of, publicly display, publicly
> perform, sublicense, and distribute your Contributions under any license Tobias Heinrich
> chooses, including proprietary commercial licenses. You confirm that you have the right
> to grant this license and that your Contributions do not infringe third-party rights.

By submitting code you confirm that you have read and accepted these terms.

## How to Contribute

- Open an Issue before starting significant work so we can align on scope.
- Fork the repository, make your changes on a feature branch, then open a Pull Request.
- Follow the existing code style and conventions documented in the `docs/` folder and in the repository checkout.
- Keep Pull Requests focused — one logical change per PR.

## Rules for changes

- **No private names.** Neither files nor commit messages, author names or emails may name private
  projects or real people's data. `tests/coupling.test.ts` scans the files and the whole git history and
  fails on a hit.
- **Checks before a PR** (all must pass; CI runs them):

  ```bash
  npm run typecheck
  npm run format:check   # npm run format fixes it
  npm test
  npm run build
  ```

- **Crypto and wire-format code changes only together with the tests that guard it** (reference
  derivations, test vectors, tamper and fuzz cases). A format change updates the vectors in
  `tests/vectors/` on purpose and the matching document in `docs/`.
- Public API changes update `tests/api-surface.test.ts` (the list of exported names) and, where it
  applies, the README quick start (`tests/readme-example.test.ts`) and `docs/getting-started.md` (`tests/getting-started.test.ts`).
- Commit only throw-away test keys, never real keys or data.
- Security problems: do not open a public issue, see [SECURITY.md](SECURITY.md).

## Code of Conduct

Be respectful and constructive. Issues and PRs that are abusive or off-topic will be closed.
