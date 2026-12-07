# Security policy

## Status

**This package is not security-reviewed by a human.** Many adversarial AI audit rounds have been run
(early review rounds on core primitives, log, trust, then session, file, envelope, post, relay, push,
transfer, browser, followed by audit rounds over the whole package). The group, lock, sync, channel, snapshot, approval and review layers have had no review
round. AI review is no substitute for an independent human review. Do not use it for real data. See
[docs/review-guide.md](docs/review-guide.md) and [docs/threat-model.md](docs/threat-model.md) for what is
claimed and what is known to be missing.

## Scope

Callers of the package are trusted code: typed APIs given hostile in-process objects (a `Proxy`, throwing
getters, cyclic or exotic objects, values violating the TypeScript types) are out of scope and may throw. Wire
and stored text is parsed by strict readers that never throw. See [docs/threat-model.md](docs/threat-model.md).

## Supported versions

None yet. The package is at 0.0.0 and not published to npm. There is no release that receives security
fixes; fixes land on `main`.

## Reporting a vulnerability

Please report privately through a GitHub private security advisory for this repository
(Security tab, "Report a vulnerability"). Do not open a public issue or pull request for a
vulnerability, and do not include real keys or personal data in a report.

Useful in a report: the affected layer and file, a minimal input or test that shows the problem, and
what an attacker gains. Reports are handled on a best-effort basis; no response time is promised.
