# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's "Report a vulnerability" (private security advisory) on this repository. Do not open a public issue for a suspected leak of a secret value, a bypass of the allowed-host/method rules, or a bypass of the audit log. Expect an acknowledgement within a few days.

## What is in scope

- A path by which an agent process obtains a real secret value (output, logs, error text, environment, request echo, response reflection).
- A bypass of a secret's rule: origin, method, path prefix, header location, occurrence count.
- A bypass of the agent/admin API separation, session revocation, or session expiry.
- Tampering with the audit log chain without `verify-log` noticing.
- Flaws in the sealed-import format (seal v1).

## Known limits (not vulnerabilities)

Listed in [docs/LIMITES.md](docs/LIMITES.md). In particular: an agent running under the same operating-system user as the daemon can reach the admin socket; real separation needs a separate user or a sandbox.

## Supported versions

Only the latest release receives fixes while the project is below 1.0.
