# Console socket (read-only)

The daemon can expose a **separate** Unix socket for a local, read-only console. This socket gives no access to secret values or fake tokens, and allows no administration action.

## Starting

The socket must be placed in a dedicated directory outside the state directory (which stays `0700`) so the allowed user can traverse it. The directory must be owned by the service user and not writable by the group or everyone; mode `0711` is sufficient.

```sh
mkdir -p /var/db/consigne.console
chown consigne:staff /var/db/consigne.console
chmod 0711 /var/db/consigne.console

consigne serve --state /path/to/state \
  --console-sock /var/db/consigne.console/console.sock \
  --console-uid 501
```

- `--console-sock`: absolute path of the Unix socket.
- `--console-uid`: system UID allowed to connect. The peer is identified through the Unix socket credentials; any other UID is refused.

Both options must be provided together. The socket is created with mode `0666`: the allowed-UID peer check is the access gate, and connections from any other UID are refused with `403` and audited as `console-denied`. Refusal records are coalesced to at most one line per peer UID per 10 seconds, with a count of the suppressed ones, so a local user cannot flood the audit log. What protects the socket path is the directory: it must be owned by the service user and never group- or world-writable (`0711` or stricter); the daemon rejects any other mode at startup. A second daemon refuses to start while another one is still listening on the same path.

## API

Available routes (allowlist):

- `GET /v1/console/secrets`: per-secret metadata (`name`, rule, environment variable, profile, note, creation / last replacement dates, `last_used` = last successful use, `last_attempt` = last event of any kind). No value, no fake token.
- `GET /v1/console/secrets?space=acme/prod`: same, restricted to one space (`legacy` for old flat names); each entry carries its `space`.
- `GET /v1/console/spaces`: the spaces that hold at least one secret, with their secret counts and their policy (`open`, `approval` or `deny`). Changing policies and grants is only possible on the administration socket.
- `GET /v1/console/log?secret=&space=&before=&n=`: audit log lines filtered by secret, paginated backwards (`before` = number of most recent entries to skip, `n` = page size). The response includes the log chain status (`ok`, number of verified lines, and `altered_after` when the chain is broken).
- `GET /v1/console/status`: locked/unlocked state, version, `counts` (secrets, spaces, pending requests, active sessions, active grants; absent while locked), UI fingerprint (reserved field). No passkey list: passkeys are not implemented.
- `GET /v1/console/requests?status=pending|approved|denied|all`: access requests (id, kind, space, secret name, requester `uid=N`, reason, created, requested `ttl`, status). Default `pending`.
- `GET /v1/console/grants`: active grants (id, space, label, `peer_uid`, created, expires, via).
- `GET /v1/console/space?space=acme/prod`: policy, secret count, active grants and pending requests of the space.
- `GET /v1/console/browser-secrets`: browser enrollments, metadata only (`name`, `account`, `origin`, `principal`, `instance`, `access` = effective policy, `submit` = the form submission the enrollment accepts, `last_used`, `last_attempt`). No value, no revision, no selector. The equivalent CLI is `consigne console browsers`.

While the vault is locked, secrets, spaces, grants, space and browser-secrets answer `423` with `{"error":"vault is locked","code":"vault_locked"}`.

Accepted reads are logged one line each, except `/v1/console/status` (polled by UIs): per peer (UID and PID), the first read in a minute is logged and the rest are counted in a summary line written when the minute ends or the daemon shuts down. Refusals are logged individually.

Any other route is refused with `404` and logged. Accepted calls are logged with the peer's PID/UID.

## CLI

```sh
consigne console status --console-sock /var/db/consigne.console/console.sock
consigne console list --console-sock /var/db/consigne.console/console.sock --json
consigne console spaces --console-sock /var/db/consigne.console/console.sock --json
consigne console browsers --console-sock /var/db/consigne.console/console.sock
consigne console list --space acme/prod --console-sock /var/db/consigne.console/console.sock
consigne console log --space acme/prod --console-sock /var/db/consigne.console/console.sock --n 20
consigne console log --console-sock /var/db/consigne.console/console.sock --secret svc/prod --n 20 --json
```

The socket path can also come from `CONSIGNE_CONSOLE_SOCK`. The CLI accepts no option that would let you supply a secret value.

## Notes on secrets

`add` and `update` accept `--note "..."` to attach a non-secret text to a secret (visible through the console). `update --clear-note` removes the note. A note is never a secret value.
