# Console socket (read-only)

The daemon can expose a **separate** Unix socket for a local, read-only console. This socket gives no access to secret values or fake tokens, and allows no administration action.

## Starting

```sh
consigne serve --state /path/to/state \
  --console-sock /path/to/state/console.sock \
  --console-uid 501
```

- `--console-sock`: absolute path of the Unix socket.
- `--console-uid`: system UID allowed to connect. The peer is identified through the Unix socket credentials; any other UID is refused.

Both options must be provided together. The socket is created with mode `0600`.

## API

Available routes (allowlist):

- `GET /v1/console/secrets`: per-secret metadata (`name`, rule, environment variable, profile, note, creation / last replacement dates, last use). No value, no fake token.
- `GET /v1/console/secrets?space=acme/prod`: same, restricted to one space (`legacy` for old flat names); each entry carries its `space`.
- `GET /v1/console/spaces`: the spaces that hold at least one secret, with their secret counts and their policy (`open`, `approval` or `deny`). Grants and space settings are not exposed on the console socket; they are managed on the administration socket only.
- `GET /v1/console/log?secret=&space=&before=&n=`: audit log lines filtered by secret, paginated backwards (`before` = number of most recent entries to skip, `n` = page size). The response includes the log chain status (`ok`, number of verified lines, and `altered_after` when the chain is broken).
- `GET /v1/console/status`: locked/unlocked state, version, list of passkeys (empty for now), UI fingerprint (reserved field).

Any other route is refused with `404` and logged. Every accepted call is logged with the peer's PID/UID.

## CLI

```sh
consigne console status --console-sock /path/to/state/console.sock
consigne console list --console-sock /path/to/state/console.sock --json
consigne console spaces --console-sock /path/to/state/console.sock --json
consigne console list --space acme/prod --console-sock /path/to/state/console.sock
consigne console log --space acme/prod --console-sock /path/to/state/console.sock --n 20
consigne console log --console-sock /path/to/state/console.sock --secret svc/prod --n 20 --json
```

The socket path can also come from `CONSIGNE_CONSOLE_SOCK`. The CLI accepts no option that would let you supply a secret value.

## Notes on secrets

`add` and `update` accept `--note "..."` to attach a non-secret text to a secret (visible through the console). `update --clear-note` removes the note. A note is never a secret value.
