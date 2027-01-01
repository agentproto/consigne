# consigne

Vault + rules + relay + local TLS interception + audit log. **Go, standard library only, `CGO_ENABLED=0`, 0 dependencies** (`go.mod` without `require`, no `go.sum`). No graphical application: a command-line binary. Apache-2.0 license.

Agents only ever handle fake tokens; the real key exists only in the vault and, at the last moment, on the wire to the allowed host. The TypeScript adapter of the `Broker` contract is `@agentproto/secrets-broker-local`.

## What the agent sees / does not see
The agent only receives a **fake token** (same prefix, alphabet and length as a real key, strict ASCII). The real value exists only in off-heap buffers (`mmap` + `mlock`, wiped on lock) and, at the last moment, on the wire to the allowed host: the proxy puts a marker in place of the token in the Go request, and the connection (`injectConn`) replaces the marker on write, in a temporary buffer wiped immediately.

## Commands
```
consigne init  [--state DIR]           # AES-256-GCM vault, format v2 (PBKDF2-HMAC-SHA256, 600,000 rounds), local CA
consigne serve [--listen 127.0.0.1:8899] [--unknown open|closed] [--auto-lock 30m] [--passphrase-file F]
consigne unlock | lock | status | list | log [-n N] | verify-log
consigne add NAME --origin https://api.example.com [--env VAR] [--location header:authorization:bearer] [--allow-write] < value
consigne run [--label L] [--env-template FILE] -- COMMAND…   # own session, fake tokens in variables, proxy + CA in 7 variables
```
Read-only by default (`GET/HEAD/OPTIONS`); writing requires `--allow-write`. The value is read from standard input (no terminal echo), never from arguments.

## Modes
- **Relay**: `/relay/<secret-name-in-lowercase>/…`; the route designates the upstream, never the Host header.
- **HTTP proxy** (absolute form) and **CONNECT**: host with a rule → TLS interception (local CA, SNI and inner Host = the CONNECT host); host without a rule → blind tunnel (`--unknown open`) or refusal (`closed`).
- No persistent connection on the proxy side (one request per connection), HTTP/1.1 inside the intercepted tunnel (HTTP/2 goes through a blind tunnel).

## Test build
`go build -tags testadapter` adds the `/_test/*` adapter (contract of a black-box attack suite, kept outside the repository). **Never in the production binary.**

## Checks
`go test ./...` · `scripts/e2e.mjs <binary>` (production, end to end) · `scripts/memcheck.mjs <testadapter binary>` · `scripts/leakcheck.sh <testadapter binary> <attack-suite.mjs> <directory>`.

## Release binaries and reproducible builds
A version tag (`v*`) builds `consigne-darwin-arm64`, `consigne-linux-amd64` and `consigne-linux-arm64`, publishes them with `SHA256SUMS` as workflow artifacts and attaches them to the GitHub release. Builds use `CGO_ENABLED=0`, `-trimpath` and `-buildvcs=false`. CI verifies reproducibility by building each target twice in separate clean worktrees and comparing the bytes with `cmp`: the Linux binary and the darwin/arm64 cross-build on a Linux runner, and darwin/arm64 again on a `macos-latest` runner. CI does not compare the native macOS build with the Linux cross-build.

Verify a downloaded binary from the directory containing the binary and `SHA256SUMS`:
```
# Linux
sha256sum -c SHA256SUMS --ignore-missing consigne-linux-amd64
# macOS
grep ' consigne-darwin-arm64$' SHA256SUMS | shasum -a 256 -c -
```
Reproduce the build locally with the Go version from `go.mod`:
```
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -buildvcs=false -o consigne-darwin-arm64  ./cmd/consigne
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -buildvcs=false -o consigne-linux-amd64   ./cmd/consigne
CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -buildvcs=false -o consigne-linux-arm64   ./cmd/consigne
sha256sum consigne-* && grep -E ' consigne-' SHA256SUMS
```
Released binaries are cross-compiled on Linux; to match one byte for byte, cross-compile on Linux with the same Go toolchain version.

## CLI, sealing, doctor, closed sessions
- `consigne help`: all commands; unknown options are an error.
- `run --`: session **closed by default** (hosts without a rule are refused, blind tunnels included); `--allow-host H` for exceptions, `--open` for the old behavior.
- `doctor [--json]`: 0700/0600 permissions, socket, vault, local CA, log chain, environment (names only).
- `@agentproto/secrets` seal v1 sealing (X25519 + HKDF-SHA256 + AES-256-GCM): `seal-key`, `import`, `seal`, `unseal`, `seal-keygen`. Interop verified: `scripts/interop-seal.mjs BIN BUNDLE_TS`.

## Provider profiles and re-signing
- `consigne profiles`: anthropic, openai, github, qonto, stripe, fireworks (injected token), ovh (`$1$`) and aws (SigV4) (re-signing), plus your user profiles.
- **User profiles**: `profile create NAME --origin https://host [--method M…] [--path-prefix P…] [--location header:NAME:SCHEME[:USER]] [--env VAR] [--fake-prefix P…] [--title T] [--note T]`, `profile list|show|update|rm`. Stored in `<state>/profiles.d/NAME.json` (0600, nothing secret) and merged with the built-in catalog: a user profile with the same name overrides it (`profile rm` removes the override). `https://` origins only, wildcard only at the head of a domain (`https://*.example.com`), names in `[a-z0-9][a-z0-9_-]*`. `profile rm` refuses a purely built-in profile and a profile still used by a secret (unless `--force`). `add --profile`, `profiles` and the MCP server (`secrets_profiles`) use the merged view.
- **Secret names and spaces**: `project/env/[service/]NAME`, for example `acme/prod/api/STRIPE_KEY` or `acme/prod/STRIPE_KEY` (the service level is optional). `project`, `env` and `service` use `[a-z0-9_-]` (32 characters, starting with a letter or digit, never `legacy`); `NAME` uses `[A-Za-z0-9_.@+-]`; 128 characters at most. The **space** of a secret is `project/env` (`acme/prod`). Name validation is always on (not behind any option): `add`, `import` and `rename` refuse a malformed name (uppercase project, five segments, bad character…) with an explicit error. Old flat names (one or two segments, like `stripe` or `acme/prod`) keep working and belong to the space `legacy`; names already stored with 3 or 4 segments that satisfy the rules (for example `stripe/acme/test`) now read as space `stripe/acme`; other stored shapes read as `legacy`. Browser credentials keep their own naming and read as `legacy`. Consequences: names like `google/alice@example.com/password` can no longer be created or renamed to (use `google/alice/password`); names already stored are untouched. The name is never a file path nor an environment variable (`--env`). In the relay, `/` becomes `~`: `/relay/acme~prod~api~stripe_key/…`. The value keeps its 8-byte minimum.
- **Spaces**: `consigne spaces` lists them with their secret counts; `consigne list --space acme/prod` filters (repeatable). Every audit record that concerns a secret carries a `space` field; the console routes accept `?space=` and `GET /v1/console/spaces` lists them (see `docs/console.md`). `consigne run --space acme/prod -- CMD` (repeatable, also on the agent path) opens a session that receives only the fake tokens and host rules of that space; a request to the host of a secret of another space is refused and logged. With `serve --agent-require-scope`, an agent-lane session that names neither a space nor a secret receives no fake token and no host rule (`exec` and `fill` are still governed by each secret's rule), and the public name list stays empty without `?space=`; it is off by default so that existing usage does not break.
- **Space policy and grants**: each space has a policy, `open` (default, nothing changes), `approval` or `deny`, and an optional list of allowed hosts; both are stored in the vault metadata (an optional `spaces` object, no format change). `consigne space set acme/prod --policy approval`, `consigne space set acme/prod --allowed-host api.example.com --allowed-host '*.cdn.example.com'` (`--clear-allowed-hosts` to remove), `consigne space show acme/prod`; `consigne spaces` shows the policy. On the agent lane, a session never receives the secrets of a `deny` space, nor those of an `approval` space without a valid **grant**. A grant is decided by the human on the administration socket (`consigne grant acme/prod --label ci --ttl 1h`, 8h at most), is bound to one space, one session label and the caller's UID (`--uid N`, or the first session under the label), can be listed (`consigne grants`) and revoked (`consigne revoke-grant ID`, or `--space S [--label L]`), and is lost when the vault is locked. It is checked on every request, so an expired or revoked grant, or a policy change, also cuts sessions that are already open (403, logged). A grant for one space or label opens nothing else. An agent asks for one with `consigne request-access --space acme/prod --label ci --reason "deploy" --ttl 30m` (also `secrets_request_access` with `space`, `label`, `ttl` over MCP): it appears in `consigne requests` and `consigne approve ID` issues the grant. Allowed hosts restrict the hosts the secrets of the space may be injected for (every session). Agent-lane `exec` and `fill` refuse any space that is not `open`. Every decision is audited without values (`space-set`, `grant`, `grant-revoked`, `grants-cleared`, `space-denied`). A vault with an `approval` space requires `serve --agent-exec off` (see `docs/LIMITS.md`).
- **Secret lifecycle**: `list [PREFIX]` (e.g. `list stripe/`), `update NAME [--origin … --method … --path-prefix … --location … --allow-write|--read-only --allow-private|--deny-private]` (rule only, never the value), `rotate NAME` (new value on standard input, rule and variable kept; composite secrets: one line per part), `rename OLD NEW` (same value, rule and fake token; refuses if the new name exists; pending access requests follow). Every action is logged; no value is displayed or passed as an argument.
- `add` NEVER replaces: if NAME already exists it fails (HTTP 400, "secret already exists"), the stored value and rule stay untouched and a refusal is recorded in the chained log (name only, never a value). The same applies to `import` and `migrate-env --apply` (an existing name is reported as FAILED). To change a value use `rotate NAME` (new value on standard input); to change the rule use `update`. There is no `--replace` flag.
- `add NAME --profile P` pre-fills origins, methods, paths, location and fake-token prefix; `--allow-write`, `--read-only`, `--origin`, `--user` adjust.
- Composite secrets (aws: 2-3 lines on standard input; ovh: 3 lines): the agent receives fake AKID/key/token or AK/AS/CK and signs with them; the broker recomputes the signature with the real keys (HMAC-SHA256 / SHA-1 written on off-heap buffers, `internal/sign`).
- `migrate-env FILE.env [--apply] [--out TEMPLATE]`: plan without values, template `$$SECRET[NAME]$$` / `$$SECRET[NAME.part]$$`.
- Proof: `scripts/e2e-profiles.mjs` (real `aws` CLI against a server that verifies SigV4 with the real keys).

## Env templates (`.env` without values)

A template is a dotenv file whose secret values are replaced by references: `$$SECRET[NAME]$$`, or `$$SECRET[NAME.part]$$` for one part of a composite secret (this is what `migrate-env` writes). It holds no value, so it can be versioned instead of a plaintext `.env`.

```
# .env.template
PORT=3000
export STRIPE_API_KEY=$$SECRET[acme/dev/api/STRIPE_KEY]$$
AWS_SECRET_ACCESS_KEY="$$SECRET[acme/dev/aws/AWS.secret_access_key]$$"
```

```
consigne env-template check .env.template                       # lists the references and whether each exists (never values)
consigne run --env-template .env.template -- node server.js     # child environment: STRIPE_API_KEY=<fake token>, PORT=3000
consigne run --env-template .env.template --space acme/dev -- … # also limits the references to a space (repeatable)
```

Dotenv syntax is accepted (comments, blank lines, `export `, single and double quotes); lines without a reference pass through unchanged. Each reference becomes the session's **fake token**: the real value stays in the vault and reaches the allowed host only on the wire. The session covers the referenced secrets (and the given `--space`/`--secret`). A reference that is malformed, unknown, or outside the requested scope stops the launch and names the reference (never a value). Nothing is written to disk: no value, no fake token. Template lines never override the proxy or authority variables that `run` sets. `run --env-template` works on the administration side and through `agent.sock`; `env-template check` is administration only.

Rules: the template is checked before anything starts. Keys that would change how the child loads code or reaches the network (`PATH`, `HOME`, `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `PYTHONPATH`, `BASH_ENV`, `*_PROXY`, `SSL_*`, `CONSIGNE_*`, …) are refused, as are duplicate keys, a malformed reference, trailing text after a closing quote, a file over 256 KiB and more than 256 distinct references. A key that a secret of the session also declares is accepted only when it receives that secret's token. Errors give the line number and key, never the text of a reference (it may be a pasted value). There is no escape for the marker: every `$$SECRET[` is a reference. Compared with plain `run`, a template with references and no `--secret`/`--space` narrows the session to the referenced secrets instead of all of them. `env-template check` is administration only, because it needs the full secret list, which `agent.sock` deliberately does not expose; an agent lints by launching.

Limit: the template only feeds processes started by `consigne run`. A deployed service (container, CI, server) still needs its own way to receive its secrets; the fake tokens are only meaningful behind the local broker.

## Short values, exec and fill (guided input)
- `add … --allow-short`: allows, for THIS secret only, a value shorter than 8 bytes (1 minimum). The default remains 8. The option is in the rule (visible in `list`, "short value allowed") and the creation is recorded in the chained log. Remove: `update NAME --deny-short`.
- `exec --secret NAME [--secret …] [--stdin-secret NAME [--stdin-newline]] -- CMD ARGS…`: the broker runs the command, replaces `{NAME}` in the **arguments** (never in the child's environment: fixed PATH `/usr/bin:/bin:/usr/sbin:/sbin`, HOME, LANG), filters stdout/stderr (value and its url, percent in two cases, base64 and concatenation kernels `Basic base64(user:value)`, base32, hex, ASCII JSON, HTML, shell, `$'…'`, adb's `%s` forms → `***`; base64 split into lines: output fully masked) **before** truncating to 8 MiB, and returns the exit code; on timeout, the whole process group is killed. Guardrails in the secret's rule:
  - `--exec-allow CMD[:argument prefix]`: allowlist, resolved absolute path (links followed). A prefix whose last word is `{SECRET}` is **exact**: `--exec-allow '/usr/bin/adb:shell input text {SECRET}'` accepts only `shell input text {NAME}` (no free argument, so no `; echo {NAME}`). Interpreters, launchers and network or evaluation tools (`sh`, `env`, `python`, `curl`, `git`, `jq`, `sqlite3`…, versioned names included: `python3.14`, `node22`) require a precise prefix, without `-c`/`-e`/`--eval`.
  - The binary (and its parent directories) must not be writable by the group or by everyone, nor owned by a third party; otherwise `--exec-pin` pins its SHA-256 fingerprint (`/path@sha256=…`), verified on every call.
  - `{NAME}` in arguments requires `--exec-argv` (the value is then visible in `ps`); without it, only `--stdin-secret` is allowed.
  - Value shorter than 8 bytes (`--allow-short`): exec refused (a pattern filter on a short value is an oracle).
  Log: secret names, **template** command (never the value), exit code; refusals are logged (`exec-denied`).
- `fill --secret NAME --cdp http://127.0.0.1:PORT --selector 'input[type=password]' [--page-url-prefix URL]`: writes the secret into a field via Chrome DevTools (minimal WebSocket client, stdlib only). Guardrails:
  - CDP endpoint: `127.0.0.1` or `[::1]` only (no hostname, no redirect); `--fill-cdp URL` (rule) fixes it on the human side; otherwise the listening process must be a known Chromium browser (`lsof`), checked **before** the value is sent; `--fill-cdp-any` lifts this check (explicit).
  - `--fill-allow-host H…` (host, host:port or `*.domain`): without a port, only 443 is accepted; wildcards refused on common public suffixes (`*.github.io`…); https required (http only on loopback); `--fill-field-types` (default `password`).
  - The guard (origin, iframe, field type) runs in an **isolated world** of the page and is redone in the call that writes; the value appears in no script text (argument of `Runtime.callFunctionOn`). The field is never read back and the value is never returned; log `fill` / `fill-denied`.
- An `update` that **widens** the rule (origin, method, path, location, `--exec-allow`, `--fill-allow-host`, `--fill-cdp`, `--allow-short`, `--allow-private`, `--exec-argv`) requires `--widen` and is logged as `rule-widen` with the details (no value); narrowing remains free.
- `profile create|update` on a built-in profile name requires `--override-builtin` (logged); `add --profile` reports a user override and its origins on screen.
- Proof: `scripts/e2e-fill.mjs BINARY` (headless Chrome on a local test page `http://127.0.0.1`, no external request): host refusal, `text` field refusal, filling, absence of the value in the agent's output, value received by the test page, log without value.

## Agent path: using a secret without being able to administer
Isolated installation: the daemon runs under a dedicated user, the state is 0700 and the normal user (the agent) no longer reaches `admin.sock`. So that it can still **use** secrets:
- `serve --agent-sock-public` (disabled by default) places a second `agent.sock` **alone** in `<state>.pub/` (a **neighboring** directory of the state, 0711, socket 0666): **the state stays 0700**, nothing else is traversable. `--agent-sock-dir DIR` chooses another directory. Safe creation: umask 077, directory never followed through a symbolic link, owned by the daemon, parent not writable by others, content limited to `agent.sock`. Without the public path, an old public socket is removed at startup. The state also keeps its private `agent.sock` (0600, MCP).
- **Strict allowlist** on the public socket: `POST /v1/run/session`, `DELETE /v1/run/session/{id}`, `POST /v1/exec`, `POST /v1/fill`, `GET /v1/secrets` (names and environment variables only) and `GET /v1/status` (locked or not). No log, no access requests, no rules, nothing else (403/404, logged). Everything else (add, update, rename, rotate, rm, import, approve/deny, unlock/lock, profiles, values) is absent.
- **Parameters fixed by the human, not by the caller**: session duration ≤ `--agent-max-ttl` (1 h by default); `allow_hosts` only among `--agent-allow-host`; blind tunnels of agent sessions without private or link-local addresses; at most 32 open sessions; 4 simultaneous `exec`/`fill`, 60 s at most; 64 connections, read timeouts; `--agent-uid N,…` limits users (peer UID, `SO_PEERCRED` / `LOCAL_PEERCRED`); the peer's UID and PID appear in the log; a session is closed only by the user who opened it.
- **Session label in the audit log**: agent-lane records carry an optional `label` (the label given when the session was opened, sanitized, 64 characters at most, replaced by `[redacted]` if it contains a vault value or fake token) and the hashed session id. `consigne exec` and `fill` attribute their call to the session of `consigne run` through the `X-Consigne-Session` header (`CONSIGNE_SESSION`); the daemon attaches the label only if the id is a live agent-lane session opened by the same UID, otherwise the line has no label. Compatibility is one-way: a log containing `label` verifies with this version or later; an older binary reports a broken chain on those lines, and logs written before this field verify unchanged.
- **Access requests** through the public path: `POST /v1/requests` and `GET /v1/requests/{id}`, limited by peer UID (identified peer required, at most 5 pending requests per UID, the UID is written in the request label and visible to the human, read back reserved to the requester). No list and no decision.
- **exec through agent.sock**: the rule must fix the exact arguments (`--exec-allow 'CMD:ARGS {SECRET}'` or a full prefix without free arguments); otherwise refused. **fill through agent.sock**: the rule must fix the CDP target (`--fill-cdp`) and not be in `--fill-cdp-any`. The command runs under the daemon's UID, in a private working directory (0700, owned by the daemon, removed after the call; never inside the state directory): see `docs/LIMITS.md`.
- The log never writes a session identifier in clear (fingerprint `h:` + 12 hex of its SHA-256). A session's scope is set by the secret's stable internal identifier: a secret deleted then recreated does not inherit it; `rm` and `lock` revoke the agent sessions concerned.
- Every call, accepted or refused, is recorded in the chained log with `"via":"agent"` (session, exec, fill, `agent-call`, `agent-denied`; administration refusals are capped at 30 lines per minute and then summarized), without value.
- CLI: `consigne run|exec|fill|request-access` take `agent.sock` with `--agent`, with `CONSIGNE_AGENT_SOCK=/path/agent.sock`, or automatically when `admin.sock` exists but is inaccessible (permission denied) and an `agent.sock` is found (`<state>/agent.sock` then `<state>.pub/agent.sock`). The CLI **verifies the socket** before relying on it: a real socket (not a link), owner = you, root or the state directory's owner (`CONSIGNE_DAEMON_UID` for another), parent directories not writable by others; otherwise the CLI **stops with the reason**, without falling back to another socket (including for `CONSIGNE_AGENT_SOCK`, which also prints a warning). For development only, `CONSIGNE_TRUST_SOCK=1` skips this check (and the ancestor check on the daemon side), with a warning. The chosen path is printed on stderr. For `run`, the daemon's response is validated: variable names on an allowlist (`…_KEY`, `…_TOKEN`, `…_SECRET`, `…_PASSWORD`, `…_PASS`, `…_PAT`, `…_ID`) then off a denylist (`LD_*`, `DYLD_*`, `NODE_OPTIONS`, `PATH`, `BASH_ENV`, `GIT_*`, `*_PROXY`, `SSL_CERT_*`, `CONSIGNE_*`…), loopback proxy, authority = PEM certificates. `run`: the launched process runs under the calling user, with the fake tokens, the proxy and the local authority (CA bundle written in a temporary directory of the caller); the session is closed (no `--open`) and `--secret NAME…` limits it to those secrets (also on the administration side). `exec` and `fill` run in the daemon, called through `agent.sock`; with `serve --agent-exec off` they are refused on the agent lane (default `off` when the public socket is enabled without `--agent-uid`, or when `--agent-uid` lists a UID different from the daemon's; `on` otherwise; the effective mode is printed at startup; the admin socket is unaffected), and the exec working directory is a private temporary directory outside the state.
- Proof: `scripts/e2e-agent.mjs BINARY` (30 checks: socket and directory permissions, filtered exec, refusal outside the allowlist and of free arguments, limited session, administration paths and `/v1/log` refused, "agent" log without session identifier).

## MCP server and access requests
- `consigne mcp`: MCP (JSON-RPC 2.0, stdio); tools `secrets_list`, `secrets_profiles`, `secrets_status`, `secrets_audit_tail`, `secrets_request_access`, `secrets_request_status`, `spaces_list` (the spaces you may know about, with policy and your access; deny spaces are omitted and `--agent-require-scope` lists only granted ones), `space_names` (names of one `project/env` or `legacy` space you can see: open, or approval with an active grant for your UID; anything else answers `unknown space`) and `space_request_access` (space, reason, bounded duration: a pending request for the human; returns the id and status only). Never a value, fake token or passphrase; closed schemas; it only talks to an agent socket, never to `admin.sock`. **Lanes**: on the private `<state>/agent.sock` (0600) every tool works; on the public `agent.sock` of a system service (`<state>.pub/`, used when the private socket is absent **or fails the trust check**; a trust failure is also logged on stderr and reported in the tool error) only `secrets_list` (names and env vars), `secrets_status` (locked flag), `secrets_request_access`, `secrets_request_status` and `space_request_access` work. `secrets_audit_tail`, `secrets_profiles`, `spaces_list` and `space_names` answer a tool-level error `{"code":"lane_unavailable","lane":"public","tool":…}` (`isError: true`, no daemon call, no crash). The tool list and schemas are the same on both lanes.
- `requests [--all] [--json]`, `approve ID`, `deny ID`: the human decides; `approve` extends the secret's rule (methods / path prefixes), logged.
- Proof: `scripts/e2e-mcp.mjs BINARY`. Contract: AIP-19 v2 (`secrets/v2` manifest and `Broker` interface, package `@agentproto/secrets`).

## Console socket (read-only)
- `serve --console-sock PATH --console-uid UID` exposes a separate Unix socket (0666, allowed UID checked per connection) for a local read-only console. Put it in a dedicated directory such as `/var/db/consigne.console` (0711, owned by the service user).
- Routes (allowlist, all `GET`, never a value or fake token):
  - `/v1/console/secrets` (metadata; `last_used` = last successful use: proxy allow, exec, fill; `last_attempt` = last event of any kind, including refusals and access requests), `/v1/console/spaces`.
  - `/v1/console/log` (filtered/paginated log + chain status). A refusal about a known secret carries its `space`, so per-space history includes it.
  - `/v1/console/status`: `locked`, `version`, `counts` (`secrets`, `spaces`, `pending_requests`, `active_sessions`, `active_grants`; absent while locked), UI fingerprint. There is no passkey support, so no `passkeys` field.
  - `/v1/console/requests[?status=pending|approved|denied|all]` (default `pending`): `id`, `kind`, `space`, `secret` (name, secret requests), `requester` (attested `uid=N` when known), `reason`, `created`, `ttl` (requested grant lifetime), `status`, and for decided ones `decided` and `cooldown_until` (a denied space request blocks the same requester for that space until then). A pending request is the same record the agent lane dedupes and caps per UID. Requests do not expire, so there is no expiry field.
  - `/v1/console/grants`: active grants (`id`, `space`, `label`, `peer_uid` or null, `created`, `expires`, `via`).
  - `/v1/console/space?space=acme/prod`: policy, secret count, active grants and pending requests of one space.
  - `/v1/console/browser-secrets`: browser enrollments, metadata only (`name`, `account`, `origin`, `principal`, `instance`, effective `access`, `submit`, `last_used`, `last_attempt`); no value, no revision, no selector.
- While the vault is locked, `secrets`, `spaces`, `grants`, `space` and `browser-secrets` answer `423` with `{"code":"vault_locked"}`, not an empty list.
- Audit: accepted reads are coalesced only for `/v1/console/status` (the route a UI polls): the first read logs, later reads in the minute are counted and a summary line with the skipped count is written when the window closes or the daemon shuts down. Every other route logs each read; refusals are never coalesced this way.
- The peer is identified (UID/PID); another UID or a route outside the list is refused and logged.
- CLI: `consigne console list|log|status|spaces|browsers --console-sock PATH --json` (or `CONSIGNE_CONSOLE_SOCK`). No option accepts a secret value.
- Details: `docs/console.md`.
- **Vault format v2, recovery key and backups**: `docs/vault-format.md` (`migrate-v2`, `passphrase change`, `recovery-key create`, `backup`, `restore`, `serve --backup-dir`).
