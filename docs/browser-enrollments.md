# Browser enrollments: a password written into one origin

A browser enrollment stores a password for one account of one site and lets a browser process write it into the login form of an exact origin. The value goes from the encrypted vault to the page: it is never printed, never returned to a client, never in the audit log.

```
vault (encrypted) -> daemon memory -> browser socket (signed intent) -> password field of the page
```

The socket is a separate one: it has no route in common with `admin.sock` or `agent.sock`, and it serves exactly one operation per connection.

## Serving it

```sh
consigne serve --state /path/to/state \
  --browser-sock /var/db/consigne.browser/browser.sock \
  --browser-verify-key /var/db/consigne.browser/verify.pub \
  --browser-uid 450
```

- `--browser-sock PATH`: absolute path of the Unix socket.
- `--browser-verify-key FILE`: the Ed25519 public key the daemon verifies intents with, base64 of the DER (PKIX) form: `openssl pkey -pubin -in key.pub -outform DER | base64`.
- `--browser-uid UID`: the only UID served. The three options are required together; any one of them alone refuses to start.

The socket is created with mode `0666` in a directory that must be owned by the service user and never group- or world-writable (`0711` or stricter), so that the allowed user can traverse it while the state directory stays `0700`. The daemon rejects a symbolic link, a replaced directory, a writable ancestor and a second daemon on the same path.

The peer is read from the kernel on the accepted connection (`LOCAL_PEERCRED` on macOS, `SO_PEERCRED` on Linux), never from anything the client sends. A connection from any other UID is closed without an answer and journaled; those lines are coalesced per reason and peer UID (see the journal below) so that an unprivileged local user cannot flood the log.

## Enrolling a password

```sh
consigne add --browser qa \
  --account test@example.com \
  --site https://example.com \
  --principal test \
  --instance chromium-test \
  --access human \
  --submit post
```

The value is typed at a masked prompt on the terminal (`Secret value (input masked, Ctrl+C to cancel):`): there is no option that takes it as an argument, from the environment or from a pipe. The command prints the metadata it stored, never the value.

| Field | Rule |
|---|---|
| `--site` | exact HTTPS origin, lowercase, without path, query, fragment or wildcard; a non-default port must be canonical |
| `--account` | 1 to 256 bytes, no control character; a login, not a value |
| `--principal`, `--instance` | names (`[A-Za-z0-9_.@+-]` segments); the runtime principal and the browser instance the record is bound to |
| `--access` | `free`, `human`, `agent:identifier` (`agent:` then a name, optionally `@owner/workspace`) or `deny`; the default is `deny` |
| `--submit` | `post` (default: a POST form only) or `script` (page script may submit a form of another method) |

`consigne list --browser NAME` prints the metadata, `update --browser NAME --access …` changes the policy, `rotate --browser NAME` replaces the value after the masked prompt (a new revision), `rm --browser NAME` revokes the record. An enrollment is stored in the vault like a secret, under its own prefix, and reads as the `legacy` space.

## Access modes

- `free`: `fill_password` writes the value without any prior decision.
- `human`, `agent:identifier`: the intent must carry the current revision of the record (`approved_revision`), otherwise the answer is `approval_required`. Any write to the record (value replaced, policy changed) changes the revision, so a decision taken on the previous state no longer opens anything.
- `deny`: every fill is refused with `scope_denied`. A record without an `access` field reads as `deny`.

`browser_policy` is how a client reads the mode and the current revision before asking a human for a decision; it returns them and writes nothing.

## The exchange

One connection carries one intent, signed with the Ed25519 private key that matches `--browser-verify-key`:

1. The daemon sends `{"challenge": "…"}`.
2. The client answers `{"payload": <intent JSON>, "signature": <Ed25519 over payload>}`.
3. The daemon verifies the signature, then the intent itself: `operation` (`fill_password`, `submit_login` or `browser_policy`), `challenge` (the one it just sent), `expires_at`, and for the two fill operations `target`, `loader` and `selector`. The record the intent names must then match it on `reference`, `principal`, `instance` and `origin`, so an intent signed for one enrollment opens nothing else.
4. For `fill_password` the daemon then drives the browser over Chrome DevTools Protocol: it checks the top-level document's origin and loader, creates an isolated world, checks the form (method, `formaction`, `formtarget`, `<base target>`, field type) and writes the value. The answer is `{"receipt": "…"}`, or `{"error": <code>}`.
5. `submit_login` consumes that receipt once; the receipt is bound to the reference, principal, instance, origin, target, loader, selector and account selector of the fill it came from.

Every refusal names its code: `attestation_missing`, `attestation_invalid`, `vault_locked`, `scope_denied`, `approval_required`, `receipt_denied`, `busy`, `document_denied`.

## Durations and ceilings

| Bound | Value |
|---|---|
| Whole connection | 8 s (`browserTimeout`), including the browser exchange |
| Intent `expires_at` | after the connection opened, and no later than that 8 s |
| Receipt lifetime | 1 minute, single use |
| Outstanding receipts | 128; beyond that, `busy` |
| Concurrent connections | 16 |
| Refusal lines for one peer | one per 10 s per reason and peer UID, plus a summary line carrying the count of the suppressed ones when the window closes or the socket is shut down |

After the intent is verified the connection deadline is set to the intent's own `expires_at`, so a slow client cannot extend the exchange past the intent it signed.

## The journal

One audit line per decision, and never a value, a selector, the account or the origin:

| `result` | when |
|---|---|
| `browser-fill` | the value was written into the page (a successful use) |
| `browser-submit` | a receipt was consumed |
| `browser-policy` | the mode and revision were read |
| `browser-denied` | a refusal, with its code and the operation, or `peer uid refused` for a connection from another account |

A refusal after a valid intent is one line each. The ones a client can produce without any credential — `peer uid refused`, `attestation_missing`, `attestation_invalid` before an intent is accepted — are coalesced per reason and peer UID: the first of a window is written, the rest are counted, and the count is written when the window closes (timer) or when the socket shuts down, so a quiet or wrongly-signed burst is summarized rather than repeated.

Each line carries `peer` as `uid=N user=NAME pid=N`: the UID the kernel reported, and the account name the local system resolves for it (bounded to the characters an account name may hold). The reference name appears only once it satisfies the name rules, and then as the stored name. The console reads these lines for `last_used` (successful fills) and `last_attempt` (any event), exactly as it does for secrets.

## Reading the metadata from the console

`GET /v1/console/browser-secrets` on the console socket lists the enrollments with their metadata only — name, account, origin, principal, instance, effective access, submission mode, `last_used`, `last_attempt` — and answers `423 vault_locked` while the vault is locked. `consigne console browsers` prints the same list. Nothing there creates, changes or deletes an enrollment; see `docs/console.md`.

## Limits

- **The page of the allowed origin reads the field.** It is written in an isolated world, but the document itself holds it afterwards: a script of that origin, an extension, or a hijacked form can read it. The checks are done at the time of the write and cover neither iframes (top-level document only) nor a navigation right after it.
- **Whoever holds the private key can ask for the value to be written.** The daemon authenticates the *client process* by UID and the *intent* by signature; it cannot tell what the client does with the page afterwards. Keep the private key out of the account that runs agents, and give `--browser-uid` the service that really needs it.
- **The value crosses the daemon and the socket to the browser process.** The vault copy never reaches the Go heap and is wiped on lock, but the write goes out as a DevTools call argument, and the browser keeps it in its own memory. The memory limits of `docs/LIMITS.md` apply.
- **`--submit script` widens what the page may do with the form** (method switched to POST before the fill, `dialog` refused). A script of the allowed page can still read the fields or set the method back; scripts of the authorized origin are trusted for it.
- **Refusals say nothing about the value, and little about the rest.** `scope_denied` covers an unknown reference and a reference whose principal, instance or origin does not match the intent, so a wrong name and a wrong binding look the same. Only a caller that already holds the exact metadata of an enrollment — reference, principal, instance, origin — learns whether it needs a decision (`approval_required`) or is closed (`scope_denied`). The console shows that same metadata to the console UID.
- **The account and the origin are metadata, not secrets.** They never reach the journal — no line carries them — but the console lists both, to the console UID; do not put anything else in `--account`.
- **One enrollment, one origin, one account.** A redirect, a subdomain or a second port is another origin, and needs its own record.
- **The audit log is written under the daemon's UID** and kept where that UID writes; a locked vault still journals refusals (`vault_locked`), and so does a connection from a refused UID.
