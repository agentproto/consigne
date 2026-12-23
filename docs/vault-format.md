# Vault format v2, recovery key and backups

## Why

Format v1 encrypts the whole vault as one blob under a key derived from the passphrase. Format v2 adds:

- one **data key per space** (`project/env`): each space is its own encrypted section, so a damaged section does
  not prevent opening the others;
- **key slots** that wrap one random **master key**: a passphrase slot and a recovery slot, so the passphrase
  can change, and be recovered, without re-encrypting the data;
- **backups** that open with the recovery key alone.

New vaults (`consigne init`) are v2. A v1 vault keeps working unchanged (read and write, same file format) until
you run `consigne migrate-v2`.

## Header versions

"Format v2" is the product name of the key-slot layout; the `v` field of its header is **3** (`FormatKeySlots`).

| `v` | Layout | Written by |
|---|---|---|
| 1 | single blob under the passphrase key | vaults without per-space settings, until migrated |
| 2 (`FormatSpaces`) | the same single blob, with per-space settings (policy, allowed hosts) in its metadata | vaults that hold such settings, until migrated; older binaries refuse it |
| 3 (`FormatKeySlots`) | key slots, core and one section per space (below) | `init`, `migrate-v2` |

Versions 1 and 2 are read and written unchanged until `migrate-v2`; any other version is refused (never guessed).
`migrate-v2` accepts both and **carries the per-space settings over**: they live in the encrypted core section of a
version 3 file and every later save, rotation or passphrase change keeps them.

## File layout (header version 3)

One JSON file, `vault.sbv`, mode 0600, always replaced atomically (temporary file, `fsync`, rename, `fsync` of the
directory).

| Part | Content | Protected by |
|---|---|---|
| `slots[]` | the master key, wrapped (AES-256-GCM) | a passphrase slot: PBKDF2-HMAC-SHA256 key (600,000 rounds, own salt); a recovery slot: key derived from the recovery key (HMAC-SHA256) |
| `core` | local authority key, sealing key, CA certificate, fake-token key, **manifest** (list of spaces, order of secrets), write **generation** | master key; its authenticated data includes a hash of the slot list |
| `spaces{id}` | per space: its data key (wrapped by the master key) and its content (secret metadata + values) | the space's data key |

- The write **generation** (a counter in the core) is part of every section's authenticated data, and every write
  re-encrypts every section: an older copy of a section, even of the same space and key, no longer authenticates and
  is reported as damaged. The core is bound to the exact slot list, so an older slot list (re-enabling a revoked
  passphrase or recovery slot) puts the core out of authentication. Rolling back the **whole file** to an older
  copy cannot be detected without state kept elsewhere: it is out of scope (see `LIMITS.md`).
- Every GCM operation uses a fresh random 96-bit nonce and authenticated additional data that names its role
  (`slot`, `core`, `dk`, `space`) and the space, so sections cannot be swapped or renamed.
- `id` is `HMAC(master key, space name)` (truncated): the project and environment names are not readable
  without a key. The names live in the encrypted manifest.
- A secret belongs to the space given by its name (`project/env/...`); old flat names are in the space `legacy`.
- **Isolation**: if a section is tampered with, truncated or missing, the vault still opens; that space is reported
  (`Damaged`, audit event `vault-space-damaged`, secrets of that space absent), the others work. The damaged section
  is kept byte for byte on the next write and still listed in the manifest. A write that would put something into
  the damaged space is refused until it is restored from a backup. A damaged **core** section makes the vault
  fail to open (it holds the keys of the local authority).
- Nothing in the file (and nothing in a backup) is readable without the passphrase or the recovery key; the tests
  check that a canary secret, secret names, passphrases and the recovery key never appear in clear in any file
  written.

`consigne doctor` shows the format, the number of slots, and whether a recovery key exists (no secret needed).

## Commands

None takes a passphrase or a key as an argument. They read from the terminal (no echo) or standard input, or
from a file named by `--passphrase-file` / `--new-passphrase-file`. A structure test enforces it.

| Command | Daemon | What it does |
|---|---|---|
| `migrate-v2` | stopped | v1 -> v2, same passphrase and content. The v1 file is kept intact as `vault.sbv.v1-<time>`. |
| `passphrase change [--recovery]` | stopped | New passphrase. **Rotates the master key and every space key** (all sections re-encrypted). With the passphrase as credential the recovery slot cannot be re-wrapped and is removed: create a new recovery key. With `--recovery` the recovery key stands in for the lost passphrase and keeps working. |
| `recovery-key create` | unlocked | Adds the recovery slot and prints the key **once** on your terminal. Refuses when standard output is not a terminal, and when a key exists. |
| `recovery-key create --replace` | unlocked | Needs the passphrase (prompt or `--passphrase-file`). Rotates the master key and the space keys like `passphrase change`, and issues a new recovery key. |
| `kept list` / `kept remove (--all \| FILE…)` | remove: stopped | Lists / removes the earlier vault files described below. |
| `backup --out DIR` | any | Writes an encrypted backup and its SHA-256 into `DIR` (asks for the passphrase). |
| `restore BACKUP --to DIR` | any | Opens a backup with the recovery key (`--with-passphrase`: with the passphrase), checks the SHA-256, writes the files into the new or empty `DIR` (staged in a sibling directory, then renamed: a failure leaves nothing partial). |
| `serve --backup-dir DIR [--backup-keep N]` | | Writes a backup after each vault write (debounced, 30 s after the last one) and once a day, while the vault is unlocked. Keeps the newest N (default 30, 0 = all). `DIR` must be mode 0700. |

### Rotation, and the files that stay behind

`migrate-v2`, `passphrase change` and `recovery-key create --replace` keep the file they replace
(`vault.sbv.v1-<time>`, `vault.sbv.prev-<time>`). **Those files, and every older backup, still open with the
credentials they had** (the previous passphrase, the previous recovery key). Rotation protects the *new* file and
all *new* backups: someone who has only the old passphrase plus an old copy gets the old content, never the
current one. If the old passphrase was compromised, the secrets that were in the vault at that time are exposed:
rotate them (`consigne rotate`).

`consigne kept list` shows these files, `consigne kept remove --all` (or named files) deletes them, and
`consigne doctor` warns while some exist. Nothing deletes them automatically.

Offline commands and `serve` exclude each other with an exclusive `flock` on `<state>/.lock`: an offline command
refuses to run while a daemon (or another offline command) holds the state. A daemon started by a version without
the lock is not detected.

No existing file is overwritten: a kept copy gets a new unique name, a backup refuses an existing name, `restore`
refuses a non-empty destination. Consigne never deletes the kept files.

### Crash safety of `migrate-v2`

1. the v2 file is written next to the vault (`vault.sbv.v2-new`) and `fsync`ed;
2. it is opened with the passphrase and compared with the v1 content (secrets, values, keys, order);
3. the v1 file is copied to `vault.sbv.v1-<time>` (`fsync`);
4. the v2 file replaces `vault.sbv` with one atomic rename.

A stop between any two steps leaves `vault.sbv` as the intact v1 file (or, after step 4, the verified v2 file).
Run the command again to finish; leftover files are named and harmless.

## Recovery key

32 random bytes, shown in base32 (no I, O, 0, 1) in groups of five characters with a 2-byte checksum (typing errors are detected;
case and separators are ignored). It is shown once, by `recovery-key create`, on the terminal of the caller. It is
not stored, not logged (the audit log only records that one was created), and not part of any backup.

### Recovery procedure

Lost passphrase, damaged disk or damaged space, with the recovery key and a backup:

1. `consigne restore consigne-backup-….cgbk --to NEW_STATE_DIR` (type the recovery key). The SHA-256 is checked first.
2. `consigne passphrase change --recovery --state NEW_STATE_DIR` (type the recovery key, then the new passphrase).
3. `consigne serve --state NEW_STATE_DIR`, then `consigne unlock --state NEW_STATE_DIR`.

If the vault file itself is still intact and only the passphrase is lost, skip step 1 and run step 2 on the
existing state directory (daemon stopped).

A backup made before a `recovery-key create --replace` carries the old slots: it opens with the key that was valid
when it was made.

## Backups

File `consigne-backup-<UTC time>.cgbk` plus `….cgbk.sha256` (`<hex>  <name>`), in a 0700 directory.

- Content: `vault.sbv` (itself encrypted), `audit.log` (up to its last complete line), `requests.json`,
  `profiles.d/*`, and `ca.pem` (the public certificate of the local authority; restored with mode 0600). **Never** the passphrase file or any other file of the state directory.
- Encryption: AES-256-GCM under the master key; the header carries a copy of the key slots, so the passphrase or the
  recovery key alone unwraps the master key and opens the backup. The header is authenticated.
- A backup needs a v2 vault, unlocked in the daemon (or opened with the passphrase for `backup`).
- `serve --backup-keep N` prunes the oldest backups (only files named `consigne-backup-*.cgbk` and their `.sha256`).
  An existing backup directory that is open to group or others is refused. Keep copies off the machine; the
  recovery key must be kept elsewhere.
- A backup refuses a state larger than 1 GiB ("state too large"). `restore` decrypts the whole backup in memory (up to that
  size) before writing; a restore that died leaves a `.restore-*` directory beside the destination, removed by the next
  restore once it is an hour old.
- Each backup is decrypted with the master key right after it is built (self-check), and is refused when the key
  slots on disk no longer match the unlocked vault.
- The `.sha256` file only detects accidental damage. It is **not a security control** (anyone who can alter the
  backup can alter it too; the real integrity check is the authenticated encryption).

See `docs/LIMITS.md` (item 9) for what this does not protect.
