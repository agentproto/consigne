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

## File layout (v2)

One JSON file, `vault.sbv`, mode 0600, always replaced atomically (temporary file, `fsync`, rename, `fsync` of the
directory).

| Part | Content | Protected by |
|---|---|---|
| `slots[]` | the master key, wrapped (AES-256-GCM) | a passphrase slot: PBKDF2-HMAC-SHA256 key (600,000 rounds, own salt); a recovery slot: key derived from the recovery key (HMAC-SHA256) |
| `core` | local authority key, sealing key, CA certificate, fake-token key, **manifest** (list of spaces, order of secrets) | master key |
| `spaces{id}` | per space: its data key (wrapped by the master key) and its content (secret metadata + values) | the space's data key |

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
| `passphrase change [--recovery]` | stopped | Replaces the passphrase slot. The previous file is kept as `vault.sbv.prev-<time>`. With `--recovery`, the recovery key stands in for the lost passphrase. |
| `recovery-key create [--replace]` | unlocked | Adds the recovery slot and prints the key **once** on your terminal. Refuses when standard output is not a terminal. Refuses when a key exists unless `--replace` (previous file kept as `vault.sbv.prev-<time>`). |
| `backup --out DIR` | any | Writes an encrypted backup and its SHA-256 into `DIR` (asks for the passphrase). |
| `restore BACKUP --to DIR` | any | Opens a backup with the recovery key (`--with-passphrase`: with the passphrase), checks the SHA-256, writes the files into the new or empty `DIR`. |
| `serve --backup-dir DIR` | | Writes a backup after each vault write (debounced, 30 s after the last one) and once a day, while the vault is unlocked. |

Offline commands refuse to run while a daemon serves the state directory (it would overwrite the new file at its
next write).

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

32 random bytes, shown as base32 in groups of five characters with a 2-byte checksum (typing errors are detected;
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
- Backups are never pruned. Keep them off the machine (the directory is only as safe as its permissions);
  the recovery key must be kept elsewhere.

See `docs/LIMITS.md` (item 9) for what this does not protect.
