# backup-encryption-tool

Encrypt and decrypt **your own backup files** with a passphrase, using only
the Python 3 standard library — nothing to install.

```bash
python3 backup_encryption_tool.py encrypt my_backup.zip     # -> my_backup.zip.bakenc
python3 backup_encryption_tool.py decrypt my_backup.zip.bakenc
python3 backup_encryption_tool.py verify  my_backup.zip.bakenc   # check only, writes nothing
python3 backup_encryption_tool.py inspect my_backup.zip.bakenc   # header metadata, no passphrase
python3 backup_encryption_tool.py sample                          # built-in self-test
```

You are prompted for the passphrase (typed twice when encrypting). For
scripts you can instead pass `--passphrase-env VAR` to read it from an
environment variable, but the prompt is safer — environment variables can
leak into process listings and logs.

## How it works

| Piece | Construction |
|---|---|
| Key derivation | PBKDF2-HMAC-SHA256, random 16-byte salt, **600,000 iterations** by default (the OWASP recommendation), 64 bytes split into separate encryption and MAC keys |
| Encryption | HMAC-SHA256 in counter mode as a keystream generator, random 16-byte nonce per file |
| Authentication | **Encrypt-then-MAC**: HMAC-SHA256 over the header + ciphertext, checked with `hmac.compare_digest` *before* any plaintext is written |
| File format | magic bytes + JSON header (KDF parameters, original name/size, creation time) + ciphertext + 32-byte tag |

Safety behaviours built in:

- **Wrong passphrase or a single flipped byte** → decryption refuses and
  writes nothing. The two cases are indistinguishable, by design.
- **No accidental overwrites** — existing outputs are refused unless you
  pass `--force`. Output is written to a temporary file and renamed only
  on success, so a crash never leaves a half-written backup.
- **Weak settings refused** — passphrases under 8 characters and PBKDF2
  iteration counts under 100,000 are rejected.
- **Large files stream** in 64 KiB chunks; memory use stays flat.
- `--no-filename` keeps the original filename out of the header (header
  metadata is readable without the passphrase, though tampering with it
  breaks the MAC).

## Example run

```text
$ python3 backup_encryption_tool.py sample
[1] encrypted 376.0 KiB -> 376.4 KiB (sample uses 10,000 iterations for speed; real default is 600,000)
[2] round-trip SHA-256 match: PASS
[3] wrong passphrase rejected, no plaintext written: PASS
[4] tampered ciphertext rejected, no plaintext written: PASS
Sample self-test: ALL PASS

$ python3 backup_encryption_tool.py encrypt demo_backup.txt
Passphrase:
Repeat passphrase:
Encrypted: demo_backup.txt (71 B)
Output   : demo_backup.txt.bakenc (467 B)
KDF      : PBKDF2-HMAC-SHA256, 600,000 iterations, random salt+nonce
Keep the passphrase somewhere safe - it cannot be recovered.

$ python3 backup_encryption_tool.py inspect demo_backup.txt.bakenc
File          : demo_backup.txt.bakenc (467 B)
Format        : backup-encryption-tool v1
KDF           : PBKDF2-HMAC-SHA256, 600,000 iterations
Cipher        : HMAC-SHA256-CTR keystream (educational, stdlib only)
MAC           : HMAC-SHA256 encrypt-then-MAC
Original name : demo_backup.txt
Original size : 71 B
Ciphertext    : 71 B
Created (UTC) : 2026-12-14T23:12:21Z
```

Exit codes: `0` success, `1` authentication/integrity failure (wrong
passphrase or tampered/corrupt file), `2` usage or I/O error.

## Honest limitations — read this

- This is an **educational tool** assembled from standard primitives
  (PBKDF2, HMAC). It has **not been audited**. The Python standard library
  ships no AES/ChaCha20, which is why the keystream is HMAC-based.
- For backups you truly cannot afford to lose or leak, prefer a mature,
  audited tool: [age](https://age-encryption.org), a libsodium-based tool,
  or 7-Zip with AES-256 and header encryption.
- **A forgotten passphrase means the backup is gone.** There is no
  recovery mechanism and no back door. Store the passphrase in a password
  manager, and test `verify`/`decrypt` before you delete any original.
- Encryption strength still depends on passphrase strength. Use a long
  passphrase of several random words — PBKDF2 slows guessing down, it
  does not make a weak passphrase strong.
- The header reveals the original filename (unless `--no-filename`),
  original size, and creation time. The contents stay encrypted.

## Authorised use only

Use this tool only on files you own or are authorised to protect. It is a
defensive backup-hygiene tool; do not use it to conceal wrongdoing or to
encrypt data belonging to other people without their consent.

## License

MIT — see [LICENSE](LICENSE).
