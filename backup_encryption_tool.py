#!/usr/bin/env python3
"""Encrypt and decrypt your own backup files with a passphrase.

Standard library only. Construction (documented honestly in README.md):

  * Key derivation : PBKDF2-HMAC-SHA256, random 16-byte salt,
                     600,000 iterations by default, 64 bytes of key material
                     split into an encryption key and a MAC key.
  * Encryption     : HMAC-SHA256 in counter mode used as a keystream
                     generator (random 16-byte nonce, never reused with the
                     same key because the salt - and therefore the key -
                     is freshly random for every file).
  * Authentication : encrypt-then-MAC. HMAC-SHA256 over the header and the
                     ciphertext, verified with hmac.compare_digest BEFORE
                     any plaintext is written during decryption.

This is an educational tool built from standard primitives. It is not
audited. For backups you truly cannot afford to lose, prefer a mature,
audited tool such as age, libsodium-based tools, or 7-Zip with AES-256.

Authorised use only: encrypt files you own or are authorised to protect.
A forgotten passphrase cannot be recovered - there is no back door.
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import struct
import sys
import tempfile
from datetime import datetime, timezone

MAGIC = b"BAKENC\x01"
TAG_LEN = 32          # HMAC-SHA256 output
SALT_LEN = 16
NONCE_LEN = 16
DEFAULT_ITERATIONS = 600_000   # OWASP recommendation for PBKDF2-HMAC-SHA256
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 5_000_000
CHUNK = 64 * 1024
MIN_PASSPHRASE_LEN = 8


class ToolError(Exception):
    """User-facing error; exit code carried alongside."""

    def __init__(self, message, code=2):
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------
# Crypto primitives
# --------------------------------------------------------------------------

def derive_keys(passphrase: str, salt: bytes, iterations: int):
    material = hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, iterations, dklen=64
    )
    return material[:32], material[32:]  # encryption key, MAC key


def keystream(enc_key: bytes, nonce: bytes, start_block: int, length: int) -> bytes:
    """HMAC-SHA256 counter-mode keystream starting at a 32-byte block index."""
    blocks = []
    produced = 0
    counter = start_block
    while produced < length:
        blocks.append(
            hmac.new(enc_key, nonce + struct.pack(">Q", counter), hashlib.sha256).digest()
        )
        produced += 32
        counter += 1
    return b"".join(blocks)[:length]


def xor_bytes(data: bytes, stream: bytes) -> bytes:
    if not data:
        return b""
    return (
        int.from_bytes(data, "big") ^ int.from_bytes(stream[: len(data)], "big")
    ).to_bytes(len(data), "big")


def transform_chunk(enc_key, nonce, offset, data):
    """Encrypt/decrypt a chunk located at byte `offset` in the plaintext.

    Chunks are always CHUNK-sized except possibly the last, and CHUNK is a
    multiple of the 32-byte keystream block, so offsets stay block-aligned.
    """
    assert offset % 32 == 0
    stream = keystream(enc_key, nonce, offset // 32, len(data))
    return xor_bytes(data, stream)


# --------------------------------------------------------------------------
# File format
#   MAGIC (7 bytes) | header length (4 bytes, big-endian) | header JSON |
#   ciphertext      | HMAC-SHA256 tag (32 bytes, over everything before it)
# --------------------------------------------------------------------------

def build_header(salt, nonce, iterations, original_name, original_size):
    return {
        "format": "backup-encryption-tool v1",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": iterations,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "cipher": "HMAC-SHA256-CTR keystream (educational, stdlib only)",
        "mac": "HMAC-SHA256 encrypt-then-MAC",
        "original_name": original_name,
        "original_size": original_size,
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def read_header(f):
    magic = f.read(len(MAGIC))
    if magic != MAGIC:
        raise ToolError("not a backup-encryption-tool file (bad magic bytes)", 1)
    raw_len = f.read(4)
    if len(raw_len) < 4:
        raise ToolError("file is truncated (missing header length)", 1)
    (header_len,) = struct.unpack(">I", raw_len)
    if header_len <= 0 or header_len > 64 * 1024:
        raise ToolError("file is corrupt (implausible header length)", 1)
    raw_header = f.read(header_len)
    if len(raw_header) < header_len:
        raise ToolError("file is truncated (incomplete header)", 1)
    try:
        header = json.loads(raw_header.decode("utf-8"))
        salt = base64.b64decode(header["salt_b64"], validate=True)
        nonce = base64.b64decode(header["nonce_b64"], validate=True)
        iterations = int(header["iterations"])
    except (KeyError, ValueError, UnicodeDecodeError) as exc:
        raise ToolError(f"file is corrupt (unreadable header: {exc})", 1)
    if len(salt) != SALT_LEN or len(nonce) != NONCE_LEN:
        raise ToolError("file is corrupt (bad salt/nonce length)", 1)
    if not (1 <= iterations <= MAX_ITERATIONS):
        raise ToolError("file is corrupt (implausible iteration count)", 1)
    prefix = MAGIC + raw_len + raw_header
    return header, salt, nonce, iterations, prefix


def encrypt_file(src, dst, passphrase, iterations, keep_name=True):
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    enc_key, mac_key = derive_keys(passphrase, salt, iterations)
    size = os.path.getsize(src)
    header = build_header(
        salt, nonce, iterations,
        os.path.basename(src) if keep_name else None, size,
    )
    raw_header = json.dumps(header, separators=(",", ":")).encode("utf-8")
    prefix = MAGIC + struct.pack(">I", len(raw_header)) + raw_header
    mac = hmac.new(mac_key, prefix, hashlib.sha256)

    tmp_fd, tmp_path = tempfile.mkstemp(
        dir=os.path.dirname(os.path.abspath(dst)), suffix=".tmp"
    )
    try:
        with os.fdopen(tmp_fd, "wb") as out, open(src, "rb") as inp:
            out.write(prefix)
            offset = 0
            while True:
                chunk = inp.read(CHUNK)
                if not chunk:
                    break
                cipher_chunk = transform_chunk(enc_key, nonce, offset, chunk)
                mac.update(cipher_chunk)
                out.write(cipher_chunk)
                offset += len(chunk)
            out.write(mac.digest())
        os.replace(tmp_path, dst)
    except BaseException:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
    return header


def verify_mac(path, passphrase):
    """Return (header, salt, nonce, iterations, ciphertext_offset, ct_len).

    Raises ToolError(1) if the passphrase is wrong or the file was tampered
    with - the two are indistinguishable, by design.
    """
    file_size = os.path.getsize(path)
    with open(path, "rb") as f:
        header, salt, nonce, iterations, prefix = read_header(f)
        ct_offset = len(prefix)
        ct_len = file_size - ct_offset - TAG_LEN
        if ct_len < 0:
            raise ToolError("file is truncated (missing authentication tag)", 1)
        enc_key, mac_key = derive_keys(passphrase, salt, iterations)
        mac = hmac.new(mac_key, prefix, hashlib.sha256)
        remaining = ct_len
        while remaining > 0:
            chunk = f.read(min(CHUNK, remaining))
            if not chunk:
                raise ToolError("file is truncated while reading ciphertext", 1)
            mac.update(chunk)
            remaining -= len(chunk)
        stored_tag = f.read(TAG_LEN)
    if len(stored_tag) != TAG_LEN or not hmac.compare_digest(mac.digest(), stored_tag):
        raise ToolError(
            "authentication failed: wrong passphrase, or the file has been "
            "modified/corrupted. No plaintext was written.",
            1,
        )
    return header, salt, nonce, iterations, ct_offset, ct_len, enc_key


def decrypt_file(src, dst, passphrase):
    header, salt, nonce, iterations, ct_offset, ct_len, enc_key = verify_mac(
        src, passphrase
    )
    tmp_fd, tmp_path = tempfile.mkstemp(
        dir=os.path.dirname(os.path.abspath(dst)), suffix=".tmp"
    )
    try:
        with os.fdopen(tmp_fd, "wb") as out, open(src, "rb") as inp:
            inp.seek(ct_offset)
            offset = 0
            remaining = ct_len
            while remaining > 0:
                chunk = inp.read(min(CHUNK, remaining))
                if not chunk:
                    raise ToolError("file is truncated while decrypting", 1)
                out.write(transform_chunk(enc_key, nonce, offset, chunk))
                offset += len(chunk)
                remaining -= len(chunk)
        os.replace(tmp_path, dst)
    except BaseException:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
    return header


# --------------------------------------------------------------------------
# CLI helpers
# --------------------------------------------------------------------------

def get_passphrase(args, confirm=False):
    env_name = getattr(args, "passphrase_env", None)
    if env_name:
        value = os.environ.get(env_name)
        if value is None:
            raise ToolError(f"environment variable {env_name} is not set")
        passphrase = value
    else:
        passphrase = getpass.getpass("Passphrase: ")
        if confirm:
            again = getpass.getpass("Repeat passphrase: ")
            if passphrase != again:
                raise ToolError("passphrases do not match; nothing was written")
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        raise ToolError(
            f"passphrase is too short (minimum {MIN_PASSPHRASE_LEN} characters; "
            "a long passphrase of several words is far stronger)"
        )
    return passphrase


def refuse_overwrite(path, force):
    if os.path.exists(path) and not force:
        raise ToolError(
            f"output file already exists: {path} (use --force to overwrite)"
        )


def human_size(n):
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def cmd_encrypt(args):
    if not os.path.isfile(args.file):
        raise ToolError(f"input file not found: {args.file}")
    if not (MIN_ITERATIONS <= args.iterations <= MAX_ITERATIONS):
        raise ToolError(
            f"--iterations must be between {MIN_ITERATIONS} and {MAX_ITERATIONS}"
        )
    dst = args.output or (args.file + ".bakenc")
    if os.path.abspath(dst) == os.path.abspath(args.file):
        raise ToolError("output must differ from the input file")
    refuse_overwrite(dst, args.force)
    passphrase = get_passphrase(args, confirm=True)
    header = encrypt_file(
        args.file, dst, passphrase, args.iterations, keep_name=not args.no_filename
    )
    print(f"Encrypted: {args.file} ({human_size(header['original_size'])})")
    print(f"Output   : {dst} ({human_size(os.path.getsize(dst))})")
    print(f"KDF      : PBKDF2-HMAC-SHA256, {args.iterations:,} iterations, random salt+nonce")
    print("Keep the passphrase somewhere safe - it cannot be recovered.")
    return 0


def cmd_decrypt(args):
    if not os.path.isfile(args.file):
        raise ToolError(f"input file not found: {args.file}")
    # Peek at the header (unauthenticated metadata) only to suggest a name;
    # the MAC check inside decrypt_file is what actually protects us.
    with open(args.file, "rb") as f:
        header, *_ = read_header(f)
    if args.output:
        dst = args.output
    elif header.get("original_name"):
        dst = os.path.join(
            os.path.dirname(os.path.abspath(args.file)), header["original_name"]
        )
    elif args.file.endswith(".bakenc"):
        dst = args.file[: -len(".bakenc")]
    else:
        dst = args.file + ".decrypted"
    if os.path.abspath(dst) == os.path.abspath(args.file):
        raise ToolError("output must differ from the input file")
    refuse_overwrite(dst, args.force)
    passphrase = get_passphrase(args)
    decrypt_file(args.file, dst, passphrase)
    print(f"Decrypted: {args.file}")
    print(f"Output   : {dst} ({human_size(os.path.getsize(dst))})")
    print("Authentication tag verified before any plaintext was written.")
    return 0


def cmd_verify(args):
    if not os.path.isfile(args.file):
        raise ToolError(f"input file not found: {args.file}")
    passphrase = get_passphrase(args)
    header, *_ = verify_mac(args.file, passphrase)
    print(f"OK: {args.file} authenticates with this passphrase.")
    print(f"Original name : {header.get('original_name') or '(not stored)'}")
    print(f"Original size : {human_size(header.get('original_size', 0))}")
    print(f"Created (UTC) : {header.get('created_utc', 'unknown')}")
    return 0


def cmd_inspect(args):
    if not os.path.isfile(args.file):
        raise ToolError(f"input file not found: {args.file}")
    with open(args.file, "rb") as f:
        header, salt, nonce, iterations, prefix = read_header(f)
    ct_len = os.path.getsize(args.file) - len(prefix) - TAG_LEN
    print(f"File          : {args.file} ({human_size(os.path.getsize(args.file))})")
    print(f"Format        : {header.get('format', 'unknown')}")
    print(f"KDF           : {header.get('kdf', 'unknown')}, {iterations:,} iterations")
    print(f"Cipher        : {header.get('cipher', 'unknown')}")
    print(f"MAC           : {header.get('mac', 'unknown')}")
    print(f"Original name : {header.get('original_name') or '(not stored)'}")
    print(f"Original size : {human_size(header.get('original_size', 0))}")
    print(f"Ciphertext    : {human_size(max(ct_len, 0))}")
    print(f"Created (UTC) : {header.get('created_utc', 'unknown')}")
    print("Note: header metadata is readable without the passphrase "
          "(but tampering with it breaks the MAC).")
    return 0


def cmd_sample(args):
    """Self-test: round-trip, wrong passphrase, and tamper detection."""
    passphrase = "correct horse battery staple (sample only)"
    plaintext = (
        b"Sample backup contents.\n"
        b"This file exists only to prove the round-trip works.\n"
    ) * 5000  # ~340 KiB, so several chunks are exercised
    failures = 0

    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "sample_backup.txt")
        enc = src + ".bakenc"
        dec = os.path.join(tmp, "restored.txt")
        with open(src, "wb") as f:
            f.write(plaintext)

        # Reduced iterations keep the self-test fast; real encryption
        # defaults to 600,000 and refuses anything below 100,000.
        encrypt_file(src, enc, passphrase, iterations=10_000)
        print(f"[1] encrypted {human_size(len(plaintext))} -> "
              f"{human_size(os.path.getsize(enc))} (sample uses 10,000 "
              "iterations for speed; real default is 600,000)")

        decrypt_file(enc, dec, passphrase)
        with open(dec, "rb") as f:
            restored = f.read()
        ok = hmac.compare_digest(
            hashlib.sha256(restored).digest(), hashlib.sha256(plaintext).digest()
        )
        print(f"[2] round-trip SHA-256 match: {'PASS' if ok else 'FAIL'}")
        failures += 0 if ok else 1

        try:
            decrypt_file(enc, dec + ".wrong", "not the passphrase")
            print("[3] wrong passphrase rejected: FAIL (it was accepted!)")
            failures += 1
        except ToolError:
            exists = os.path.exists(dec + ".wrong")
            print(f"[3] wrong passphrase rejected, no plaintext written: "
                  f"{'PASS' if not exists else 'FAIL'}")
            failures += 0 if not exists else 1

        with open(enc, "r+b") as f:
            f.seek(-TAG_LEN - 1, os.SEEK_END)  # flip one ciphertext byte
            original = f.read(1)
            f.seek(-TAG_LEN - 1, os.SEEK_END)
            f.write(bytes([original[0] ^ 0x01]))
        try:
            decrypt_file(enc, dec + ".tampered", passphrase)
            print("[4] tampered ciphertext rejected: FAIL (it was accepted!)")
            failures += 1
        except ToolError:
            exists = os.path.exists(dec + ".tampered")
            print(f"[4] tampered ciphertext rejected, no plaintext written: "
                  f"{'PASS' if not exists else 'FAIL'}")
            failures += 0 if not exists else 1

    print("Sample self-test:", "ALL PASS" if failures == 0 else f"{failures} FAILURE(S)")
    return 0 if failures == 0 else 1


def build_parser():
    parser = argparse.ArgumentParser(
        prog="backup_encryption_tool.py",
        description="Encrypt/decrypt your own backup files with a passphrase "
                    "(Python standard library only).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_passphrase_arg(p):
        p.add_argument(
            "--passphrase-env", metavar="VAR",
            help="read the passphrase from environment variable VAR instead of "
                 "prompting (useful for scripts; the prompt is safer)",
        )

    p = sub.add_parser("encrypt", help="encrypt a file")
    p.add_argument("file")
    p.add_argument("-o", "--output", help="output path (default: FILE.bakenc)")
    p.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS,
                   help=f"PBKDF2 iterations (default {DEFAULT_ITERATIONS:,}, "
                        f"minimum {MIN_ITERATIONS:,})")
    p.add_argument("--no-filename", action="store_true",
                   help="do not store the original filename in the header")
    p.add_argument("--force", action="store_true", help="overwrite output if it exists")
    add_passphrase_arg(p)
    p.set_defaults(func=cmd_encrypt)

    p = sub.add_parser("decrypt", help="decrypt a .bakenc file")
    p.add_argument("file")
    p.add_argument("-o", "--output", help="output path (default: original filename)")
    p.add_argument("--force", action="store_true", help="overwrite output if it exists")
    add_passphrase_arg(p)
    p.set_defaults(func=cmd_decrypt)

    p = sub.add_parser("verify", help="check passphrase + integrity, write nothing")
    p.add_argument("file")
    add_passphrase_arg(p)
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("inspect", help="show header metadata (no passphrase needed)")
    p.add_argument("file")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("sample", help="run the built-in round-trip/tamper self-test")
    p.set_defaults(func=cmd_sample)

    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ToolError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return exc.code
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
