"""Client-side authenticated file encryption using Scrypt + AES-256-GCM."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"SCFS"
VERSION = b"\x01"
HEADER_LEN = len(MAGIC) + len(VERSION)
SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32  # 256-bit AES key


def derive_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from a passphrase using Scrypt."""
    if not passphrase:
        raise ValueError("Passphrase cannot be empty.")
    kdf = Scrypt(salt=salt, length=KEY_LEN, n=2**15, r=8, p=1)
    return kdf.derive(passphrase.encode("utf-8"))


def sha256_file(path: str | Path) -> str:
    """Return hex SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def encrypt_bytes(plaintext: bytes, passphrase: str) -> bytes:
    """Encrypt bytes into versioned envelope: MAGIC | VER | SALT | NONCE | CIPHERTEXT+TAG."""
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(passphrase, salt)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=MAGIC + VERSION)
    return MAGIC + VERSION + salt + nonce + ciphertext


def decrypt_bytes(blob: bytes, passphrase: str) -> bytes:
    """Authenticate and decrypt a versioned AES-256-GCM envelope."""
    min_len = HEADER_LEN + SALT_LEN + NONCE_LEN + 16  # 16-byte GCM tag
    if len(blob) < min_len:
        raise ValueError("Encrypted file is truncated or invalid.")
    if blob[:4] != MAGIC:
        raise ValueError("Invalid file header: expected SCFS envelope.")
    if blob[4:5] != VERSION:
        raise ValueError(f"Unsupported envelope version: {blob[4:5]!r}")

    salt_start = HEADER_LEN
    nonce_start = salt_start + SALT_LEN
    ct_start = nonce_start + NONCE_LEN

    salt = blob[salt_start:nonce_start]
    nonce = blob[nonce_start:ct_start]
    ciphertext = blob[ct_start:]

    key = derive_key(passphrase, salt)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, associated_data=MAGIC + VERSION)


def encrypt_file(input_path: str | Path, output_path: str | Path, passphrase: str) -> Path:
    """Encrypt input_path and write envelope to output_path."""
    src = Path(input_path)
    dst = Path(output_path)
    if not src.exists():
        raise FileNotFoundError(f"Input file not found: {src}")
    encrypted = encrypt_bytes(src.read_bytes(), passphrase)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(encrypted)
    return dst


def decrypt_file(input_path: str | Path, output_path: str | Path, passphrase: str) -> Path:
    """Decrypt input_path envelope and write plaintext to output_path."""
    src = Path(input_path)
    dst = Path(output_path)
    if not src.exists():
        raise FileNotFoundError(f"Encrypted file not found: {src}")
    plaintext = decrypt_bytes(src.read_bytes(), passphrase)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(plaintext)
    return dst
