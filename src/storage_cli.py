"""CLI for client-side AES-256-GCM encryption, policy checks, and optional S3 transfer."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
import tempfile
from pathlib import Path

from crypto_utils import decrypt_file, encrypt_file, sha256_file
from policy_checker import validate_policy_file
from s3_client import download_encrypted_object, upload_encrypted_object


def _read_passphrase(env_var: str | None) -> str:
    if env_var:
        value = os.environ.get(env_var, "")
        if not value:
            raise ValueError(f"Environment variable '{env_var}' is empty or not set.")
        return value
    return getpass.getpass("Enter encryption passphrase: ")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Secure Cloud-Based File Storage CLI (AES-256-GCM + AWS S3 + IAM policy check)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_enc = sub.add_parser("encrypt", help="Encrypt a local file with AES-256-GCM.")
    p_enc.add_argument("--input", required=True)
    p_enc.add_argument("--output", required=True)
    p_enc.add_argument("--passphrase-env", default=None)

    p_dec = sub.add_parser("decrypt", help="Decrypt a local SCFS encrypted file.")
    p_dec.add_argument("--input", required=True)
    p_dec.add_argument("--output", required=True)
    p_dec.add_argument("--passphrase-env", default=None)

    p_hash = sub.add_parser("hash", help="Compute SHA-256 digest of a file.")
    p_hash.add_argument("--input", required=True)

    p_pol = sub.add_parser("check-policy", help="Run offline security checks on an IAM or S3 policy JSON.")
    p_pol.add_argument("--file", required=True)
    p_pol.add_argument("--type", choices=("iam", "bucket"), required=True)

    p_up = sub.add_parser("upload", help="Encrypt locally and upload to AWS S3 with SSE.")
    p_up.add_argument("--bucket", required=True)
    p_up.add_argument("--key", required=True)
    p_up.add_argument("--input", required=True)
    p_up.add_argument("--kms-key-id", default=None)
    p_up.add_argument("--region", default=None)
    p_up.add_argument("--passphrase-env", default=None)

    p_dl = sub.add_parser("download", help="Download encrypted object from S3 and decrypt locally.")
    p_dl.add_argument("--bucket", required=True)
    p_dl.add_argument("--key", required=True)
    p_dl.add_argument("--output", required=True)
    p_dl.add_argument("--region", default=None)
    p_dl.add_argument("--passphrase-env", default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "encrypt":
            pw = _read_passphrase(args.passphrase_env)
            out = encrypt_file(args.input, args.output, pw)
            print(f"Encrypted -> {out} (sha256={sha256_file(out)})")
        elif args.command == "decrypt":
            pw = _read_passphrase(args.passphrase_env)
            out = decrypt_file(args.input, args.output, pw)
            print(f"Decrypted -> {out} (sha256={sha256_file(out)})")
        elif args.command == "hash":
            print(f"sha256={sha256_file(args.input)}  {args.input}")
        elif args.command == "check-policy":
            findings = validate_policy_file(args.file, args.type)
            if findings:
                print(f"[FAIL] {args.file}:")
                for item in findings:
                    print(f"  - {item}")
                return 1
            print(f"[PASS] {args.file} passed offline {args.type} policy checks.")
        elif args.command == "upload":
            pw = _read_passphrase(args.passphrase_env)
            with tempfile.TemporaryDirectory() as tmp:
                tmp_enc = Path(tmp) / "payload.scfs"
                encrypt_file(args.input, tmp_enc, pw)
                res = upload_encrypted_object(
                    local_path=tmp_enc,
                    bucket=args.bucket,
                    key=args.key,
                    kms_key_id=args.kms_key_id,
                    region=args.region,
                )
            print(f"Uploaded s3://{res['bucket']}/{res['key']} (SSE={res['sse']})")
        elif args.command == "download":
            pw = _read_passphrase(args.passphrase_env)
            with tempfile.TemporaryDirectory() as tmp:
                tmp_enc = Path(tmp) / "payload.scfs"
                download_encrypted_object(args.bucket, args.key, tmp_enc, region=args.region)
                out = decrypt_file(tmp_enc, args.output, pw)
            print(f"Downloaded & decrypted -> {out}")
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
