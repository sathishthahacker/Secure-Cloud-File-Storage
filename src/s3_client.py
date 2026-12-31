"""Optional AWS S3 wrapper enforcing server-side encryption on upload."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def _load_boto3() -> Any:
    try:
        import boto3  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "boto3 is required for S3 operations. Install with: pip install -r requirements.txt"
        ) from exc
    return boto3


def upload_encrypted_object(
    local_path: str | Path,
    bucket: str,
    key: str,
    kms_key_id: str | None = None,
    region: str | None = None,
) -> dict[str, str]:
    """Upload a local encrypted file to S3 with server-side encryption enabled."""
    boto3 = _load_boto3()
    client = boto3.client("s3", region_name=region) if region else boto3.client("s3")

    extra_args: dict[str, str] = {"ServerSideEncryption": "aws:kms" if kms_key_id else "AES256"}
    if kms_key_id:
        extra_args["SSEKMSKeyId"] = kms_key_id

    client.upload_file(str(local_path), bucket, key, ExtraArgs=extra_args)
    return {
        "bucket": bucket,
        "key": key,
        "sse": extra_args["ServerSideEncryption"],
    }


def download_encrypted_object(
    bucket: str,
    key: str,
    local_path: str | Path,
    region: str | None = None,
) -> Path:
    """Download an encrypted object from S3 to local_path."""
    boto3 = _load_boto3()
    client = boto3.client("s3", region_name=region) if region else boto3.client("s3")

    dst = Path(local_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    client.download_file(bucket, key, str(dst))
    return dst
