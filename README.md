<div align="center">

# `Secure Cloud-Based File Storage`

**Client-side AES-256-GCM encryption, AWS S3 wrapper, and IAM/S3 policy templates**

![Status](https://img.shields.io/badge/Status-Prototype_In_Development-000000?style=flat-square&labelColor=000000&color=00FF41)
![Python](https://img.shields.io/badge/Python-3.10%2B-000000?style=flat-square&logo=python&logoColor=00FF41)
![Cloud](https://img.shields.io/badge/Cloud-AWS_S3_%7C_IAM-000000?style=flat-square&labelColor=000000&color=003B14)

</div>

---

> **Honest Scope Notice:** This is an educational **working prototype in active development**. Local encryption/decryption and offline IAM/S3 policy checks are tested with unit tests. Live AWS S3 uploads require your own AWS account, KMS key, IAM credentials, and `boto3` — **never commit AWS credentials, access keys, or passphrases to Git.**

## Components

1. **Client-Side Authenticated Encryption (`src/crypto_utils.py`)**
   - Uses `Scrypt` (`n=2^15, r=8, p=1`, random 16-byte salt) + **`AES-256-GCM`** (random 12-byte nonce).
   - Versioned binary envelope (`SCFS\x01 | SALT | NONCE | CIPHERTEXT+TAG`) with authenticated header data.
   - Detects wrong passphrases and ciphertext tampering automatically (`InvalidTag`).
2. **Offline IAM & S3 Policy Checker (`src/policy_checker.py`)**
   - Validates IAM policies against wildcard `Action` / `Resource` allowances.
   - Verifies S3 bucket policies explicitly deny insecure HTTP (`aws:SecureTransport: false`) and unencrypted `PutObject` uploads.
3. **Sanitized Policy Templates (`policies/`)**
   - [`iam-least-privilege.json`](policies/iam-least-privilege.json) — scoped S3 prefix access + KMS key actions only.
   - [`s3-bucket-policy.json`](policies/s3-bucket-policy.json) — enforces TLS-only transport and server-side encryption (`AES256` or `aws:kms`).
4. **Optional AWS S3 Wrapper (`src/s3_client.py`)**
   - Encrypts locally before upload and enables server-side encryption (`AES256` default, `aws:kms` when `--kms-key-id` is provided).
5. **CLI (`src/storage_cli.py`)**
   - Subcommands: `encrypt`, `decrypt`, `hash`, `check-policy`, `upload`, `download`.

## Repository Structure

```text
Secure-Cloud-File-Storage/
├── docs/
├── policies/
│   ├── iam-least-privilege.json    # Sanitized least-privilege IAM template
│   └── s3-bucket-policy.json       # TLS & SSE enforcement bucket policy template
├── src/
│   ├── __init__.py
│   ├── crypto_utils.py             # Scrypt + AES-256-GCM encryption
│   ├── policy_checker.py           # Offline IAM/S3 policy validator
│   ├── s3_client.py                # Optional boto3 S3 wrapper
│   └── storage_cli.py              # CLI entry point
├── tests/
│   └── test_storage.py             # unittest suite (7 tests)
├── .gitignore                      # Blocks credentials, .env, keys, .tfstate
├── requirements.txt
└── README.md
```

## Quick Start

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# Run unit tests
python -m unittest discover -s tests -v

# Check shipped policy templates offline
python src/storage_cli.py check-policy --file policies/iam-least-privilege.json --type iam
python src/storage_cli.py check-policy --file policies/s3-bucket-policy.json --type bucket

# Encrypt / decrypt locally (reads passphrase interactively or via --passphrase-env)
python src/storage_cli.py encrypt --input secret.txt --output secret.scfs
python src/storage_cli.py decrypt --input secret.scfs --output restored.txt
```

## Milestones

- [x] Client-side `Scrypt` + `AES-256-GCM` encryption/decryption module
- [x] Sanitized least-privilege IAM and S3 bucket policy templates
- [x] Offline IAM/S3 policy security checker
- [x] Optional `boto3` S3 upload/download wrapper with SSE defaults
- [x] Unit test suite (`tests/test_storage.py`)
- [ ] Add live S3 integration testing notes (with test IAM user / LocalStack)
- [ ] Add Terraform / CloudFormation template for S3 bucket provisioning

## Author

- **Sathishkumar** — [@sathishthahacker](https://github.com/sathishthahacker)
- **LinkedIn:** [sathish-kumar-s-322006sv](https://www.linkedin.com/in/sathish-kumar-s-322006sv/)
- **Email:** [svsathishkumar585@gmail.com](mailto:svsathishkumar585@gmail.com)
