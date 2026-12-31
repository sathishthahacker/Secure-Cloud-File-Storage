"""Offline security checker for IAM and S3 JSON policy templates."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def check_iam_policy(policy: dict[str, Any]) -> list[str]:
    """Return a list of security findings for an IAM identity policy."""
    findings: list[str] = []
    statements = _as_list(policy.get("Statement"))
    if not statements:
        return ["IAM policy has no Statement entries."]

    for idx, stmt in enumerate(statements):
        if stmt.get("Effect") != "Allow":
            continue
        actions = [str(a) for a in _as_list(stmt.get("Action"))]
        resources = [str(r) for r in _as_list(stmt.get("Resource"))]
        if "*" in actions or any(a.endswith(":*") for a in actions):
            findings.append(f"Statement #{idx}: overly broad wildcard Action {actions}.")
        if "*" in resources:
            findings.append(f"Statement #{idx}: overly broad wildcard Resource '*'.")
    return findings


def check_bucket_policy(policy: dict[str, Any]) -> list[str]:
    """Return a list of security findings for an S3 bucket policy."""
    findings: list[str] = []
    statements = _as_list(policy.get("Statement"))
    if not statements:
        return ["Bucket policy has no Statement entries."]

    has_tls_deny = False
    has_sse_deny = False

    for idx, stmt in enumerate(statements):
        effect = stmt.get("Effect")
        principal = stmt.get("Principal")
        condition = stmt.get("Condition") or {}

        if effect == "Allow" and (principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*")):
            if not condition:
                findings.append(f"Statement #{idx}: Allow with Principal '*' and no Condition.")

        if effect == "Deny":
            bool_cond = condition.get("Bool") or {}
            if str(bool_cond.get("aws:SecureTransport", "")).lower() == "false":
                has_tls_deny = True

            neq_cond = condition.get("StringNotEquals") or {}
            if "s3:x-amz-server-side-encryption" in neq_cond:
                has_sse_deny = True

    if not has_tls_deny:
        findings.append("Missing explicit Deny statement enforcing aws:SecureTransport (TLS).")
    if not has_sse_deny:
        findings.append("Missing explicit Deny statement enforcing server-side encryption on PutObject.")
    return findings


def validate_policy_file(path: str | Path, policy_type: str) -> list[str]:
    """Load JSON policy from path and run the appropriate security checks."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if policy_type == "iam":
        return check_iam_policy(data)
    if policy_type == "bucket":
        return check_bucket_policy(data)
    raise ValueError(f"Unknown policy_type '{policy_type}'. Use 'iam' or 'bucket'.")
