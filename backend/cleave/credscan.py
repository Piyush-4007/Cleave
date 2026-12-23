"""Credential-in-content detection (Phase 3; every location in v2 phase A2).

Finds AWS access-key IDs in the places keys get left, and maps each to the principal it
belongs to, producing CONTAINS_CREDENTIAL edges (holder -> principal).

Two groups of locations, split by what a read-only auditor can already see:

  service settings   Lambda / CodeBuild / ECS environment variables, EC2 user data. These
                     come back from ordinary describe calls, so the collectors look for
                     keys as they read (`scan_fields`) and keep only `CredentialHits`.
                     Always on.
  stored contents    S3 objects, SSM parameter values, Secrets Manager values. Reading them
                     needs a permission the default role does not have, so each is a
                     separate opt-in (docs/opt-in-credscan.md).

Hard rules (handbook):
  - NEVER store the secret value — only the key *id*, its location, and the owning principal.
  - Extension allowlist + size cap; log every object read.
"""
from __future__ import annotations
import base64
import gzip
import io
import logging
import re
from typing import Iterable

log = logging.getLogger("cleave.credscan")

# AWS access-key IDs: AKIA (long-term), ASIA (temporary), AROA (role) + 16 base32 chars.
AWS_KEY_RE = re.compile(r"\b((AKIA|ASIA|AROA)[A-Z0-9]{16})\b")

# Only fetch files that plausibly hold credentials.
ALLOWED_SUFFIXES = (".env", ".tfvars", ".json", ".yml", ".yaml", ".txt", ".config",
                    ".cfg", ".ini", ".properties", "credentials", ".sh", ".py")
MAX_OBJECT_BYTES = 256 * 1024  # don't pull large blobs


# The shape of an AWS secret access key: 40 base64-ish characters on their own, with both
# cases (which rules out a git commit hash). Only ever tested for presence, never captured.
SECRET_RE = re.compile(r"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])")


def has_secret(text: str) -> bool:
    """Does something shaped like a secret access key sit in this text? A key ID on its own
    cannot be used, so this separates a leaked credential from a mention of one."""
    return any(re.search(r"[A-Z]", m) and re.search(r"[a-z]", m)
               for m in SECRET_RE.findall(text))


def scan_text(text: str) -> list[dict]:
    """Return the key IDs found in `text`. Never returns surrounding secret material."""
    seen = {}
    for kid, ktype in AWS_KEY_RE.findall(text):
        seen[kid] = {"key_id": kid, "key_type": ktype}
    return list(seen.values())


REDACTED = "<redacted>"


def redact_env(variables: dict | None) -> dict[str, str]:
    """Environment variables with every value removed. The names stay (they are what the
    secret-in-env check reports) and so does any AWS key ID found in a value, because an ID
    is what maps a leaked key to its owner. Collectors call this BEFORE a record is built:
    records are written to disk and held in the graph, so a value must never reach one."""
    return {name: ",".join(h["key_id"] for h in scan_text(str(value))) or REDACTED
            for name, value in (variables or {}).items()}


def scan_fields(fields: Iterable[tuple[str, object]]) -> list[dict]:
    """Key IDs in one resource's settings: [(where, value)] -> [{where, key_id, key_type,
    with_secret}]. The ID and its secret are usually two variables side by side, so the
    secret is looked for across all of the resource's fields together."""
    fields = [(where, str(value)) for where, value in fields if value]
    paired = any(has_secret(text) for _, text in fields)
    return [{"where": where, **hit, "with_secret": paired}
            for where, text in fields for hit in scan_text(text)]


def env_fields(variables: dict | None) -> list[tuple[str, object]]:
    return [(f"environment variable {k}", v) for k, v in (variables or {}).items()]


def decode_user_data(encoded: str | None) -> str:
    """EC2 user data as text: base64, sometimes gzipped underneath."""
    if not encoded:
        return ""
    try:
        raw = base64.b64decode(encoded)
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.GzipFile(fileobj=io.BytesIO(raw)).read(MAX_OBJECT_BYTES)
        return raw[:MAX_OBJECT_BYTES].decode("utf-8", errors="ignore")
    except Exception:  # noqa: BLE001 - unreadable user data is simply not scanned
        return ""


def record_findings(records: list[dict], owners: dict[str, str]) -> list[dict]:
    """The `CredentialHits` the collectors left on records, in the shape of a finding."""
    return [{"holder_id": r["_id"], "where": h["where"], "key_id": h["key_id"],
             "key_type": h["key_type"], "with_secret": h.get("with_secret"),
             "owner_arn": owners.get(h["key_id"])}
            for r in records for h in r.get("CredentialHits") or []]


def inactive_keys(records: list[dict]) -> set[str]:
    """Keys that are switched off. Leaking one gives an attacker nothing."""
    return {k["AccessKeyId"] for r in records if r.get("_type") == "IamUser"
            for k in r.get("AccessKeys") or []
            if k.get("AccessKeyId") and k.get("Status") == "Inactive"}


def access_key_owners(iam_records: list[dict]) -> dict[str, str]:
    """Map every known AccessKeyId -> the ARN of the user that owns it."""
    owners = {}
    for r in iam_records:
        if r.get("_type") == "IamUser":
            for k in r.get("AccessKeys", []):
                if k.get("AccessKeyId"):
                    owners[k["AccessKeyId"]] = r["_id"]
    return owners


def _wanted(key: str, size: int) -> bool:
    return size <= MAX_OBJECT_BYTES and key.lower().endswith(ALLOWED_SUFFIXES)


def scan_buckets(session, bucket_records: list[dict], owners: dict[str, str]) -> list[dict]:
    """Live scan: list+get eligible objects, find key IDs, map to owners.
    Returns findings; each is {bucket_id, object_key, key_id, key_type, owner_arn|None}."""
    s3 = session.client("s3")
    findings: list[dict] = []
    for b in bucket_records:
        if b.get("_type") != "S3Bucket":
            continue
        name = b["Name"]
        try:
            paginator = s3.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=name):
                for obj in page.get("Contents", []):
                    if not _wanted(obj["Key"], obj.get("Size", 0)):
                        continue
                    log.info("credscan: reading s3://%s/%s (%dB)", name, obj["Key"], obj.get("Size", 0))
                    try:
                        body = s3.get_object(Bucket=name, Key=obj["Key"])["Body"].read(MAX_OBJECT_BYTES)
                        text = body.decode("utf-8", errors="ignore")
                    except Exception:  # noqa: BLE001 - one object must not sink the scan
                        continue
                    paired = has_secret(text)
                    for hit in scan_text(text):
                        findings.append({
                            "bucket_id": b["_id"], "object_key": obj["Key"],
                            "key_id": hit["key_id"], "key_type": hit["key_type"],
                            "with_secret": paired,
                            "owner_arn": owners.get(hit["key_id"]),
                        })
        except Exception as e:  # noqa: BLE001
            log.warning("credscan: bucket %s skipped: %s", name, e)
    return findings


def _by_region(records: list[dict], label: str) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for r in records:
        if r.get("_type") == label:
            out.setdefault(r.get("Region"), []).append(r)
    return out


def _value_findings(record: dict, text: str, where: str, owners: dict[str, str]) -> list[dict]:
    return [{"holder_id": record["_id"], "where": where, "key_id": h["key_id"],
             "key_type": h["key_type"], "with_secret": h["with_secret"],
             "owner_arn": owners.get(h["key_id"])} for h in scan_fields([(where, text)])]


def scan_parameters(session, records: list[dict], owners: dict[str, str]) -> list[dict]:
    """Opt-in: read SSM parameter values (ssm:GetParameters) and keep only key IDs."""
    findings: list[dict] = []
    for region, params in _by_region(records, "SsmParameter").items():
        ssm = session.client("ssm", region_name=region)

        def read(batch):
            log.info("credscan: reading %d SSM parameter(s) in %s", len(batch), region)
            got = ssm.get_parameters(Names=[p["Name"] for p in batch], WithDecryption=True)
            values = {p["Name"]: p.get("Value") or "" for p in got.get("Parameters", [])}
            for p in batch:
                findings.extend(_value_findings(p, values.get(p["Name"], ""),
                                                "the parameter value", owners))

        for i in range(0, len(params), 10):          # GetParameters takes at most 10 names
            batch = params[i:i + 10]
            try:
                read(batch)
            except Exception:  # noqa: BLE001 - one undecryptable name fails its whole batch
                for p in batch:
                    try:
                        read([p])
                    except Exception as e:  # noqa: BLE001
                        log.warning("credscan: parameter %s skipped: %s", p["Name"], type(e).__name__)
    return findings


def scan_secrets(session, records: list[dict], owners: dict[str, str]) -> list[dict]:
    """Opt-in: read Secrets Manager values (secretsmanager:GetSecretValue), keep only key IDs."""
    findings: list[dict] = []
    for region, items in _by_region(records, "SecretsManagerSecret").items():
        sm = session.client("secretsmanager", region_name=region)
        for r in items:
            log.info("credscan: reading secret %s", r["Name"])
            try:
                text = sm.get_secret_value(SecretId=r["Arn"]).get("SecretString") or ""
            except Exception as e:  # noqa: BLE001 - one secret must not sink the scan
                log.warning("credscan: secret %s skipped: %s", r["Name"], type(e).__name__)
                continue
            findings.extend(_value_findings(r, text, "the secret value", owners))
    return findings


# Always scanned, by the collectors themselves.
SETTINGS_LOCATIONS = ["Lambda settings", "CodeBuild settings", "ECS task settings", "EC2 user data"]


def enabled_locations(s3: bool, parameters: bool, secrets: bool) -> list[str]:
    """Where this scan looked for leaked keys. Shown with the scan, so a missing path reads
    as "not looked for" rather than "not there"."""
    return SETTINGS_LOCATIONS + [name for name, on in (
        ("S3 objects", s3), ("SSM parameters", parameters), ("Secrets Manager", secrets)) if on]


def scan_stored(session, collected: dict[str, list], s3: bool, parameters: bool,
                secrets: bool) -> list[dict]:
    """Run the opted-in content scans. Each is isolated: one denied read keeps the rest."""
    from .collectors.base import safe
    owners = access_key_owners(collected.get("iam", []))
    stored = collected.get("secrets", [])
    findings: list[dict] = []
    if s3:
        findings += safe("credscan", lambda: scan_buckets(session, collected.get("s3", []), owners))
    if parameters:
        findings += safe("credscan-ssm", lambda: scan_parameters(session, stored, owners))
    if secrets:
        findings += safe("credscan-secrets", lambda: scan_secrets(session, stored, owners))
    return findings


def credential_edges(findings: list[dict], inactive: Iterable[str] = ()) -> list[dict]:
    """Turn findings into CONTAINS_CREDENTIAL edges (holder -> owning principal), one per
    pair however many copies there are. No edge when the key maps to no known principal, or
    is switched off. Possible rather than Certain when no secret was found beside the ID."""
    inactive = set(inactive)
    pairs: dict[tuple[str, str], list[dict]] = {}
    for f in findings:
        if not f.get("owner_arn") or f["key_id"] in inactive:
            continue  # foreign account / rotated / disabled: recorded, but unlocks nobody
        pairs.setdefault((f.get("holder_id") or f["bucket_id"], f["owner_arn"]), []).append(f)
    edges = []
    for (holder, owner), group in pairs.items():
        usable = [f for f in group if f.get("with_secret") is not False]
        f = (usable or group)[0]
        in_object = "object_key" in f
        reason = f"{f['key_type']} access key for the owner found in " + (
            "an object" if in_object else f["where"])
        edges.append({"frm": holder, "to": owner, "rel": "CONTAINS_CREDENTIAL", "props": {
            "reason": reason if usable else f"{reason}, but no secret key was seen beside it",
            "evidence": "; ".join(f"{holder}#{x.get('object_key') or x['where']} (key {x['key_id']})"
                                  for x in group),
            "confidence": "Certain" if usable else "Possible", "discovered_by": "credscan",
            "key_ids": sorted({x["key_id"] for x in group})}})
    return edges
