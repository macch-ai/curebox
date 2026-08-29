from __future__ import annotations

import base64
import json
import re
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any


MAX_ENVELOPE_BYTES = 64 * 1024
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{7,127}$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


@dataclass(frozen=True)
class VerifiedReceipt:
    key_id: str
    payload: dict[str, Any]


def _decode_base64url(value: str) -> bytes | None:
    if not B64URL_RE.fullmatch(value):
        return None
    padded = value + "=" * ((4 - len(value) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded)
    except ValueError:
        return None
    canonical = base64.urlsafe_b64encode(decoded).decode().rstrip("=")
    return decoded if canonical == value else None


def _exact_keys(value: Any, expected: set[str]) -> bool:
    return isinstance(value, dict) and set(value) == expected


def _valid_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})", value
    ):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def _valid_payload(payload: Any) -> bool:
    if not _exact_keys(payload, {
        "schemaVersion", "receiptId", "product", "bundleId", "result", "classification",
        "completedAt", "target", "evidence",
    }):
        return False
    target = payload["target"]
    evidence = payload["evidence"]
    if not _exact_keys(target, {"hardware", "systemSha256", "vendorSha256", "launcherSha256"}):
        return False
    if not _exact_keys(evidence, {"recoveryJournalFinalLine"}):
        return False
    return (
        payload["schemaVersion"] == 1
        and payload["product"] == "curebox"
        and isinstance(payload["receiptId"], str) and bool(ID_RE.fullmatch(payload["receiptId"]))
        and isinstance(payload["bundleId"], str) and bool(ID_RE.fullmatch(payload["bundleId"]))
        and payload["result"] == "PASS"
        and payload["classification"] == "remediated-with-residual-risk"
        and _valid_timestamp(payload["completedAt"])
        and target["hardware"] == "bigfish"
        and all(isinstance(target[key], str) and bool(SHA256_RE.fullmatch(target[key]))
                for key in ("systemSha256", "vendorSha256", "launcherSha256"))
        and evidence["recoveryJournalFinalLine"] == "RESULT=PASS"
    )


def load_trusted_keys(repository_root: Path) -> dict[str, str]:
    parsed = json.loads((repository_root / "resources/cure-mark-trust.json").read_text(encoding="utf-8"))
    if not _exact_keys(parsed, {"schemaVersion", "keys"}) or parsed["schemaVersion"] != 1:
        raise ValueError("invalid cure-mark trust file")
    if not isinstance(parsed["keys"], dict) or not parsed["keys"]:
        raise ValueError("empty cure-mark trust file")
    return {str(key): str(value) for key, value in parsed["keys"].items()}


def _verify_ed25519(public_key: str, payload: bytes, signature: bytes) -> bool:
    with tempfile.TemporaryDirectory(prefix="curebox-receipt-") as directory:
        root = Path(directory)
        key_path = root / "key.pem"
        payload_path = root / "payload.bin"
        signature_path = root / "signature.bin"
        key_path.write_text(public_key, encoding="ascii")
        payload_path.write_bytes(payload)
        signature_path.write_bytes(signature)
        result = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(key_path),
             "-rawin", "-in", str(payload_path), "-sigfile", str(signature_path)],
            capture_output=True,
            check=False,
            timeout=5,
        )
        return result.returncode == 0


def verify_receipt(raw: bytes | str, trusted_keys: dict[str, str]) -> VerifiedReceipt | None:
    raw_bytes = raw.encode() if isinstance(raw, str) else raw
    if len(raw_bytes) > MAX_ENVELOPE_BYTES:
        return None
    try:
        envelope = json.loads(raw_bytes)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not _exact_keys(envelope, {"schemaVersion", "keyId", "payload", "signature"}):
        return None
    if envelope["schemaVersion"] != 1 or not all(
        isinstance(envelope[key], str) for key in ("keyId", "payload", "signature")
    ):
        return None
    public_key = trusted_keys.get(envelope["keyId"])
    payload_bytes = _decode_base64url(envelope["payload"])
    signature = _decode_base64url(envelope["signature"])
    if public_key is None or payload_bytes is None or signature is None or len(signature) != 64:
        return None
    if not _verify_ed25519(public_key, payload_bytes, signature):
        return None
    try:
        payload = json.loads(payload_bytes)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    return VerifiedReceipt(envelope["keyId"], payload) if _valid_payload(payload) else None
