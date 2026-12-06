"""Model verification shared by the release build and runtime (standard library only)."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import BinaryIO


# Update only when approving a new release policy. Its digest binds the model,
# decision rule and threshold together. The repository pins its CRLF bytes.
RELEASE_POLICY_SHA256 = "a8755809e5d1016f096fa0eb602b8cae41e65ab75c56e0c8d2b9fcaa795fcc32"


def checked_threshold(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1:
        raise ValueError("The alert threshold must be a finite probability between 0 and 1")
    return float(value)


def verified_policy(path: Path, expected_sha256: str) -> tuple[bytes, str, float]:
    with path.open("rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536 or hashlib.sha256(data).hexdigest() != expected_sha256.lower():
        raise ValueError("Decision policy does not match its trusted SHA-256")
    policy = json.loads(data)
    if policy["decision_rule"] != "score >= threshold":
        raise ValueError("Unsupported decision rule")
    return data, policy["model_sha256"], checked_threshold(policy["threshold"])


def copy_verified_model(path: Path, destination: BinaryIO, expected_sha256: str) -> None:
    """Copy into a private stream; only release the snapshot to the caller on success."""
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
            destination.write(chunk)
    if digest.hexdigest() != expected_sha256.lower():
        raise ValueError("Model does not match its trusted SHA-256")
    destination.seek(0)


def package_release_model(source: Path, destination: Path) -> None:
    """Stage the release pair using only authenticated bytes."""
    policy = source / "decision_policy.json"
    model = source / "candidate.joblib"
    policy_bytes, model_digest, _ = verified_policy(policy, RELEASE_POLICY_SHA256)
    destination.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination) as staging:
        packed_model = Path(staging) / model.name
        with packed_model.open("wb") as stream:
            copy_verified_model(model, stream, model_digest)
        packed_model.replace(destination / model.name)
    (destination / policy.name).write_bytes(policy_bytes)
