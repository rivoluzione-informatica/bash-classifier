"""Model artifact integrity verification.

A trained model on disk is loaded by `joblib.load`, which under the hood
uses `pickle.load` — i.e. arbitrary code execution if the file has been
tampered with. This module computes SHA-256 of every artifact at training
time and writes them to `model_manifest.json`; at load time the same
hashes are recomputed and compared. A mismatch refuses to load.

To opt out (dev workflow where you retrain often without writing the
manifest), set ENFORCE_MODEL_INTEGRITY=false.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from bash_classifier.core.exceptions import ModelLoadError
from bash_classifier.core.logger import logger

MANIFEST_FILENAME = "model_manifest.json"


def sha256_file(path: str | os.PathLike) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_manifest(paths: dict[str, str], manifest_path: str = MANIFEST_FILENAME) -> dict:
    """Compute SHA-256 of each path and persist to manifest_path.

    `paths` maps logical names → filesystem paths. The manifest records both
    the logical name and the hash, so renames at load time still validate.
    """
    manifest = {name: sha256_file(p) for name, p in paths.items()}
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
    logger.info(f"Wrote integrity manifest to {manifest_path}")
    return manifest


def verify_against_manifest(
    paths: dict[str, str],
    manifest_path: str = MANIFEST_FILENAME,
    enforce: bool = True,
) -> None:
    """Raise ModelLoadError if any artifact's SHA-256 mismatches the manifest.

    `enforce=False` downgrades all mismatches to warnings (dev mode).
    Missing manifest is a hard error when enforce=True (forces the dev to
    either rebuild the bundle or explicitly opt out).
    """
    if not Path(manifest_path).exists():
        msg = f"Integrity manifest {manifest_path} not found"
        if enforce:
            raise ModelLoadError(
                msg + " — refuse to load potentially-tampered artifacts. "
                "Run `python tools/build_two_stage_bundle.py` to regenerate, or set "
                "ENFORCE_MODEL_INTEGRITY=false to skip (dev only)."
            )
        logger.warning(msg + " — proceeding because integrity enforcement is disabled")
        return

    with open(manifest_path) as f:
        manifest = json.load(f)

    failures: list[str] = []
    for name, path in paths.items():
        expected = manifest.get(name)
        if expected is None:
            failures.append(f"{name}: not in manifest")
            continue
        try:
            actual = sha256_file(path)
        except FileNotFoundError:
            failures.append(f"{name}: file missing ({path})")
            continue
        if not _ct_eq(expected, actual):
            failures.append(f"{name}: SHA-256 mismatch")

    if failures:
        joined = "; ".join(failures)
        if enforce:
            raise ModelLoadError(
                f"Integrity check failed for {len(failures)} artifact(s): {joined}"
            )
        logger.warning(f"Integrity check non-fatal failures: {joined}")
    else:
        logger.info("Model artifact integrity verified")


def _ct_eq(a: str, b: str) -> bool:
    """Constant-time hex string compare."""
    import hmac
    return hmac.compare_digest(a.encode("ascii"), b.encode("ascii"))
