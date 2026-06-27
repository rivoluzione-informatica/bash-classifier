"""SHA-256 model integrity tests."""
import json

import pytest

from bash_classifier.core.exceptions import ModelLoadError
from bash_classifier.core.integrity import (
    sha256_file,
    verify_against_manifest,
    write_manifest,
)


def test_sha256_file_is_deterministic(tmp_path):
    p = tmp_path / "blob.bin"
    p.write_bytes(b"hello world\n")
    h1 = sha256_file(p)
    h2 = sha256_file(p)
    assert h1 == h2
    assert h1 == "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447"


def test_manifest_round_trip_passes(tmp_path):
    a = tmp_path / "a.pkl"
    a.write_bytes(b"alpha")
    b = tmp_path / "b.pkl"
    b.write_bytes(b"beta")
    manifest = tmp_path / "manifest.json"
    write_manifest({"a.pkl": str(a), "b.pkl": str(b)}, manifest_path=str(manifest))
    verify_against_manifest(
        {"a.pkl": str(a), "b.pkl": str(b)},
        manifest_path=str(manifest),
        enforce=True,
    )  # must not raise


def test_tampered_artifact_raises(tmp_path):
    a = tmp_path / "a.pkl"
    a.write_bytes(b"alpha")
    manifest = tmp_path / "manifest.json"
    write_manifest({"a.pkl": str(a)}, manifest_path=str(manifest))
    # Tamper after manifest written
    a.write_bytes(b"alpha-MALICIOUS")
    with pytest.raises(ModelLoadError, match="mismatch"):
        verify_against_manifest({"a.pkl": str(a)}, manifest_path=str(manifest), enforce=True)


def test_missing_manifest_raises_when_enforced(tmp_path):
    a = tmp_path / "a.pkl"
    a.write_bytes(b"x")
    with pytest.raises(ModelLoadError, match="not found"):
        verify_against_manifest(
            {"a.pkl": str(a)},
            manifest_path=str(tmp_path / "nope.json"),
            enforce=True,
        )


def test_missing_manifest_warns_when_not_enforced(tmp_path, caplog):
    a = tmp_path / "a.pkl"
    a.write_bytes(b"x")
    verify_against_manifest(
        {"a.pkl": str(a)},
        manifest_path=str(tmp_path / "nope.json"),
        enforce=False,
    )
    # No exception — log captured
    assert any("not found" in r.message for r in caplog.records)


def test_unknown_artifact_name_fails_enforced(tmp_path):
    a = tmp_path / "a.pkl"
    a.write_bytes(b"x")
    manifest = tmp_path / "m.json"
    manifest.write_text(json.dumps({"other.pkl": "0" * 64}))
    with pytest.raises(ModelLoadError, match="not in manifest"):
        verify_against_manifest({"a.pkl": str(a)}, manifest_path=str(manifest), enforce=True)
