"""Cross-language positive & negative CBOR vector gate (Rust verq CLI + Python cbor2)."""

from __future__ import annotations

import hashlib
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
VECTORS_DIR = REPO_ROOT / "vectors"
NEGATIVE_DIR = VECTORS_DIR / "negative"
SHA256SUMS_PATH = VECTORS_DIR / "SHA256SUMS.txt"
PYTHON_VERIFIER = REPO_ROOT / "conformance" / "python" / "verify_receipt.py"

EXPECTED_GATE5_BUNDLES = (
    "gate5_bundle.cbor",
    "gate5_tag2_bundle.cbor",
    "gate5_v02_subcent_bundle.cbor",
    "gate5_live_iroh_bundle.cbor",
    "gate5_x402_sepolia_bundle.cbor",
)


def _resolve_verq_binary() -> list[str]:
    override = os.environ.get("VERQ_BIN")
    if override:
        return [override]
    for candidate in (
        REPO_ROOT / "target" / "release" / "verq",
        REPO_ROOT / "target" / "release" / "verq.exe",
        REPO_ROOT / "target" / "debug" / "verq",
        REPO_ROOT / "target" / "debug" / "verq.exe",
    ):
        if candidate.is_file():
            return [str(candidate)]
    on_path = shutil.which("verq")
    if on_path:
        return [on_path]
    return ["cargo", "run", "--quiet", "--offline", "-p", "verq-cli", "--"]


def _positive_gate5_vectors() -> list[pathlib.Path]:
    if not VECTORS_DIR.is_dir():
        return []
    return sorted(p for p in VECTORS_DIR.glob("gate5_*.cbor") if p.is_file())


def _negative_fixtures() -> list[pathlib.Path]:
    if not NEGATIVE_DIR.is_dir():
        return []
    return sorted(p for p in NEGATIVE_DIR.glob("*.cbor") if p.is_file())


POSITIVE_GATE5_VECTORS = _positive_gate5_vectors()
NEGATIVE_FIXTURES = _negative_fixtures()
VERQ_CMD_PREFIX = _resolve_verq_binary()


def test_expected_gate5_bundles_present() -> None:
    assert VECTORS_DIR.is_dir(), f"missing vectors directory: {VECTORS_DIR}"
    present = {p.name for p in VECTORS_DIR.glob("gate5_*.cbor") if p.is_file()}
    expected = set(EXPECTED_GATE5_BUNDLES)
    missing = sorted(expected - present)
    extra = sorted(present - expected)
    assert not missing and not extra, (
        f"gate5 bundle set mismatch in {VECTORS_DIR}: missing={missing}, extra={extra}"
    )


def test_sha256sums_matches_expected_gate5_bundles() -> None:
    assert SHA256SUMS_PATH.is_file(), f"missing checksum manifest: {SHA256SUMS_PATH}"

    entries: list[str] = []
    bad_digests: list[str] = []
    for raw_line in SHA256SUMS_PATH.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        assert len(parts) == 2, f"malformed SHA256SUMS.txt line: {raw_line!r}"
        digest, filename = parts[0], parts[1].strip()
        assert len(digest) == 64 and all(c in "0123456789abcdefABCDEF" for c in digest), (
            f"invalid SHA-256 digest for {filename}: {digest}"
        )
        entries.append(filename)
        fpath = VECTORS_DIR / filename
        if not fpath.is_file() or hashlib.sha256(fpath.read_bytes()).hexdigest() != digest.lower():
            bad_digests.append(filename)

    expected = set(EXPECTED_GATE5_BUNDLES)
    seen = set(entries)
    duplicates = sorted(name for name in seen if entries.count(name) > 1)
    missing = sorted(expected - seen)
    extra = sorted(seen - expected)

    assert not duplicates and not missing and not extra and not bad_digests, (
        f"SHA256SUMS.txt mismatch: duplicates={duplicates}, missing={missing}, "
        f"extra={extra}, bad_digests={bad_digests}"
    )


@pytest.mark.parametrize(
    "vector_path",
    POSITIVE_GATE5_VECTORS,
    ids=[p.name for p in POSITIVE_GATE5_VECTORS],
)
def test_positive_gate5_accepted_by_python_and_rust_verifiers(vector_path: pathlib.Path) -> None:
    assert PYTHON_VERIFIER.is_file(), f"missing verifier: {PYTHON_VERIFIER}"

    py_proc = subprocess.run(
        [sys.executable, str(PYTHON_VERIFIER), str(vector_path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert py_proc.returncode == 0, (
        f"Python verifier rejected {vector_path.name} (rc={py_proc.returncode})\n"
        f"stdout: {py_proc.stdout}\nstderr: {py_proc.stderr}"
    )

    rust_proc = subprocess.run(
        [*VERQ_CMD_PREFIX, "verify", str(vector_path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert rust_proc.returncode == 0, (
        f"Rust verq verify rejected {vector_path.name} (rc={rust_proc.returncode})\n"
        f"stdout: {rust_proc.stdout}\nstderr: {rust_proc.stderr}"
    )


@pytest.mark.parametrize(
    "fixture_path",
    NEGATIVE_FIXTURES,
    ids=[p.name for p in NEGATIVE_FIXTURES],
)
def test_negative_cbor_rejected_by_python_and_rust_verifiers(fixture_path: pathlib.Path) -> None:
    assert PYTHON_VERIFIER.is_file(), f"missing verifier: {PYTHON_VERIFIER}"

    py_proc = subprocess.run(
        [sys.executable, str(PYTHON_VERIFIER), str(fixture_path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert py_proc.returncode != 0, (
        f"Python verifier unexpectedly accepted {fixture_path.name}\n"
        f"stdout: {py_proc.stdout}\nstderr: {py_proc.stderr}"
    )

    rust_proc = subprocess.run(
        [*VERQ_CMD_PREFIX, "verify", str(fixture_path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert rust_proc.returncode != 0, (
        f"Rust verq verify unexpectedly accepted {fixture_path.name}\n"
        f"stdout: {rust_proc.stdout}\nstderr: {rust_proc.stderr}"
    )
