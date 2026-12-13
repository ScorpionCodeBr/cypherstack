"""Reproducible builds and signed releases.

A release is a directory containing exactly the files listed in
``manifest.json`` — the Python node, the built frontend, the docs, and
the tests — plus the manifest itself. The manifest records the SHA-256
of every file, the release version, and the ``SOURCE_DATE_EPOCH`` the
build used, so anyone can rebuild from the same source and the same
epoch and get byte-identical files. The manifest is signed with the
maintainer's Ed25519 release key (the same key type as author
identities); the public half is published as ``RELEASE_KEY.pub``.

Honest limits, stated plainly:

* A signature proves the manifest was signed by whoever holds the
  release key. It does not prove the code is safe, reviewed, or
  correct — only that it is the code the key holder released.
* Reproducibility holds for the same source tree, the same epoch, and
  the same dependency versions (``requirements.txt`` and
  ``frontend/package-lock.json`` pin them). A different Node or
  Python version may produce different bytes; the manifest will say
  so instead of silently passing.
* The release key is a single point of trust for the release
  *channel*, not for the network: nodes and readers still verify
  every post by its author key, never by the release key.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from pathlib import Path

from .identity import Identity

RELEASE_FORMAT = 1
RELEASE_NAME = "cypherstack"
MANIFEST_FILENAME = "manifest.json"

# Files at the repository root that ship in a release.
INCLUDE_FILES = [
    "pyproject.toml",
    "requirements.txt",
    "README.md",
    "ROADMAP.md",
    "LICENSE",
    "SECURITY.md",
    "frontend/package.json",
    "frontend/package-lock.json",
    "frontend/vite.config.ts",
    "frontend/tsconfig.json",
    "frontend/index.html",
    "RELEASE_KEY.pub",
]

# Directories walked recursively for release files.
INCLUDE_DIRS = [
    "cypherstack",
    "scripts",
    "docs",
    "tests",
    "assets",
    "frontend/src",
    "frontend/dist",
]

# Names never collected, wherever they appear.
EXCLUDE_NAMES = {
    "__pycache__",
    ".pytest_cache",
    ".DS_Store",
}

# Suffixes never collected.
EXCLUDE_SUFFIXES = (".pyc", ".pyo", ".tsbuildinfo")

# Names that look like secrets. Unlike caches, these are never
# silently skipped: a private key or credential file sitting in a
# walked directory (``docs/``, ``scripts/``, ...) must stop the
# release loudly, because silently dropping it would hide the fact
# that it was one include-pattern away from shipping in a signed
# release, and silently including it would publish the secret.
SECRET_SUFFIXES = (".key", ".pem")
SECRET_NAMES = {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"}


def _looks_like_secret(name: str) -> bool:
    """True if a file name looks like a private key or credential file."""
    lowered = name.lower()
    return (
        lowered.endswith(SECRET_SUFFIXES)
        or lowered in SECRET_NAMES
        or any(lowered.startswith(f"{stem}.") for stem in SECRET_NAMES)
        or lowered == ".env"
        or lowered.startswith(".env.")
    )


def _is_included(path: Path) -> bool:
    """True if a path inside a walked directory belongs in a release."""
    if any(part in EXCLUDE_NAMES for part in path.parts):
        return False
    if path.suffix in EXCLUDE_SUFFIXES:
        return False
    return True


def collect_release_files(root: Path) -> list[Path]:
    """All files that belong in a release, as paths relative to ``root``.

    The list is sorted, so two runs over the same tree produce the
    same order. Files that do not exist yet (``frontend/dist`` before
    a build, ``RELEASE_KEY.pub`` before the maintainer creates a key)
    are simply absent.
    """
    root = Path(root)
    found: list[Path] = []
    refused: list[str] = []
    for name in INCLUDE_FILES:
        candidate = root / name
        if candidate.is_symlink():
            refused.append(f"{name} (symlink)")
        elif candidate.is_file():
            found.append(Path(name))
    for dirname in INCLUDE_DIRS:
        base = root / dirname
        if base.is_symlink():
            refused.append(f"{dirname} (symlink)")
            continue
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            relative = path.relative_to(root)
            # A symlink's target can live anywhere — including the
            # maintainer's private release key — and copying it would
            # ship the target's bytes under the link's innocent name.
            # Secret-looking names are refused for the same reason.
            # Both stop the release instead of being silently skipped,
            # so the maintainer moves the file out of the tree.
            if path.is_symlink():
                refused.append(f"{relative.as_posix()} (symlink)")
                continue
            if not path.is_file():
                continue
            if _looks_like_secret(path.name):
                refused.append(f"{relative.as_posix()} (looks like a secret)")
                continue
            if _is_included(relative):
                found.append(relative)
    if refused:
        raise ValueError(
            "refusing to assemble a release containing: "
            + ", ".join(sorted(refused))
            + ". Move secrets outside the repository and replace "
            "symlinks with regular files, then cut the release again."
        )
    return sorted(set(found), key=lambda p: p.as_posix())


def sha256_file(path: Path) -> str:
    """SHA-256 hex digest of a file, streamed so large files are fine."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_version(root: Path) -> str:
    """Project version from ``pyproject.toml`` (``version = "x.y.z"``)."""
    text = (Path(root) / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if match is None:
        raise ValueError("no version found in pyproject.toml")
    return match.group(1)


def build_manifest(
    root: Path, version: str, source_date_epoch: int
) -> dict:
    """Build the unsigned manifest for the tree at ``root``.

    The manifest is plain data: format, name, version, epoch, and one
    entry per file (relative POSIX path, SHA-256, byte size). Entries
    are sorted by path, so the canonical bytes are deterministic.
    """
    root = Path(root)
    entries = []
    for relative in collect_release_files(root):
        full = root / relative
        entries.append(
            {
                "bytes": full.stat().st_size,
                "path": relative.as_posix(),
                "sha256": sha256_file(full),
            }
        )
    return {
        "files": entries,
        "format": RELEASE_FORMAT,
        "name": RELEASE_NAME,
        "source_date_epoch": int(source_date_epoch),
        "version": version,
    }


def canonical_manifest_bytes(manifest: dict) -> bytes:
    """The exact bytes that get signed: canonical JSON, no signature."""
    unsigned = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(
        unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sign_manifest(manifest: dict, identity: Identity) -> dict:
    """Return a copy of ``manifest`` with an Ed25519 signature added.

    The signature covers the canonical bytes of the manifest without
    the signature field, and the signer's public key is recorded so
    a verifier can check the signature without trusting the file
    that carries it.
    """
    signed = dict(manifest)
    signed["signature"] = {
        "public_key": identity.public_key_hex,
        "value": identity.sign(canonical_manifest_bytes(manifest)).hex(),
    }
    return signed


def verify_manifest_signature(manifest: dict) -> bool:
    """True if the manifest carries a valid signature for its contents."""
    signature = manifest.get("signature")
    if not isinstance(signature, dict):
        return False
    try:
        public_key = bytes.fromhex(signature["public_key"])
        value = bytes.fromhex(signature["value"])
    except (KeyError, TypeError, ValueError):
        return False
    return Identity.verify(
        public_key, canonical_manifest_bytes(manifest), value
    )


def verify_release_tree(root: Path, manifest: dict) -> list[str]:
    """Check a release tree against its manifest; returns error strings.

    Checks, in order: manifest format, signature (when present),
    every listed file exists with the recorded size and hash, and no
    unexpected file sits in the tree. An empty list means the tree
    matches the manifest exactly. An unsigned manifest is not an
    error here — callers that require a signature must check
    ``verify_manifest_signature`` themselves — but a *bad* signature
    is.
    """
    root = Path(root)
    errors: list[str] = []
    if manifest.get("format") != RELEASE_FORMAT:
        errors.append(
            f"unsupported manifest format: {manifest.get('format')!r} "
            f"(expected {RELEASE_FORMAT})"
        )
        return errors
    if "signature" in manifest and not verify_manifest_signature(manifest):
        errors.append("manifest signature is invalid")
    listed = {entry["path"] for entry in manifest.get("files", [])}
    for entry in manifest.get("files", []):
        path = entry["path"]
        full = root / path
        if not full.is_file():
            errors.append(f"missing file: {path}")
            continue
        if full.stat().st_size != entry["bytes"]:
            errors.append(
                f"size mismatch: {path} "
                f"(manifest {entry['bytes']}, disk {full.stat().st_size})"
            )
        actual = sha256_file(full)
        if actual != entry["sha256"]:
            errors.append(f"hash mismatch: {path}")
    # Every file in the tree must be listed, not just files matching
    # the include patterns: an extra file the patterns would never
    # collect (a stray script at the root, a cached .pyc) is exactly
    # what a signed manifest must not silently bless. The manifest
    # itself is the only exemption. Verify a pristine copy, before
    # running anything from it — caches count as extra files.
    actual_files = {
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.is_file() and p.relative_to(root).as_posix() != MANIFEST_FILENAME
    }
    for path in sorted(actual_files - listed):
        errors.append(f"unexpected file not in manifest: {path}")
    return errors


def read_public_key_file(path: Path) -> str:
    """Read a ``RELEASE_KEY.pub`` file: first non-comment line, hex."""
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            raw = bytes.fromhex(stripped)  # raises ValueError if malformed
            if len(raw) != 32:
                raise ValueError("public key must be 32 bytes (64 hex chars)")
            return stripped
    raise ValueError(f"no public key found in {path}")


def assemble_release_tree(
    source_root: Path, dest_root: Path, manifest: dict
) -> None:
    """Copy every manifest file from ``source_root`` into ``dest_root``.

    The destination is wiped first, so a stale file from an older
    release can never survive into a new one.
    """
    source_root = Path(source_root)
    dest_root = Path(dest_root)
    if dest_root.exists():
        shutil.rmtree(dest_root)
    for entry in manifest["files"]:
        relative = Path(entry["path"])
        target = dest_root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_root / relative, target)
    (dest_root / MANIFEST_FILENAME).write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def load_manifest(path: Path) -> dict:
    """Load and minimally validate a ``manifest.json`` file."""
    manifest = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or "files" not in manifest:
        raise ValueError(f"not a release manifest: {path}")
    return manifest


def environment_epoch(default: int) -> int:
    """``SOURCE_DATE_EPOCH`` from the environment, or ``default``."""
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if raw is None:
        return int(default)
    try:
        return int(raw)
    except ValueError:
        return int(default)
