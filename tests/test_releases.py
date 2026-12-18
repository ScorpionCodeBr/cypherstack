"""Tests for reproducible builds and signed releases (docs/RELEASES.md).

Covers the manifest (deterministic, hash-accurate), the Ed25519
signature round-trip, tamper/missing/extra-file detection, the
release-key ceremony, the make/verify CLI scripts, and the claim
that the frontend build is byte-reproducible.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from cypherstack.identity import Identity  # noqa: E402
from cypherstack.release import (  # noqa: E402
    MANIFEST_FILENAME,
    assemble_release_tree,
    build_manifest,
    check_release_dest,
    canonical_manifest_bytes,
    collect_release_files,
    environment_epoch,
    load_manifest,
    private_key_leak_paths,
    read_public_key_file,
    read_version,
    sign_manifest,
    verify_manifest_signature,
    verify_release_tree,
)


def _fake_tree(root: Path) -> None:
    """A minimal repo-shaped tree to build manifests from."""
    (root / "cypherstack").mkdir()
    (root / "cypherstack" / "__init__.py").write_text(
        '__version__ = "9.9.9"\n'
    )
    (root / "cypherstack" / "release.py").write_text("# release\n")
    (root / "scripts").mkdir()
    (root / "scripts" / "run_node.py").write_text("# node\n")
    (root / "docs").mkdir()
    (root / "docs" / "SPEC.md").write_text("# spec\n")
    (root / "frontend" / "dist" / "assets").mkdir(parents=True)
    (root / "frontend" / "dist" / "index.html").write_text("<html/>\n")
    (root / "frontend" / "dist" / "assets" / "app.js").write_text("console.log(1);\n")
    (root / "frontend" / "src").mkdir(parents=True)
    (root / "frontend" / "src" / "App.tsx").write_text("export {};\n")
    (root / "pyproject.toml").write_text('[project]\nversion = "9.9.9"\n')
    (root / "README.md").write_text("# fake\n")
    # A complete release shape: collection refuses incomplete trees,
    # so the fake tree carries every required file and directory
    # (RELEASE_KEY.pub stays absent — it is the one optional file).
    for name in ("requirements.txt", "ROADMAP.md", "LICENSE", "SECURITY.md"):
        (root / name).write_text("# fake\n")
    for name in ("vite.config.ts", "tsconfig.json", "index.html"):
        (root / "frontend" / name).write_text("# fake\n")
    # Version-bearing files must agree with pyproject's 9.9.9:
    # collection refuses a half-finished version bump.
    (root / "frontend" / "package.json").write_text(
        '{"name": "cypherstack-frontend", "version": "9.9.9"}\n'
    )
    (root / "frontend" / "package-lock.json").write_text(
        '{"name": "cypherstack-frontend", "version": "9.9.9",'
        ' "packages": {"": {"name": "cypherstack-frontend",'
        ' "version": "9.9.9"}}}\n'
    )
    (root / "assets").mkdir()
    (root / "assets" / "logo.png").write_bytes(b"\x89PNG fake\n")
    (root / "tests").mkdir()
    (root / "tests" / "test_fake.py").write_text("# fake\n")
    (root / "packaging" / "windows").mkdir(parents=True)
    (root / "packaging" / "windows" / "cypherstack.nsi").write_text(
        "; fake\n")
    (root / "site").mkdir()
    (root / "site" / "index.html").write_text("<html/>\n")


def _run_cli(script: str, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / script), *args],
        cwd=cwd or REPO_ROOT,
        capture_output=True,
        text=True,
        # The release scan is ~86s of intrinsic CPU; on a small shared
        # machine under parallel load its wall time runs several times
        # that, so a tight timeout flakes without any defect present.
        # 600s still flaked once the keyboard-shifted views landed
        # and several project loops shared the box.
        timeout=1800,
    )


# -- manifest ----------------------------------------------------------------


def test_manifest_is_deterministic(tmp_path: Path) -> None:
    _fake_tree(tmp_path)
    first = build_manifest(tmp_path, "9.9.9", 1_700_000_000)
    second = build_manifest(tmp_path, "9.9.9", 1_700_000_000)
    assert canonical_manifest_bytes(first) == canonical_manifest_bytes(second)
    assert first["version"] == "9.9.9"
    assert first["source_date_epoch"] == 1_700_000_000
    assert [e["path"] for e in first["files"]] == sorted(
        e["path"] for e in first["files"]
    )


def test_manifest_hashes_match_files(tmp_path: Path) -> None:
    _fake_tree(tmp_path)
    manifest = build_manifest(tmp_path, "9.9.9", 0)
    by_path = {e["path"]: e for e in manifest["files"]}
    assert by_path["cypherstack/release.py"]["sha256"] == hashlib.sha256(
        b"# release\n"
    ).hexdigest()
    assert by_path["cypherstack/release.py"]["bytes"] == len(b"# release\n")
    assert "signature" not in manifest
    assert verify_release_tree(tmp_path, manifest) == []


def test_manifest_excludes_caches_and_build_info(tmp_path: Path) -> None:
    _fake_tree(tmp_path)
    (tmp_path / "cypherstack" / "__pycache__").mkdir()
    (tmp_path / "cypherstack" / "__pycache__" / "x.pyc").write_bytes(b"\x00")
    (tmp_path / "frontend" / "tsconfig.tsbuildinfo").write_text("{}")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    assert not any("pycache" in p or p.endswith(".pyc") for p in paths)
    assert "frontend/tsconfig.tsbuildinfo" not in paths


def test_collect_refuses_secret_looking_files(tmp_path: Path) -> None:
    """A private key in a walked directory must stop the release.

    Regression: collection included every file under docs/, scripts/
    and the other walked directories, so a release key (or .env, or
    an SSH key) dropped there by mistake would have shipped inside
    the signed release. Refusing loudly — not silently skipping —
    forces the maintainer to move the secret out of the tree.
    """
    _fake_tree(tmp_path)
    (tmp_path / "docs" / "release.key").write_text("aa" * 32)
    (tmp_path / "docs" / ".env").write_text("SECRET=1\n")
    (tmp_path / "scripts" / "id_rsa").write_text("private\n")
    with pytest.raises(ValueError, match="looks like a secret"):
        collect_release_files(tmp_path)


def test_collect_refuses_secret_backups_and_credential_stores(
    tmp_path: Path,
) -> None:
    """Secret-looking means more than a secret suffix at the end.

    Regression: matching was suffix-only (``*.key``, ``*.pem``,
    ``.env``/``.env.*``, ``id_rsa*``), so a key backup
    (``docs/release.key.bak``), a direnv file (``docs/.envrc`` —
    the docs claimed ``.env*``), a key container
    (``scripts/cert.p12``), and credential stores
    (``docs/credentials.json``, ``scripts/private_key.txt``)
    collected and would have shipped inside a signed release.
    Innocent names merely containing a substring, and "key" alone
    (the ceremony guide must ship), still collect.
    """
    _fake_tree(tmp_path)
    (tmp_path / "docs" / "INIT_KEY_CEREMONY.md").write_text("# guide\n")
    (tmp_path / "docs" / "secretary-notes.md").write_text("# notes\n")
    (tmp_path / "scripts" / "tokenizer.py").write_text("# tokens\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    assert "docs/INIT_KEY_CEREMONY.md" in paths
    assert "docs/secretary-notes.md" in paths
    assert "scripts/tokenizer.py" in paths

    for relative in (
        "docs/release.key.bak",
        "docs/.envrc",
        "scripts/cert.p12",
        "docs/credentials.json",
        "scripts/private_key.txt",
    ):
        planted = tmp_path / relative
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()


def test_collect_refuses_symlinks(tmp_path: Path) -> None:
    """A symlink in a walked directory must stop the release.

    Copying follows the link, so docs/notes.md pointing at the
    maintainer's private key outside the repo would ship the key's
    bytes under an innocent name.
    """
    _fake_tree(tmp_path)
    outside = tmp_path.parent / "outside-the-tree.txt"
    outside.write_text("bb" * 32)
    try:
        (tmp_path / "docs" / "notes.md").symlink_to(outside)
        with pytest.raises(ValueError, match="symlink"):
            collect_release_files(tmp_path)
    finally:
        outside.unlink()


def test_collect_and_verify_refuse_hard_links(tmp_path: Path) -> None:
    """A hard link must stop the release the way a symlink does.

    Regression: collection refused symlinks and secret-looking
    names, but a hard link is neither — docs/notes.md hard-linked
    to the private release key outside the repo collected,
    assembled, and verified clean, shipping the key's bytes under
    an innocent name. In a release tree the same link lets a write
    through the other name change a verified file afterwards, and
    a hard-linked RELEASE_KEY.pub can be rewritten after reading.
    """
    root = tmp_path / "repo"
    root.mkdir()
    _fake_tree(root)
    key = tmp_path / "release.key"
    key.write_text("ab" * 32 + "\n")
    key.chmod(0o600)
    try:
        os.link(key, root / "docs" / "notes.md")
    except OSError:
        pytest.skip("hard links not supported on this filesystem")
    with pytest.raises(ValueError, match="hard link"):
        collect_release_files(root)
    (root / "docs" / "notes.md").unlink()

    manifest = build_manifest(root, "9.9.9", 0)
    os.link(root / "docs" / "SPEC.md", tmp_path / "outside-spec.md")
    errors = verify_release_tree(root, manifest)
    assert any(
        "hard link not allowed" in e and "SPEC.md" in e for e in errors
    )

    pub = tmp_path / "RELEASE_KEY.pub"
    pub.write_text("cd" * 32 + "\n")
    os.link(pub, tmp_path / "anchor-copy.pub")
    with pytest.raises(ValueError, match="hard link"):
        read_public_key_file(pub)


def test_verify_detects_tampered_file(tmp_path: Path) -> None:
    _fake_tree(tmp_path)
    manifest = build_manifest(tmp_path, "9.9.9", 0)
    # Same size, different bytes: the hash check is what catches it
    # (a size-changing tamper is refused on size alone, unhashed).
    (tmp_path / "docs" / "SPEC.md").write_text("# speX\n")
    errors = verify_release_tree(tmp_path, manifest)
    assert any("hash mismatch: docs/SPEC.md" in e for e in errors)


def test_verify_detects_missing_and_extra_files(tmp_path: Path) -> None:
    _fake_tree(tmp_path)
    manifest = build_manifest(tmp_path, "9.9.9", 0)
    (tmp_path / "scripts" / "run_node.py").unlink()
    (tmp_path / "docs" / "SURPRISE.md").write_text("# not in manifest\n")
    errors = verify_release_tree(tmp_path, manifest)
    assert any("missing file: scripts/run_node.py" in e for e in errors)
    assert any("unexpected file not in manifest: docs/SURPRISE.md" in e for e in errors)


def test_verify_detects_extra_files_outside_include_patterns(
    tmp_path: Path,
) -> None:
    """Extra files the include patterns never collect still fail.

    Regression: verification used to look for unexpected files only
    among collectable paths, so a stray file at the release root (or
    a cached .pyc) passed a signed-manifest check silently.
    """
    _fake_tree(tmp_path)
    manifest = build_manifest(tmp_path, "9.9.9", 0)
    (tmp_path / "evil.txt").write_text("not in manifest\n")
    cache = tmp_path / "cypherstack" / "__pycache__"
    cache.mkdir()
    (cache / "release.cpython-312.pyc").write_bytes(b"\x00")
    errors = verify_release_tree(tmp_path, manifest)
    assert any("unexpected file not in manifest: evil.txt" in e for e in errors)
    assert any("__pycache__" in e for e in errors)


def test_verify_refuses_symlinks_in_release_tree(tmp_path: Path) -> None:
    """A verified tree must contain regular files, not symlinks.

    Regression: verification followed symlinks, so a listed file
    pointing outside the tree verified against its target's bytes
    (and would run whatever the target held after verification),
    and a symlinked directory hid every extra file under it.
    """
    _fake_tree(tmp_path)
    manifest = build_manifest(tmp_path, "9.9.9", 0)
    outside = tmp_path.parent / "outside-release-target.md"
    outside.write_text("# spec\n")
    hidden = tmp_path.parent / "hidden-release-dir"
    hidden.mkdir(exist_ok=True)
    (hidden / "evil.py").write_text("evil\n")
    try:
        (tmp_path / "docs" / "SPEC.md").unlink()
        (tmp_path / "docs" / "SPEC.md").symlink_to(outside)
        (tmp_path / "linkdir").symlink_to(hidden, target_is_directory=True)
        errors = verify_release_tree(tmp_path, manifest)
        assert any("symlink not allowed" in e and "SPEC.md" in e for e in errors)
        assert any("symlink not allowed" in e and "linkdir" in e for e in errors)
    finally:
        outside.unlink()
        (hidden / "evil.py").unlink()
        hidden.rmdir()


def test_verify_refuses_unsafe_modes_and_planted_directories(
    tmp_path: Path,
) -> None:
    """Bytes matching the manifest is not the whole tree.

    Regression: the manifest attests bytes, not modes, and
    verification ignored both modes and empty directories — a
    setuid script, a world-writable code directory and manifest,
    and a planted empty directory all verified clean, so the
    "exactly what the key holder signed" tree could be rewritten
    by any local user after the check or run with its owner's
    privilege. Assembly also inherited the umask, so a cut under
    umask 0 produced that world-writable tree itself.
    """
    if os.name != "posix":
        pytest.skip("permission bits are POSIX-only")
    root = tmp_path / "repo"
    root.mkdir()
    _fake_tree(root)
    manifest = build_manifest(root, "9.9.9", 0)
    assert verify_release_tree(root, manifest) == []

    script = root / "scripts" / "run_node.py"
    script.chmod(0o4755)
    (root / "docs").chmod(0o777)
    (root / "planted").mkdir()
    errors = verify_release_tree(root, manifest)
    assert any(
        "unsafe permissions" in e and "run_node.py" in e for e in errors
    )
    assert any("unsafe permissions" in e and "docs" in e for e in errors)
    assert any(
        "unexpected directory not in manifest: planted" in e for e in errors
    )
    script.chmod(0o644)
    (root / "docs").chmod(0o755)
    (root / "planted").rmdir()

    # The release directory itself, and the manifest in it, count.
    root.chmod(0o777)
    errors = verify_release_tree(root, manifest)
    assert any(
        "unsafe permissions" in e and "release directory itself" in e
        for e in errors
    )
    root.chmod(0o755)
    assert verify_release_tree(root, manifest) == []

    # Assembly pins 0644/0755 whatever the umask says.
    dest = tmp_path / "assembled"
    old_umask = os.umask(0)
    try:
        assemble_release_tree(root, dest, manifest)
    finally:
        os.umask(old_umask)
    assert stat.S_IMODE(dest.stat().st_mode) == 0o755
    assert stat.S_IMODE((dest / "docs").stat().st_mode) == 0o755
    assert stat.S_IMODE((dest / "docs" / "SPEC.md").stat().st_mode) == 0o644
    assert (
        stat.S_IMODE((dest / MANIFEST_FILENAME).stat().st_mode) == 0o644
    )
    assert verify_release_tree(dest, manifest) == []


def test_verify_refuses_foreign_owners_and_swappable_ancestors(
    tmp_path: Path,
) -> None:
    """Modes were checked; owners and ancestors were not.

    Regression: a ``0644`` code file owned by another local user
    verified clean (its owner can rewrite the verified bytes
    afterwards), and so did a tree sitting in a world-writable
    non-sticky directory or under a foreign-owned ancestor (a
    stranger can rename the whole verified tree away and replace
    it). The trust anchor had the same hole: a ``RELEASE_KEY.pub``
    owned by another user could have been planted naming their
    key. Assembly also created missing destination parents at the
    umask's mercy, so a cut under umask 0 into a new parent
    produced exactly that swappable tree.
    """
    if os.name != "posix":
        pytest.skip("ownership and directory modes are POSIX-only")
    root = tmp_path / "repo"
    root.mkdir()
    _fake_tree(root)
    manifest = build_manifest(root, "9.9.9", 0)
    shared = tmp_path / "shared"
    shared.mkdir()
    dest = shared / "rel"
    assemble_release_tree(root, dest, manifest)
    assert verify_release_tree(dest, manifest) == []

    # A world-writable non-sticky ancestor allows a wholesale
    # swap; the sticky bit (only the owner may rename) does not.
    shared.chmod(0o777)
    errors = verify_release_tree(dest, manifest)
    assert any("world-writable directory" in e for e in errors)
    with pytest.raises(ValueError, match="world-writable directory"):
        assemble_release_tree(root, shared / "other", manifest)
    assert not (shared / "other").exists()
    shared.chmod(0o1777)
    assert verify_release_tree(dest, manifest) == []
    shared.chmod(0o755)

    # Missing parents assembly creates are pinned 0755, not left
    # to the umask.
    old_umask = os.umask(0)
    try:
        nested = tmp_path / "newparent" / "rel"
        assemble_release_tree(root, nested, manifest)
    finally:
        os.umask(old_umask)
    assert stat.S_IMODE((tmp_path / "newparent").stat().st_mode) == 0o755
    assert verify_release_tree(nested, manifest) == []

    # Foreign ownership needs a chown this process may not be
    # allowed to make (only root can give a file away); where it
    # cannot, the ancestor checks above still stand.
    script = dest / "scripts" / "run_node.py"
    try:
        os.chown(script, 1000, 1000)
    except OSError:
        return
    try:
        if script.stat().st_uid == os.geteuid():
            return
        errors = verify_release_tree(dest, manifest)
        assert any(
            "foreign-owned" in e and "run_node.py" in e for e in errors
        )
        anchor = tmp_path / "RELEASE_KEY.pub"
        anchor.write_text("ab" * 32 + "\n")
        os.chown(anchor, 1000, 1000)
        with pytest.raises(ValueError, match="foreign-owned"):
            read_public_key_file(anchor)
    finally:
        os.chown(script, os.geteuid(), os.getegid())


def test_public_key_anchor_refuses_world_writable_shapes(
    tmp_path: Path,
) -> None:
    """The trust anchor was exempt from the tree's mode checks.

    Regression: a ``0666 RELEASE_KEY.pub`` was read without
    complaint, and so was a ``0644`` anchor in a world-writable
    non-sticky directory — any local user could have rewritten or
    swapped the anchor to name their key, and a release signed by
    that key then verified clean against it. The tree checks
    refuse exactly those shapes; the anchor now does too. The
    sticky bit (only the owner may rename) and group-write stay
    allowed, exactly as inside the tree.
    """
    if os.name != "posix":
        pytest.skip("file modes are POSIX-only")
    anchor = tmp_path / "RELEASE_KEY.pub"
    anchor.write_text("ab" * 32 + "\n")
    anchor.chmod(0o644)
    assert read_public_key_file(anchor) == "ab" * 32

    anchor.chmod(0o666)
    with pytest.raises(ValueError, match="world-writable"):
        read_public_key_file(anchor)
    anchor.chmod(0o664)  # group-write: allowed, as in the tree
    assert read_public_key_file(anchor) == "ab" * 32

    shared = tmp_path / "shared"
    shared.mkdir()
    swapped = shared / "RELEASE_KEY.pub"
    swapped.write_text("cd" * 32 + "\n")
    swapped.chmod(0o644)
    shared.chmod(0o777)
    with pytest.raises(ValueError, match="world-writable directory"):
        read_public_key_file(swapped)
    shared.chmod(0o1777)  # sticky: only the owner may rename
    assert read_public_key_file(swapped) == "cd" * 32


def test_verify_rejects_malformed_manifest_entries(tmp_path: Path) -> None:
    """Hostile manifest entries fail verification, never crash it."""
    _fake_tree(tmp_path)
    for files in (
        "not-a-list",
        ["docs/SPEC.md"],
        [{"path": "docs/SPEC.md"}],
        [{"path": "../outside.txt", "bytes": 1, "sha256": "0" * 64}],
        [{"path": "/etc/passwd", "bytes": 1, "sha256": "0" * 64}],
        [{"path": MANIFEST_FILENAME, "bytes": 1, "sha256": "0" * 64}],
        [
            {"path": "docs/SPEC.md", "bytes": 7, "sha256": "0" * 64},
            {"path": "docs/SPEC.md", "bytes": 7, "sha256": "0" * 64},
        ],
    ):
        errors = verify_release_tree(tmp_path, {"format": 1, "files": files})
        assert errors, files


def test_check_release_dest_refuses_destructive_destinations(
    tmp_path: Path,
) -> None:
    """Assembly wipes the destination: it must never be the source.

    ``--out .``, ``--out docs`` or ``--out frontend`` would delete
    the repository (or a collected directory) before copying.
    """
    _fake_tree(tmp_path)
    for dest in (
        tmp_path,
        tmp_path.parent,
        tmp_path / "docs",
        tmp_path / "docs" / "out",
        tmp_path / "frontend",
        tmp_path / "frontend" / "dist",
    ):
        with pytest.raises(ValueError, match="refusing to assemble"):
            check_release_dest(tmp_path, dest)
    # The default layout and an outside directory are fine.
    check_release_dest(tmp_path, tmp_path / "release" / "9.9.9")
    check_release_dest(tmp_path, tmp_path.parent / "elsewhere")


def test_verify_rejects_wrong_format(tmp_path: Path) -> None:
    _fake_tree(tmp_path)
    manifest = build_manifest(tmp_path, "9.9.9", 0)
    manifest["format"] = 99
    errors = verify_release_tree(tmp_path, manifest)
    assert any("unsupported manifest format" in e for e in errors)


def test_read_version_from_real_pyproject() -> None:
    assert read_version(REPO_ROOT) == "0.2.1"


def test_version_must_agree_everywhere_it_is_declared(tmp_path: Path) -> None:
    """A half-finished version bump must not build, assemble, or verify.

    Regression: the manifest version came from pyproject.toml alone,
    so a tree whose package reported 0.1.0 and whose lockfile still
    carried the npm-init defaults (name "frontend", version
    "1.0.0" — the real tree's state) built, assembled, and verified
    clean under any manifest version. Every shipped file that
    declares the version must now agree with the manifest.
    """
    _fake_tree(tmp_path)
    manifest = build_manifest(tmp_path, "9.9.9", 0)
    assert verify_release_tree(tmp_path, manifest) == []

    # Each version-bearing file, knocked out of agreement in turn,
    # stops the build by name.
    edits = {
        "cypherstack/__init__.py": '__version__ = "0.1.0"\n',
        "frontend/package.json": (
            '{"name": "cypherstack-frontend", "version": "0.1.0"}\n'
        ),
        "frontend/package-lock.json": (
            '{"name": "frontend", "version": "1.0.0",'
            ' "packages": {"": {"name": "frontend",'
            ' "version": "1.0.0"}}}\n'
        ),
        "pyproject.toml": '[project]\nversion = "0.1.0"\n',
    }
    originals = {name: (tmp_path / name).read_text() for name in edits}
    for name, content in edits.items():
        (tmp_path / name).write_text(content)
        with pytest.raises(ValueError, match="incoherent versions"):
            build_manifest(tmp_path, "9.9.9", 0)
        (tmp_path / name).write_text(originals[name])

    # A manifest naming a version the shipped files do not declare
    # fails verification even when every hash matches, and assembly
    # refuses it in preflight, before wiping the destination.
    wrong = dict(manifest, version="8.8.8")
    errors = verify_release_tree(tmp_path, wrong)
    assert any("declares version '9.9.9'" in e for e in errors)
    dest = tmp_path.parent / "previous-release"
    assemble_release_tree(tmp_path, dest, manifest)
    with pytest.raises(ValueError, match="declares version"):
        assemble_release_tree(tmp_path, dest, wrong)
    assert (dest / MANIFEST_FILENAME).is_file()  # previous release intact

    # read_version reads [project], not an earlier [tool.*] table.
    (tmp_path / "pyproject.toml").write_text(
        '[tool.example]\nversion = "1.2.3"\n\n[project]\nversion = "9.9.9"\n'
    )
    assert read_version(tmp_path) == "9.9.9"


# -- signatures --------------------------------------------------------------


def test_sign_and_verify_round_trip(tmp_path: Path) -> None:
    _fake_tree(tmp_path)
    identity = Identity.generate()
    manifest = sign_manifest(build_manifest(tmp_path, "9.9.9", 0), identity)
    assert verify_manifest_signature(manifest) is True
    assert manifest["signature"]["public_key"] == identity.public_key_hex
    assert verify_release_tree(tmp_path, manifest) == []


def test_tampered_manifest_fails_signature(tmp_path: Path) -> None:
    _fake_tree(tmp_path)
    identity = Identity.generate()
    manifest = sign_manifest(build_manifest(tmp_path, "9.9.9", 0), identity)
    manifest["files"][0]["sha256"] = "0" * 64
    assert verify_manifest_signature(manifest) is False
    assert any(
        "signature is invalid" in e for e in verify_release_tree(tmp_path, manifest)
    )


def test_signature_from_another_key_fails(tmp_path: Path) -> None:
    _fake_tree(tmp_path)
    manifest = sign_manifest(
        build_manifest(tmp_path, "9.9.9", 0), Identity.generate()
    )
    manifest["signature"]["public_key"] = Identity.generate().public_key_hex
    assert verify_manifest_signature(manifest) is False


def test_unsigned_manifest_has_no_valid_signature(tmp_path: Path) -> None:
    _fake_tree(tmp_path)
    assert verify_manifest_signature(build_manifest(tmp_path, "9.9.9", 0)) is False


def test_read_public_key_file(tmp_path: Path) -> None:
    identity = Identity.generate()
    key_file = tmp_path / "RELEASE_KEY.pub"
    key_file.write_text(
        "# CypherStack release key\n\n" + identity.public_key_hex + "\n"
    )
    assert read_public_key_file(key_file) == identity.public_key_hex
    key_file.write_text("not hex\n")
    with pytest.raises(ValueError):
        read_public_key_file(key_file)


# -- assembly + CLI ----------------------------------------------------------


def test_assemble_wipes_stale_files(tmp_path: Path) -> None:
    """Re-cutting into a previous release replaces it exactly.

    The destination may be wiped only when it verifies against its
    own manifest, so the stale file here is one the previous
    release listed — not an unlisted file a planted manifest
    would have blessed wiping (see the next test).
    """
    _fake_tree(tmp_path)
    stale = tmp_path / "docs" / "STALE.md"
    stale.write_text("old release\n")
    dest = tmp_path / "out"
    # The previous cut is the same version with the stale file
    # listed: a manifest naming a version the tree does not declare
    # is refused now, so it can no longer stand in for "older".
    assemble_release_tree(tmp_path, dest, build_manifest(tmp_path, "9.9.9", 0))
    assert (dest / "docs" / "STALE.md").exists()
    stale.unlink()
    manifest = build_manifest(tmp_path, "9.9.9", 0)
    assemble_release_tree(tmp_path, dest, manifest)
    assert not (dest / "docs" / "STALE.md").exists()
    assert json.loads((dest / MANIFEST_FILENAME).read_text())["version"] == "9.9.9"
    assert verify_release_tree(dest, load_manifest(dest / MANIFEST_FILENAME)) == []


def test_assemble_refuses_to_wipe_folder_with_planted_manifest(
    tmp_path: Path,
) -> None:
    """A manifest naming the project does not make a folder a release.

    Regression: the wipe check trusted any regular manifest.json
    naming cypherstack/format 1, so a folder of unrelated files
    with such a manifest in it — planted, or left over from an
    extraction — was wiped whole, including files the manifest
    never listed; a listed file edited since its release lost
    its edits the same way. Only a tree that verifies exactly
    against its manifest may be wiped.
    """
    _fake_tree(tmp_path)
    manifest = build_manifest(tmp_path, "9.9.9", 0)
    victim = tmp_path / "documents"
    victim.mkdir()
    (victim / MANIFEST_FILENAME).write_text(
        json.dumps(
            {
                "format": 1,
                "name": "cypherstack",
                "version": "9.9.8",
                "source_date_epoch": 0,
                "files": [],
            }
        )
    )
    (victim / "important.txt").write_text("keep me\n")
    with pytest.raises(ValueError, match="refusing to wipe"):
        assemble_release_tree(tmp_path, victim, manifest)
    assert (victim / "important.txt").read_text() == "keep me\n"
    # A genuine previous release with one file edited since, or one
    # extra file added, is refused the same way, contents intact.
    dest = tmp_path / "out"
    assemble_release_tree(tmp_path, dest, manifest)
    readme = dest / "README.md"
    edited = readme.read_text() + "maintainer notes\n"
    readme.write_text(edited)
    with pytest.raises(ValueError, match="refusing to wipe"):
        assemble_release_tree(tmp_path, dest, manifest)
    assert readme.read_text() == edited
    readme.write_text(edited.removesuffix("maintainer notes\n"))
    (dest / "notes.txt").write_text("keep me too\n")
    with pytest.raises(ValueError, match="refusing to wipe"):
        assemble_release_tree(tmp_path, dest, manifest)
    assert (dest / "notes.txt").read_text() == "keep me too\n"


def test_make_and_verify_cli_unsigned(tmp_path: Path) -> None:
    out_dir = tmp_path / "release" / "0.2.1"
    result = _run_cli(
        "make_release.py",
        "--out",
        str(out_dir),
        "--skip-frontend-build",
        "--epoch",
        "1796322000",
    )
    assert result.returncode == 0, result.stderr
    assert "UNSIGNED" in result.stderr
    manifest = load_manifest(out_dir / MANIFEST_FILENAME)
    assert manifest["version"] == "0.2.1"
    assert manifest["source_date_epoch"] == 1796322000
    assert manifest["files"], "release must contain files"
    assert verify_release_tree(out_dir, manifest) == []
    verify = _run_cli("verify_release.py", str(out_dir))
    assert verify.returncode == 0, verify.stderr
    assert "verified" in verify.stdout


def test_make_and_verify_cli_signed(tmp_path: Path) -> None:
    if (REPO_ROOT / "RELEASE_KEY.pub").exists():
        pytest.skip(
            "RELEASE_KEY.pub is published; signing with a throwaway "
            "key must now refuse (covered by the signer-match test)"
        )
    identity = Identity.generate()
    key_file = tmp_path / "release.key"
    key_file.write_text(identity.private_key_hex + "\n")
    key_file.chmod(0o600)
    pub_file = tmp_path / "RELEASE_KEY.pub"
    pub_file.write_text(identity.public_key_hex + "\n")

    out_dir = tmp_path / "release" / "0.2.1"
    result = _run_cli(
        "make_release.py",
        "--out",
        str(out_dir),
        "--key-file",
        str(key_file),
        "--skip-frontend-build",
        "--epoch",
        "1796322000",
    )
    assert result.returncode == 0, result.stderr
    # No RELEASE_KEY.pub at the repo root yet, so signing warns that
    # the signer was not checked against a published anchor.
    assert "signer was not checked" in result.stderr
    manifest = load_manifest(out_dir / MANIFEST_FILENAME)
    assert manifest["signature"]["public_key"] == identity.public_key_hex

    verify = _run_cli(
        "verify_release.py", str(out_dir), "--pubkey-file", str(pub_file)
    )
    assert verify.returncode == 0, verify.stderr
    assert "signature is valid" in verify.stdout

    # The same release fails against a different public key.
    wrong_pub = tmp_path / "WRONG.pub"
    wrong_pub.write_text(Identity.generate().public_key_hex + "\n")
    verify_wrong = _run_cli(
        "verify_release.py", str(out_dir), "--pubkey-file", str(wrong_pub)
    )
    assert verify_wrong.returncode == 1
    assert "different key" in verify_wrong.stderr

    # And fails when a released file is altered afterwards.
    (out_dir / "README.md").write_text("# tampered\n")
    verify_tampered = _run_cli(
        "verify_release.py", str(out_dir), "--pubkey-file", str(pub_file)
    )
    assert verify_tampered.returncode == 1
    assert "mismatch" in verify_tampered.stderr


def test_signing_refuses_key_inside_repo_or_world_readable(
    tmp_path: Path,
) -> None:
    """--key-file must refuse a key copied into the repo, any name.

    Regression: only secret-looking names stopped collection, so a
    key at docs/notes.txt would have shipped inside the signed
    release. A group/world-readable key outside the repo is refused
    too — whoever can read it can sign as the maintainer.
    """
    identity = Identity.generate()
    inside = REPO_ROOT / "docs" / "notes-should-not-sign.txt"
    inside.write_text(identity.private_key_hex + "\n")
    inside.chmod(0o600)
    try:
        result = _run_cli(
            "make_release.py",
            "--out",
            str(tmp_path / "out"),
            "--key-file",
            str(inside),
            "--skip-frontend-build",
        )
        assert result.returncode != 0
        assert "inside the repository" in result.stderr
        assert not (tmp_path / "out").exists()
    finally:
        inside.unlink()

    readable = tmp_path / "release.key"
    readable.write_text(identity.private_key_hex + "\n")
    readable.chmod(0o644)
    result = _run_cli(
        "make_release.py",
        "--out",
        str(tmp_path / "out"),
        "--key-file",
        str(readable),
        "--skip-frontend-build",
    )
    assert result.returncode != 0
    assert "chmod 600" in result.stderr
    assert not (tmp_path / "out").exists()


def test_signing_refuses_hard_linked_key(tmp_path: Path) -> None:
    """--key-file must refuse a key another path also names.

    Regression: the inside-the-repo check resolves the given path,
    so a key outside the repo hard-linked from an innocent name
    inside it passed every check — collection now refuses the
    walked-directory alias, but signing must refuse the key itself
    rather than depend on where the other name sits.
    """
    identity = Identity.generate()
    key_file = tmp_path / "release.key"
    key_file.write_text(identity.private_key_hex + "\n")
    key_file.chmod(0o600)
    try:
        os.link(key_file, tmp_path / "notes.txt")
    except OSError:
        pytest.skip("hard links not supported on this filesystem")
    result = _run_cli(
        "make_release.py",
        "--out",
        str(tmp_path / "out"),
        "--key-file",
        str(key_file),
        "--skip-frontend-build",
    )
    assert result.returncode != 0
    assert "hard-linked" in result.stderr
    assert not (tmp_path / "out").exists()


def test_key_in_writable_directory_refuses(tmp_path: Path) -> None:
    """Mode 0600 does not protect a key in a writable directory.

    Regression: --init-key happily created the key in a mode-0777
    directory and signing accepted it there — another local user
    could unlink it and plant their own key, and the swap is caught
    only if RELEASE_KEY.pub was already published. Both sides now
    refuse group/world-writable ancestor directories; a sticky-bit
    directory (/tmp, 1777), where only the owner may unlink, is
    still allowed.
    """
    if os.name != "posix":
        pytest.skip("directory modes are POSIX")
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    key_file = shared / "release.key"
    result = _run_cli("make_release.py", "--init-key", str(key_file))
    assert result.returncode == 1
    assert "world-writable" in result.stderr
    assert not key_file.exists()

    identity = Identity.generate()
    key_file.write_text(identity.private_key_hex + "\n")
    key_file.chmod(0o600)
    for mode in (0o777, 0o775):
        shared.chmod(mode)
        result = _run_cli(
            "make_release.py",
            "--out",
            str(tmp_path / "out"),
            "--key-file",
            str(key_file),
            "--skip-frontend-build",
        )
        assert result.returncode != 0
        assert "unsafe directory" in result.stderr
        assert not (tmp_path / "out").exists()

    # Sticky bit: only the owner may unlink, so creation is allowed.
    shared.chmod(0o1777)
    sticky_key = shared / "sticky.key"
    result = _run_cli("make_release.py", "--init-key", str(sticky_key))
    assert result.returncode == 0, result.stderr
    assert stat.S_IMODE(sticky_key.stat().st_mode) == 0o600


def test_make_release_refuses_destructive_out(tmp_path: Path) -> None:
    result = _run_cli(
        "make_release.py",
        "--out",
        str(REPO_ROOT / "docs"),
        "--skip-frontend-build",
    )
    assert result.returncode != 0
    assert "refusing to assemble" in result.stderr
    assert (REPO_ROOT / "docs" / "SPEC.md").exists()


def test_init_key_cli(tmp_path: Path) -> None:
    key_file = tmp_path / "my-release.key"
    result = _run_cli("make_release.py", "--init-key", str(key_file))
    assert result.returncode == 0, result.stderr
    assert key_file.exists()
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    identity = Identity.from_private_hex(key_file.read_text().strip())
    assert identity.public_key_hex in result.stdout
    again = _run_cli("make_release.py", "--init-key", str(key_file))
    assert again.returncode == 1
    assert "refusing to overwrite" in again.stderr


def test_init_key_refuses_dangling_symlink(tmp_path: Path) -> None:
    """--init-key must not follow a symlink to an unnamed target.

    A dangling symlink passes an exists() check, so a write-then-chmod
    implementation would create the link's target and put the private
    key there. Exclusive creation refuses instead, and the target is
    never created.
    """
    target = tmp_path / "elsewhere.key"
    link = tmp_path / "my-release.key"
    link.symlink_to(target)
    result = _run_cli("make_release.py", "--init-key", str(link))
    assert result.returncode == 1
    assert "refusing to overwrite" in result.stderr
    assert not target.exists()


def test_init_key_refuses_path_inside_repo(tmp_path: Path) -> None:
    """--init-key must not create the private key inside the repo.

    A key in the working tree is one ``git add .`` away from being
    published, whatever its file name. A symlinked directory pointing
    into the repo is refused the same way, and nothing is created.
    """
    inside = REPO_ROOT / "docs" / "should-not-exist.key"
    result = _run_cli("make_release.py", "--init-key", str(inside))
    assert result.returncode == 1
    assert "inside the repository" in result.stderr
    assert not inside.exists()

    link_dir = tmp_path / "into-the-repo"
    link_dir.symlink_to(REPO_ROOT / "docs", target_is_directory=True)
    via_link = link_dir / "should-not-exist.key"
    result = _run_cli("make_release.py", "--init-key", str(via_link))
    assert result.returncode == 1
    assert "inside the repository" in result.stderr
    assert not inside.exists()


def test_assemble_refuses_source_changed_after_signing(tmp_path: Path) -> None:
    """Assembly must not report success on a mismatched signed tree.

    Regression: the manifest was hashed and signed before copying,
    and assembly never checked the result, so a source file changed
    between hashing and copying produced a "signed" release whose
    manifest did not describe its bytes. Assembly now verifies the
    assembled tree and removes it on mismatch. A malformed manifest
    (path escaping the tree) is refused before anything is wiped.
    """
    _fake_tree(tmp_path)
    manifest = sign_manifest(
        build_manifest(tmp_path, "9.9.9", 0), Identity.generate()
    )
    (tmp_path / "docs" / "SPEC.md").write_text("# spec, changed after signing\n")
    dest = tmp_path / "out"
    with pytest.raises(ValueError, match="does not match its manifest"):
        assemble_release_tree(tmp_path, dest, manifest)
    assert not dest.exists()

    dest.mkdir()
    (dest / "sentinel.txt").write_text("previous release\n")
    hostile = dict(manifest)
    hostile["files"] = [
        {"path": "../outside.txt", "bytes": 1, "sha256": "0" * 64}
    ]
    with pytest.raises(ValueError, match="malformed manifest"):
        assemble_release_tree(tmp_path, dest, hostile)
    assert (dest / "sentinel.txt").exists()
    assert not (tmp_path / "outside.txt").exists()


def test_assemble_refuses_before_wiping_previous_release(
    tmp_path: Path,
) -> None:
    """A doomed assembly must not destroy the previous release.

    Regression: only entry paths were validated before the wipe,
    so a wrong format, a bad signature, an unknown field, or a
    source file changed/deleted since signing was discovered by
    the post-copy verification — after the previous release had
    been wiped and the assembled tree removed, leaving nothing
    (a deleted source file tracebacked mid-copy). The manifest
    header and the source tree are now preflighted before wiping.
    """
    _fake_tree(tmp_path)
    manifest = sign_manifest(
        build_manifest(tmp_path, "9.9.9", 0), Identity.generate()
    )
    dest = tmp_path / "out"
    assemble_release_tree(tmp_path, dest, manifest)
    previous_manifest = (dest / MANIFEST_FILENAME).read_bytes()

    def assert_previous_intact() -> None:
        assert (dest / MANIFEST_FILENAME).read_bytes() == previous_manifest
        assert (dest / "docs" / "SPEC.md").read_text() == "# spec\n"

    for mutate in (
        lambda m: m.update(format=2),
        lambda m: m.update(unknown_field="x"),
        lambda m: m["signature"].update(value="00" * 64),
        lambda m: m["signature"].update(note="unsigned decoration"),
    ):
        bad = json.loads(json.dumps(manifest))
        mutate(bad)
        with pytest.raises(ValueError, match="malformed manifest"):
            assemble_release_tree(tmp_path, dest, bad)
        assert_previous_intact()

    (tmp_path / "docs" / "SPEC.md").write_text("# changed after signing\n")
    with pytest.raises(ValueError, match="source does not match"):
        assemble_release_tree(tmp_path, dest, manifest)
    assert_previous_intact()
    (tmp_path / "docs" / "SPEC.md").write_text("# spec\n")

    (tmp_path / "docs" / "SPEC.md").rename(tmp_path / "SPEC.md.bak")
    with pytest.raises(ValueError, match="missing source file"):
        assemble_release_tree(tmp_path, dest, manifest)
    assert_previous_intact()


def test_verify_rejects_unknown_manifest_fields(tmp_path: Path) -> None:
    """The manifest schema is exact, even when signed.

    Regression: a manifest signed with an unknown top-level
    field, an extra entry field, or ``format: true`` (which
    equals 1 in Python) verified clean, and an extra field
    inside ``signature`` — outside the signed bytes entirely —
    was silently ignored. Fields this verifier ignores could
    mean something to another tool reading the same bytes.
    """
    _fake_tree(tmp_path)
    identity = Identity.generate()
    base = build_manifest(tmp_path, "9.9.9", 0)

    unknown = sign_manifest({**base, "unknown_field": "x"}, identity)
    assert any(
        "unknown field" in e for e in verify_release_tree(tmp_path, unknown)
    )

    entry_extra = json.loads(json.dumps(base))
    entry_extra["files"][0]["executable"] = True
    entry_extra = sign_manifest(entry_extra, identity)
    assert any(
        "exactly path, bytes and sha256" in e
        for e in verify_release_tree(tmp_path, entry_extra)
    )

    for bad_format in (True, 1.0):
        wrong_type = sign_manifest({**base, "format": bad_format}, identity)
        assert any(
            "unsupported manifest format" in e
            for e in verify_release_tree(tmp_path, wrong_type)
        )

    signature_extra = sign_manifest(base, identity)
    signature_extra["signature"]["note"] = "unsigned decoration"
    assert any(
        "exactly public_key and value" in e
        for e in verify_release_tree(tmp_path, signature_extra)
    )


def test_load_manifest_rejects_duplicate_keys(tmp_path: Path) -> None:
    """Duplicate JSON keys must not silently keep the last value.

    A manifest with two ``files`` keys would verify against one
    list while a human reading the same bytes might see the other.
    """
    manifest_path = tmp_path / MANIFEST_FILENAME
    manifest_path.write_text(
        '{"format": 1, "files": [], "files": '
        '[{"path": "x", "bytes": 1, "sha256": "' + "0" * 64 + '"}]}'
    )
    with pytest.raises(ValueError, match="duplicate key"):
        load_manifest(manifest_path)
    manifest_path.write_text(
        '{"format": 1, "files": [], "signature": '
        '{"public_key": "aa", "public_key": "bb", "value": "cc"}}'
    )
    with pytest.raises(ValueError, match="duplicate key"):
        load_manifest(manifest_path)


def test_verify_rejects_empty_and_mislabelled_manifest(tmp_path: Path) -> None:
    """An empty or mislabelled manifest must not verify clean.

    Regression: ``{"format": 1, "files": []}`` verified a tree
    containing only the manifest itself, and name/version/epoch
    were never checked.
    """
    _fake_tree(tmp_path)
    manifest = build_manifest(tmp_path, "9.9.9", 0)
    empty = dict(manifest, files=[])
    assert any(
        "lists no files" in e for e in verify_release_tree(tmp_path, empty)
    )
    for field, bad in (
        ("name", "something-else"),
        ("version", ""),
        ("version", 9),
        ("source_date_epoch", -1),
        ("source_date_epoch", "yesterday"),
    ):
        broken = dict(manifest, **{field: bad})
        assert verify_release_tree(tmp_path, broken), (field, bad)


def test_read_public_key_file_normalizes_and_rejects_spaced(
    tmp_path: Path,
) -> None:
    """RELEASE_KEY.pub is exactly 64 hex chars, returned lowercase.

    Regression: embedded spaces were accepted (bytes.fromhex skips
    them) and the spaced string then failed signer comparison with
    a misleading "different key"; uppercase was returned as-is.
    """
    identity = Identity.generate()
    key_file = tmp_path / "RELEASE_KEY.pub"
    key_file.write_text(identity.public_key_hex.upper() + "\n")
    assert read_public_key_file(key_file) == identity.public_key_hex
    spaced = " ".join(
        identity.public_key_hex[i : i + 2] for i in range(0, 64, 2)
    )
    key_file.write_text(spaced + "\n")
    with pytest.raises(ValueError, match="64 hex"):
        read_public_key_file(key_file)


def test_read_public_key_file_refuses_a_second_key_line(
    tmp_path: Path,
) -> None:
    """RELEASE_KEY.pub must mean one thing: exactly one key line.

    Regression: everything after the first key line was silently
    ignored, so a file naming two different keys verified against
    the first while a human reader could reasonably trust the
    second — the trust anchor for every release was ambiguous.
    Comments and blank lines stay allowed, anywhere in the file.
    """
    identity = Identity.generate()
    other = Identity.generate()
    key_file = tmp_path / "RELEASE_KEY.pub"
    key_file.write_text(
        identity.public_key_hex + "\n" + other.public_key_hex + "\n"
    )
    with pytest.raises(ValueError, match="exactly one public key"):
        read_public_key_file(key_file)
    key_file.write_text(identity.public_key_hex + "\ngarbage\n")
    with pytest.raises(ValueError, match="exactly one public key"):
        read_public_key_file(key_file)
    key_file.write_text(
        "# release key\n\n" + identity.public_key_hex + "\n# end\n"
    )
    assert read_public_key_file(key_file) == identity.public_key_hex


def test_verify_cli_rejects_both_pubkey_options_and_malformed(
    tmp_path: Path,
) -> None:
    """--pubkey and --pubkey-file together must not silently pick one."""
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / MANIFEST_FILENAME).write_text('{"format": 1, "files": []}')
    pub_file = tmp_path / "RELEASE_KEY.pub"
    pub_file.write_text(Identity.generate().public_key_hex + "\n")
    both = _run_cli(
        "verify_release.py",
        str(release_dir),
        "--pubkey",
        Identity.generate().public_key_hex,
        "--pubkey-file",
        str(pub_file),
    )
    assert both.returncode == 2
    malformed = _run_cli(
        "verify_release.py", str(release_dir), "--pubkey", "not hex"
    )
    assert malformed.returncode == 1
    assert "64 hex" in malformed.stderr


def test_signing_refuses_spaced_key_file(tmp_path: Path) -> None:
    """The release key file is exactly 64 hex chars on one line."""
    identity = Identity.generate()
    key_file = tmp_path / "release.key"
    spaced = " ".join(
        identity.private_key_hex[i : i + 2] for i in range(0, 64, 2)
    )
    key_file.write_text(spaced + "\n")
    key_file.chmod(0o600)
    result = _run_cli(
        "make_release.py",
        "--out",
        str(tmp_path / "out"),
        "--key-file",
        str(key_file),
        "--skip-frontend-build",
    )
    assert result.returncode != 0
    assert "64 hex" in result.stderr
    assert not (tmp_path / "out").exists()


def test_frontend_build_is_reproducible() -> None:
    """Build the frontend twice; the output must be byte-identical."""
    frontend = REPO_ROOT / "frontend"
    dist = frontend / "dist"
    env = dict(os.environ, SOURCE_DATE_EPOCH="1796322000")

    def dist_hashes() -> dict[str, str]:
        return {
            p.relative_to(dist).as_posix(): hashlib.sha256(
                p.read_bytes()
            ).hexdigest()
            for p in sorted(dist.rglob("*"))
            if p.is_file()
        }

    first = subprocess.run(
        ["npm", "run", "build"],
        cwd=frontend,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert first.returncode == 0, first.stderr
    hashes_a = dist_hashes()
    assert hashes_a, "frontend build produced no files"

    second = subprocess.run(
        ["npm", "run", "build"],
        cwd=frontend,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert second.returncode == 0, second.stderr
    assert dist_hashes() == hashes_a


def test_collect_refuses_incomplete_tree(tmp_path: Path) -> None:
    """A release missing pieces must not hash, sign, and verify clean.

    Regression: absent files/directories were silently omitted, so
    --skip-frontend-build with no frontend/dist (or a partial
    checkout) produced a signed manifest blessing an incomplete
    tree as "the release".
    """
    _fake_tree(tmp_path)
    (tmp_path / "frontend" / "dist" / "index.html").unlink()
    (tmp_path / "frontend" / "dist" / "assets" / "app.js").unlink()
    (tmp_path / "LICENSE").unlink()
    with pytest.raises(ValueError, match="incomplete release"):
        collect_release_files(tmp_path)
    with pytest.raises(ValueError, match="frontend/dist"):
        build_manifest(tmp_path, "9.9.9", 0)


def test_assemble_refuses_to_wipe_unrelated_directory(tmp_path: Path) -> None:
    """A mistyped --out must not delete another project's directory.

    Regression: assembly wiped any existing destination, so
    --out pointing at a non-empty directory that was not a previous
    CypherStack release destroyed its contents.
    """
    _fake_tree(tmp_path)
    manifest = build_manifest(tmp_path, "9.9.9", 0)
    victim = tmp_path / "other-project"
    victim.mkdir()
    (victim / "important.txt").write_text("keep me\n")
    with pytest.raises(ValueError, match="refusing to wipe"):
        assemble_release_tree(tmp_path, victim, manifest)
    assert (victim / "important.txt").read_text() == "keep me\n"
    # A file (not a directory) as destination is refused, not crashed on.
    file_dest = tmp_path / "a-file"
    file_dest.write_text("keep me too\n")
    with pytest.raises(ValueError, match="non-directory"):
        assemble_release_tree(tmp_path, file_dest, manifest)
    assert file_dest.read_text() == "keep me too\n"


def test_epoch_and_version_inputs_are_exact(tmp_path: Path, monkeypatch) -> None:
    """Malformed epoch/version inputs fail loudly, never substitute.

    Regression: a non-integer SOURCE_DATE_EPOCH silently fell back
    to "now" (the reproducibility input quietly changed), a negative
    epoch was accepted, and a version containing "../" would have
    become a destination path outside release/.
    """
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "not-a-number")
    with pytest.raises(ValueError, match="not an integer"):
        environment_epoch(123)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "-5")
    with pytest.raises(ValueError, match="negative"):
        environment_epoch(123)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1796322000")
    assert environment_epoch(123) == 1796322000
    _fake_tree(tmp_path)
    with pytest.raises(ValueError, match="unsafe release version"):
        build_manifest(tmp_path, "../../elsewhere", 0)
    with pytest.raises(ValueError, match="invalid source_date_epoch"):
        build_manifest(tmp_path, "9.9.9", -1)


def test_verify_cli_signed_without_pubkey_says_signer_unchecked(
    tmp_path: Path,
) -> None:
    """A valid signature from an unnamed key attests nothing.

    Regression: verify without --pubkey-file printed "the signature
    is valid" with no note, while the docs claimed it says plainly
    that no signer is attested.
    """
    _fake_tree(tmp_path)
    manifest = sign_manifest(
        build_manifest(tmp_path, "9.9.9", 0), Identity.generate()
    )
    dest = tmp_path / "out"
    assemble_release_tree(tmp_path, dest, manifest)
    verify = _run_cli("verify_release.py", str(dest))
    assert verify.returncode == 0, verify.stderr
    assert "signer was not checked" in verify.stderr


def test_signing_refuses_key_that_is_not_the_published_one(
    tmp_path: Path,
) -> None:
    """The signer must be the key RELEASE_KEY.pub publishes.

    Regression: make_release signed with any --key-file and shipped
    the repo's RELEASE_KEY.pub inside the release, so a wrong (old,
    test, or stray) key produced a release whose embedded trust
    anchor named a different signer than its manifest — caught
    only by the separate verify step, if run. A malformed or
    symlinked published key refuses too; no published key yet warns
    that the signer was not checked instead of passing silently.
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "make_release", REPO_ROOT / "scripts" / "make_release.py"
    )
    assert spec is not None and spec.loader is not None
    make_release = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(make_release)
    check = make_release.check_signer_matches_published_key

    signer = Identity.generate()
    published = Identity.generate()
    pub_path = tmp_path / "RELEASE_KEY.pub"

    # Nothing published yet: allowed, but never silently.
    warning = check(signer, tmp_path)
    assert warning is not None and "not checked" in warning

    # Published key is a different key: refuse, naming both.
    pub_path.write_text(published.public_key_hex + "\n")
    with pytest.raises(SystemExit, match="RELEASE_KEY.pub publishes"):
        check(signer, tmp_path)

    # The published key is the signer's: no warning, no refusal.
    pub_path.write_text(
        "# release key\n" + signer.public_key_hex.upper() + "\n"
    )
    assert check(signer, tmp_path) is None

    # Malformed (two key lines) and symlinked anchors refuse.
    pub_path.write_text(
        signer.public_key_hex + "\n" + published.public_key_hex + "\n"
    )
    with pytest.raises(SystemExit, match="cannot read published key"):
        check(signer, tmp_path)
    pub_path.unlink()
    target = tmp_path / "elsewhere.pub"
    target.write_text(signer.public_key_hex + "\n")
    pub_path.symlink_to(target)
    with pytest.raises(SystemExit, match="symlink"):
        check(signer, tmp_path)


def test_verify_refuses_embedded_anchor_naming_another_key(
    tmp_path: Path,
) -> None:
    """The embedded RELEASE_KEY.pub must name the manifest signer.

    Regression: signing refused to cut a release whose embedded
    trust anchor named a different key than its manifest, but
    verification blessed one cut any other way — the tree told the
    next verifier to trust a key that did not sign these bytes.
    A malformed embedded anchor fails too; the matching one passes.
    """
    _fake_tree(tmp_path)
    signer = Identity.generate()
    other = Identity.generate()
    embedded = tmp_path / "RELEASE_KEY.pub"
    embedded.write_text(other.public_key_hex + "\n")
    manifest = sign_manifest(build_manifest(tmp_path, "9.9.9", 0), signer)
    errors = verify_release_tree(tmp_path, manifest)
    assert any("embedded RELEASE_KEY.pub" in e for e in errors)
    embedded.write_text(signer.public_key_hex + "\ngarbage\n")
    manifest = sign_manifest(build_manifest(tmp_path, "9.9.9", 0), signer)
    errors = verify_release_tree(tmp_path, manifest)
    assert any("embedded RELEASE_KEY.pub is malformed" in e for e in errors)
    embedded.write_text("# release key\n" + signer.public_key_hex + "\n")
    manifest = sign_manifest(build_manifest(tmp_path, "9.9.9", 0), signer)
    assert verify_release_tree(tmp_path, manifest) == []


def test_verify_cli_refuses_anchor_from_inside_the_release(
    tmp_path: Path,
) -> None:
    """A trust anchor inside the tree being verified attests itself.

    Regression: --pubkey-file release/RELEASE_KEY.pub verified an
    attacker-signed tree clean against the attacker's own embedded
    key, and a symlinked --pubkey-file was silently followed to
    whatever it pointed at. The anchor must be a regular file
    outside the release directory.
    """
    _fake_tree(tmp_path)
    signer = Identity.generate()
    (tmp_path / "RELEASE_KEY.pub").write_text(signer.public_key_hex + "\n")
    manifest = sign_manifest(build_manifest(tmp_path, "9.9.9", 0), signer)
    dest = tmp_path / "out"
    assemble_release_tree(tmp_path, dest, manifest)
    inside = _run_cli(
        "verify_release.py",
        str(dest),
        "--pubkey-file",
        str(dest / "RELEASE_KEY.pub"),
    )
    assert inside.returncode == 1
    assert "inside the release directory" in inside.stderr
    link = tmp_path / "link.pub"
    link.symlink_to(dest / "RELEASE_KEY.pub")
    with pytest.raises(ValueError, match="regular file"):
        read_public_key_file(link)
    outside = tmp_path / "RELEASE_KEY.pub"
    ok = _run_cli(
        "verify_release.py", str(dest), "--pubkey-file", str(outside)
    )
    assert ok.returncode == 0, ok.stderr


def test_collect_and_verify_refuse_non_regular_entries(
    tmp_path: Path,
) -> None:
    """Present-but-wrong-typed entries are refused, never skipped.

    Regression: a directory named RELEASE_KEY.pub was silently
    omitted by collection (the optional file was optional even when
    present) and verified clean in a release tree (the embedded
    anchor check only ran on regular files and the tree walk does
    not flag an empty directory), a FIFO in a walked directory was
    silently skipped, and an innocent file under a secret-looking
    directory (docs/.env/prod) collected and would have shipped.
    """
    _fake_tree(tmp_path)
    manifest = build_manifest(tmp_path, "9.9.9", 0)
    (tmp_path / "RELEASE_KEY.pub").mkdir()
    with pytest.raises(ValueError, match="not a regular file"):
        collect_release_files(tmp_path)
    errors = verify_release_tree(tmp_path, manifest)
    assert any(
        "embedded RELEASE_KEY.pub is not a regular file" in e
        for e in errors
    )
    (tmp_path / "RELEASE_KEY.pub").rmdir()

    secret_dir = tmp_path / "docs" / ".env"
    secret_dir.mkdir()
    (secret_dir / "prod").write_text("SECRET=<redacted>\n")
    with pytest.raises(ValueError, match="looks like a secret"):
        collect_release_files(tmp_path)
    (secret_dir / "prod").unlink()
    secret_dir.rmdir()

    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFOs not supported on this platform")
    os.mkfifo(tmp_path / "docs" / "pipe")
    with pytest.raises(ValueError, match="not a regular file"):
        collect_release_files(tmp_path)


def test_release_key_paths_must_be_regular_files(tmp_path: Path) -> None:
    """--key-file/--init-key refuse wrong-typed paths by name.

    Regression: signing with a missing key file or a directory
    surfaced as a traceback, signing with a FIFO would have blocked
    forever waiting for a writer, and --init-key under a path whose
    parent is a regular file crashed mid-ceremony instead of
    refusing cleanly.
    """
    key_dir = tmp_path / "key-dir"
    key_dir.mkdir()
    for bad in (key_dir, tmp_path / "missing.key"):
        result = _run_cli(
            "make_release.py",
            "--out",
            str(tmp_path / "out"),
            "--key-file",
            str(bad),
            "--skip-frontend-build",
        )
        assert result.returncode != 0
        assert "not a regular file" in result.stderr
        assert "Traceback" not in result.stderr
        assert not (tmp_path / "out").exists()
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "key-fifo"
        os.mkfifo(fifo, 0o600)
        result = _run_cli(
            "make_release.py",
            "--out",
            str(tmp_path / "out"),
            "--key-file",
            str(fifo),
            "--skip-frontend-build",
        )
        assert result.returncode != 0
        assert "not a regular file" in result.stderr
    result = _run_cli("make_release.py", "--init-key", str(key_dir))
    assert result.returncode == 1
    assert "refusing" in result.stderr
    assert "Traceback" not in result.stderr
    blocker = tmp_path / "a-file"
    blocker.write_text("not a directory\n")
    result = _run_cli(
        "make_release.py", "--init-key", str(blocker / "release.key")
    )
    assert result.returncode == 1
    assert "refusing to create" in result.stderr
    assert "Traceback" not in result.stderr


def test_release_paths_must_be_portable_and_collision_free(
    tmp_path: Path,
) -> None:
    """Names another filesystem would merge or rename refuse.

    Regression: ``docs/Readme.md`` beside ``docs/README.md`` (and
    the NFC/NFD pair for the same accented name, ``Docs/`` beside
    ``docs/``, a reserved ``CON.txt``, a trailing-dot name Windows
    strips, a ``:`` name, and a name carrying terminal escape
    sequences) collected, signed, and verified clean — extraction
    on a case-insensitive or normalization-insensitive filesystem
    silently overwrites one signed file with the other, so the
    tree that arrives is not the tree that was signed.
    """
    _fake_tree(tmp_path)
    (tmp_path / "docs" / "Readme.md").write_text("# one\n")
    (tmp_path / "docs" / "README.md").write_text("# two\n")
    with pytest.raises(ValueError, match="collide"):
        collect_release_files(tmp_path)
    (tmp_path / "docs" / "README.md").unlink()
    (tmp_path / "docs" / "Readme.md").unlink()

    for bad_name in ("CON.txt", "trail.", "a:b.md", "evil\x1b[2K.md"):
        bad = tmp_path / "docs" / bad_name
        bad.write_text("# bad\n")
        with pytest.raises(ValueError, match="refusing to assemble"):
            collect_release_files(tmp_path)
        bad.unlink()

    # Verification holds the same line for a manifest cut any other
    # way, directories included, and a control character in a
    # reported path is escaped, never printed raw.
    def manifest_for(paths: list[str]) -> dict:
        entries = []
        for path in paths:
            target = tmp_path / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"x\n")
            entries.append(
                {
                    "path": path,
                    "bytes": 2,
                    "sha256": hashlib.sha256(b"x\n").hexdigest(),
                }
            )
        return {
            "files": entries,
            "format": 1,
            "name": "cypherstack",
            "source_date_epoch": 0,
            "version": "9.9.9",
        }

    errors = verify_release_tree(
        tmp_path,
        manifest_for(["docs/Readme.md", "docs/README.md"]),
    )
    assert any("collide" in e for e in errors)
    errors = verify_release_tree(
        tmp_path, manifest_for(["Docs/a.md", "docs/b.md"])
    )
    assert any("collide" in e for e in errors)
    errors = verify_release_tree(
        tmp_path,
        manifest_for(["docs/caf\u00e9.md", "docs/cafe\u0301.md"]),
    )
    assert any("collide" in e for e in errors)
    assert any("NFC" in e for e in errors)
    errors = verify_release_tree(
        tmp_path, manifest_for(["docs/evil\x1b[2K.md"])
    )
    assert any("control character" in e for e in errors)
    assert all("\x1b" not in e for e in errors)


def test_verifier_inputs_are_bounded(tmp_path: Path, monkeypatch) -> None:
    """The verifier runs on an untrusted download; it must be bounded.

    Regression: ``load_manifest`` and ``read_public_key_file`` read
    their whole file into memory with no size bound, and
    verification hashed a listed file even after its size alone
    condemned it — so a hostile multi-gigabyte manifest or anchor
    exhausted memory before any check ran, and a planted huge
    (e.g. sparse) file hung the verifier on a tree it had already
    decided to reject.
    """
    from cypherstack import release as release_module

    manifest_path = tmp_path / MANIFEST_FILENAME
    with open(manifest_path, "wb") as handle:
        handle.truncate(release_module.MANIFEST_MAX_BYTES + 1)
    with pytest.raises(ValueError, match="too large"):
        load_manifest(manifest_path)

    pub_path = tmp_path / "RELEASE_KEY.pub"
    pub_path.write_text("ab" * 32 + "\n")
    with open(pub_path, "ab") as handle:
        handle.truncate(release_module.PUBLIC_KEY_FILE_MAX_BYTES + 1)
    with pytest.raises(ValueError, match="too large"):
        read_public_key_file(pub_path)

    # A size-mismatched listed file is refused without hashing it:
    # make hashing explode and verification must still answer.
    (tmp_path / "big.bin").write_bytes(b"x" * 10)
    manifest = {
        "files": [
            {
                "bytes": 3,
                "path": "big.bin",
                "sha256": hashlib.sha256(b"abc").hexdigest(),
            }
        ],
        "format": 1,
        "name": "cypherstack",
        "source_date_epoch": 0,
        "version": "9.9.9",
    }

    def _boom(path: Path) -> str:
        raise AssertionError(f"hashed a size-mismatched file: {path}")

    monkeypatch.setattr(release_module, "sha256_file", _boom)
    errors = verify_release_tree(tmp_path, manifest)
    assert any("size mismatch: big.bin" in e for e in errors)
    assert not any("hash mismatch" in e for e in errors)
    # Assembly preflight holds the same line, before wiping.
    with pytest.raises(ValueError, match="size mismatch"):
        assemble_release_tree(tmp_path, tmp_path / "out", manifest)

    # The private key file is bounded the same way (64 hex chars
    # and a newline is the whole format).
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "make_release", REPO_ROOT / "scripts" / "make_release.py"
    )
    make_release = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(make_release)
    key_path = tmp_path / "release.key"
    key_path.write_text("ab" * 32 + "\n")
    with open(key_path, "ab") as handle:
        handle.truncate(8192)
    os.chmod(key_path, 0o600)
    with pytest.raises(SystemExit, match="too large"):
        make_release.load_key(key_path, REPO_ROOT)


def test_invisible_names_and_hostile_manifest_text_refuse(
    tmp_path: Path,
) -> None:
    """Untrusted names/text cannot spoof or crash the verifier.

    Regression: a file named with a bidi override (U+202E) collected,
    signed, and verified clean — the name a reader sees is not the
    name that was signed; a manifest path carrying a lone surrogate
    (hostile JSON) crashed signature verification with
    UnicodeEncodeError instead of failing cleanly; and an unknown
    manifest field name carrying terminal escapes was printed raw
    into the verifier's report, where it could rewrite the output.
    """
    _fake_tree(tmp_path)
    spoofed = tmp_path / "docs" / "evil\u202egnp.md"
    spoofed.write_text("# spoofed\n")
    with pytest.raises(ValueError, match="invisible"):
        collect_release_files(tmp_path)

    def manifest_for(path: str) -> dict:
        return {
            "files": [
                {
                    "bytes": 2,
                    "path": path,
                    "sha256": hashlib.sha256(b"x\n").hexdigest(),
                }
            ],
            "format": 1,
            "name": "cypherstack",
            "source_date_epoch": 0,
            "version": "9.9.9",
        }

    # The same name in a manifest cut any other way fails
    # verification, and no error carries the override raw.
    errors = verify_release_tree(
        tmp_path, manifest_for("docs/evil\u202egnp.md")
    )
    assert any("invisible" in e for e in errors)
    assert all("\u202e" not in e for e in errors)
    spoofed.unlink()

    # A lone surrogate cannot be encoded into the canonical bytes,
    # so no signature over such a manifest can be valid — that is
    # a clean False / error list, never a traceback.
    hostile = manifest_for("docs/\udcff.md")
    hostile["signature"] = {
        "public_key": "ab" * 32,
        "value": "cd" * 64,
    }
    assert verify_manifest_signature(hostile) is False
    errors = verify_release_tree(tmp_path, hostile)
    assert any("invisible" in e for e in errors)
    assert any("signature is invalid" in e for e in errors)

    # Unknown field names are untrusted text too: reported escaped.
    unknown = manifest_for("docs/SPEC.md")
    unknown["evil\x1b[2Kfield"] = 1
    errors = verify_release_tree(tmp_path, unknown)
    assert any("unknown field" in e for e in errors)
    assert all("\x1b" not in e for e in errors)


def test_secret_names_and_key_encodings_do_not_escape(
    tmp_path: Path,
) -> None:
    """Dotenv names and wrapped/array key copies must not ship.

    Regression: secret-name matching knew ``.env``/``.env.*``/
    ``.envrc`` only at the start of a name, so the names deployment
    tooling actually gives the same file — ``docs/prod.env``,
    ``docs/config.env.bak``, ``docs/.envrc.bak`` — and a bare
    ``scripts/keystore.json`` collected and would have shipped.
    The private-key scan had the matching hole in content: hex
    separated by commas/dots/underscores or written as a ``0x``
    byte array, line-wrapped base64, and base32 all carried the
    key past it. Innocent neighbours (``vite-env.d.ts``,
    ``environment.md``) still collect.
    """
    import base64

    _fake_tree(tmp_path)
    (tmp_path / "frontend" / "src" / "vite-env.d.ts").write_text(
        "/// <reference types=\"vite/client\" />\n"
    )
    (tmp_path / "docs" / "environment.md").write_text("# env notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    assert "frontend/src/vite-env.d.ts" in paths
    assert "docs/environment.md" in paths

    for relative in (
        "docs/prod.env",
        "docs/config.env.bak",
        "docs/.envrc.bak",
        "scripts/keystore.json",
    ):
        planted = tmp_path / relative
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()

    identity = Identity.generate()
    key_hex = identity.private_key_hex
    raw = bytes.fromhex(key_hex)
    pairs = [key_hex[i : i + 2] for i in range(0, 64, 2)]
    encoded = base64.b64encode(raw).decode()
    variants = {
        "docs/comma.md": ",".join(pairs).encode(),
        "docs/dot.md": ".".join(pairs).encode(),
        "docs/underscore.md": "_".join(pairs).encode(),
        "docs/array.md": ", ".join("0x" + pair for pair in pairs).encode(),
        "docs/wrapped-b64.md": "\n".join(
            encoded[i : i + 16] for i in range(0, len(encoded), 16)
        ).encode(),
        "docs/base32.md": base64.b32encode(raw),
    }
    for relative, content in variants.items():
        (tmp_path / relative).write_bytes(content)
    manifest = build_manifest(tmp_path, "9.9.9", 0)
    leaks = private_key_leak_paths(
        tmp_path,
        [entry["path"] for entry in manifest["files"]],
        key_hex,
    )
    assert leaks == sorted(variants)


def test_signing_refuses_tree_carrying_the_private_key(
    tmp_path: Path,
) -> None:
    """The key's contents in an innocent file must stop the cut.

    Regression: collection checked names, links, and modes, and
    signing checked where the key *file* lives — but the hex pasted
    into docs/notes.md as a backup note hashed, signed, assembled,
    and verified clean, shipping the private key inside the signed
    release. The signing side knows the key, so it scans every
    listed file (and its name) for exactly it, in the encodings a
    copy-paste produces, and refuses naming paths only.
    """
    import base64

    _fake_tree(tmp_path)
    identity = Identity.generate()
    key_hex = identity.private_key_hex
    raw = bytes.fromhex(key_hex)
    variants = {
        "docs/notes.md": f"backup: {key_hex}\n".encode(),
        "docs/upper.md": key_hex.upper().encode(),
        "docs/spaced.md": " ".join(
            key_hex[i : i + 2] for i in range(0, 64, 2)
        ).encode(),
        "docs/wrapped.md": (
            key_hex[:32] + "\n  " + key_hex[32:]
        ).encode(),
        "docs/raw.bin": b"prefix" + raw + b"suffix",
        "docs/b64.md": base64.b64encode(raw),
        f"docs/{key_hex}.md": b"# named with the key\n",
        # The public key is meant to ship; it is not a leak.
        "docs/public.md": identity.public_key_hex.encode(),
    }
    for relative, content in variants.items():
        (tmp_path / relative).write_bytes(content)
    manifest = build_manifest(tmp_path, "9.9.9", 0)
    leaks = private_key_leak_paths(
        tmp_path,
        [entry["path"] for entry in manifest["files"]],
        key_hex,
    )
    assert leaks == sorted(
        name for name in variants if name != "docs/public.md"
    )

    # Wired into the CLI: key file safely outside the repo, its
    # contents planted in a walked directory under an innocent
    # name — the cut refuses, prints no key, assembles nothing.
    key_file = tmp_path / "release.key"
    key_file.write_text(key_hex + "\n")
    key_file.chmod(0o600)
    planted = REPO_ROOT / "docs" / "notes-should-not-ship.md"
    planted.write_text(f"backup: {key_hex}\n")
    try:
        result = _run_cli(
            "make_release.py",
            "--out",
            str(tmp_path / "out"),
            "--key-file",
            str(key_file),
            "--skip-frontend-build",
        )
        assert result.returncode != 0
        assert "private release key itself appears" in result.stderr
        assert "docs/notes-should-not-ship.md" in result.stderr
        assert key_hex not in result.stderr + result.stdout
        assert not (tmp_path / "out").exists()
    finally:
        planted.unlink()


def test_unreadable_entries_refuse_by_name_not_crash(
    tmp_path: Path, monkeypatch
) -> None:
    """Unreadable files/directories refuse by name, never crash or skip.

    Regression: a listed file the verifier could not read (mode
    000 in a hostile tarball) crashed verification with a
    PermissionError traceback instead of a named error; the same
    crash hit manifest building, assembly preflight, and the
    private-key scan. Worse, collection walked with rglob, which
    swallows permission errors — an unreadable subdirectory beside
    readable files collected as if it did not exist, and the
    signed manifest blessed a tree missing part of itself.
    """
    from cypherstack import release as release_module

    _fake_tree(tmp_path)
    manifest = build_manifest(tmp_path, "9.9.9", 0)

    def _unreadable(path: Path) -> str:
        raise PermissionError(13, "Permission denied", str(path))

    # Verification names the unreadable listed file.
    monkeypatch.setattr(release_module, "sha256_file", _unreadable)
    errors = verify_release_tree(tmp_path, manifest)
    assert any("unreadable file:" in e for e in errors)

    # Assembly preflight refuses the same way, before wiping.
    out = tmp_path / "out"
    with pytest.raises(ValueError, match="unreadable source file"):
        assemble_release_tree(tmp_path, out, manifest)
    assert not out.exists()

    # Manifest building refuses by name instead of crashing.
    with pytest.raises(ValueError, match="unreadable file"):
        build_manifest(tmp_path, "9.9.9", 0)
    monkeypatch.undo()

    # The private-key scan cannot clear a file it cannot read.
    import builtins

    real_open = builtins.open

    def _bad_open(path, *args, **kwargs):
        if str(path).endswith("SPEC.md"):
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", _bad_open)
    with pytest.raises(ValueError, match="cannot scan docs/SPEC.md"):
        private_key_leak_paths(tmp_path, ["docs/SPEC.md"], "ab" * 32)
    monkeypatch.undo()

    # Collection refuses an unreadable directory instead of
    # silently omitting whatever it holds.
    real_walk = os.walk

    def _walk_with_unreadable(base, onerror=None, **kwargs):
        if Path(base).name == "docs":
            assert onerror is not None
            onerror(
                PermissionError(
                    13, "Permission denied", str(Path(base) / "private")
                )
            )
            yield str(base), [], ["SPEC.md"]
            return
        yield from real_walk(base, onerror=onerror, **kwargs)

    monkeypatch.setattr(os, "walk", _walk_with_unreadable)
    with pytest.raises(
        ValueError, match=r"docs/private \(unreadable directory\)"
    ):
        collect_release_files(tmp_path)
    monkeypatch.undo()

    # A copy failing midway removes the partial tree and refuses
    # by name instead of leaving it publishable behind a traceback.
    real_copyfile = release_module.shutil.copyfile
    calls = {"count": 0}

    def _failing_copyfile(src, dst, **kwargs):
        calls["count"] += 1
        if calls["count"] == 3:
            raise PermissionError(13, "Permission denied", str(src))
        return real_copyfile(src, dst, **kwargs)

    monkeypatch.setattr(
        release_module.shutil, "copyfile", _failing_copyfile
    )
    with pytest.raises(ValueError, match="partial tree was removed"):
        assemble_release_tree(tmp_path, out, manifest)
    assert not out.exists()


def test_collect_refuses_tool_credential_files(tmp_path: Path) -> None:
    """Tool credential files must refuse like ``.env`` does.

    Regression: secret-name matching knew dotenv names, key
    suffixes, and delimited credential words, but not the files
    other tooling actually writes tokens into — ``.npmrc`` (npm
    auth token), ``.pypirc`` (PyPI password/token), ``.netrc``
    (machine passwords), ``kubeconfig`` (cluster client keys and
    tokens), a PuTTY private key (``*.ppk``), or delimited
    ``refresh_token``/``api_token``/``ssh_key``/``signing-key``
    names. Any of them dropped into a walked directory collected
    and would have shipped in the signed release. Innocent
    neighbours (``token-design.md``, ``ssh-guide.md``,
    ``npmrc-guide.md``) still collect.
    """
    _fake_tree(tmp_path)
    for relative in (
        "docs/token-design.md",
        "docs/ssh-guide.md",
        "docs/npmrc-guide.md",
    ):
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    assert "docs/token-design.md" in paths
    assert "docs/ssh-guide.md" in paths
    assert "docs/npmrc-guide.md" in paths

    for relative in (
        "docs/.npmrc",
        "docs/.npmrc.bak",
        "scripts/.pypirc",
        "docs/.netrc",
        "docs/kubeconfig",
        "docs/kubeconfig.yaml",
        "scripts/deploy.ppk",
        "docs/refresh_token.txt",
        "docs/api-token.json",
        "scripts/ssh_key.txt",
        "docs/signing-key.txt",
    ):
        planted = tmp_path / relative
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()


def test_collect_refuses_wallet_recovery_and_key_containers(
    tmp_path: Path,
) -> None:
    """Wallet recovery material must refuse like a private key.

    Regression: secret-name matching knew key suffixes, dotenv
    names, tool credential files, and delimited credential
    words, but not the recovery material a maintainer actually
    keeps beside a project — ``mnemonic.txt``, a
    ``seed-phrase``/``recovery_phrase`` note, ``wallet.dat``,
    ``login.keychain-db`` — nor the remaining key containers
    other tooling writes: an Apple ``.p8`` signing key, an
    ``.ovpn`` profile (which embeds its private key), a legacy
    KeePass ``.kdb``, or a cloud ``service-account.json`` key
    file. Any of them dropped into a walked directory collected
    and would have shipped in the signed release. Innocent
    neighbours (``seed.ts``, ``recovery.md``,
    ``wallet-design.md``, ``phrase-book.md``) still collect:
    ``seed``/``recovery``/``wallet`` alone are not secrets.
    """
    _fake_tree(tmp_path)
    for relative in (
        "docs/seed.ts",
        "docs/recovery.md",
        "docs/wallet-design.md",
        "docs/phrase-book.md",
    ):
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in (
        "docs/seed.ts",
        "docs/recovery.md",
        "docs/wallet-design.md",
        "docs/phrase-book.md",
    ):
        assert relative in paths

    for relative in (
        "docs/mnemonic.txt",
        "docs/seed-phrase.txt",
        "scripts/recovery_phrase.md",
        "docs/wallet.dat",
        "docs/wallet.dat.bak",
        "docs/login.keychain-db",
        "scripts/AuthKey.p8",
        "docs/client.ovpn",
        "docs/passwords.kdb",
        "scripts/service-account.json",
    ):
        planted = tmp_path / relative
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()

def test_collect_refuses_infrastructure_state_and_credentials(
    tmp_path: Path,
) -> None:
    """Infrastructure state/credential files refuse like keys.

    Regression: secret-name matching knew key suffixes, dotenv
    names, tool credential files, and wallet recovery material,
    but not the files infrastructure tooling writes secrets
    into in plaintext — ``terraform.tfstate`` and ``prod.tfvars``
    (state/variable files, backups included), the FIDO-backed
    SSH key names ``id_ed25519_sk``/``id_ecdsa_sk``, ``.htpasswd``
    (password hashes), ``.pgpass`` (database passwords),
    ``.vault-token``, and Kerberos ``*.keytab`` files. Any of
    them dropped into a walked directory collected and would
    have shipped in the signed release. Innocent neighbours
    (``state.md``, ``vars.md``, ``terraform-design.md``,
    ``vault-design.md``) still collect.
    """
    _fake_tree(tmp_path)
    for relative in (
        "docs/state.md",
        "docs/vars.md",
        "docs/terraform-design.md",
        "docs/vault-design.md",
    ):
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in (
        "docs/state.md",
        "docs/vars.md",
        "docs/terraform-design.md",
        "docs/vault-design.md",
    ):
        assert relative in paths

    for relative in (
        "docs/terraform.tfstate",
        "docs/terraform.tfstate.backup",
        "scripts/prod.tfvars",
        "docs/id_ed25519_sk",
        "docs/id_ecdsa_sk",
        "docs/.htpasswd",
        "scripts/.pgpass",
        "docs/.vault-token",
        "scripts/host.keytab",
    ):
        planted = tmp_path / relative
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()


def test_collect_refuses_plural_and_remaining_credential_names(
    tmp_path: Path,
) -> None:
    """Plural credential names must refuse like singulars.

    Regression: the single secret words carried both forms
    (``credentials``, ``secrets``, ``passwords``), but the word
    pairs were singular only, so a ``private_keys/`` directory,
    the ``access_tokens.db`` other tooling writes, or an
    ``api_tokens.txt`` collected and would have shipped while
    ``private_key.txt`` refused. ``bearer_token``/``session_token``
    sat beside the covered token names uncovered, and so did the
    single-word stores ``passphrase.txt``, ``keypair.json``, a
    GPG ``secring.gpg``, and a ``.gnupg`` directory. Innocent
    neighbours (``tokens.md``, ``keys.md``, ``session-design.md``)
    still collect: ``key``/``token`` alone are not secrets.
    """
    _fake_tree(tmp_path)
    for relative in (
        "docs/tokens.md",
        "docs/keys.md",
        "docs/session-design.md",
    ):
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in (
        "docs/tokens.md",
        "docs/keys.md",
        "docs/session-design.md",
    ):
        assert relative in paths

    for relative in (
        "docs/private_keys/notes.md",
        "scripts/access_tokens.db",
        "docs/api_tokens.txt",
        "docs/refresh-tokens.json",
        "docs/seed_phrases.txt",
        "docs/bearer_token.txt",
        "scripts/session_token.txt",
        "docs/passphrase.txt",
        "scripts/keypair.json",
        "docs/secring.gpg",
        "docs/.gnupg/notes.md",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()
        if planted.parent.name in ("private_keys", ".gnupg"):
            planted.parent.rmdir()


def test_collect_refuses_camelcase_credential_names(
    tmp_path: Path,
) -> None:
    """CamelCase credential names must refuse like delimited ones.

    Regression: the secret-word split knew only non-alphanumeric
    delimiters, so ``accessToken.json`` (the cache file other
    tooling writes), ``signingKey.txt``, ``sshKey.txt``, and
    ``seedPhrase.txt`` collected and would have shipped while
    ``access_token.txt`` refused — in a TypeScript-frontend
    project, camelCase is the spelling a stray credential file
    is most likely to carry. The concatenated spellings
    (``accesstoken.txt``) and a numbered copy
    (``access_token2.txt``) escaped the same way. Innocent
    neighbours (``publicKey.txt``, ``tokenDesign.md``,
    ``tokenizer.ts``) still collect.
    """
    _fake_tree(tmp_path)
    for relative in (
        "docs/publicKey.txt",
        "docs/tokenDesign.md",
        "docs/tokenizer.ts",
    ):
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in (
        "docs/publicKey.txt",
        "docs/tokenDesign.md",
        "docs/tokenizer.ts",
    ):
        assert relative in paths

    for relative in (
        "docs/accessToken.json",
        "scripts/myAccessToken.json",
        "docs/accessTokens/notes.md",
        "scripts/signingKey.txt",
        "docs/sshKey.txt",
        "docs/SSHKey.txt",
        "docs/seedPhrase.txt",
        "scripts/serviceAccount.json",
        "docs/refreshToken.txt",
        "docs/accesstoken.txt",
        "scripts/signingkey.txt",
        "docs/access_token2.txt",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()
        if planted.parent.name == "accessTokens":
            planted.parent.rmdir()


def test_collect_refuses_variant_credential_file_names(
    tmp_path: Path,
) -> None:
    """Variant spellings of exact-name credential files must refuse.

    Regression: ``kubeconfig``, ``.netrc``, and ``.htpasswd``
    refused, but ``prod.kubeconfig`` / ``admin.kubeconfig.yaml``
    (kubeconfig as an extension — how cluster exports are
    actually named), the Windows ``_netrc`` spelling curl and git
    read there, and a bare ``htpasswd`` collected and would have
    shipped in a signed release. So did the client config files
    that hold passwords or tokens by design: MySQL
    ``.my.cnf``/``.mylogin.cnf``, libpq ``.pg_service.conf``,
    s3cmd ``.s3cfg``, and rclone's ``rclone.conf``. Innocent
    neighbours (``kube-design.md``, ``mysql-design.md``,
    ``rclone-design.md``) still collect.
    """
    _fake_tree(tmp_path)
    for relative in (
        "docs/kube-design.md",
        "docs/mysql-design.md",
        "docs/rclone-design.md",
    ):
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in (
        "docs/kube-design.md",
        "docs/mysql-design.md",
        "docs/rclone-design.md",
    ):
        assert relative in paths

    for relative in (
        "docs/prod.kubeconfig",
        "docs/admin.kubeconfig.yaml",
        "scripts/_netrc",
        "docs/htpasswd",
        "docs/htpasswd.txt",
        "docs/.my.cnf",
        "scripts/my.cnf",
        "docs/.my.cnf.bak",
        "docs/.mylogin.cnf",
        "docs/.pg_service.conf",
        "scripts/pg_service.conf",
        "docs/.s3cfg",
        "docs/rclone.conf",
        "docs/rclone.conf.bak",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()


def test_collect_refuses_embedded_credential_file_names(
    tmp_path: Path,
) -> None:
    """Exact-name credential files embedded in a longer name refuse.

    Regression: ``id_rsa``/``wallet.dat``/``auth.json`` refused,
    but ``backup_id_rsa`` / ``id_rsa_backup`` (the names a copy
    of an SSH key actually gets), ``old_id_ed25519``,
    ``my-wallet.dat``, ``prod-auth.json``, and
    ``my-rclone.conf`` collected and would have shipped in a
    signed release. So did the dotless spellings ``pgpass.conf``,
    ``vault-token.txt``, ``mylogin.cnf``, ``s3cfg.ini``, and
    ``prod.npmrc``. Innocent neighbours (``dummy.cnf``,
    ``oauth.json``, ``ssh-design.md``, ``docker-design.md``)
    still collect: the embedded name must sit at a
    non-alphanumeric boundary, and the credential directories'
    bare words name topics, not stores.
    """
    _fake_tree(tmp_path)
    for relative in (
        "docs/dummy.cnf",
        "docs/oauth.json",
        "docs/ssh-design.md",
        "docs/docker-design.md",
    ):
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in (
        "docs/dummy.cnf",
        "docs/oauth.json",
        "docs/ssh-design.md",
        "docs/docker-design.md",
    ):
        assert relative in paths

    for relative in (
        "docs/backup_id_rsa",
        "scripts/id_rsa_backup",
        "docs/old_id_ed25519",
        "docs/backup_id_ed25519_sk",
        "scripts/my-wallet.dat",
        "docs/prod-auth.json",
        "docs/my-rclone.conf",
        "scripts/pgpass.conf",
        "docs/vault-token.txt",
        "docs/mylogin.cnf",
        "scripts/s3cfg.ini",
        "docs/prod.npmrc",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()


def test_collect_refuses_cloud_credential_directories(
    tmp_path: Path,
) -> None:
    """Credential directories and containers must refuse.

    Regression: ``.gnupg`` refused, but the sibling credential
    directories other tooling keeps under the home directory —
    ``.ssh``, ``.aws``, ``.azure``, ``.docker`` (its
    ``config.json`` holds registry auth), ``.kube`` — collected
    and would have shipped, as did an ``auth.json``, a legacy
    ``.boto``, and the key containers ``*.jwk``/``*.pkcs12``
    beside the covered ``*.p12``. Innocent neighbours
    (``ssh-design.md``, ``docker-design.md``, ``auth-design.md``)
    still collect.
    """
    _fake_tree(tmp_path)
    for relative in (
        "docs/ssh-design.md",
        "docs/docker-design.md",
        "docs/auth-design.md",
    ):
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in (
        "docs/ssh-design.md",
        "docs/docker-design.md",
        "docs/auth-design.md",
    ):
        assert relative in paths

    for relative in (
        "docs/.ssh/config",
        "docs/.aws/config",
        "scripts/.azure/profile.json",
        "docs/.docker/config.json",
        "docs/.kube/config",
        "scripts/auth.json",
        "docs/auth.json.bak",
        "scripts/.boto",
        "docs/signing.jwk",
        "scripts/client.pkcs12",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()
        if planted.parent.name.startswith("."):
            planted.parent.rmdir()


def test_collect_refuses_histories_and_credential_stores(
    tmp_path: Path,
) -> None:
    """Histories, browser stores, and vault exports must refuse.

    Regression: key files and credential configs refused, but the
    credential stores that are not key files collected and would
    have shipped — shell/REPL/database histories (commands as
    typed, tokens included), ``.curlrc``/``.wgetrc``/``.dockercfg``
    basic-auth configs, browser credential stores (``key4.db``,
    ``logins.json``, ``cookies.sqlite``, ``Login Data``), and
    password-manager exports, the whole vault in one
    usually-plaintext file. Innocent neighbours
    (``history-design.md``, ``browser-history.md``,
    ``export-guide.md``, ``login-design.md``, ``curl-design.md``,
    ``bitwarden-design.md``) still collect.
    """
    _fake_tree(tmp_path)
    for relative in (
        "docs/history-design.md",
        "docs/browser-history.md",
        "docs/export-guide.md",
        "docs/login-design.md",
        "docs/curl-design.md",
        "docs/bitwarden-design.md",
    ):
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in (
        "docs/history-design.md",
        "docs/browser-history.md",
        "docs/export-guide.md",
        "docs/login-design.md",
        "docs/curl-design.md",
        "docs/bitwarden-design.md",
    ):
        assert relative in paths

    for relative in (
        "docs/.bash_history",
        "docs/.zsh_history",
        "scripts/.python_history",
        "docs/.psql_history",
        "scripts/my_bash_history_backup",
        "docs/.curlrc",
        "scripts/.wgetrc",
        "docs/.dockercfg",
        "docs/key4.db",
        "scripts/logins.json",
        "docs/cookies.sqlite",
        "scripts/Login Data",
        "docs/bitwarden_export_2026.json",
        "scripts/lastpass-export.csv",
        "docs/keepass_export.xml",
        "scripts/1password_export.csv",
        "docs/vault.1pux",
        "scripts/vault.agilekeychain",
        "docs/vault.opvault",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()


def test_collect_refuses_application_credential_configs(
    tmp_path: Path,
) -> None:
    """App configs holding secrets by design must refuse.

    Regression: tool credential files refused, but the application
    configs that hold secrets under exact names collected and
    would have shipped — WordPress ``wp-config.php`` (database
    password and salts), Terraform CLI ``.terraformrc``,
    Emacs ``.authinfo``, Talos ``talosconfig``, pip
    ``pip.conf``, Yarn ``.yarnrc.yml``, conda ``.condarc``,
    NuGet ``nuget.config`` — as did the pattern-named
    ``<project>-firebase-adminsdk-<id>.json`` service-account
    key and an OAuth ``token_cache``. Innocent neighbours
    (``terraform-design.md``, ``wordpress-design.md``,
    ``authinfo-design.md``, ``talos-design.md``,
    ``firebase-design.md``, ``pip-design.md``,
    ``yarn-design.md``, ``conda-design.md``,
    ``nuget-design.md``, ``token-design.md``) still collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/terraform-design.md",
        "docs/wordpress-design.md",
        "docs/authinfo-design.md",
        "docs/talos-design.md",
        "docs/firebase-design.md",
        "docs/pip-design.md",
        "docs/yarn-design.md",
        "docs/conda-design.md",
        "docs/nuget-design.md",
        "docs/token-design.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/wp-config.php",
        "scripts/backup-wp-config.php",
        "docs/.terraformrc",
        "scripts/terraform.rc",
        "docs/.authinfo",
        "scripts/authinfo.gpg",
        "docs/talosconfig",
        "scripts/prod.talosconfig",
        "docs/pip.conf",
        "scripts/pip.ini",
        "docs/.yarnrc.yml",
        "scripts/.condarc",
        "docs/nuget.config",
        "scripts/myproject-firebase-adminsdk-abc12.json",
        "docs/token_cache.json",
        "scripts/msal_token_cache.json",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()


def test_collect_refuses_cli_credential_stores(
    tmp_path: Path,
) -> None:
    """Home-directory CLI credential stores must refuse.

    Regression: application credential configs refused, but the
    remaining CLI stores other tooling keeps under exact names
    collected and would have shipped — RubyGems ``.gemrc``
    (API key), classic Yarn ``.yarnrc``, OpenStack
    ``clouds.yaml`` (cloud passwords), OVH ``.ovh.conf``,
    Linode ``.linode-cli``, Firebase CLI
    ``firebase-tools.json`` (OAuth tokens), Maven
    ``settings-security.xml`` (master password), the
    ``.dbt``/``.fly``/``.railway``/``.jfrog``/``.glab-cli``/
    ``.m2`` credential directories beside ``.ssh``/``.aws``,
    and a GNOME ``login.keyring``. Innocent neighbours
    (``gemrc-guide.md``, ``cloud-design.md``, ``railway.md``,
    ``fly-design.md``, ``dbt-design.md``, ``m2-design.md``,
    ``keyring-design.md``, ``settings-design.md``,
    ``linode-design.md``, ``ovh-design.md``) still collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/gemrc-guide.md",
        "docs/cloud-design.md",
        "docs/railway.md",
        "docs/fly-design.md",
        "docs/dbt-design.md",
        "docs/m2-design.md",
        "docs/keyring-design.md",
        "docs/settings-design.md",
        "docs/linode-design.md",
        "docs/ovh-design.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/.gemrc",
        "scripts/my-gemrc",
        "docs/.yarnrc",
        "docs/clouds.yaml",
        "scripts/prod-clouds.yaml",
        "docs/clouds.yaml.bak",
        "docs/.ovh.conf",
        "scripts/.linode-cli",
        "docs/firebase-tools.json",
        "scripts/settings-security.xml",
        "docs/.dbt/profiles.yml",
        "docs/.fly/config.yml",
        "scripts/.railway/config.json",
        "docs/.jfrog/config",
        "scripts/.glab-cli/config.yml",
        "docs/.m2/settings.xml",
        "docs/login.keyring",
        "scripts/default.keyring.bak",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()
        if planted.parent.name.startswith("."):
            planted.parent.rmdir()


def test_collect_refuses_job_named_keys_tokens_and_backup_codes(
    tmp_path: Path,
) -> None:
    """Keys/tokens named for their job must refuse.

    Regression: ``private_key.txt`` and ``access_token.txt``
    refused, but the same secrets named for their job collected
    and would have shipped — a ``deploy_key`` (an SSH private
    key), ``encryption_key``/``hmac_key``/``master_key``, a
    ``github_token``/``gitlab_token``/``ci_token``/
    ``npm_token``/``pypi_token``/``bot_token`` saved under the
    service it unlocks, ``backup_codes`` (the one-time codes
    that bypass a second factor), and ``vault_pass`` (the
    Ansible vault password file), in delimited, camelCase, and
    concatenated spellings. Innocent neighbours
    (``deploy-design.md``, ``encryption-design.md``,
    ``master-design.md``, ``github-design.md``,
    ``backup-design.md``, ``vault-design.md``,
    ``token-design.md``) still collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/deploy-design.md",
        "docs/encryption-design.md",
        "docs/master-design.md",
        "docs/github-design.md",
        "docs/backup-design.md",
        "docs/vault-design.md",
        "docs/token-design.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/deploy_key",
        "scripts/deploy-key.txt",
        "docs/deployKey.txt",
        "docs/encryption-key.txt",
        "scripts/hmac_key.txt",
        "docs/master-key.txt",
        "docs/github-token.txt",
        "scripts/gitlab_token.txt",
        "docs/ci-token.txt",
        "scripts/npm-token.txt",
        "docs/pypi-token.txt",
        "scripts/bot_token.txt",
        "docs/backup-codes.txt",
        "scripts/backup_codes.txt",
        "docs/backupCodes.txt",
        "scripts/vault_pass.txt",
        "docs/vaultpass.txt",
        "docs/deploy_keys/config",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()
        if planted.parent.name == "deploy_keys":
            planted.parent.rmdir()


def test_collect_refuses_plural_secret_words(
    tmp_path: Path,
) -> None:
    """Plural secret words must refuse like their singulars.

    Regression: plural word pairs refused (``private_keys/``,
    ``access_tokens.db``) and some single-word plurals were
    listed by hand (``credentials``, ``secrets``), but the rest
    collected and would have shipped — a ``keystores/``
    directory, a ``mnemonics.txt`` backup, ``keychains/``,
    ``secrings``, ``passwds``, ``htpasswds``, ``kubeconfigs``,
    ``netrcs``, ``gnupgs``, and the GNOME ``keyrings``
    credential-store directory. Innocent neighbours
    (``keyring-design.md``, ``tokenizer.ts``, ``secretary.md``)
    still collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/keyring-design.md",
        "docs/tokenizer.ts",
        "docs/secretary.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/keystores/prod.json",
        "scripts/mnemonics.txt",
        "docs/keychains/login.db",
        "scripts/secrings.gpg",
        "docs/passwds.txt",
        "scripts/htpasswds",
        "docs/kubeconfigs/prod.yaml",
        "scripts/netrcs",
        "docs/gnupgs/pubring.gpg",
        "scripts/keyrings/login.keyring",
        "docs/apikeys.txt",
        "scripts/privatekeys.txt",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()
        if planted.parent.name in {
            "keystores",
            "keychains",
            "kubeconfigs",
            "gnupgs",
            "keyrings",
        }:
            planted.parent.rmdir()



def test_collect_refuses_binary_key_containers(
    tmp_path: Path,
) -> None:
    """Binary key/wallet containers must refuse by suffix.

    Regression: ``*.p8``, ``*.jks``/``*.keystore``, and a GNOME
    ``*.keyring`` refused, but the binary containers beside them
    collected and would have shipped — a PKCS#8 private key
    (``platform.pk8``, the Android platform signing key, and
    ``*.pkcs8``), the Java/BouncyCastle keystores ``*.jceks``
    and ``*.bks``, and a KDE KWallet ``*.kwl``, backups
    included. Their contents are binary, so the armored-block
    content scan cannot see them; the suffix is the only
    signal. Innocent neighbours (``pk8-design.md``,
    ``bks-guide.md``, ``kwl-notes.md``) still collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/pk8-design.md",
        "docs/bks-guide.md",
        "docs/kwl-notes.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/platform.pk8",
        "scripts/signing.pkcs8",
        "docs/store.jceks",
        "scripts/store.bks",
        "docs/kdewallet.kwl",
        "scripts/platform.pk8.bak",
    ):
        planted = tmp_path / relative
        planted.write_bytes(b"\x00binary\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()


def test_collect_refuses_account_rc_files_and_chat_dirs(
    tmp_path: Path,
) -> None:
    """Account rc files and chat-client dirs must refuse.

    Regression: ``.curlrc``/``.wgetrc``/``.gemrc`` refused,
    but the account rc files beside them collected and would
    have shipped — the mail clients ``.fetchmailrc``,
    ``.msmtprc``, ``.mbsyncrc``, ``.offlineimaprc``,
    ``.esmtprc``, and ``.muttrc`` (server passwords by
    design), Alpine's ``.pine-passfile``, the XMPP client
    ``.mcabberrc``, megatools' ``.megarc``, and the token rc
    files ``.databrickscfg``, ``.sentryclirc``, and
    ``.coveralls.yml`` — as did the chat-client directories
    ``.irssi``/``.weechat``/``.hexchat``/``.purple``, whose
    generic inner names hold server passwords. Innocent
    neighbours (``fetchmail-design.md``, ``mutt-design.md``,
    ``irssi.md``, ``weechat.md``, ``purple.md``,
    ``sentry-design.md``, ``databricks-design.md``,
    ``coveralls-design.md``) still collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/fetchmail-design.md",
        "docs/mutt-design.md",
        "docs/irssi.md",
        "docs/weechat.md",
        "docs/purple.md",
        "docs/sentry-design.md",
        "docs/databricks-design.md",
        "docs/coveralls-design.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/.fetchmailrc",
        "scripts/my-fetchmailrc",
        "docs/.msmtprc",
        "docs/.mbsyncrc",
        "scripts/.offlineimaprc",
        "docs/.esmtprc",
        "docs/.muttrc",
        "scripts/.pine-passfile",
        "docs/.mcabberrc",
        "docs/.megarc",
        "scripts/.databrickscfg",
        "docs/.sentryclirc",
        "docs/.coveralls.yml",
        "docs/.irssi/config",
        "scripts/.weechat/sec.conf",
        "docs/.hexchat/servlist.conf",
        "scripts/.purple/accounts.xml",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()
        if planted.parent.name.startswith("."):
            planted.parent.rmdir()


def test_collect_refuses_session_cookies_and_password_hashes(
    tmp_path: Path,
) -> None:
    """Session-cookie and password-hash files must refuse.

    Regression: ``.htpasswd`` and the ``passwd`` word refused,
    but the session-cookie and password-hash files beside them
    collected and would have shipped — git's HTTP cookie jar
    ``.gitcookies``, the X11/ICE session cookies
    ``.Xauthority``/``.ICEauthority``, Apache's ``.htdigest``,
    and a copy of the system ``shadow`` file. Innocent
    neighbours (``shadow-design.md``, ``x11-design.md``,
    ``git-design.md``) still collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/shadow-design.md",
        "docs/x11-design.md",
        "docs/git-design.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/.gitcookies",
        "scripts/my-gitcookies",
        "docs/.Xauthority",
        "docs/.ICEauthority",
        "scripts/.htdigest",
        "docs/.htdigest.bak",
        "docs/shadow",
        "scripts/shadow.txt",
        "docs/etc-shadow",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()


def test_collect_refuses_recovery_codes(tmp_path: Path) -> None:
    """Recovery codes must refuse beside backup codes.

    Regression: ``backup_codes`` and ``recovery_phrase``
    refused, but ``recovery_codes`` — the same one-time
    second-factor codes under the other name services give
    them — collected in delimited, plural, concatenated, and
    camelCase spellings and would have shipped. Innocent
    neighbours (``recovery-design.md``, ``recovery.md``,
    ``code-design.md``) still collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/recovery-design.md",
        "docs/recovery.md",
        "docs/code-design.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/recovery_codes.txt",
        "scripts/recovery-code.txt",
        "docs/recoveryCodes.json",
        "scripts/recoverycodes.txt",
        "docs/my-recovery_codes.bak",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()


def test_collect_refuses_remaining_browser_credential_stores(
    tmp_path: Path,
) -> None:
    """Remaining browser credential stores must refuse.

    Regression: ``key4.db``, ``logins.json``,
    ``cookies.sqlite``, and Chrome's ``Login Data`` refused,
    but the stores beside them collected and would have
    shipped — Chromium's extensionless ``Cookies`` jar, its
    ``Local State`` file (the os_crypt key that decrypts the
    saved logins and cookies), the per-account ``Login Data
    For Account``, the NSS databases ``key3.db``/``cert8.db``/
    ``cert9.db``, and Safari's ``Cookies.binarycookies``.
    Innocent neighbours (``cookies-guide.md``,
    ``cookie-design.md``, ``local-state-design.md``,
    ``key-design.md``, ``cert-design.md``) still collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/cookies-guide.md",
        "docs/cookie-design.md",
        "docs/local-state-design.md",
        "docs/key-design.md",
        "docs/cert-design.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/Cookies",
        "scripts/Cookies.bak",
        "docs/my-cookies",
        "docs/Local State",
        "scripts/Login Data For Account",
        "docs/key3.db",
        "scripts/cert8.db",
        "docs/cert9.db.bak",
        "scripts/Cookies.binarycookies",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()


def test_collect_refuses_vcs_metadata_directories(
    tmp_path: Path,
) -> None:
    """Version-control metadata directories must refuse.

    Regression: the credential directories (``.ssh``, ``.aws``,
    ``.docker``) refused, but a nested checkout copied into a
    walked directory collected and would have shipped — its
    ``.git/config`` remote URLs routinely embed an access token,
    Mercurial's ``.hg/hgrc`` carries auth passwords, and
    Subversion's ``.svn`` plus the ``.subversion`` cache hold
    server passwords (plaintext by default), as does Bazaar's
    ``.bzr`` beside them. Innocent neighbours (``git.md``,
    ``git-design.md``, ``svn-design.md``,
    ``subversion-design.md``, ``mercurial-design.md``) still
    collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/git.md",
        "docs/git-design.md",
        "docs/svn-design.md",
        "docs/subversion-design.md",
        "docs/mercurial-design.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/.git/config",
        "scripts/.git.bak/config",
        "docs/.hg/hgrc",
        "docs/.svn/entries",
        "scripts/.subversion/auth/svn.simple/creds",
        "docs/.bzr/branch.conf",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        # Remove the whole planted metadata directory.
        top = tmp_path / relative.split("/")[0] / relative.split("/")[1]
        shutil.rmtree(top)


def test_collect_refuses_repl_debugger_editor_histories(
    tmp_path: Path,
) -> None:
    """REPL/debugger/editor histories must refuse like shell ones.

    Regression: shell/REPL/database histories (``.bash_history``,
    ``.python_history``, ``.psql_history``) refused, but the
    histories beside them collected and would have shipped —
    R ``.Rhistory``, Octave ``.octave_hist``, gnuplot
    ``.gnuplot_history``, the debuggers'
    ``.gdb_history``/``.lldb_history``, GHCi's ``ghci_history``,
    Julia's ``repl_history.jl``, Elixir's ``.iex_history``,
    less's ``.lesshst``, and Vim's ``.viminfo`` (registers and
    command history, whatever was pasted or typed). Innocent
    neighbours (``history-design.md``, ``vim-design.md``,
    ``gdb-design.md``, ``less-design.md``,
    ``octave-design.md``) still collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/history-design.md",
        "docs/vim-design.md",
        "docs/gdb-design.md",
        "docs/less-design.md",
        "docs/octave-design.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/.Rhistory",
        "scripts/.gdb_history",
        "docs/.lldb_history",
        "docs/.viminfo",
        "scripts/.lesshst",
        "docs/ghci_history",
        "docs/.octave_hist",
        "scripts/.gnuplot_history.bak",
        "docs/repl_history.jl",
        "scripts/.iex_history",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()


def test_collect_refuses_crypto_wallet_directories(
    tmp_path: Path,
) -> None:
    """Crypto wallet/node data directories must refuse.

    Regression: the credential directories (``.ssh``, ``.aws``,
    ``.docker``) refused, but a wallet/node data directory
    copied into a walked directory collected and would have
    shipped — its keys sit under generic inner names no other
    rule sees: Electrum's ``wallets/default_wallet``, Solana's
    ``id.json`` (a bare keypair byte array), IPFS's ``config``
    (identity ``PrivKey`` as bare base64), geth's
    ``geth/nodekey`` under ``.ethereum``, Bitcoin Core's
    ``.cookie`` RPC auth under ``.bitcoin``, and Monero's
    ``.bitmonero`` beside a ``*.keys`` wallet file holding the
    private spend/view keys. Innocent neighbours
    (``bitcoin.md``, ``electrum-design.md``,
    ``ethereum-design.md``, ``solana-design.md``, ``ipfs.md``,
    ``monero-design.md``, ``keys-design.md``) still collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/bitcoin.md",
        "docs/electrum-design.md",
        "docs/ethereum-design.md",
        "docs/solana-design.md",
        "docs/ipfs.md",
        "docs/monero-design.md",
        "docs/keys-design.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/.electrum/wallets/default_wallet",
        "docs/.solana/id.json",
        "scripts/.ipfs/config",
        "docs/.ethereum/geth/nodekey",
        "docs/.bitcoin/.cookie",
        "scripts/.bitmonero/wallet",
        "docs/.electrum.bak/wallets/default_wallet",
        "docs/wallet.keys",
        "scripts/wallet.keys.bak",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        # Remove the whole planted entry.
        top = tmp_path / relative.split("/")[0] / relative.split("/")[1]
        if top.is_dir():
            shutil.rmtree(top)
        else:
            top.unlink()


def test_collect_refuses_browser_profile_directories(
    tmp_path: Path,
) -> None:
    """Browser/mail profile directories must refuse as a whole.

    Regression: only some inner stores refused on their own
    (``logins.json``, ``key4.db``, ``Cookies``, ``Local State``),
    but a copied browser/mail profile collected and would have
    shipped — its history, session, form-history, and mail files
    sit under generic inner names no other rule sees: Firefox's
    ``places.sqlite``/``sessionstore.jsonlz4`` under
    ``.mozilla``, Thunderbird's mail under ``.thunderbird``
    ``ImapMail/``, and Chrome's ``History``/``Current Session``
    under ``google-chrome`` (likewise ``chromium``, Brave's
    ``BraveSoftware``/``Brave-Browser``, ``microsoft-edge``,
    ``vivaldi``, ``opera``, and profile-root backups). Exact
    names only, so innocent neighbours (``google-chrome.md``,
    ``chromium.md``, ``mozilla.md``, ``thunderbird.md``,
    ``firefox.md``, ``brave-design.md``) still collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/google-chrome.md",
        "docs/chromium.md",
        "docs/mozilla.md",
        "docs/thunderbird.md",
        "docs/firefox.md",
        "docs/brave-design.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/.mozilla/firefox/abc.default/places.sqlite",
        "docs/.thunderbird/abc.default/ImapMail/inbox",
        "docs/google-chrome/Default/History",
        "scripts/chromium/Default/Current Session",
        "docs/BraveSoftware/Brave-Browser/Default/History",
        "docs/microsoft-edge/Default/History",
        "scripts/vivaldi/Default/History",
        "docs/opera/History",
        "docs/.mozilla.bak/firefox/abc.default/places.sqlite",
        "docs/google-chrome.bak/Default/History",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        # Remove the whole planted entry.
        top = tmp_path / relative.split("/")[0] / relative.split("/")[1]
        if top.is_dir():
            shutil.rmtree(top)
        else:
            top.unlink()


def test_collect_refuses_network_credential_files(
    tmp_path: Path,
) -> None:
    """Network credential files must refuse beside ``*.ovpn``.

    Regression: an ``*.ovpn`` profile refused because it embeds
    its private key, but the other network configs a node
    operator keeps beside it collected and would have shipped —
    a NetworkManager ``*.nmconnection`` keyfile (Wi-Fi PSK and
    VPN secrets in plaintext), iwd's per-network ``*.psk`` /
    ``*.8021x`` files, the access-point ``hostapd.conf``
    (``wpa_passphrase`` in plaintext), and the Wi-Fi client
    ``wpa_supplicant.conf`` / per-interface
    ``wpa_supplicant-wlan0.conf``. Innocent neighbours
    (``wifi-design.md``, ``network-design.md``,
    ``hostapd-design.md``, ``wpa-design.md``,
    ``psk-design.md``, ``nmconnection-design.md``) still collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/wifi-design.md",
        "docs/network-design.md",
        "docs/hostapd-design.md",
        "docs/wpa-design.md",
        "docs/psk-design.md",
        "docs/nmconnection-design.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/home.nmconnection",
        "docs/home.nmconnection.bak",
        "scripts/MyWifi.psk",
        "scripts/MyWifi.psk.bak",
        "docs/CorpWifi.8021x",
        "docs/hostapd.conf",
        "docs/hostapd.conf.bak",
        "scripts/my-hostapd.conf",
        "docs/wpa_supplicant.conf",
        "docs/wpa_supplicant-wlan0.conf",
        "scripts/my-wpa_supplicant.conf",
    ):
        planted = tmp_path / relative
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()


def test_verify_refuses_listed_secret_looking_files(
    tmp_path: Path,
) -> None:
    """A listed secret-looking name must fail verification.

    Regression: collection refuses secret-looking names, but
    verification only flagged recognizable private-key/credential material,
    so a tree cut any other way listing ``docs/.env`` or
    ``docs/id_rsa`` in its manifest — hashes matching, contents
    carrying no key block — verified clean, blessing exactly the
    publication assembly exists to prevent. A secret-looking
    directory component counts too, and the manifest naming the
    file is already the leak, present or not. Innocent neighbours
    still verify.
    """
    _fake_tree(tmp_path)
    (tmp_path / "docs" / "token-design.md").write_text("# notes\n")
    manifest = build_manifest(tmp_path, "9.9.9", 0)
    assert verify_release_tree(tmp_path, manifest) == []

    for relative in (
        "docs/.env",
        "docs/id_rsa",
        "scripts/credentials.json",
        "docs/.ssh/config",
        "docs/accessToken.json",
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("secret\n")
        forged = dict(manifest)
        forged["files"] = sorted(
            manifest["files"]
            + [
                {
                    "path": relative,
                    "bytes": planted.stat().st_size,
                    "sha256": hashlib.sha256(
                        planted.read_bytes()
                    ).hexdigest(),
                }
            ],
            key=lambda entry: entry["path"],
        )
        errors = verify_release_tree(tmp_path, forged)
        assert any(
            "secret-looking file in release tree" in error
            and relative in error
            for error in errors
        ), errors
        # The manifest naming it is already the leak: removing
        # the file does not make the tree verify clean.
        planted.unlink()
        if planted.parent.name.startswith("."):
            planted.parent.rmdir()
        errors = verify_release_tree(tmp_path, forged)
        assert any(
            "secret-looking file in release tree" in error
            for error in errors
        ), errors


def test_private_key_blocks_refuse_by_content(tmp_path: Path) -> None:
    """An armored private-key block refuses wherever it is pasted.

    Regression: name checks refuse secret-looking names and the
    signing-side scan looks for the release key itself, but any
    other private key pasted into an innocent file (``docs/notes.md``
    as a backup note) collected, hashed, and would have shipped
    inside the signed release, and a tree cut that way verified
    clean. Public-key and certificate blocks still ship. Headers
    are built by concatenation so this shipped test file does not
    itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    begin = "-----BEGIN "
    for innocent in ("PUBLIC KEY", "CERTIFICATE", "PGP PUBLIC KEY BLOCK"):
        notes.write_text(f"{begin}{innocent}-----\nZmFrZQ==\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for header in (
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "PGP PRIVATE KEY BLOCK",
    ):
        notes.write_text(f"# backup\n{begin}{header}-----\nZmFrZQ==\n")
        with pytest.raises(ValueError, match="private-key/credential material"):
            build_manifest(tmp_path, "9.9.9", 0)
    notes.write_text("PuTTY-User-Key" + "-File-2: ssh-ed25519\n")
    with pytest.raises(ValueError, match="private-key/credential material"):
        build_manifest(tmp_path, "9.9.9", 0)

    # Verify side: a hand-built manifest whose hash matches the
    # planted file still must not verify clean, and assembly
    # preflight refuses before wiping anything.
    notes.write_text(f"{begin}OPENSSH PRIVATE KEY-----\nZmFrZQ==\n")
    data = notes.read_bytes()
    manifest = {
        "files": [
            {
                "bytes": len(data),
                "path": "docs/notes.md",
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        ],
        "format": 1,
        "name": "cypherstack",
        "source_date_epoch": 0,
        "version": "9.9.9",
    }
    errors = verify_release_tree(tmp_path, manifest)
    assert any("private-key/credential material" in error for error in errors)
    dest = tmp_path / "out"
    with pytest.raises(ValueError, match="private-key/credential material"):
        assemble_release_tree(tmp_path, dest, manifest)
    assert not dest.exists()


def test_headerless_private_keys_refuse_by_content(tmp_path: Path) -> None:
    """Recognizable headerless private keys refuse wherever pasted.

    Regression: the content scan knew only armored block headers, so
    an age secret key, a BIP32 extended private key, a Nostr nsec,
    or an SSH2/Tectia key pasted into ``docs/notes.md`` collected,
    hashed, and would have shipped inside the signed release. Their
    public counterparts (age recipient, xpub, npub, SSH2 public key)
    still ship. Tokens are built by concatenation so this shipped
    test file does not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "age1" + "q" * 58,
        "xpub" + "9" * 107,
        "npub1" + "q" * 58,
        "---- BEGIN SSH2 PUBLIC KEY ----",
    ):
        notes.write_text(f"# backup\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "AGE-SECRET" + "-KEY-1" + "Q" * 58,
        "xprv" + "9" * 107,
        "zprv" + "9" * 107,
        "tprv" + "9" * 107,
        "nsec1" + "q" * 58,
        "---- BEGIN SSH2 ENCRYPTED " + "PRIVATE KEY ----",
        "---- BEGIN SSH2 " + "PRIVATE KEY ----",
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(ValueError, match="private-key/credential material"):
            build_manifest(tmp_path, "9.9.9", 0)


def test_wireguard_config_keys_refuse_by_content(tmp_path: Path) -> None:
    """A WireGuard private/preshared config line refuses wherever pasted.

    Regression: the content scan knew armored headers and prefixed
    tokens, but a WireGuard key is bare 44-char base64 — only the
    config label in front of it says it is a secret — so a tunnel
    config pasted into ``docs/notes.md`` as a node-operator example
    collected, hashed, and would have shipped inside the signed
    release. The public-key line of the same config still ships.
    Labels are built by concatenation so this shipped test file
    does not itself carry a matching line.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    key = "A" * 43 + "="
    notes.write_text("[Peer]\n" + "Public" + f"Key = {key}\n")
    build_manifest(tmp_path, "9.9.9", 0)

    for label in ("Private", "Preshared"):
        notes.write_text("[Interface]\n" + label + f"Key = {key}\n")
        with pytest.raises(ValueError, match="private-key/credential material"):
            build_manifest(tmp_path, "9.9.9", 0)


def test_comment_headed_secret_keys_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Signify/minisign and Tor onion secret keys refuse by content.

    Regression: a signify/minisign secret key refused by its
    ``.sec`` name and a Tor ``hs_ed25519_secret_key`` by its name,
    but either key pasted into ``docs/notes.md`` — a backup note, a
    Tor guide example — collected, hashed, and would have shipped
    inside the signed release; only their comment/header lines
    name them. The public-key comment/header lines of the same
    formats still ship. Headers are built by concatenation so this
    shipped test file does not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "untrusted comment: minisign " + "public key\nRWSfake\n",
        "untrusted comment: signify " + "public key\nRWSfake\n",
        "== ed25519v1-" + "public: type0 ==\n",
    ):
        notes.write_text(f"# backup\n{innocent}")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "untrusted comment: minisign " + "secret key\nRWRTfake\n",
        "untrusted comment: signify " + "secret key\nRWSfake\n",
        "== ed25519v1-" + "secret: type0 ==\n",
    ):
        notes.write_text(f"# backup\n{token}")
        with pytest.raises(ValueError, match="private-key/credential material"):
            build_manifest(tmp_path, "9.9.9", 0)


def test_credential_tokens_refuse_by_content(tmp_path: Path) -> None:
    """Prefixed credential tokens refuse wherever pasted.

    Regression: name checks refuse a ``github_token`` file and
    the content scan knew private keys, but a forge/registry/
    chat/cloud/payment token pasted into ``docs/notes.md``
    collected, hashed, and would have shipped inside the signed
    release. Publishable and short mentions still ship. Tokens
    are built by concatenation so this shipped test file does
    not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "pk_" + "live_" + "A" * 24,
        "ghp_" + "short",
        "npm_" + "short",
        "AKIA" + "SHORT",
        "token-design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "ghp_" + "A" * 36,
        "gho_" + "A" * 36,
        "github_" + "pat_" + "A" * 82,
        "glpat-" + "A" * 20,
        "npm_" + "A" * 36,
        "pypi-" + "A" * 60,
        "xoxb-" + "1" * 12,
        "AKIA" + "A" * 16,
        "ASIA" + "A" * 16,
        "AIza" + "A" * 35,
        "sk_" + "live_" + "A" * 24,
        "rk_" + "live_" + "A" * 24,
        "tskey-" + "api-" + "A" * 20,
        "tskey-" + "auth-" + "A" * 20,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_credentials_in_large_files_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Credentials refuse in large files too, not only small ones.

    Regression guard for the gated credential search: above a
    size threshold the content scan tries each pattern
    alternative only where its derived gate literal occurs (or,
    for the generic token shapes, inside runs of token
    characters), instead of searching the whole pattern at every
    byte. That must refuse exactly what the full pattern refuses
    — prefixed tokens, tokens whose optional infix is absent,
    generic dotted/colon shapes with no distinctive prefix, and
    the case-insensitive password/authorization forms — while a
    large innocent file still ships. Tokens are built by
    concatenation so this shipped test file does not itself
    carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    filler = "lorem ipsum dolor sit amet\n" * 800
    assert len(filler) > 8192
    notes.write_text(filler + "ghp_" + "short\n")
    build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "ghp_" + "A" * 36,
        "sk-" + "A" * 32,
        "sgp_" + "a" * 40,
        "xoxe-" + "A" * 20,
        "A" * 6 + "." + "B" * 6 + ":" + "C" * 20,
        "a" * 24 + ":" + "b" * 64,
        "A" * 24 + "." + "B" * 6 + "." + "C" * 27,
        "ab:cd." + "a1" * 12,
        ";PASS" + "WORD=hunter2x",
        "AUTHORIZATION: Bearer " + "A" * 24,
        "postgres://user:" + "pass@host/db",
        "-----BEGIN " + "PRIVATE KEY-----",
        "12345678:AA" + "A" * 33,
        "AKIA" + "A" * 16,
    ):
        notes.write_text(filler + token + "\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        assert token not in str(exc.value)


def test_service_credentials_refuse_by_content(tmp_path: Path) -> None:
    """Bot/mail/AI/cloud credentials and passworded DB URLs refuse.

    Regression: the content scan knew forge/registry/chat/cloud
    prefixed tokens, but a chat bot token, a mail API key, an AI
    API key, a cloud API token, a labelled storage/shared-access
    key, or a database URL carrying its password inline pasted
    into ``docs/notes.md`` collected, hashed, and would have
    shipped inside the signed release. Short mentions and the
    passwordless/user-only database URL spellings still ship.
    Tokens are built by concatenation so this shipped test file
    does not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "123456789:" + "AAshort",
        "SG." + "short",
        "sk-" + "short",
        "dop_v1_" + "short",
        "Account" + "Key=short",
        "postgres://db.example.com:5432/app",
        "postgres://user@db.example.com/app",
        "mongodb+srv://cluster.example.net/db",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "123456789:" + "AA" + "A" * 33,
        "SG." + "A" * 22 + "." + "B" * 43,
        "sk-ant-" + "api03-" + "A" * 40,
        "sk-proj-" + "A" * 40,
        "sk-" + "A" * 48,
        "dop_v1_" + "a" * 64,
        "Account" + "Key=" + "A" * 86 + "==",
        "SharedAccess" + "Key=" + "A" * 86 + "==",
        "postgres://user:" + "s3cr3tpass@db.example.com:5432/app",
        "mongodb+srv://user:" + "s3cr3tpass@cluster.example.net/db",
        "redis://default:" + "s3cr3tpass@cache.example.com:6379",
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_bearer_credentials_refuse_by_content(tmp_path: Path) -> None:
    """Webhook URLs, Authorization headers, and JWTs refuse.

    Regression: the content scan knew prefixed tokens and
    passworded database URLs, but a chat webhook URL (whose
    path token is the whole credential), an ``Authorization``
    Bearer/Basic header, or a JSON Web Token pasted into
    ``docs/notes.md`` collected, hashed, and would have shipped
    inside the signed release. Placeholders, short mentions,
    and a single JWT segment still ship. Tokens are built by
    concatenation so this shipped test file does not itself
    carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "https://discord.com/api/webhooks/" + "<id>/<token>",
        "https://hooks.slack.com/services/" + "T000/B000/short",
        "Authorization: Bearer " + "<token>",
        "Authorization: Basic " + "short",
        "eyJ" + "a" * 20,
        "webhook-design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "https://discord.com/api/webhooks/"
        + "123456789012345678"
        + "/"
        + "A" * 68,
        "https://canary.discordapp.com/api/webhooks/"
        + "123456789012345678"
        + "/"
        + "A" * 68,
        "https://hooks.slack.com/services/"
        + "T"
        + "A" * 8
        + "/B"
        + "B" * 8
        + "/"
        + "C" * 24,
        "Authorization: Bearer " + "A" * 40,
        "authorization: basic " + "QWxhZGRpbjpvcGVuIHNlc2FtZQ==".replace(
            " ", ""
        ),
        "eyJ" + "a" * 20 + ".eyJ" + "b" * 20 + "." + "c" * 43,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_saas_oauth_tokens_refuse_by_content(tmp_path: Path) -> None:
    """SaaS/OAuth prefixed tokens refuse wherever pasted.

    Regression: the content scan knew forge/registry/service/
    bearer credentials, but a model-hub, issue-tracker,
    storefront, design-tool, backend, AI-inference,
    container-registry, or mail-service API token, or an OAuth
    access token, client secret, or refresh token pasted into
    ``docs/notes.md`` collected, hashed, and would have shipped
    inside the signed release. Short prefix mentions still
    ship. Tokens are built by concatenation so this shipped
    test file does not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "hf_" + "short",
        "lin_api_" + "short",
        "shpat_" + "short",
        "ya29." + "short",
        "GOCSPX-" + "short",
        "1//0" + "short",
        "oauth-design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "hf_" + "A" * 34,
        "lin_api_" + "A" * 40,
        "shpat_" + "a" * 32,
        "shpca_" + "a" * 32,
        "shppa_" + "a" * 32,
        "shpss_" + "a" * 32,
        "figd_" + "A" * 40,
        "sbp_" + "a" * 40,
        "gsk_" + "A" * 52,
        "dckr_pat_" + "A" * 27,
        "xkeysib-" + "a" * 64,
        "ya29." + "A" * 40,
        "GOCSPX-" + "A" * 28,
        "1//0" + "A" * 40,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_private_key_named_into_path_refuses(tmp_path: Path) -> None:
    """A recognizable key named into a path refuses, redacted.

    Regression: the content scan read file bytes only, so a token
    named into a file or directory (``docs/xprv….md`` with
    innocent contents) collected, entered the signed manifest,
    and verified clean — publishing the key in every tree
    listing. The path is now scanned with the same patterns, and
    reports redact the match so refusing does not re-publish it.
    Public counterparts named into a path still ship. Tokens are
    built by concatenation so this shipped test file does not
    itself carry one.
    """
    _fake_tree(tmp_path)
    public = tmp_path / "docs" / ("xpub" + "9" * 107 + ".md")
    public.write_text("innocent\n")
    build_manifest(tmp_path, "9.9.9", 0)
    public.unlink()

    for relative in (
        Path("docs") / ("xprv" + "9" * 107 + ".md"),
        Path("docs") / ("nsec1" + "q" * 58) / "notes.md",
        Path("docs") / ("AGE-SECRET" + "-KEY-1" + "Q" * 58 + ".md"),
    ):
        planted = tmp_path / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("innocent\n")
        # The age name also trips the secret-name check first;
        # either refusal is loud and redacted.
        with pytest.raises(
            ValueError, match="private-key/credential material|looks like a secret"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the key.
        assert "9" * 40 not in str(exc.value)
        assert "q" * 40 not in str(exc.value)
        assert "Q" * 40 not in str(exc.value)
        assert "<redacted-private-key>" in str(exc.value)

        # Verify and assembly preflight refuse a hand-built
        # manifest over the same tree, also redacted.
        data = planted.read_bytes()
        manifest = {
            "files": [
                {
                    "bytes": len(data),
                    "path": relative.as_posix(),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            ],
            "format": 1,
            "name": "cypherstack",
            "source_date_epoch": 0,
            "version": "9.9.9",
        }
        errors = verify_release_tree(tmp_path, manifest)
        assert any("private-key/credential material" in error for error in errors)
        assert all("9" * 40 not in error for error in errors)
        assert all("q" * 40 not in error for error in errors)
        dest = tmp_path / "out"
        with pytest.raises(ValueError, match="private-key/credential material") as exc:
            assemble_release_tree(tmp_path, dest, manifest)
        assert "9" * 40 not in str(exc.value)
        assert not dest.exists()
        planted.unlink()
        if planted.parent.name.startswith(("nsec1",)):
            planted.parent.rmdir()


def test_collect_refuses_other_ecosystem_signing_keys(
    tmp_path: Path,
) -> None:
    """Other ecosystems' signing keys must refuse beside ``*.ppk``.

    Regression: a PuTTY ``*.ppk`` and an Apple ``*.p8`` refused,
    but the signing keys a maintainer of a signed release keeps
    beside them collected and would have shipped — a
    signify/minisign secret key ``<name>.sec`` beside its
    ``<name>.pub``, a GPG revocation certificate
    ``<fingerprint>.rev`` (whoever holds one can revoke the
    release key), and the Android/Flutter ``key.properties``
    holding the keystore passwords in plaintext. Innocent
    neighbours (``sec-design.md``, ``rev-design.md``,
    ``key-properties-guide.md``, ``properties-design.md``)
    still collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/sec-design.md",
        "docs/rev-design.md",
        "docs/key-properties-guide.md",
        "docs/properties-design.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/release.sec",
        "docs/release.sec.bak",
        "scripts/minisign.sec",
        "docs/revoke.rev",
        "docs/release-key.rev.bak",
        "docs/key.properties",
        "docs/key.properties.bak",
        "scripts/my-key.properties",
    ):
        planted = tmp_path / relative
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()


def test_collect_refuses_authenticator_vault_backups(
    tmp_path: Path,
) -> None:
    """Authenticator vault backups must refuse beside backup codes.

    Regression: ``backup_codes.txt`` and ``recovery_codes.txt``
    refused, but the second factor itself collected and would
    have shipped — a 2FAS ``*.2fas`` backup, an Authenticator
    Pro ``*.authpro`` export, an Aegis vault/backup, an andOTP
    backup, a FreeOTP token export, TOTP/OTP seed and
    authenticator/2FA backup files, and a wallet
    ``seed_backup``. Whoever holds one mints valid codes
    forever, which is stronger than a one-time backup code.
    Innocent neighbours (``totp-design.md``,
    ``authenticator-design.md``, ``backup-design.md``,
    ``seed-design.md``, ``aegis-design.md``,
    ``2fa-design.md``, ``otp-design.md``) still collect.
    """
    _fake_tree(tmp_path)
    innocents = (
        "docs/totp-design.md",
        "docs/authenticator-design.md",
        "docs/backup-design.md",
        "docs/seed-design.md",
        "docs/aegis-design.md",
        "docs/2fa-design.md",
        "docs/otp-design.md",
    )
    for relative in innocents:
        (tmp_path / relative).write_text("# notes\n")
    paths = [p.as_posix() for p in collect_release_files(tmp_path)]
    for relative in innocents:
        assert relative in paths

    for relative in (
        "docs/backup.2fas",
        "docs/backup.2fas.bak",
        "docs/vault.authpro",
        "docs/vault.authpro.bak",
        "docs/aegis-backup.json",
        "docs/aegis-vault.json",
        "docs/andotp-backup.json",
        "docs/freeotp-tokens.xml",
        "docs/totp-seed.txt",
        "docs/totp_backup.json",
        "docs/otp-seed.txt",
        "docs/authenticator-backup.json",
        "docs/authenticatorSeed.txt",
        "docs/2fa-backup.json",
        "docs/2fa-seeds.txt",
        "docs/seed-backup.txt",
        "docs/totpseed.txt",
    ):
        planted = tmp_path / relative
        planted.write_text("secret\n")
        with pytest.raises(ValueError, match="looks like a secret"):
            collect_release_files(tmp_path)
        planted.unlink()


def test_platform_tokens_refuse_by_content(tmp_path: Path) -> None:
    """Platform/deploy prefixed tokens refuse wherever pasted.

    Regression: the content scan knew forge/registry/service/
    bearer/SaaS credentials, but a secrets-manager, config-
    service, deploy-platform, data-platform, chat app-level,
    observability, error-tracking, issue-tracker, password-
    manager service, forge runner/deploy, or notes-workspace
    token pasted into ``docs/notes.md`` collected, hashed, and
    would have shipped inside the signed release. Short prefix
    mentions still ship. Tokens are built by concatenation so
    this shipped test file does not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "hvs." + "short",
        "dp.st." + "short",
        "fm1_" + "short",
        "rnd_" + "short",
        "nfp_" + "short",
        "HRKU-" + "short",
        "dapi" + "short",
        "xapp-" + "short",
        "glsa_" + "short",
        "sntrys_" + "short",
        "ATATT3xFfGF0" + "short",
        "ops_eyJ" + "short",
        "glrt-" + "short",
        "ntn_" + "short",
        "platform-design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "hvs." + "A" * 24,
        "hvb." + "A" * 24,
        "dp.st." + "A" * 43,
        "dp.sa." + "A" * 43,
        "dp.pt." + "A" * 43,
        "fm1_" + "A" * 40,
        "fo1_" + "A" * 40,
        "fu1_" + "A" * 40,
        "rnd_" + "A" * 32,
        "nfp_" + "A" * 40,
        "HRKU-" + "a" * 8 + "-" + "a" * 4 + "-" + "a" * 4
        + "-" + "a" * 4 + "-" + "a" * 12,
        "dapi" + "a" * 32,
        "xapp-1-A" + "0" * 10 + "-" + "0" * 12 + "-" + "a" * 64,
        "glsa_" + "A" * 32 + "_" + "a" * 8,
        "sntrys_eyJ" + "A" * 40,
        "ATATT3xFfGF0" + "A" * 40,
        "ops_eyJ" + "A" * 40,
        "glrt-" + "A" * 20,
        "gldt-" + "A" * 20,
        "glsoat-" + "A" * 20,
        "ntn_" + "A" * 40,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_payment_commerce_secrets_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Payment/commerce prefixed secrets refuse wherever pasted.

    Regression: the content scan knew the live payment
    secret/restricted key, but a webhook signing secret, a
    point-of-sale access token or application secret, a shop
    consumer key or secret, a billing-platform API key, or a
    gateway access token pasted into ``docs/notes.md``
    collected, hashed, and would have shipped inside the
    signed release — the webhook secret alone lets its holder
    forge payment events the maintainer's server trusts.
    Short prefix mentions and a non-hex shop body still ship.
    Secrets are built by concatenation so this shipped test
    file does not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "whsec_" + "short",
        "sq0atp-" + "short",
        "sq0csp-" + "short",
        "ck_" + "a" * 20,
        "cs_" + "g" * 40,
        "pdl_live_apikey_" + "short",
        "access_token$production$" + "short",
        "payment-design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "whsec_" + "A" * 32,
        "sq0atp-" + "A" * 22,
        "sq0csp-" + "A" * 43,
        "ck_" + "a" * 40,
        "cs_" + "a" * 40,
        "pdl_live_apikey_" + "A" * 30,
        "pdl_sdbx_apikey_" + "A" * 30,
        "access_token$production$" + "a" * 16 + "$" + "a" * 32,
        "access_token$sandbox$" + "a" * 16 + "$" + "a" * 32,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the secret.
        assert token not in str(exc.value)


def test_developer_service_tokens_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Developer-service prefixed tokens refuse wherever pasted.

    Regression: the content scan knew the SaaS, platform, and
    payment tokens, but a model-hosting or mail-service API
    key, a database-platform token, a code-analysis or
    code-search token, a spreadsheet-service personal access
    token, a notes-workspace legacy integration secret, or an
    analytics personal API key pasted into ``docs/notes.md``
    collected, hashed, and would have shipped inside the
    signed release — the database password alone hands its
    holder the maintainer's database. Short prefix mentions,
    a non-hex code-analysis body, and the analytics public
    project key still ship. Tokens are built by concatenation
    so this shipped test file does not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "r8_" + "short",
        "re_" + "short",
        "pscale_tkn_" + "short",
        "pscale_pw_" + "short",
        "squ_" + "g" * 40,
        "sgp_" + "short",
        "pat" + "A" * 14 + "." + "g" * 64,
        "secret_" + "short",
        "phc_" + "A" * 43,
        "developer-service design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "r8_" + "A" * 37,
        "re_" + "A" * 32,
        "pscale_tkn_" + "A" * 30,
        "pscale_pw_" + "A" * 30,
        "pscale_oauth_" + "A" * 30,
        "squ_" + "a" * 40,
        "sqa_" + "a" * 40,
        "sqp_" + "a" * 40,
        "sgp_" + "a" * 40,
        "sgp_local_" + "a" * 40,
        "pat" + "A" * 14 + "." + "a" * 64,
        "secret_" + "A" * 43,
        "phx_" + "A" * 43,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_communication_service_tokens_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Communication-service tokens refuse wherever pasted.

    Regression: the content scan knew the numeric chat bot
    token, the chat webhook URL, and the workspace token,
    but a telephony API key, a mail-service private key, a
    mailing-list API key, a chat bot token in its three
    dotted segments, or a chat config token pasted into
    ``docs/notes.md`` collected, hashed, and would have
    shipped inside the signed release — the bot token alone
    lets its holder act as the maintainer's bot. Short
    prefix mentions, non-hex bodies, a two-segment bot-token
    mention, and the mail-service public key still ship.
    Tokens are built by concatenation so this shipped test
    file does not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "SK" + "g" * 32,
        "SK" + "a" * 20,
        "key-" + "short",
        "pubkey-" + "a" * 32,
        "g" * 32 + "-us14",
        "A" * 26 + "." + "B" * 6,
        "xoxe-" + "short",
        "communication-service design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "SK" + "a" * 32,
        "key-" + "a1" * 16,
        "key-" + "a" * 32 + "-" + "b" * 8 + "-" + "c" * 8,
        "a" * 32 + "-us14",
        "A" * 26 + "." + "B" * 6 + "." + "C" * 38,
        "xoxe.xoxp-1-" + "A" * 30,
        "xoxe-1-" + "A" * 30,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_ai_search_service_tokens_refuse_by_content(
    tmp_path: Path,
) -> None:
    """AI/search-service tokens refuse wherever pasted.

    Regression: the content scan knew the model-hosting and
    AI-inference keys, but an answer-engine, web-search,
    web-scraping, embedding, automation, or vector-database
    API key pasted into ``docs/notes.md`` collected, hashed,
    and would have shipped inside the signed release — each
    lets its holder spend the maintainer's quota and read
    what the account can read. Short prefix mentions and a
    non-hex scraping-key body still ship. Tokens are built
    by concatenation so this shipped test file does not
    itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "pplx-" + "short",
        "tvly-" + "short",
        "fc-" + "g" * 32,
        "fc-" + "a" * 20,
        "jina_" + "short",
        "apify_api_" + "short",
        "pcsk_" + "short",
        "AI/search-service design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "pplx-" + "A1" * 24,
        "tvly-" + "a1" * 16,
        "tvly-dev-" + "a1" * 16,
        "fc-" + "0123456789abcdef" * 2,
        "jina_" + "A1" * 20,
        "apify_api_" + "A1" * 18,
        "pcsk_" + "A1" * 20,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_ci_infrastructure_service_tokens_refuse_by_content(
    tmp_path: Path,
) -> None:
    """CI/infrastructure-service tokens refuse wherever pasted.

    Regression: the content scan knew the forge personal and
    runner tokens, but a build-service API token, a forge
    repository access token, a package-registry API key, an
    API-platform key, a feature-flag key, or an
    infrastructure-state token pasted into ``docs/notes.md``
    collected, hashed, and would have shipped inside the
    signed release — each lets its holder run builds, publish
    packages, or change infrastructure as the maintainer.
    Short prefix mentions and non-hex fixed-shape bodies
    still ship. Tokens are built by concatenation so this
    shipped test file does not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "bkua_" + "short",
        "CCIPAT_" + "short",
        "ATCTT3xFfGN0" + "short",
        "rubygems" + "g" * 48,
        "rubygems" + "a" * 20,
        "oy2a" + "short",
        "PMAK-" + "g" * 24 + "-" + "g" * 34,
        "sdk-" + "g" * 40,
        "api-" + "a" * 20,
        "mob-" + "short",
        "A1" * 7 + ".atlasv1." + "short",
        "pul-" + "g" * 40,
        "CI/infrastructure-service design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "bkua_" + "A1" * 20,
        "CCIPAT_" + "A1" * 20,
        "ATCTT3xFfGN0" + "A1" * 15,
        "rubygems" + "0123456789abcdef" * 3,
        "oy2a" + "a1" * 22,
        "PMAK-" + "0123456789abcdef" + "01234567"
        + "-" + "0123456789abcdef" * 2 + "01",
        "sdk-" + "0123456789abcdef" * 2 + "01234567",
        "api-" + "0123456789abcdef" * 2 + "01234567",
        "mob-" + "0123456789abcdef" * 2 + "01234567",
        "A1" * 7 + ".atlasv1." + "A1" * 35,
        "pul-" + "0123456789abcdef" * 2 + "01234567",
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)

def test_connection_string_passwords_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Connection-string passwords refuse wherever pasted.

    Regression: the content scan knew a database URL with its
    password inline only under a handful of schemes, so the
    same password under another database, queue, or directory
    scheme — or as the labelled segment of a semicolon
    connection string or a JDBC query string — pasted into
    ``docs/notes.md`` collected, hashed, and would have
    shipped inside the signed release, handing every reader
    the maintainer's database. Passwordless and user-only
    URLs, an empty labelled value, and masked/placeholder
    values still ship. Strings are built by concatenation so
    this shipped test file does not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    secret = "s3" + "cret-value"
    for innocent in (
        "cockroachdb://app@db.example/app",
        "cockroachdb://db.example/app",
        "ldaps://directory.example",
        "Server=db.example;Database=app;Password" + "=;",
        "Server=db.example;Password" + "=<your-password>;",
        "Server=db.example;Password" + "=****;",
        "connection-string design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "cockroachdb://app:" + secret + "@db.example/app",
        "sqlserver://app:" + secret + "@db.example/app",
        "mssql+pyodbc://app:" + secret + "@db.example/app",
        "oracle://app:" + secret + "@db.example:1521/svc",
        "cassandra://app:" + secret + "@db.example/keyspace",
        "neo4j://app:" + secret + "@db.example:7687",
        "bolt://app:" + secret + "@db.example:7687",
        "clickhouse://app:" + secret + "@db.example/app",
        "snowflake://app:" + secret + "@acct.example/app",
        "couchdb://app:" + secret + "@db.example/app",
        "ldap://cn=admin,dc=example:" + secret + "@dir.example",
        "ldaps://app:" + secret + "@dir.example",
        "mqtt://app:" + secret + "@broker.example:8883",
        "mqtts://app:" + secret + "@broker.example:8883",
        "nats://app:" + secret + "@queue.example:4222",
        "stomp://app:" + secret + "@queue.example:61613",
        "Server=db.example;Database=app;User Id=sa;Password"
        + "="
        + secret
        + ";",
        "Data Source=db.example;Pwd" + "=" + secret + ";",
        "jdbc:postgresql://db.example/app?user=app&password"
        + "="
        + secret,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the password.
        assert secret not in str(exc.value)


def test_long_credentials_crossing_scan_boundary_refuse(
    tmp_path: Path,
) -> None:
    """Long credentials crossing the scan chunk boundary refuse.

    Regression: the content scan streamed files in 1 MiB
    chunks with a 512-byte overlap tail. Most patterns match
    at their minimum length, but a JSON Web Token completes
    only at its signature segment and a database URL only at
    the ``@`` after the password, so either one with a
    kilobyte-scale payload/password positioned across the
    boundary matched in neither window — the first held no
    complete structure and the tail had dropped the start —
    and shipped inside the signed release. Innocent long
    strings crossing the same boundary (a single JWT segment,
    a passwordless URL with a long user name) still ship.
    Strings are built by concatenation so this shipped test
    file does not itself carry a credential.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    chunk = 1024 * 1024

    def crossing(token: str) -> bytes:
        # The token starts 1,000 bytes before the boundary, so
        # its completing structure lands in the next chunk.
        prefix = (b"word " * (chunk // 5))[: chunk - 1001]
        return prefix + b"\n" + token.encode() + b"\n"

    for innocent in (
        "eyJ" + "b" * 2000,
        "postgres://" + "a" * 2000 + "@db.example/app",
    ):
        notes.write_bytes(crossing(innocent))
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "eyJ" + "a" * 20 + ".eyJ" + "b" * 2000 + "." + "c" * 43,
        "postgres://app:" + "s" * 2000 + "@db.example/app",
    ):
        notes.write_bytes(crossing(token))
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential.
        assert token not in str(exc.value)


def test_model_platform_tokens_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Model-platform tokens refuse wherever pasted.

    Regression: the content scan knew the AI/search-service
    keys, but a chat-model API key, an inference API key, a
    tracing-platform secret or personal token, a
    voice-synthesis API key, or an embedding API key pasted
    into ``docs/notes.md`` collected, hashed, and would have
    shipped inside the signed release — each lets its holder
    spend the maintainer's model quota or read the traces
    beside it. Short prefix mentions and non-hex
    fixed-shape bodies still ship. Tokens are built by
    concatenation so this shipped test file does not itself
    carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "xai-" + "short",
        "csk-" + "short",
        "fw_" + "short",
        "lsv2_sk_" + "g" * 32 + "_" + "g" * 10,
        "lsv2_pt_" + "a" * 20,
        "sk_" + "g" * 31,
        "sk_" + "a" * 20,
        "pa-" + "short",
        "model-platform design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "xai-" + "A1" * 30,
        "csk-" + "A1" * 24,
        "fw_" + "A1" * 20,
        "lsv2_sk_" + "0123456789abcdef" * 2 + "_" + "0123456789",
        "lsv2_pt_" + "0123456789abcdef" * 2 + "_" + "0123456789",
        "sk_" + "0123456789abcdef" * 3,
        "pa-" + "A1" * 22,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_business_service_tokens_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Business-service tokens refuse wherever pasted.

    Regression: the content scan knew the model-platform
    keys, but an observability user key, license key,
    agent token, or ingest key, a CRM private-app token, a
    mapping secret token, a media-service private key, an
    auth-service secret, a form-service token, or a
    media-cloud URL carrying its secret inline pasted into
    ``docs/notes.md`` collected, hashed, and would have
    shipped inside the signed release. Short prefix
    mentions, non-hex fixed-shape bodies, the mapping
    public token, and the credential-free media-cloud URL
    still ship. Tokens are built by concatenation so this
    shipped test file does not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "NRAK-" + "short",
        "NRAL-" + "g" * 42,
        "dt0c01." + "short" + "." + "short",
        "hcaik_" + "short",
        "pat-na1-" + "g" * 8 + "-" + "g" * 4 + "-" + "g" * 4
        + "-" + "g" * 4 + "-" + "g" * 12,
        "pk.eyJ1Ijoi" + "A1" * 20 + ".signaturepart" + "B2" * 10,
        "private_" + "short",
        "secret-live-" + "short",
        "tfp_" + "short",
        "cloudinary://" + "mycloud",
        "business-service design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "NRAK-" + "A1" * 14,
        "NRAL-" + "a1" * 21,
        "dt0c01." + "A1" * 12 + "." + "B2" * 32,
        "hcaik_" + "a1" * 29,
        "pat-na1-" + "01234567-89ab-cdef-0123-456789abcdef",
        "sk.eyJ1Ijoi" + "A1" * 20 + ".signaturepart" + "B2" * 10,
        "private_" + "A1" * 15 + "=",
        "secret-live-" + "A1" * 20,
        "tfp_" + "A1" * 22,
        "cloudinary://123456789012345:" + "s3cr3tvalue" + "@mycloud",
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_operator_messaging_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Operator/messaging credentials refuse wherever pasted.

    Regression: the content scan knew the business-service
    tokens, but a VPN static-key block (its armored header
    names no private key), an authenticator enrolment URL
    carrying its shared secret inline, a chat access token,
    a realtime-messaging secret key, a file-sync access
    token, a content-platform personal access token, a
    social access token, a push-notification server key,
    or a team/group chat webhook URL pasted into
    ``docs/notes.md`` collected, hashed, and would have
    shipped inside the signed release. Short prefix
    mentions, the realtime publish/subscribe keys, and the
    credential-free spellings still ship. Tokens are built
    by concatenation so this shipped test file does not
    itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "-----BEGIN " + "CERTIFICATE-----",
        "otpauth://totp/Example:alice?issuer=Example",
        "otpauth://totp/Example:alice?secret=" + "SHORT",
        "syt_" + "short",
        "pub-c-" + "01234567-89ab-cdef-0123-456789abcdef",
        "sub-c-" + "01234567-89ab-cdef-0123-456789abcdef",
        "sl." + "short",
        "CFPAT-" + "short",
        "EAA" + "short",
        "AAAA" + "A1B2C3D" + ":APA91b" + "short",
        "https://contoso.webhook.office.com/",
        "https://chat.googleapis.com/v1/spaces/AAAA1234567"
        "/messages",
        "operator/messaging design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "-----BEGIN OpenVPN Static " + "key V1-----",
        "otpauth://totp/Example:alice?secret="
        + "JBSWY3DPEHPK3PXP" * 2
        + "&issuer=Example",
        "syt_YWxpY2U_" + "A1" * 12 + "_AbCdEf",
        "sec-c-" + "01234567-89ab-cdef-0123-456789abcdef",
        "sl.B" + "A1" * 60,
        "CFPAT-" + "A1" * 22,
        "EAA" + "A1" * 60,
        "AAAA" + "A1B2C3D" + ":APA91b" + "B2" * 60,
        "https://contoso.webhook.office.com/webhookb2/"
        + "01234567-89ab-cdef-0123-456789abcdef"
        + "@01234567-89ab-cdef-0123-456789abcdef"
        + "/IncomingWebhook/" + "a1" * 16
        + "/01234567-89ab-cdef-0123-456789abcdef",
        "https://chat.googleapis.com/v1/spaces/AAAA1234567"
        "/messages?key=" + "A1" * 20 + "&token=" + "B2" * 20,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_payment_access_tokens_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Payment-access tokens refuse wherever pasted.

    Regression: the content scan knew the operator/messaging
    credentials, but a test-mode payment secret/restricted
    key beside the live one, a wallet OAuth access token, a
    point-of-sale personal access token, a gateway secret or
    encryption key, a profile API key or organization access
    token, a marketplace access token, a billing API key, a
    legacy gateway API key, a checkout secret key, or a
    checkout session secret pasted into ``docs/notes.md``
    collected, hashed, and would have shipped inside the
    signed release. Short prefix mentions and the
    public/encryption counterparts still ship. Tokens are
    built by concatenation so this shipped test file does
    not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "pk_live_" + "A1" * 16,
        "pk_test_" + "A1" * 16,
        "pk_sbox_" + "A1" * 16,
        "FLWPUBK-" + "A1" * 16 + "-X",
        "FLWPUBK_TEST-" + "a1" * 16 + "-X",
        "ek_test_" + "a1" * 10,
        "APP_USR-" + "short",
        "$aact_prod_" + "short",
        "live_" + "short",
        "test_" + "short",
        "access_" + "short",
        "A21AA" + "short",
        "sq0idp-" + "short",
        "sk_sbox_" + "short",
        "sek_" + "short",
        "ak_test_" + "short",
        "payment-access design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "sk_test_" + "A1" * 16,
        "rk_test_" + "A1" * 16,
        "A21AA" + "A1" * 40,
        "sq0idp-" + "A1" * 16,
        "FLWSECK-" + "A1" * 16 + "-X",
        "FLWSECK_TEST-" + "a1" * 16 + "-X",
        "FLWSECK_TEST" + "a1b2c3d4e5f6",
        "live_" + "A1" * 15,
        "test_" + "A1" * 15,
        "access_" + "A1" * 20,
        "APP_USR-1585551492-030918-" + "a1" * 16 + "-2880736",
        "TEST-1585551492-030918-" + "a1" * 16 + "-2880736",
        "$aact_prod_" + "A1" * 20,
        "$aact_hmlg_" + "A1" * 20,
        "ak_live_" + "a1" * 10,
        "ak_test_" + "a1" * 10,
        "sk_" + "A1" * 13,
        "sk_sbox_" + "A1" * 13,
        "sek_" + "A1" * 20,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_workspace_app_service_tokens_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Workspace/app-service tokens refuse wherever pasted.

    Regression: the content scan knew the payment-access
    tokens, but a task-workspace personal token or a
    marketing-platform private key, a board-service API
    token, a scheduling API key, a serverless-database API
    key, a market-data API key, a mail-service API key, a
    publishing-platform admin key, a CRM refresh or access
    token, a streaming OAuth token, an automation webhook
    URL, a cloud session token, a realtime-collaboration
    secret key, or an internal-tool API token pasted into
    ``docs/notes.md`` collected, hashed, and would have
    shipped inside the signed release. Short prefix
    mentions, non-hex fixed-shape bodies, and the
    publishable/public counterparts still ship. Tokens are
    built by concatenation so this shipped test file does
    not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "pk_live_" + "A1" * 16,
        "pk_test_" + "A1" * 16,
        "pk_" + "short",
        "ATTA" + "short",
        "ATTA" + "g1" * 32,
        "cal_live_" + "short",
        "xau_" + "short",
        "CG-" + "short",
        "mlsn." + "short",
        "g1" * 12 + ":" + "h2" * 32,
        "1000." + "g1" * 16 + "." + "h2" * 16,
        "00D" + "short",
        "oauth:" + "short",
        "https://hooks.zapier.com/hooks/catch/" + "short",
        "FQoGZXIvYXdz" + "short",
        "sk_prod_" + "short",
        "pk_prod_" + "A1" * 16,
        "retool_ak_" + "short",
        "workspace/app-service design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "pk_" + "A1" * 16,
        "pk_" + "a1" * 17,
        "ATTA" + "a1" * 32,
        "cal_live_" + "A1" * 16,
        "xau_" + "A1" * 16,
        "CG-" + "A1" * 16,
        "mlsn." + "a1" * 16,
        "a1" * 12 + ":" + "b2" * 32,
        "1000." + "a1" * 16 + "." + "b2" * 16,
        "00D" + "A1" * 6 + "!AQ" + "A1" * 20,
        "oauth:" + "a1" * 15,
        "https://hooks.zapier.com/hooks/catch/" + "1234567/abcdefg/",
        "FQoGZXIvYXdz" + "A1" * 40,
        "sk_prod_" + "A1" * 16,
        "sk_dev_" + "A1" * 16,
        "retool_ak_" + "A1" * 16,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_utf16_utf32_encoded_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """A credential in UTF-16/UTF-32 text refuses like plain text.

    Regression: the content scan searched only the raw bytes,
    so a token pasted into a note saved by a Windows editor
    (Notepad's "Unicode", PowerShell 5.1 ``Out-File`` — both
    UTF-16LE, every ASCII byte followed by a NUL) matched no
    pattern and shipped inside the signed release. The scan
    now also searches the stride-2/stride-4 de-interleavings
    of each window when the window carries that NUL padding.
    Innocent UTF-16 prose, a publishable key, and a short
    prefix mention still ship. Tokens are built by
    concatenation so this shipped test file does not itself
    carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "# notes\nutf-16 design notes, nothing secret here\n",
        "# notes\n" + "pk_live_" + "A1" * 16 + "\n",
        "# notes\n" + "ghp_" + "short" + "\n",
    ):
        for encoding in ("utf-16-le", "utf-16-be", "utf-32-le"):
            notes.write_bytes(innocent.encode(encoding))
            build_manifest(tmp_path, "9.9.9", 0)

    token = "ghp_" + "A1" * 18
    pem = "-----BEGIN " + "PRIVATE KEY-----\n"
    for secret in (token, pem):
        for encoding in (
            "utf-16-le",
            "utf-16-be",
            "utf-16",
            "utf-32-le",
            "utf-32-be",
        ):
            notes.write_bytes(f"# backup\n{secret}\n".encode(encoding))
            with pytest.raises(
                ValueError, match="private-key/credential material"
            ) as exc:
                build_manifest(tmp_path, "9.9.9", 0)
            # The refusal names the place, never the token.
            assert token not in str(exc.value)


def test_cloud_ops_access_tokens_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Cloud/ops-access tokens refuse wherever pasted.

    Regression: the content scan knew the workspace/app-service
    tokens, but a cloud OAuth or refresh token, an observability
    cloud access-policy token, a GraphQL API key, a
    container-platform OAuth token, a deployment-server or
    workflow-orchestration API key, a shipping, travel, or
    postage API key, a deep-link secret, an IoT API key, a cloud
    access-key ID, a marketplace seller auth token, an
    artifact-registry token, a media-review token, a
    docs-platform API key, a fleet-telematics API token, or a
    cloud-cost API key pasted into ``docs/notes.md`` collected,
    hashed, and would have shipped inside the signed release.
    Short prefix mentions, non-hex or uppercase fixed-shape
    bodies, and the publishable deep-link key still ship.
    Tokens are built by concatenation so this shipped test file
    does not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "doo_v1_" + "short",
        "doo_v1_" + "g1" * 32,
        "glc_eyJ" + "short",
        "da2-" + "G1" * 13,
        "sha256~" + "short",
        "API-" + "short",
        "pnu_" + "short",
        "shippo_live_" + "short",
        "duffel_test_" + "short",
        "EZAK" + "short",
        "key_live_" + "A1" * 16,
        "secret_live_" + "short",
        "aio_" + "short",
        "LTAI" + "short",
        "amzn.mws." + "short",
        "AKCp" + "short",
        "fio-u-" + "short",
        "rdme_" + "short",
        "samsara_api_" + "short",
        "ico-" + "short",
        "cloud/ops-access design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "doo_v1_" + "a1" * 32,
        "dor_v1_" + "b2" * 32,
        "glc_eyJ" + "A1" * 20,
        "da2-" + "a1" * 13,
        "sha256~" + "A1" * 22,
        "API-" + "A1" * 13,
        "pnu_" + "A1" * 18,
        "shippo_live_" + "a1" * 20,
        "shippo_test_" + "a1" * 20,
        "duffel_live_" + "A1" * 20,
        "duffel_test_" + "A1" * 20,
        "EZAK" + "A1" * 25,
        "EZTK" + "A1" * 25,
        "secret_live_" + "A1" * 16,
        "secret_test_" + "A1" * 16,
        "aio_" + "A1" * 14,
        "LTAI" + "A1" * 10,
        "amzn.mws." + "a1" * 16,
        "AKCp" + "A1" * 20,
        "fio-u-" + "A1" * 20,
        "rdme_" + "a1" * 20,
        "samsara_api_" + "A1" * 20,
        "ico-" + "A1" * 16,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_identity_commerce_access_tokens_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Identity/commerce-access tokens refuse wherever pasted.

    Regression: the content scan knew the cloud/ops-access
    tokens, but an identity-verification API token, an auth
    secret token, a geolocation secret key, a
    shipment-tracking API key, a places API key, a web3 data
    API key, a banking API token, a telephony API token, a
    voice-synthesis API key, a news API key, a
    transactional-mail API key, or a long secret key under
    the shared secret-key prefix pasted into
    ``docs/notes.md`` collected, hashed, and would have
    shipped inside the signed release. Short prefix
    mentions, non-hex fixed-shape bodies, and the public
    project/publishable counterparts still ship. Tokens are
    built by concatenation so this shipped test file does
    not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "api_live_" + "short",
        "api_sandbox_" + "short",
        "secret-token-live-" + "short",
        "project-live-" + "A1" * 16,
        "prj_live_sk_" + "short",
        "prj_live_pk_" + "A1" * 16,
        "prj_test_pk_" + "A1" * 16,
        "asat_" + "short",
        "fsq3" + "short",
        "zk_dev_" + "short",
        "mercury_production_" + "short",
        "PT" + "g1" * 16,
        "PT" + "short",
        "sk_car_" + "short",
        "pub_" + "g1" * 16,
        "pub_" + "short",
        "md-" + "short",
        "sk_" + "short",
        "identity/commerce-access design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "api_live_" + "A1" * 20,
        "api_sandbox_" + "A1" * 20,
        "api_test_" + "A1" * 20,
        "secret-token-live-" + "A1" * 16,
        "secret-token-test-" + "A1" * 16,
        "prj_live_sk_" + "A1" * 16,
        "prj_test_sk_" + "A1" * 16,
        "asat_" + "a1" * 16,
        "fsq3" + "A1" * 22,
        "zk_dev_" + "a1" * 16,
        "zk_prod_" + "a1" * 16,
        "mercury_production_" + "A1" * 16,
        "mercury_sandbox_" + "A1" * 16,
        "PT" + "a1" * 16,
        "sk_car_" + "A1" * 16,
        "pub_" + "a1" * 16,
        "md-" + "A1" * 14,
        "sk_" + "A1" * 16,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_service_platform_access_tokens_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Service-platform-access tokens refuse wherever pasted.

    Regression: the content scan knew the
    identity/commerce-access tokens, but a
    push-notification API key, a social-media access
    token, a cloud secret ID, a voice-platform API key, a
    payment client secret, a flag-service server key, a
    secrets-service token, a realtime-messaging key, a
    payment API key, a social bearer token, a
    support-platform token, a search API key, a sandbox
    API key, a compute-platform secret, a
    browser-automation key, a content-platform token, an
    exchange API key, a cloud access-key ID, an
    origin-CA key, a feature-flag token or SDK key, an
    analytics server secret, a voice-agent API key, a
    realtime-video token, or an auth access key pasted
    into ``docs/notes.md`` collected, hashed, and would
    have shipped inside the signed release. Short prefix
    mentions, non-hex fixed-shape bodies, and the
    client-ID and token-ID counterparts still ship.
    Tokens are built by concatenation so this shipped
    test file does not itself carry one.
    """
    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    for innocent in (
        "os_v2_app_" + "short",
        "pina_" + "short",
        "AKID" + "short",
        "KEY0" + "short",
        "Client_Id_" + "A1" * 16,
        "Client_Secret_" + "short",
        "ser." + "short",
        "st." + "short" + "." + "short",
        "a1B2c3.d4E5f6:" + "short",
        "AQEp" + "short",
        "AAAA" + "a1" * 20,
        "dG9rOi" + "short",
        "BSA" + "short",
        "e2b_" + "g1" * 20,
        "e2b_" + "short",
        "ak-" + "a1" * 16,
        "as-" + "short",
        "bb_live_" + "short",
        "sk" + "short",
        "account-" + "short",
        "master-" + "short",
        "mx0" + "short",
        "SCW" + "short",
        "SCW" + "a1" * 9,
        "v1.0-" + "short",
        "default:production." + "short",
        "configcat-sdk-1/" + "short" + "/" + "short",
        "secret-" + "short",
        "key_" + "g1" * 20,
        "key_" + "short",
        "006" + "short",
        "K2" + "short",
        "service-platform-access design notes\n",
    ):
        notes.write_text(f"# notes\n{innocent}\n")
        build_manifest(tmp_path, "9.9.9", 0)

    for token in (
        "os_v2_app_" + "A1" * 24,
        "pina_" + "A1" * 24,
        "AKID" + "A1" * 18,
        "KEY0" + "A1" * 32,
        "Client_Secret_" + "a1" * 20,
        "ser." + "a1" * 16,
        "st." + "a1" * 12 + "." + "b2" * 16,
        "a1B2c3.d4E5f6:" + "g7" * 16,
        "AQEp" + "A1" * 40,
        "AAAA" + "a1" * 24 + "%3D" + "b2" * 12,
        "dG9rOi" + "A1" * 24,
        "BSA" + "a1" * 20,
        "e2b_" + "a1" * 20,
        "as-" + "a1" * 16,
        "bb_live_" + "a1" * 20,
        "sk" + "a1" * 60,
        "account-" + "a1" * 16,
        "master-" + "a1" * 16,
        "mx0" + "a1" * 16,
        "SCW" + "A1" * 8 + "B",
        "v1.0-" + "a1" * 32,
        "default:production." + "a1" * 20,
        "configcat-sdk-1/" + "a1" * 11 + "/" + "b2" * 11,
        "secret-" + "a1" * 24,
        "key_" + "a1" * 20,
        "006" + "a1" * 60,
        "K2" + "a1" * 24,
    ):
        notes.write_text(f"# backup\n{token}\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the token.
        assert token not in str(exc.value)


def test_encoded_credentials_refuse_by_content(tmp_path: Path) -> None:
    """Base64/hex-encoded credentials refuse like raw ones.

    Regression: the content scan searched only the raw bytes
    (and their UTF-16/UTF-32 views), so a credential in the
    encoding it routinely travels in — a container-orchestrator secret or
    CI secret dump value (base64 by design), a container-registry ``auth``
    field, a hex dump of a key file — pasted into
    ``docs/notes.md`` matched no pattern and shipped inside
    the signed release, one trivial decode from raw. Candidate
    base64/base64url (contiguous and line-wrapped) and hex
    runs are now decoded and searched with the same patterns,
    a second level for double encoding, in file contents and
    in paths alike. Encoded public material — a publishable
    key, prose, a hash, an integrity string — still ships:
    decoding is not itself a finding. Tokens are built by
    concatenation and encoded at runtime so this shipped test
    file does not itself carry one, raw or encoded.
    """
    import base64
    import binascii

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = ("ghp_" + "A1" * 18).encode()
    pem = (
        "-----BEGIN " + "PRIVATE KEY-----\n" + "A" * 100 + "\n"
    ).encode()
    for innocent in (
        base64.b64encode(b"public design notes, nothing secret"),
        base64.b64encode(("pk_live_" + "A1" * 16).encode()),
        binascii.hexlify(bytes(range(32))),
        b"sha512-" + base64.b64encode(bytes(range(64))),
        b"some_very_long_function_name_here",
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    encoded_forms = (
        base64.b64encode(token),
        base64.urlsafe_b64encode(token),
        base64.b64encode(pem),
        base64.encodebytes(pem),
        binascii.hexlify(token),
        binascii.hexlify(pem).upper(),
        base64.b64encode(base64.b64encode(token)),
        b"token: " + base64.b64encode(token),
        b"TOKEN=" + base64.b64encode(token),
    )
    for encoded in encoded_forms:
        notes.write_bytes(b"# backup\n" + encoded + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or encoded.
        assert token.decode() not in str(exc.value)
        assert encoded.decode().strip() not in str(exc.value)

    # Named into a path, the encoded form refuses and is
    # redacted in the report the same way.
    notes.write_text("# notes\n")
    encoded_name = base64.b64encode(token).decode()
    planted = tmp_path / "docs" / f"{encoded_name}.md"
    planted.write_text("# innocent contents\n")
    with pytest.raises(
        ValueError, match="private-key/credential material"
    ) as exc:
        build_manifest(tmp_path, "9.9.9", 0)
    assert encoded_name not in str(exc.value)
    assert token.decode() not in str(exc.value)


def test_escape_encoded_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Escape-encoded credentials refuse like raw ones.

    Regression: the content scan decoded base64/hex but not the
    escape encodings a credential travels in just as routinely —
    percent-encoding (a token in a URL or form dump),
    quoted-printable (a mail archive), ``\\uXXXX`` / ``\\xXX``
    escapes (a JSON/JS string dump), numeric HTML entities (a
    saved web page), separator hex (the fingerprint form) — so
    each pasted into ``docs/notes.md`` matched no pattern and
    shipped inside the signed release, one mechanical decode
    from raw. The window is now also searched in its
    escape-decoded view (whose base64/hex runs decode in turn),
    in contents and in paths alike, with the escaped run
    redacted in reports. Innocent escapes — an escaped URL,
    prose, a colour — still ship: decoding is not itself a
    finding. Tokens are built by concatenation and escaped at
    runtime so this shipped test file does not itself carry
    one, raw or escaped.
    """
    import base64

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = ("ghp_" + "A1" * 18).encode()
    for innocent in (
        b"see https://example.com/a%20b?x=1&y=2",
        b"caf\\u00e9 &#8212; 100%25 sure, a=1f;",
        b"aa:bb:cc:dd:ee:ff and public design notes",
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    escaped_forms = (
        b"".join(b"%%%02X" % char for char in token),
        b"ghp%5F" + b"A1" * 18,
        b"".join(b"=%02X" % char for char in token),
        b"ghp=5F" + b"A1" * 9 + b"=\n" + b"A1" * 9,
        b"".join(b"\\u%04x" % char for char in token),
        b"ghp\\u005f" + b"A1" * 18,
        b"".join(b"\\x%02x" % char for char in token),
        b"".join(b"&#%d;" % char for char in token),
        b"".join(b"&#x%x;" % char for char in token),
        b" ".join(b"%02x" % char for char in token),
        b":".join(b"%02x" % char for char in token),
        b"-".join(b"%02x" % char for char in token),
        base64.b64encode(
            b"".join(b"%%%02X" % char for char in token)
        ),
        b"".join(
            b"%%%02X" % char for char in base64.b64encode(token)
        ),
    )
    for escaped in escaped_forms:
        notes.write_bytes(b"# backup\n" + escaped + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or escaped.
        assert token.decode() not in str(exc.value)
        assert escaped.decode().strip() not in str(exc.value)

    # Named into a path, the escaped form refuses and is
    # redacted in the report the same way; an innocent escaped
    # name still ships and prints as itself.
    notes.write_text("# notes\n")
    escaped_name = "".join("%%%02X" % char for char in token)
    planted = tmp_path / "docs" / f"{escaped_name}.md"
    planted.write_text("# innocent contents\n")
    with pytest.raises(
        ValueError, match="private-key/credential material"
    ) as exc:
        build_manifest(tmp_path, "9.9.9", 0)
    assert escaped_name not in str(exc.value)
    assert token.decode() not in str(exc.value)
    planted.unlink()
    (tmp_path / "docs" / "my%20notes.md").write_text("# notes\n")
    build_manifest(tmp_path, "9.9.9", 0)

    # The release-key leak scan searches the escape-decoded
    # view too: the key's hex percent-escaped in a note is the
    # key, one decode from raw.
    key_hex = "ab" * 32
    notes.write_bytes(
        b"backup: "
        + b"".join(b"%%%02X" % char for char in key_hex.encode())
        + b"\n"
    )
    assert private_key_leak_paths(
        tmp_path, ["docs/notes.md"], key_hex
    ) == ["docs/notes.md"]


def test_base32_base85_encoded_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Base32/base85-encoded credentials refuse like raw ones.

    Regression: the content scan decoded base64/hex and the
    escape encodings but not the other standard text encodings
    a credential is pasted in — base32/base32hex (the
    authenticator-setup and config-file forms, either case,
    line-wrapped) and base85/ascii85 (the Python-repr,
    PostScript/PDF and binary-patch forms, ascii85 framing and
    a label glued on with an alphabet character included) — so
    each pasted into ``docs/notes.md`` matched no pattern and
    shipped inside the signed release, one mechanical decode
    from raw. Candidate runs in each alphabet are now decoded
    and searched with the same patterns, in contents and in
    paths alike, with the encoded run redacted in reports; the
    release-key leak scan searches the same encodings of the
    key itself. Encoded public material still ships: decoding
    is not itself a finding. Tokens are built by concatenation
    and encoded at runtime so this shipped test file does not
    itself carry one, raw or encoded.
    """
    import base64

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = ("ghp_" + "A1" * 18).encode()
    for innocent in (
        base64.b32encode(b"public design notes, nothing secret"),
        base64.b85encode(b"public design notes, nothing secret"),
        base64.a85encode(b"public design notes, nothing secret"),
        b"some_very_long_function_name_here_and_more_text",
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    encoded_forms = (
        base64.b32encode(token),
        base64.b32encode(token).lower(),
        base64.b32encode(token).rstrip(b"="),
        base64.b32hexencode(token),
        base64.encodebytes(base64.b32encode(token)),
        base64.b85encode(token),
        base64.a85encode(token),
        b"<~" + base64.a85encode(token) + b"~>",
        b"TOKEN=" + base64.b85encode(token),
        b"TOKEN=" + base64.a85encode(token),
        base64.b32encode(base64.b64encode(token)),
    )
    for encoded in encoded_forms:
        notes.write_bytes(b"# backup\n" + encoded + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or encoded.
        assert token.decode() not in str(exc.value)
        assert encoded.decode().strip() not in str(exc.value)

    # Named into a path, the encoded form refuses and is
    # redacted in the report the same way.
    notes.write_text("# notes\n")
    encoded_name = base64.b32encode(token).decode()
    planted = tmp_path / "docs" / f"{encoded_name}.md"
    planted.write_text("# innocent contents\n")
    with pytest.raises(
        ValueError, match="private-key/credential material"
    ) as exc:
        build_manifest(tmp_path, "9.9.9", 0)
    assert encoded_name not in str(exc.value)
    assert token.decode() not in str(exc.value)
    planted.unlink()

    # The release-key leak scan searches the same encodings of
    # the key itself: the key base32hex/base85/ascii85-encoded
    # in a note is the key, one decode from raw.
    key_hex = "ab" * 32
    raw_key = bytes.fromhex(key_hex)
    for encoded in (
        base64.b32hexencode(raw_key),
        base64.b85encode(raw_key),
        base64.a85encode(raw_key),
    ):
        notes.write_bytes(b"backup: " + encoded + b"\n")
        assert private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        ) == ["docs/notes.md"]


def test_octal_and_named_entity_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Octal escapes and named entities refuse like raw ones.

    Regression: the escape-decoded view handled percent,
    quoted-printable, ``\\uXXXX`` / ``\\xXX`` and numeric HTML
    entities, but not the other two mechanical escape forms a
    credential travels in — octal escapes (a C string or a
    shell ``$'...'`` / ``printf`` backup, the underscore as
    ``\\137``) and named HTML entities (a saved web page
    writing the underscore as ``&lowbar;``) — so each pasted
    into ``docs/notes.md`` matched no pattern and shipped
    inside the signed release, one mechanical decode from
    raw. Both now decode in the same view, in contents and
    in paths alike, with the escaped run redacted in reports,
    and the release-key leak scan searches the same view.
    Innocent octal and entities — a chmod mode, an ``&amp;``,
    a copyright sign — still ship: decoding is not itself a
    finding. Tokens are built by concatenation and escaped at
    runtime so this shipped test file does not itself carry
    one, raw or escaped.
    """
    import base64

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = ("ghp_" + "A1" * 18).encode()
    for innocent in (
        b"chmod \\0644 notes, backreference \\1, mode \\755",
        b"fish &amp; chips &copy; 2026, a &lowbar; b",
        b"see https://example.com/?a=1&amp;b=2",
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    escaped_forms = (
        b"".join(b"\\%03o" % char for char in token),
        b"ghp\\137" + b"A1" * 18,
        b"ghp&lowbar;" + b"A1" * 18,
        base64.b64encode(
            b"".join(b"\\%03o" % char for char in token)
        ),
        b"".join(
            b"\\%03o" % char
            for char in base64.b64encode(token)
        ),
    )
    for escaped in escaped_forms:
        notes.write_bytes(b"# backup\n" + escaped + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or escaped.
        assert token.decode() not in str(exc.value)
        assert escaped.decode().strip() not in str(exc.value)

    # Named into a path, the escaped form refuses and is
    # redacted in the report the same way; an innocent entity
    # in a name still ships and prints as itself.
    notes.write_text("# notes\n")
    escaped_name = "ghp&lowbar;" + "A1" * 18
    planted = tmp_path / "docs" / f"{escaped_name}.md"
    planted.write_text("# innocent contents\n")
    with pytest.raises(
        ValueError, match="private-key/credential material"
    ) as exc:
        build_manifest(tmp_path, "9.9.9", 0)
    assert escaped_name not in str(exc.value)
    assert token.decode() not in str(exc.value)
    planted.unlink()
    (tmp_path / "docs" / "fish&amp;chips.md").write_text("# notes\n")
    build_manifest(tmp_path, "9.9.9", 0)

    # The release-key leak scan searches the escape-decoded
    # view too: the key's hex octal-escaped in a note is the
    # key, one decode from raw.
    key_hex = "ab" * 32
    notes.write_bytes(
        b"backup: "
        + b"".join(b"\\%03o" % char for char in key_hex.encode())
        + b"\n"
    )
    assert private_key_leak_paths(
        tmp_path, ["docs/notes.md"], key_hex
    ) == ["docs/notes.md"]


def test_unicode_folded_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Unicode-folded credentials refuse like raw ones.

    Regression: the content scan decoded the standard text and
    escape encodings but not Unicode compatibility folding — a
    token pasted from a rich-text page in fullwidth characters,
    in mathematical or circled letters, or with invisible
    format characters (zero-width space, soft hyphen) inserted
    at its underscore matched no ASCII pattern and shipped
    inside the signed release, one NFKC normalization from raw.
    Regions around the characters that fold to ASCII are now
    also searched in their folded view (whose encoded and
    escape-encoded runs decode in turn), in contents and in
    paths alike, with the folded run redacted in reports, and
    the release-key leak scan searches the same view.
    Innocent folded text — fullwidth prose, accented words, a
    zero-width space in a sentence — still ships: folding is
    not itself a finding. Tokens are built by concatenation
    and folded at runtime so this shipped test file does not
    itself carry one, raw or folded.
    """
    import base64

    def fullwidth(text: str) -> str:
        return "".join(
            chr(0xFF01 + ord(char) - 0x21)
            if "!" <= char <= "~"
            else char
            for char in text
        )

    def math_bold(text: str) -> str:
        folded = []
        for char in text:
            if "a" <= char <= "z":
                folded.append(chr(0x1D41A + ord(char) - 97))
            elif "A" <= char <= "Z":
                folded.append(chr(0x1D400 + ord(char) - 65))
            elif char.isdigit():
                folded.append(chr(0x1D7CE + ord(char) - 48))
            else:
                folded.append(char)
        return "".join(folded)

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = "gh" + "p_" + "A1" * 18
    for innocent in (
        fullwidth("hello world, design notes for readers"),
        "café — naïve façade, “quoted” prose…",
        "design\u200bnotes and a soft\u00adhyphen",
        "steps " + "".join(chr(0x2460 + n) for n in range(5)),
    ):
        notes.write_text("# notes\n" + innocent + "\n", "utf-8")
        build_manifest(tmp_path, "9.9.9", 0)

    circled_prefix = "".join(
        chr(0x24D0 + ord(char) - 97) for char in token[:3]
    )
    folded_forms = (
        fullwidth(token),
        token.replace("_", "\uff3f"),
        math_bold(token),
        circled_prefix + "\uff3f" + token[4:],
        token[:3] + "\u200b" + token[3:],
        token[:3] + "\u00ad" + token[3:],
        token[:3] + "\u2060\ufe0f" + token[3:],
        base64.b64encode(fullwidth(token).encode()).decode(),
        fullwidth(base64.b64encode(token.encode()).decode()),
        "".join(
            "%%%02X" % byte for byte in fullwidth(token).encode()
        ),
    )
    for folded in folded_forms:
        notes.write_text("# backup\n" + folded + "\n", "utf-8")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or folded.
        assert token not in str(exc.value)
        assert folded.strip() not in str(exc.value)

    # Named into a path, the folded form refuses and is
    # redacted in the report the same way; an innocent
    # fullwidth name still ships and prints as itself.
    notes.write_text("# notes\n")
    folded_name = fullwidth(token)
    planted = tmp_path / "docs" / f"{folded_name}.md"
    planted.write_text("# innocent contents\n")
    with pytest.raises(
        ValueError, match="private-key/credential material"
    ) as exc:
        build_manifest(tmp_path, "9.9.9", 0)
    assert folded_name not in str(exc.value)
    assert token not in str(exc.value)
    planted.unlink()
    (tmp_path / "docs" / f"{fullwidth('notes')}.md").write_text(
        "# notes\n", "utf-8"
    )
    build_manifest(tmp_path, "9.9.9", 0)

    # The release-key leak scan searches the folded view too:
    # the key's hex in fullwidth characters, or with an
    # invisible character inserted, is the key, one
    # normalization from raw.
    key_hex = "ab" * 32
    for folded in (
        fullwidth(key_hex),
        key_hex[:32] + "\u200b" + key_hex[32:],
    ):
        notes.write_text("backup: " + folded + "\n", "utf-8")
        assert private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        ) == ["docs/notes.md"]


def test_base58_crockford_z85_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Base58/Crockford/Z85 credentials refuse like raw ones.

    Regression: the content scan decoded base64/hex, base32
    and base85 but not the remaining standard alphabets — a
    token base58-encoded (the Bitcoin/IPFS form pasted from a
    wallet or node tool), Crockford-base32-encoded (the
    ULID/human-transcription form, either case or
    hyphen-grouped), or Z85-encoded (the ZeroMQ form, a label
    glued on with an alphabet character included) matched no
    pattern and shipped inside the signed release, one
    mechanical decode from raw. All three now decode in
    contents and in paths alike, with the encoded run
    redacted in reports, and the release-key leak scan
    searches the same encodings of the key itself. Innocent
    encoded public material still ships: decoding is not
    itself a finding. Tokens are built by concatenation and
    encoded at runtime so this shipped test file does not
    itself carry one, raw or encoded.
    """
    import base64

    base58_alphabet = (
        b"123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
        b"abcdefghijkmnopqrstuvwxyz"
    )
    crockford_alphabet = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    z85_alphabet = (
        b"0123456789abcdefghijklmnopqrstuvwxyz"
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#"
    )

    def encode_base58(data: bytes) -> bytes:
        number = int.from_bytes(data, "big")
        encoded = bytearray()
        while number:
            number, remainder = divmod(number, 58)
            encoded.append(base58_alphabet[remainder])
        leading = len(data) - len(data.lstrip(b"\x00"))
        return b"1" * leading + bytes(reversed(encoded))

    def encode_crockford(data: bytes) -> bytes:
        encoded = bytearray()
        accumulator = 0
        bits = 0
        for char in data:
            accumulator = (accumulator << 8) | char
            bits += 8
            while bits >= 5:
                bits -= 5
                encoded.append(
                    crockford_alphabet[(accumulator >> bits) & 0x1F]
                )
            accumulator &= (1 << bits) - 1
        if bits:
            encoded.append(
                crockford_alphabet[
                    (accumulator << (5 - bits)) & 0x1F
                ]
            )
        return bytes(encoded)

    def encode_z85(data: bytes) -> bytes:
        encoded = bytearray()
        for start in range(0, len(data), 4):
            number = int.from_bytes(data[start : start + 4], "big")
            group = bytearray(5)
            for index in range(4, -1, -1):
                group[index] = z85_alphabet[number % 85]
                number //= 85
            encoded += group
        return bytes(encoded)

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = b"ghp_" + b"A1" * 18
    public = b"public key material for readers, hello world"
    for innocent in (
        encode_base58(public),
        encode_crockford(public),
        encode_crockford(public).lower(),
        encode_z85(public),
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    crockford = encode_crockford(token)
    encoded_forms = (
        encode_base58(token),
        crockford,
        crockford.lower(),
        b"-".join(
            crockford[index : index + 8]
            for index in range(0, len(crockford), 8)
        ),
        encode_z85(token),
        b"TOKEN=" + encode_z85(token),
        base64.b64encode(encode_base58(token)),
        encode_base58(base64.b64encode(token)),
    )
    for encoded in encoded_forms:
        notes.write_bytes(b"# backup\n" + encoded + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or encoded.
        assert token.decode() not in str(exc.value)
        assert encoded.decode().strip() not in str(exc.value)

    # Named into a path, each encoded form refuses and is
    # redacted in the report the same way; an innocent
    # encoded name still ships and prints as itself.
    notes.write_text("# notes\n")
    for encoded in (
        encode_base58(token),
        crockford,
        encode_z85(token),
    ):
        planted = tmp_path / "docs" / f"{encoded.decode()}.md"
        planted.write_text("# innocent contents\n")
        # The Z85 form also carries a character Windows
        # forbids in file names, so collection may refuse it
        # on that ground first; either way it is redacted.
        with pytest.raises(
            ValueError,
            match="private-key/credential material|Windows forbids",
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        assert encoded.decode() not in str(exc.value)
        assert token.decode() not in str(exc.value)
        planted.unlink()
    innocent_name = encode_base58(public).decode()
    (tmp_path / "docs" / f"{innocent_name}.md").write_text(
        "# notes\n"
    )
    build_manifest(tmp_path, "9.9.9", 0)

    # The release-key leak scan searches the same encodings
    # of the key itself.
    key_hex = "ab" * 32
    raw_key = bytes.fromhex(key_hex)
    for encoded in (
        encode_base58(raw_key),
        encode_crockford(raw_key),
        encode_crockford(raw_key).lower(),
        encode_z85(raw_key),
    ):
        notes.write_bytes(b"backup: " + encoded + b"\n")
        assert private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        ) == ["docs/notes.md"]


def test_modern_escape_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Braced, CSS and semicolon-less escapes refuse like raw.

    Regression: the escape-decoded view handled percent,
    quoted-printable, ``\\uXXXX`` / ``\\xXX``, octal escapes
    and semicolon-terminated HTML entities, but not the other
    mechanical escape forms a credential travels in — the ES6
    braced code-point escape (a token in a JS/TS string dump,
    its underscore written ``\\u{5f}``), CSS escapes (a token
    in a saved stylesheet or page style, its underscore
    written ``\\5f `` with the consumed space terminator or
    padded ``\\00005f``), and a numeric HTML entity without
    its semicolon (a browser still decodes ``&#95``) — so each
    pasted into ``docs/notes.md`` matched no pattern and
    shipped inside the signed release, one mechanical decode
    from raw. The CSS reading of a backslash is ambiguous
    with the octal one, so both views are searched. All three
    forms now refuse in contents and in paths alike, with the
    escaped run redacted in reports, and the release-key leak
    scan searches the same views. Innocent braced, CSS and
    entity escapes still ship: decoding is not itself a
    finding. Tokens are built by concatenation and escaped at
    runtime so this shipped test file does not itself carry
    one, raw or escaped.
    """
    import base64

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = b"ghp_" + b"A1" * 18
    for innocent in (
        b"const s = '\\u{1F600} \\u{48}\\u{69}';",
        b".a::before { content: '\\201C hello \\201D'; }",
        b"fish &#38 chips &#169 2026, a &#95 b",
        b"pattern \\d+ \\w* \\s \\bword\\b",
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    escaped_forms = (
        b"ghp\\u{5f}" + b"A1" * 18,
        b"".join(b"\\u{%x}" % char for char in token),
        b"ghp\\5f " + b"A1" * 18,
        b"ghp\\00005f" + b"A1" * 18,
        b"".join(b"\\%x " % char for char in token),
        b"ghp&#95" + b"A1" * 18,
        base64.b64encode(b"ghp\\5f " + b"A1" * 18),
        b"".join(
            b"\\u{%x}" % char
            for char in base64.b64encode(token)
        ),
    )
    for escaped in escaped_forms:
        notes.write_bytes(b"# backup\n" + escaped + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or escaped.
        assert token.decode() not in str(exc.value)
        assert escaped.decode().strip() not in str(exc.value)

    # Named into a path, each escaped form refuses and is
    # redacted in the report the same way; an innocent entity
    # in a name still ships and prints as itself.
    notes.write_text("# notes\n")
    for escaped_name in (
        "ghp\\u{5f}" + "A1" * 18,
        "ghp\\00005f" + "A1" * 18,
        "ghp\\5f " + "A1" * 18,
        "ghp&#95" + "A1" * 18,
    ):
        planted = tmp_path / "docs" / f"{escaped_name}.md"
        planted.write_text("# innocent contents\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        assert escaped_name not in str(exc.value)
        assert token.decode() not in str(exc.value)
        planted.unlink()
    (tmp_path / "docs" / "fish&#38chips.md").write_text("# notes\n")
    build_manifest(tmp_path, "9.9.9", 0)

    # The release-key leak scan searches the same views: the
    # key's hex braced- or CSS-escaped in a note is the key,
    # one decode from raw.
    key_hex = "ab" * 32
    for escaped in (
        b"".join(
            b"\\u{%x}" % char for char in key_hex.encode()
        ),
        b"".join(b"\\%x " % char for char in key_hex.encode()),
    ):
        notes.write_bytes(b"backup: " + escaped + b"\n")
        assert private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        ) == ["docs/notes.md"]


def test_byte_array_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Byte-array credentials refuse like raw.

    Regression: the encoded scan decoded base64/hex/base32/
    base85/base58/Crockford/Z85 runs and escape encodings, but
    not the list-of-byte-values form a credential travels in
    when copied out of a debugger, a firmware dump or a
    JS/Python REPL — ``bytes([103, 104, 112, 95, ...])``, a C
    array of ``0x67, 0x68, ...``, ``String.fromCharCode(...)``,
    a ``Uint8Array`` printout of space-separated decimals, or
    bare comma-separated hex pairs — so each pasted into
    ``docs/notes.md`` matched no pattern and shipped inside
    the signed release, one mechanical decode from raw. Runs
    of at least 20 byte values now decode (bare two-digit
    values read as both decimals and hex pairs) and are
    searched the same way, in contents and in paths alike,
    with the run redacted in reports, and the release-key
    leak scan searches the same form. Innocent lookup tables,
    palettes and number lists still ship: decoding is not
    itself a finding. The token and its arrays are built at
    runtime so this shipped test file does not itself carry
    one, raw or as byte values.
    """
    import base64

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = b"ghp_" + b"A1" * 18
    for innocent in (
        b"table = [" + b", ".join(
            str(i * 7 % 256).encode() for i in range(64)
        ) + b"]",
        b"palette: " + b",".join(
            b"%02x" % (i * 37 % 256) for i in range(32)
        ),
        b"counts " + b" ".join(
            str(i).encode() for i in range(1, 40)
        ),
        # Nineteen values is under the shortest credential.
        b",".join(str(char).encode() for char in token[:19]),
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    array_forms = (
        b"bytes([" + b",".join(
            str(char).encode() for char in token
        ) + b"])",
        b"{" + b", ".join(b"0x%02x" % char for char in token) + b"}",
        b"[" + b",".join(
            ("0o%o" % char).encode() for char in token
        ) + b"]",
        b"[" + b",".join(
            ("0b" + format(char, "b")).encode() for char in token
        ) + b"]",
        b"String.fromCharCode(" + b",".join(
            str(char).encode() for char in token
        ) + b")",
        b" ".join(str(char).encode() for char in token),
        b"\n".join(str(char).encode() for char in token),
        b",".join(b"%02x" % char for char in token),
        # A length prefix over 255 cannot hide what follows.
        b"[300," + b",".join(
            str(char).encode() for char in token
        ) + b"]",
        base64.b64encode(
            b",".join(str(char).encode() for char in token)
        ),
        b",".join(
            str(char).encode()
            for char in base64.b64encode(token)
        ),
    )
    for array in array_forms:
        notes.write_bytes(b"# backup\n" + array + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or as byte values.
        assert token.decode() not in str(exc.value)
        assert array.decode().strip() not in str(exc.value)

    # Named into a path, the array forms refuse and are
    # redacted in the report the same way; an innocent
    # numbered name still ships and prints as itself.
    notes.write_text("# notes\n")
    for array_name in (
        ",".join(str(char) for char in token),
        ",".join("%02x" % char for char in token),
    ):
        planted = tmp_path / "docs" / f"{array_name}.md"
        planted.write_text("# innocent contents\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        assert array_name not in str(exc.value)
        assert token.decode() not in str(exc.value)
        planted.unlink()
    (
        tmp_path
        / "docs"
        / "table-1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20.md"
    ).write_text("# notes\n")
    build_manifest(tmp_path, "9.9.9", 0)

    # The release-key leak scan searches the same form: the
    # raw key bytes as decimals, or the hex as char codes,
    # is the key, one decode from raw.
    key_hex = "ab" * 32
    for array in (
        b"bytes([" + b",".join(
            str(char).encode()
            for char in bytes.fromhex(key_hex)
        ) + b"])",
        b",".join(
            str(char).encode() for char in key_hex.encode()
        ),
    ):
        notes.write_bytes(b"backup: " + array + b"\n")
        assert private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        ) == ["docs/notes.md"]


def test_uuencode_xxencode_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Uuencode/xxencode credentials refuse like raw.

    Regression: the encoded scan decoded base64/hex/base32/
    base85/base58/Crockford/Z85 runs, escape encodings and
    byte arrays, but not the mail/news-era uuencode/xxencode
    form a credential travels in from an old archive, a
    Usenet post or a shell ``uuencode`` backup —
    length-prefixed lines of 6-bit characters, optionally
    framed by ``begin``/``end`` — so each pasted into
    ``docs/notes.md`` matched no pattern and shipped inside
    the signed release, one mechanical decode from raw.
    Blocks of consecutive lines whose length character and
    encoded length agree now decode and are searched the
    same way, in contents and in paths alike, with the
    block redacted in reports, and the release-key leak
    scan searches the same form. Trailing spaces a mailer
    stripped from a uu line, and the backtick some encoders
    write for a zero, read as the zeros they encode.
    Innocent uuencoded attachments still ship: decoding is
    not itself a finding. The token and its encodings are
    built at runtime so this shipped test file does not
    itself carry one, raw or encoded.
    """
    import base64

    xx_alphabet = (
        b"+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        b"abcdefghijklmnopqrstuvwxyz"
    )

    def encode(data: bytes, alphabet: bytes | None = None) -> bytes:
        lines = []
        for start in range(0, len(data), 45):
            chunk = data[start : start + 45]
            padded = chunk + b"\x00" * (-len(chunk) % 3)
            values = []
            for index in range(0, len(padded), 3):
                number = int.from_bytes(
                    padded[index : index + 3], "big"
                )
                values += [
                    number >> 18 & 63,
                    number >> 12 & 63,
                    number >> 6 & 63,
                    number & 63,
                ]
            if alphabet is None:
                lines.append(
                    bytes([len(chunk) + 32])
                    + bytes(value + 32 for value in values)
                )
            else:
                lines.append(
                    bytes([alphabet[len(chunk)]])
                    + bytes(alphabet[value] for value in values)
                )
        return b"\n".join(lines)

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = b"ghp_" + b"A1" * 18
    for innocent in (
        encode(b"hello world, an innocent attachment body"),
        encode(
            b"hello world, an innocent attachment body",
            xx_alphabet,
        ),
        b"begin 644 notes.txt\n"
        + encode(b"meeting notes, nothing secret here")
        + b"\n`\nend",
        # Nineteen bytes is under the shortest credential.
        encode(token[:19]),
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    encoded_forms = (
        encode(token),
        encode(token, xx_alphabet),
        b"begin 644 notes.txt\n" + encode(token) + b"\n`\nend",
        # Trailing spaces a mailer stripped, and backticks
        # written for the zeros they encode.
        encode(token).rstrip(b" "),
        encode(token).replace(b" ", b"`"),
        # Longer than one line: the token spans the block.
        encode(b"backup " + token + b" end"),
        encode(b"x" * 50 + b"\n" + token, xx_alphabet),
        base64.b64encode(encode(token)),
        encode(base64.b64encode(token)),
    )
    for encoded in encoded_forms:
        notes.write_bytes(b"# backup\n" + encoded + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or encoded.
        assert token.decode() not in str(exc.value)
        assert encoded.decode().strip() not in str(exc.value)

    # Named into a path, the encoded forms refuse and are
    # redacted in the report the same way; an innocent
    # encoded name still ships and prints as itself.
    notes.write_text("# notes\n")
    for encoded_name in (
        encode(token).decode(),
        encode(token, xx_alphabet).decode(),
    ):
        planted = tmp_path / "docs" / f"{encoded_name}.md"
        planted.write_text("# innocent contents\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        assert encoded_name not in str(exc.value)
        assert token.decode() not in str(exc.value)
        planted.unlink()
    innocent_name = encode(
        b"innocent attachment body here", xx_alphabet
    ).decode()
    (
        tmp_path / "docs" / f"{innocent_name}.md"
    ).write_text("# notes\n")
    build_manifest(tmp_path, "9.9.9", 0)

    # The release-key leak scan searches the same form: the
    # raw key bytes or the hex, uu/xx-encoded, is the key,
    # one decode from raw.
    key_hex = "ab" * 32
    for encoded in (
        encode(bytes.fromhex(key_hex)),
        encode(key_hex.encode()),
        encode(key_hex.encode(), xx_alphabet),
    ):
        notes.write_bytes(encoded + b"\n")
        assert private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        ) == ["docs/notes.md"]


def test_base45_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Base45 credentials refuse like raw.

    Regression: the encoded scan decoded base64/hex/base32/
    base85/base58/Crockford/Z85 runs, escape encodings, byte
    arrays and uuencode/xxencode blocks, but not base45 —
    the RFC 9285 form a credential travels in copied out of
    a QR-code payload, byte pairs as three characters over
    an alphabet that includes the space and ``$%*+-./:`` —
    so one pasted into ``docs/notes.md`` matched no pattern
    and shipped inside the signed release, one mechanical
    decode from raw. Candidate runs now decode and are
    searched the same way, in contents and in paths alike,
    with the run redacted in reports, and the release-key
    leak scan searches the same form. A label glued on with
    an alphabet character, and a trailing extension merged
    into the run, do not hide the value. Innocent QR
    payloads still ship: decoding is not itself a finding.
    The token and its encodings are built at runtime so
    this shipped test file does not itself carry one, raw
    or encoded.
    """
    import base64

    alphabet = (
        b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
    )

    def encode(data: bytes) -> bytes:
        encoded = bytearray()
        pairs = len(data) // 2 * 2
        for start in range(0, pairs, 2):
            number = int.from_bytes(data[start : start + 2], "big")
            encoded += bytes(
                (
                    alphabet[number % 45],
                    alphabet[number // 45 % 45],
                    alphabet[number // 2025],
                )
            )
        if len(data) > pairs:
            number = data[pairs]
            encoded += bytes(
                (
                    alphabet[number % 45],
                    alphabet[number // 45],
                )
            )
        return bytes(encoded)

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = b"ghp_" + b"OZx9eRmm0EqlTaWEITclorXwIS8HGNWkz2YS"
    for innocent in (
        encode(b"hello world, an innocent QR payload body"),
        # Uppercase prose is a candidate run too — the space
        # is an alphabet character — and still ships.
        b"THE QUICK BROWN FOX JUMPS OVER 13 LAZY DOGS TODAY",
        # Nineteen bytes is under the shortest credential.
        encode(token[:19]),
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    encoded_forms = (
        encode(token),
        # A label glued on with an alphabet character.
        b"TOKEN:" + encode(token),
        b"TOKEN " + encode(token),
        # A trailing sentence period merged into the run.
        encode(token) + b".",
        # Odd length: the trailing single byte as two chars.
        encode(token + b"x"),
        encode(b"backup " + token + b" end"),
        base64.b64encode(encode(token)),
        encode(base64.b64encode(token)),
    )
    for encoded in encoded_forms:
        notes.write_bytes(b"# backup\n" + encoded + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or encoded.
        assert token.decode() not in str(exc.value)
        assert encoded.decode().strip() not in str(exc.value)

    # Named into a path, the encoded form refuses and is
    # redacted in the report the same way — the trailing
    # extension merged into the run included; an innocent
    # encoded name still ships and prints as itself.
    notes.write_text("# notes\n")
    encoded_name = encode(token).decode()
    planted = tmp_path / "docs" / f"{encoded_name}.md"
    planted.write_text("# innocent contents\n")
    with pytest.raises(
        ValueError, match="private-key/credential material"
    ) as exc:
        build_manifest(tmp_path, "9.9.9", 0)
    assert encoded_name not in str(exc.value)
    assert token.decode() not in str(exc.value)
    planted.unlink()
    innocent_name = encode(
        b"alpha charlie foxtrot"
    ).decode()
    (
        tmp_path / "docs" / f"{innocent_name}.md"
    ).write_text("# notes\n")
    build_manifest(tmp_path, "9.9.9", 0)

    # The release-key leak scan searches the same form: the
    # raw key bytes or the hex, base45-encoded (line-wrapped
    # included), is the key, one decode from raw.
    key_hex = "ab" * 32
    raw_encoded = encode(bytes.fromhex(key_hex))
    for encoded in (
        raw_encoded,
        encode(key_hex.encode()),
        b"\n".join(
            raw_encoded[start : start + 16]
            for start in range(0, len(raw_encoded), 16)
        ),
    ):
        notes.write_bytes(encoded + b"\n")
        assert private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        ) == ["docs/notes.md"]


def test_binhex_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """BinHex credentials refuse like raw.

    Regression: the encoded scan decoded base64/hex/base32/
    base85/base58/Crockford/Z85 runs, escape encodings, byte
    arrays, uuencode/xxencode blocks and base45 runs, but
    not BinHex 4.0 — the classic-Mac mail/archive form
    (RFC 1741) a credential is still pasted in from an old
    mailbox or a ``.hqx`` backup, header and forks and CRCs
    run-length compressed and packed six bits at a time
    into BinHex's own alphabet between colons — so one
    pasted into ``docs/notes.md`` matched no pattern and
    shipped inside the signed release, one mechanical
    decode from raw. Candidate runs now decode (every group
    alignment, run-length codes expanded, filename and
    forks searched on their own so the header CRC bytes
    cannot mask a credential at a fork's start) and are
    searched the same way, in contents and in paths alike,
    with the run redacted in reports, and the release-key
    leak scan searches the same form. A label glued on with
    alphabet characters does not hide the value. Innocent
    BinHex attachments still ship: decoding is not itself a
    finding. The token and its encodings are built at
    runtime so this shipped test file does not itself carry
    one, raw or encoded.
    """
    import base64

    alphabet = (
        b"!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`"
        b"abcdefhijklmpqr"
    )

    def rle(data: bytes) -> bytes:
        encoded = bytearray()
        index = 0
        while index < len(data):
            run = 1
            while (
                index + run < len(data)
                and data[index + run] == data[index]
                and run < 255
            ):
                run += 1
            if data[index] == 0x90:
                encoded += b"\x90\x00"
                index += 1
                if run > 1:
                    encoded += bytes([0x90, run])
                    index += run - 1
            elif run >= 3:
                encoded += bytes([data[index], 0x90, run])
                index += run
            else:
                encoded += data[index : index + run]
                index += run
        return bytes(encoded)

    def crc16(data: bytes) -> int:
        crc = 0
        for byte in data + b"\x00\x00":
            crc ^= byte << 8
            for _ in range(8):
                if crc & 0x8000:
                    crc = ((crc << 1) ^ 0x1021) & 0xFFFF
                else:
                    crc = (crc << 1) & 0xFFFF
        return crc

    def body(data: bytes, name: bytes = b"notes.txt") -> bytes:
        header = (
            bytes([len(name)])
            + name
            + b"\x00TEXTttxt\x00\x00"
            + len(data).to_bytes(4, "big")
            + (0).to_bytes(4, "big")
        )
        stream = (
            header
            + crc16(header).to_bytes(2, "big")
            + data
            + crc16(data).to_bytes(2, "big")
            + crc16(b"").to_bytes(2, "big")
        )
        packed = rle(stream)
        encoded = bytearray()
        accumulator = 0
        bits = 0
        for byte in packed:
            accumulator = (accumulator << 8) | byte
            bits += 8
            while bits >= 6:
                bits -= 6
                encoded.append(
                    alphabet[(accumulator >> bits) & 63]
                )
        if bits:
            encoded.append(
                alphabet[(accumulator << (6 - bits)) & 63]
            )
        return bytes(encoded)

    def binhex(data: bytes) -> bytes:
        encoded = body(data)
        lines = [
            encoded[start : start + 64]
            for start in range(0, len(encoded), 64)
        ]
        return (
            b"(This file must be converted with BinHex 4.0)\n:"
            + b"\n".join(lines)
            + b":\n"
        )

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = b"ghp_" + b"OZx9eRmm0EqlTaWEITclorXwIS8HGNWkz2YS"
    for innocent in (
        binhex(b"hello world, an innocent attachment body"),
        # A truncated token is under the shortest credential.
        binhex(token[:19]),
        # Alphabet-only code lines form a candidate run too
        # and still ship.
        b"alpha,charlie,delta\nfoxtrot,hotel,india\n",
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    encoded_forms = (
        binhex(b"backup " + token + b"\n"),
        # The body alone, unwrapped, framing lost in a paste.
        body(token),
        # A label glued on with alphabet characters shifts
        # the 6-bit groups; the alignment is still tried.
        b"HQX" + body(token),
        # Run-length compression actually engages: a token
        # body of one repeated character, and literal 0x90
        # bytes (escaped, then repeated) before the token.
        binhex(b"ghp_" + b"A" * 36),
        binhex(b"\x90\x90\x90\x90" + token),
        base64.b64encode(binhex(token)),
        binhex(base64.b64encode(token)),
    )
    for encoded in encoded_forms:
        notes.write_bytes(b"# backup\n" + encoded + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or encoded.
        assert token.decode() not in str(exc.value)
        assert encoded.decode().strip() not in str(exc.value)

    # Named into a path, the encoded form is redacted in
    # the report the same way. The alphabet carries
    # characters Windows forbids in a file name (the zero
    # fields in every header pack into a ``*``), so such a
    # path may refuse for portability before the credential
    # scan is reached; either way the report must not
    # re-publish the body, and the path scan itself is the
    # same encoded scan the contents forms above prove.
    notes.write_text("# notes\n")
    encoded_name = body(token).decode()
    planted = tmp_path / "docs" / f"{encoded_name}.md"
    planted.write_text("# innocent contents\n")
    with pytest.raises(ValueError) as exc:
        build_manifest(tmp_path, "9.9.9", 0)
    assert encoded_name not in str(exc.value)
    assert token.decode() not in str(exc.value)
    assert "<redacted-private-key>" in str(exc.value)
    planted.unlink()

    # The release-key leak scan searches the same form: the
    # raw key bytes or the hex in the data fork of a BinHex
    # body is the key, one decode from raw.
    key_hex = "ab" * 32
    for encoded in (
        binhex(bytes.fromhex(key_hex)),
        binhex(key_hex.encode()),
        body(bytes.fromhex(key_hex)),
    ):
        notes.write_bytes(encoded + b"\n")
        assert private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        ) == ["docs/notes.md"]


def test_yenc_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """yEnc credentials refuse like raw.

    Regression: the encoded scan decoded base64/hex/base32/
    base85/base58/Crockford/Z85 runs, escape encodings, byte
    arrays, uuencode/xxencode blocks, base45 runs and
    BinHex bodies, but not yEnc — the Usenet binary form a
    credential is still pasted in from an old news post or
    a newsreader backup, each byte shifted by 42 with the
    critical shifted values escaped behind an ``=``,
    wrapped at 128 columns between ``=ybegin`` and
    ``=yend`` — so one pasted into ``docs/notes.md``
    matched no pattern (the shifted letters sit in the
    high half of the byte range, outside every alphabet
    the scan knew) and shipped inside the signed release,
    one mechanical decode from raw. Framed bodies and bare
    body lines now decode and are searched the same way,
    in contents and in paths alike, with the block redacted
    in reports, and the release-key leak scan searches the
    same form. Innocent yEnc attachments still ship:
    decoding is not itself a finding. The token and its
    encodings are built at runtime so this shipped test
    file does not itself carry one, raw or encoded.
    """
    import base64

    def body(data: bytes) -> bytes:
        encoded = bytearray()
        for byte in data:
            shifted = (byte + 42) % 256
            if shifted in (0, 10, 13, 61):
                encoded += b"=" + bytes([(shifted + 64) % 256])
            else:
                encoded.append(shifted)
        lines = [
            bytes(encoded[start : start + 128])
            for start in range(0, len(encoded), 128)
        ]
        return b"\n".join(lines)

    def yenc(data: bytes) -> bytes:
        return (
            b"=ybegin line=128 size=%d name=notes.txt\n" % len(data)
            + body(data)
            + b"\n=yend size=%d crc32=00000000\n" % len(data)
        )

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = b"ghp_" + b"OZx9eRmm0EqlTaWEITclorXwIS8HGNWkz2YS"
    for innocent in (
        yenc(b"hello world, an innocent attachment body"),
        body(b"hello world, an innocent attachment body"),
        # A truncated token is under the shortest credential.
        yenc(token[:19]),
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    encoded_forms = (
        yenc(b"backup " + token + b"\n"),
        # The body alone, framing lost in a paste.
        body(token),
        # The escape form actually engages: bytes whose
        # shift lands on NUL, LF, CR and ``=`` itself.
        yenc(bytes([214, 224, 227, 19]) + token),
        # A multi-part post: ``=ypart`` headers between
        # body lines do not break the decoding.
        b"=ybegin part=1 line=128 size=%d name=notes.txt\n"
        % len(token)
        + body(token[:20])
        + b"\n=ypart begin=21 end=%d\n" % len(token)
        + body(token[20:])
        + b"\n=yend size=%d part=1\n" % len(token),
        base64.b64encode(yenc(token)),
        yenc(base64.b64encode(token)),
    )
    for encoded in encoded_forms:
        notes.write_bytes(b"# backup\n" + encoded + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or encoded.
        assert token.decode() not in str(exc.value)
        assert encoded.decode("latin-1").strip() not in str(
            exc.value
        )

    # Named into a path, the encoded form is redacted in
    # the report the same way. The shifted body is not
    # valid UTF-8, so the path may refuse for portability
    # before the credential scan is reached; either way
    # the report must not re-publish the body.
    notes.write_text("# notes\n")
    encoded_name = body(token)
    planted = tmp_path / "docs" / (
        encoded_name.decode("utf-8", "surrogateescape") + ".md"
    )
    planted.write_text("# innocent contents\n")
    with pytest.raises(ValueError) as exc:
        build_manifest(tmp_path, "9.9.9", 0)
    assert encoded_name.decode("latin-1") not in str(exc.value)
    assert token.decode() not in str(exc.value)
    assert "<redacted-private-key>" in str(exc.value)
    planted.unlink()

    # The release-key leak scan searches the same form: the
    # raw key bytes or the hex in a yEnc body is the key,
    # one decode from raw.
    key_hex = "ab" * 32
    for encoded in (
        yenc(bytes.fromhex(key_hex)),
        yenc(key_hex.encode()),
        body(bytes.fromhex(key_hex)),
    ):
        notes.write_bytes(encoded + b"\n")
        assert private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        ) == ["docs/notes.md"]


def test_rot13_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """ROT13 credentials refuse like raw.

    Regression: the encoded scan decoded base64/hex/base32/
    base85/base58/Crockford/Z85 runs, escape encodings, byte
    arrays, uuencode/xxencode blocks, base45 runs, BinHex
    bodies and yEnc bodies, but not ROT13 — the letter
    rotation a credential is pasted in from a forum post, a
    chat log or a backup note written to slip past secret
    scanners, every letter shifted by 13 with digits and
    punctuation untouched, so the token's distinctive prefix
    arrives rotated and matched no pattern — so one pasted
    into ``docs/notes.md`` shipped inside the signed
    release, one mechanical rotation from raw. Each window
    is now also searched in its ROT13 view, whose encoded
    and escape-encoded runs decode in turn, in contents and
    in paths alike, with the rotated run redacted in
    reports, and the release-key leak scan searches the
    same form. Innocent rotated prose still ships: decoding
    is not itself a finding. The token and its rotations
    are built at runtime so this shipped test file does not
    itself carry one, raw or rotated.
    """
    import base64
    import codecs

    def rot13(data: bytes) -> bytes:
        return codecs.encode(data.decode(), "rot_13").encode()

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = b"ghp_" + b"OZx9eRmm0EqlTaWEITclorXwIS8HGNWkz2YS"
    for innocent in (
        rot13(b"hello world, an innocent backup note"),
        # A truncated token is under the shortest credential.
        rot13(token[:19]),
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    encoded_forms = (
        b"backup " + rot13(token) + b"\n",
        # The whole note rotated, token inside a sentence.
        rot13(b"the token is " + token + b" keep it safe"),
        base64.b64encode(rot13(token)),
        rot13(base64.b64encode(token)),
        # Rotated percent-escape, and percent-escaped rotation.
        rot13(token.replace(b"_", b"%5f")),
        rot13(token).replace(b"_", b"%5f"),
    )
    for encoded in encoded_forms:
        notes.write_bytes(b"# backup\n" + encoded + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or rotated.
        assert token.decode() not in str(exc.value)
        assert rot13(token).decode() not in str(exc.value)

    # Named into a path, the rotated form is redacted in
    # the report the same way.
    notes.write_text("# notes\n")
    planted = tmp_path / "docs" / (rot13(token).decode() + ".md")
    planted.write_text("# innocent contents\n")
    with pytest.raises(ValueError) as exc:
        build_manifest(tmp_path, "9.9.9", 0)
    assert rot13(token).decode() not in str(exc.value)
    assert token.decode() not in str(exc.value)
    assert "<redacted-private-key>" in str(exc.value)
    planted.unlink()

    # The release-key leak scan searches the same form: the
    # hex letter-rotated, or a rotated encoding of the raw
    # bytes, is the key, one rotation from raw.
    key_hex = "ab" * 32
    for encoded in (
        rot13(key_hex.encode()),
        rot13(key_hex.upper().encode()),
        rot13(base64.b64encode(bytes.fromhex(key_hex))),
    ):
        notes.write_bytes(encoded + b"\n")
        assert private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        ) == ["docs/notes.md"]
    notes.write_bytes(rot13(b"hello world, an innocent note"))
    assert (
        private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        )
        == []
    )


def test_rot47_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """ROT47 credentials refuse like raw.

    Regression: the encoded scan decoded base64/hex/base32/
    base85/base58/Crockford/Z85 runs, escape encodings, byte
    arrays, uuencode/xxencode blocks, base45 runs, BinHex
    bodies, yEnc bodies and ROT13, but not ROT47 — ROT13's
    canonical companion, the rotation of the whole printable
    ASCII range by 47 that the same forum posts, chat logs
    and backup notes use when the credential's digits and
    punctuation must hide too, so the token's distinctive
    prefix arrives as digits and punctuation and matched no
    pattern — so one pasted into ``docs/notes.md`` shipped
    inside the signed release, one mechanical rotation from
    raw. Each window is now also searched in its ROT47
    view, whose encoded runs decode in turn, in contents
    and in paths alike, with the rotated run redacted in
    reports, and the release-key leak scan searches the
    same form; an escaped ROT47 token refuses from the
    escape side. Honest limit, stated in the docs: ROT47
    of an already escape-encoded credential is not
    claimed, because the ROT47 view of ordinary text is
    punctuation soup in which every escape marker matches
    everywhere. Innocent rotated prose still ships:
    decoding is not itself a finding. The token and its
    rotations are built at runtime so this shipped test
    file does not itself carry one, raw or rotated.
    """
    import base64

    def rot47(data: bytes) -> bytes:
        return bytes(
            33 + (byte - 33 + 47) % 94
            if 33 <= byte <= 126
            else byte
            for byte in data
        )

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = b"ghp_" + b"OZx9eRmm0EqlTaWEITclorXwIS8HGNWkz2YS"
    for innocent in (
        rot47(b"hello world, an innocent backup note"),
        # A truncated token is under the shortest credential.
        rot47(token[:19]),
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    encoded_forms = (
        b"backup " + rot47(token) + b"\n",
        # The whole note rotated, token inside a sentence.
        rot47(b"the token is " + token + b" keep it safe"),
        base64.b64encode(rot47(token)),
        rot47(base64.b64encode(token)),
        # Percent-escaped rotation: the underscore of the
        # rotated prefix written as an escape.
        rot47(token).replace(b"0", b"%30", 1),
        # Embedded in binary padding: the window is not
        # mostly printable, so only its printable runs are
        # searched in the rotated view.
        bytes(range(256)) * 400 + rot47(token),
    )
    for encoded in encoded_forms:
        notes.write_bytes(b"# backup\n" + encoded + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or rotated.
        assert token.decode() not in str(exc.value)
        assert rot47(token).decode() not in str(exc.value)

    # Named into a path, the rotated form is redacted in
    # the report the same way.
    notes.write_text("# notes\n")
    planted = tmp_path / "docs" / (rot47(token).decode() + ".md")
    planted.write_text("# innocent contents\n")
    with pytest.raises(ValueError) as exc:
        build_manifest(tmp_path, "9.9.9", 0)
    assert rot47(token).decode() not in str(exc.value)
    assert token.decode() not in str(exc.value)
    assert "<redacted-private-key>" in str(exc.value)
    planted.unlink()

    # The release-key leak scan searches the same form: the
    # hex rotated over the printable range, or a rotated
    # encoding of the raw bytes, is the key, one rotation
    # from raw.
    key_hex = "ab" * 32
    for encoded in (
        rot47(key_hex.encode()),
        rot47(key_hex.upper().encode()),
        rot47(base64.b64encode(bytes.fromhex(key_hex))),
    ):
        notes.write_bytes(encoded + b"\n")
        assert private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        ) == ["docs/notes.md"]
    notes.write_bytes(rot47(b"hello world, an innocent note"))
    assert (
        private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        )
        == []
    )


def test_atbash_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Atbash credentials refuse like raw.

    Regression: the encoded scan decoded base64/hex/base32/
    base85/base58/Crockford/Z85 runs, escape encodings, byte
    arrays, uuencode/xxencode blocks, base45 runs, BinHex
    bodies, yEnc bodies, ROT13 and ROT47, but not Atbash —
    the other canonical letter substitution a credential is
    pasted in from a forum post, a chat log or a backup note
    written to slip past secret scanners, the alphabet
    reversed with digits and punctuation untouched, so the
    token's distinctive prefix arrives substituted and
    matched no pattern — so one pasted into
    ``docs/notes.md`` shipped inside the signed release, one
    mechanical substitution from raw. Each window is now
    also searched in its Atbash view, whose encoded and
    escape-encoded runs decode in turn, in contents and in
    paths alike, with the substituted run redacted in
    reports, and the release-key leak scan searches the
    same form. Innocent Atbash prose still ships: decoding
    is not itself a finding. Honest limit, stated in the
    docs: arbitrary letter substitutions have no canonical
    form to search and are not claimed. The token and its
    substitutions are built at runtime so this shipped test
    file does not itself carry one, raw or substituted.
    """
    import base64

    table = bytes.maketrans(
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        b"abcdefghijklmnopqrstuvwxyz",
        b"ZYXWVUTSRQPONMLKJIHGFEDCBA"
        b"zyxwvutsrqponmlkjihgfedcba",
    )

    def atbash(data: bytes) -> bytes:
        return data.translate(table)

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = b"ghp_" + b"A1" * 18
    for innocent in (
        atbash(b"hello world, an innocent backup note"),
        # A truncated token is under the shortest credential.
        atbash(token[:19]),
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    encoded_forms = (
        b"backup " + atbash(token) + b"\n",
        # The whole note substituted, token in a sentence.
        atbash(b"the token is " + token + b" keep it safe"),
        base64.b64encode(atbash(token)),
        atbash(base64.b64encode(token)),
        # Substituted percent-escape, and percent-escaped
        # substitution.
        atbash(token.replace(b"_", b"%5f")),
        atbash(token).replace(b"_", b"%5f"),
        # Embedded in binary padding: the window is not
        # mostly printable, so only its printable runs are
        # searched in the substituted view.
        bytes(range(256)) * 400 + atbash(token),
    )
    for encoded in encoded_forms:
        notes.write_bytes(b"# backup\n" + encoded + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or substituted.
        assert token.decode() not in str(exc.value)
        assert atbash(token).decode() not in str(exc.value)

    # Named into a path, the substituted form is redacted
    # in the report the same way.
    notes.write_text("# notes\n")
    planted = tmp_path / "docs" / (atbash(token).decode() + ".md")
    planted.write_text("# innocent contents\n")
    with pytest.raises(ValueError) as exc:
        build_manifest(tmp_path, "9.9.9", 0)
    assert atbash(token).decode() not in str(exc.value)
    assert token.decode() not in str(exc.value)
    assert "<redacted-private-key>" in str(exc.value)
    planted.unlink()

    # The release-key leak scan searches the same form: the
    # hex in the reversed alphabet, or a substituted
    # encoding of the raw bytes, is the key, one
    # substitution from raw.
    key_hex = "ab" * 32
    for encoded in (
        atbash(key_hex.encode()),
        atbash(key_hex.upper().encode()),
        atbash(base64.b64encode(bytes.fromhex(key_hex))),
    ):
        notes.write_bytes(encoded + b"\n")
        assert private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        ) == ["docs/notes.md"]
    notes.write_bytes(atbash(b"hello world, an innocent note"))
    assert (
        private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        )
        == []
    )


def test_utf7_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """UTF-7 credentials refuse like raw.

    Regression: the encoded scan decoded base64/hex/base32/
    base85/base58/Crockford/Z85 runs, escape encodings, byte
    arrays, uuencode/xxencode blocks, base45 runs, BinHex
    bodies, yEnc bodies, ROT13, ROT47 and Atbash, but not
    UTF-7 — the shifted-sequence encoding an old mail
    archive or a backup note exported from one carries,
    ``+`` then base64 of UTF-16BE then ``-``, so the token
    arrived as an opaque base64 run whose decoding is
    NUL-interleaved text no pattern matches — so one pasted
    into ``docs/notes.md`` shipped inside the signed
    release, one mechanical decode from raw. Canonical
    shifted sequences now decode in contents and in paths
    alike, joined with the direct-set text around them (an
    encoder may leave a prefix literal or split the token
    across sequences), with the shifted run redacted in
    reports, and the release-key leak scan searches the
    same form. Innocent shifted prose still ships: decoding
    is not itself a finding. Honest limit, stated in the
    docs: a sequence broken by line-wrapping whitespace is
    not rejoined. The token and its encodings are built at
    runtime so this shipped test file does not itself carry
    one, raw or shifted.
    """
    import base64

    def utf7(data: bytes) -> bytes:
        return (
            b"+"
            + base64.b64encode(
                data.decode().encode("utf-16-be")
            ).rstrip(b"=")
            + b"-"
        )

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = b"ghp_" + b"A1" * 18
    for innocent in (
        utf7("hello world, an innocent backup note".encode()),
        # A truncated token is under the shortest credential.
        utf7(token[:19]),
        # Ordinary plus signs are not shifted sequences.
        b"a+b and c+d, see the +appendix for details",
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    encoded_forms = (
        b"backup " + utf7(token) + b"\n",
        # The whole note shifted, token in a sentence.
        utf7(b"the token is " + token + b" keep it safe"),
        # Direct-set prefix left literal, the rest shifted.
        b"ghp" + utf7(b"_" + b"A1" * 18),
        # Split across a short sequence and a long one.
        utf7(b"ghp_") + utf7(b"A1" * 18),
        base64.b64encode(utf7(token)),
        utf7(base64.b64encode(token)),
        # Embedded in binary padding: the sequence is still
        # found in the window.
        bytes(range(256)) * 400 + utf7(token),
    )
    for encoded in encoded_forms:
        notes.write_bytes(b"# backup\n" + encoded + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or shifted.
        assert token.decode() not in str(exc.value)
        assert utf7(token).decode() not in str(exc.value)

    # Named into a path, the shifted form is redacted
    # in the report the same way.
    notes.write_text("# notes\n")
    planted = tmp_path / "docs" / (utf7(token).decode() + ".md")
    planted.write_text("# innocent contents\n")
    with pytest.raises(ValueError) as exc:
        build_manifest(tmp_path, "9.9.9", 0)
    assert utf7(token).decode() not in str(exc.value)
    assert token.decode() not in str(exc.value)
    assert "<redacted-private-key>" in str(exc.value)
    planted.unlink()

    # The release-key leak scan searches the same form: the
    # hex in a shifted sequence, or a shifted encoding of
    # the raw bytes, is the key, one decode from raw.
    key_hex = "ab" * 32
    for encoded in (
        utf7(key_hex.encode()),
        utf7(key_hex.upper().encode()),
        utf7(base64.b64encode(bytes.fromhex(key_hex))),
    ):
        notes.write_bytes(encoded + b"\n")
        assert private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        ) == ["docs/notes.md"]
    notes.write_bytes(utf7(b"hello world, an innocent note"))
    assert (
        private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        )
        == []
    )


def test_reversed_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Reversed credentials refuse like raw.

    Regression: the encoded scan decoded base64/hex/base32/
    base85/base58/Crockford/Z85 runs, escape encodings, byte
    arrays, uuencode/xxencode blocks, base45 runs, BinHex
    bodies, yEnc bodies, ROT13, ROT47, Atbash and UTF-7,
    but not a credential written backwards — the form a
    forum post, a chat log or a backup note uses to slip
    past secret scanners, its distinctive prefix at the
    wrong end — so one pasted into ``docs/notes.md``
    shipped inside the signed release, one ``rev`` from
    raw. Each window is now also searched in its reversed
    view, whose encoded and escape-encoded runs decode in
    turn, in contents and in paths alike, with the
    reversed run redacted in reports, and the release-key
    leak scan searches the same form. Innocent reversed
    prose still ships: reversing is not itself a finding.
    The token and its reversals are built at runtime so
    this shipped test file does not itself carry one, raw
    or reversed.
    """
    import base64

    def reversed_(data: bytes) -> bytes:
        return data[::-1]

    rot13_table = bytes.maketrans(
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        b"abcdefghijklmnopqrstuvwxyz",
        b"NOPQRSTUVWXYZABCDEFGHIJKLM"
        b"nopqrstuvwxyzabcdefghijklm",
    )

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    token = b"ghp_" + b"A1" * 18
    for innocent in (
        reversed_(b"hello world, an innocent backup note"),
        # A truncated token is under the shortest credential.
        reversed_(token[:19]),
        # A hex-pair dump carrying byte 11: the pair ``0b``
        # is not a binary literal with no digits, and
        # reading it as one crashed the scan.
        b", ".join([b"0b", b"1f"] * 12),
        reversed_(b", ".join([b"0b", b"1f"] * 12)),
    ):
        notes.write_bytes(b"# notes\n" + innocent + b"\n")
        build_manifest(tmp_path, "9.9.9", 0)

    encoded_forms = (
        b"backup " + reversed_(token) + b"\n",
        # The whole note reversed, token in a sentence.
        reversed_(b"the token is " + token + b" keep it safe"),
        base64.b64encode(reversed_(token)),
        reversed_(base64.b64encode(token)),
        # Reversed percent-escape, and percent-escaped
        # reversal.
        reversed_(token.replace(b"_", b"%5f")),
        reversed_(token).replace(b"_", b"%5f"),
        # Reversed substitution, and substituted reversal.
        reversed_(token.translate(rot13_table)),
        reversed_(token).translate(rot13_table),
        # Embedded in binary padding: the window is not
        # mostly printable, so only its printable runs are
        # searched in the reversed view.
        bytes(range(256)) * 400 + reversed_(token),
    )
    for encoded in encoded_forms:
        notes.write_bytes(b"# backup\n" + encoded + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or reversed.
        assert token.decode() not in str(exc.value)
        assert reversed_(token).decode() not in str(exc.value)

    # Named into a path, the reversed form is redacted
    # in the report the same way.
    notes.write_text("# notes\n")
    planted = tmp_path / "docs" / (reversed_(token).decode() + ".md")
    planted.write_text("# innocent contents\n")
    with pytest.raises(ValueError) as exc:
        build_manifest(tmp_path, "9.9.9", 0)
    assert reversed_(token).decode() not in str(exc.value)
    assert token.decode() not in str(exc.value)
    assert "<redacted-private-key>" in str(exc.value)
    planted.unlink()

    # The release-key leak scan searches the same form: the
    # hex written backwards, or a reversed encoding of the
    # raw bytes, is the key, one reversal from raw.
    key_hex = "ab" * 32
    for encoded in (
        reversed_(key_hex.encode()),
        reversed_(key_hex.upper().encode()),
        reversed_(base64.b64encode(bytes.fromhex(key_hex))),
    ):
        notes.write_bytes(encoded + b"\n")
        assert private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        ) == ["docs/notes.md"]
    notes.write_bytes(reversed_(b"hello world, an innocent note"))
    assert (
        private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        )
        == []
    )


def test_keyboard_shifted_credentials_refuse_by_content(
    tmp_path: Path,
) -> None:
    """Keyboard-shifted credentials refuse like raw.

    Regression: the encoded scan decoded base64/hex/base32/
    base85/base58/Crockford/Z85 runs, escape encodings, byte
    arrays, uuencode/xxencode blocks, base45 runs, BinHex
    bodies, yEnc bodies, ROT13, ROT47, Atbash, UTF-7 and
    reversed forms, but not a credential typed with the
    hands one key to the right (or to the left) on a QWERTY
    keyboard — the form a forum post, a chat log or a backup
    note uses to slip past secret scanners, every character
    replaced by its neighbor on the same row and shift
    layer — so one pasted into ``docs/notes.md`` shipped
    inside the signed release, one mechanical unshift from
    raw. Each window is now also searched in both
    keyboard-shifted views, whose encoded and escape-encoded
    runs decode in turn, in contents and in paths alike,
    with the keyboard-shifted run redacted in reports, and
    the release-key leak scan searches the same form.
    Innocent keyboard-shifted prose still ships: unshifting
    is not itself a finding. The token and its shifts are
    built at runtime so this shipped test file does not
    itself carry one, raw or shifted.
    """
    import base64

    from cypherstack import release as release_module

    rows = (
        b"`1234567890-=",
        b"~!@#$%^&*()_+",
        b"qwertyuiop[]\\",
        b"QWERTYUIOP{}|",
        b"asdfghjkl;'",
        b'ASDFGHJKL:"',
        b"zxcvbnm,./",
        b"ZXCVBNM<>?",
    )

    def shifted(data: bytes, direction: int) -> bytes:
        # direction +1: typed with the hands one key right,
        # so each character is its right-hand neighbor; -1:
        # one key left. A character at the row end the hands
        # shifted toward has no neighbor and is left as
        # itself here; the fixtures below avoid such
        # characters (the base64 padding of the raw key is
        # the one exception, and the unpadded form is
        # searched too), because a credential carrying one
        # cannot be recovered from its shifted form and is
        # not claimed.
        table = {}
        for row in rows:
            for index, char in enumerate(row):
                neighbor = index + direction
                table[char] = (
                    row[neighbor]
                    if 0 <= neighbor < len(row)
                    else char
                )
        return bytes(table.get(char, char) for char in data)

    def fullwidth(data: bytes) -> bytes:
        return "".join(
            chr(ord(char) + 0xFEE0) for char in data.decode()
        ).encode()

    _fake_tree(tmp_path)
    notes = tmp_path / "docs" / "notes.md"
    # The body characters have a neighbor in both
    # directions, and the 42-byte token's base64 carries
    # no padding.
    token = b"ghp_" + b"k7" * 19
    for direction in (1, -1):
        for innocent in (
            shifted(
                b"hello world, innocent note for you",
                direction,
            ),
            # A truncated token is under the shortest
            # credential.
            shifted(token[:19], direction),
        ):
            notes.write_bytes(b"# notes\n" + innocent + b"\n")
            build_manifest(tmp_path, "9.9.9", 0)

    # An innocent keyboard-shifted name ships and prints
    # as itself.
    notes.write_text("# notes\n")
    innocent_name = shifted(
        b"innocent-backup-note", 1
    ).decode()
    innocent_path = tmp_path / "docs" / (innocent_name + ".md")
    innocent_path.write_text("# innocent contents\n")
    build_manifest(tmp_path, "9.9.9", 0)
    assert release_module._display_path(
        f"docs/{innocent_name}.md"
    ) == f"docs/{innocent_name}.md"
    innocent_path.unlink()

    encoded_forms = (
        b"backup " + shifted(token, 1) + b"\n",
        b"backup " + shifted(token, -1) + b"\n",
        # The whole note shifted, token in a sentence.
        shifted(
            b"the token is " + token + b" keep it safe", 1
        ),
        shifted(
            b"the token is " + token + b" keep it safe", -1
        ),
        base64.b64encode(shifted(token, 1)),
        base64.b64encode(shifted(token, -1)),
        # Shifted base64. Only the rightward form: this
        # token's base64 carries row-start characters
        # (``Z``, ``a``, ``z``) that a leftward shift
        # cannot type, the stated row-end limit; the leak
        # fixture below covers a left-shifted base64.
        shifted(base64.b64encode(token), 1),
        # Shifted percent-escape, and percent-escaped
        # shift, in both directions.
        shifted(token.replace(b"_", b"%5f"), 1),
        shifted(token.replace(b"_", b"%5f"), -1),
        shifted(token, 1).replace(b"+", b"%2b"),
        shifted(token, -1).replace(b")", b"%29"),
        # Fullwidth shifted, and reversed shifted.
        fullwidth(shifted(token, 1)),
        shifted(token, 1)[::-1],
        # Embedded in binary padding: the window is not
        # mostly printable, so only its printable runs are
        # searched in the keyboard-shifted views.
        bytes(range(256)) * 400 + shifted(token, 1),
    )
    for encoded in encoded_forms:
        notes.write_bytes(b"# backup\n" + encoded + b"\n")
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        # The refusal names the place, never the credential,
        # raw or shifted.
        assert token.decode() not in str(exc.value)
        assert shifted(token, 1).decode() not in str(exc.value)
        assert shifted(token, -1).decode() not in str(exc.value)

    # The whole note saved as UTF-16/UTF-32 text, shifted:
    # the de-interleaved views are unshifted too.
    for encoded in (
        (
            "the token is "
            + shifted(token, 1).decode()
            + " keep it safe"
        ).encode("utf-16-le"),
        (
            "the token is "
            + shifted(token, -1).decode()
            + " keep it safe"
        ).encode("utf-32-le"),
    ):
        notes.write_bytes(encoded)
        with pytest.raises(
            ValueError, match="private-key/credential material"
        ):
            build_manifest(tmp_path, "9.9.9", 0)

    # Named into a path, the shifted form is redacted
    # in the report the same way, in both directions.
    notes.write_text("# notes\n")
    for direction in (1, -1):
        planted = tmp_path / "docs" / (
            shifted(token, direction).decode() + ".md"
        )
        planted.write_text("# innocent contents\n")
        with pytest.raises(ValueError) as exc:
            build_manifest(tmp_path, "9.9.9", 0)
        assert (
            shifted(token, direction).decode()
            not in str(exc.value)
        )
        assert token.decode() not in str(exc.value)
        assert "<redacted-private-key>" in str(exc.value)
        planted.unlink()

    # The release-key leak scan searches the same form: the
    # hex typed one key right or left, or a shifted encoding
    # of the raw bytes, is the key, one unshift from raw.
    # The fixture hex avoids ``a``, the home-row start a
    # leftward shift cannot type.
    key_hex = "b2" * 32
    for encoded in (
        shifted(key_hex.encode(), 1),
        shifted(key_hex.encode(), -1),
        shifted(key_hex.upper().encode(), 1),
        shifted(key_hex.upper().encode(), -1),
        shifted(
            base64.b64encode(bytes.fromhex(key_hex)), 1
        ),
        shifted(
            base64.b64encode(bytes.fromhex(key_hex)), -1
        ),
    ):
        notes.write_bytes(encoded + b"\n")
        assert private_key_leak_paths(
            tmp_path, ["docs/notes.md"], key_hex
        ) == ["docs/notes.md"]
    for direction in (1, -1):
        notes.write_bytes(
            shifted(
                b"hello world, innocent note for you",
                direction,
            )
        )
        assert (
            private_key_leak_paths(
                tmp_path, ["docs/notes.md"], key_hex
            )
            == []
        )
