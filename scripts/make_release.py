#!/usr/bin/env python3
"""Cut a signed, reproducible CypherStack release.

Usage:

    # First time only: create the maintainer's release key.
    # The private key is written to the given file (0600) and NEVER
    # enters the repo; the public key is printed for RELEASE_KEY.pub.
    python scripts/make_release.py --init-key ~/.cypherstack-release.key

    # Cut a release (builds the frontend, assembles release/<version>/,
    # signs the manifest when --key-file is given):
    python scripts/make_release.py --key-file ~/.cypherstack-release.key

    # Reproduce an existing release byte-for-byte: same source tree,
    # same --epoch as recorded in its manifest.
    SOURCE_DATE_EPOCH=1796322000 python scripts/make_release.py --epoch 1796322000

Options:
    --out DIR          release directory (default: release/<version>)
    --key-file PATH    private release key (64 hex chars, one line)
    --init-key PATH    generate a keypair, save the private half to PATH
    --epoch N          SOURCE_DATE_EPOCH for the build (default: now)
    --skip-frontend-build
                       do not run `npm run build` (dist/ must exist)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cypherstack.identity import Identity  # noqa: E402
from cypherstack.release import (  # noqa: E402
    MANIFEST_FILENAME,
    assemble_release_tree,
    build_manifest,
    check_release_dest,
    check_release_dest_wipe_safe,
    environment_epoch,
    private_key_leak_paths,
    read_public_key_file,
    read_version,
    sign_manifest,
)


def _key_directory_error(key_path: Path) -> str | None:
    """Reason the directories holding ``key_path`` are unsafe, or None.

    Mode 0600 on the key file stops other users *reading* it, but
    whoever can write to a directory holding it can unlink it and
    put a different key in its place — the maintainer then signs
    with a stranger's key (caught only if ``RELEASE_KEY.pub`` was
    already published) or finds their key simply gone. So, like
    SSH's StrictModes, every ancestor directory must be owned by
    the maintainer or root (a directory's owner can always replace
    its contents) and must not be group- or world-writable. A
    sticky-bit directory (``/tmp``, mode 1777) is the exception:
    there, only a file's owner may unlink it, so the key cannot be
    swapped. POSIX only; other platforms report no error.
    """
    if os.name != "posix":
        return None
    euid = os.geteuid()
    for directory in key_path.parents:
        try:
            info = directory.stat()
        except OSError:
            continue
        mode = info.st_mode & 0o7777
        if info.st_uid not in (euid, 0):
            return (
                f"{directory} is owned by uid {info.st_uid}, not by "
                f"you — its owner can replace the key file inside it"
            )
        if mode & 0o022 and not mode & 0o1000:
            return (
                f"{directory} is mode {mode:04o} (group- or "
                f"world-writable without the sticky bit), so another "
                f"local user can unlink the key file and put a "
                f"different key in its place; run: chmod go-w "
                f"{directory}"
            )
    return None


def init_key(path: Path, repo_root: Path | None = None) -> int:
    """Generate a release keypair; private half to ``path``, public to stdout."""
    if repo_root is None:
        repo_root = Path(__file__).resolve().parent.parent
    # The private key must never enter the repo: a key created inside
    # the working tree is one ``git add .`` — or one release assembly,
    # if it lands in a walked directory — away from being published.
    # Resolve the parent (following symlinks in the part that exists)
    # before creating anything, so a symlinked directory pointing
    # into the repo is refused too.
    expanded = path.expanduser()
    absolute = expanded if expanded.is_absolute() else Path.cwd() / expanded
    path = absolute.parent.resolve() / absolute.name
    repo_root = repo_root.resolve()
    if path == repo_root or repo_root in path.parents:
        print(
            f"refusing to write the private release key inside the "
            f"repository: {path}. Choose a path outside {repo_root}, "
            f"for example ~/.cypherstack-release.key.",
            file=sys.stderr,
        )
        return 1
    # The file's mode 0600 is not enough if a directory holding it
    # lets another user replace it (see _key_directory_error):
    # refuse before creating anything, and check again after
    # creating any missing directories.
    directory_error = _key_directory_error(path)
    if directory_error is not None:
        print(
            f"refusing to create the private release key at {path}: "
            f"{directory_error}. Choose a directory only you can "
            f"write to, for example ~/.cypherstack-release.key.",
            file=sys.stderr,
        )
        return 1
    identity = Identity.generate()
    try:
        # 0700, not the umask default: under umask 0 the created
        # directory would itself be world-writable.
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        print(
            f"refusing to create the private release key at {path}: "
            f"cannot create its directory ({exc})",
            file=sys.stderr,
        )
        return 1
    directory_error = _key_directory_error(path)
    if directory_error is not None:
        print(
            f"refusing to create the private release key at {path}: "
            f"{directory_error}. Choose a directory only you can "
            f"write to, for example ~/.cypherstack-release.key.",
            file=sys.stderr,
        )
        return 1
    # Create the file exclusively with mode 0600 from the first byte:
    # never follow a symlink to a target the maintainer did not name,
    # never overwrite a file that appeared after an existence check,
    # and never leave the private key briefly world-readable between
    # writing it and chmod-ing it.
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        print(f"refusing to overwrite existing key file: {path}", file=sys.stderr)
        return 1
    except OSError as exc:
        # An existing directory at the key path, a read-only parent,
        # and friends: refuse by name, never a traceback mid-ceremony.
        print(
            f"refusing to create the private release key at {path}: {exc}",
            file=sys.stderr,
        )
        return 1
    # A restrictive umask may have made the mode stricter than 0600;
    # pin it exactly before any key bytes are written. POSIX only:
    # os.fchmod does not exist on Windows, where the maintainer's
    # home directory ACL is the protection (see _key_directory_error).
    if os.name == "posix":
        os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as key_file:
        key_file.write(identity.private_key_hex + "\n")
        key_file.flush()
        # Durable before the public half is printed and published:
        # a crash must not leave RELEASE_KEY.pub pointing at a
        # private key that never reached disk.
        os.fsync(key_file.fileno())
    print(f"private key written to {path} (mode 0600) — keep it offline, never commit it.")
    print("public key — publish this as RELEASE_KEY.pub at the repo root:")
    print(identity.public_key_hex)
    return 0


def load_key(path: Path, repo_root: Path | None = None) -> Identity:
    """Load the private release key, refusing unsafe locations/modes.

    ``--init-key`` already refuses to create a key inside the repo;
    signing must refuse one that was copied there afterwards. A key
    file with an innocent name inside a walked directory (``docs/``,
    ``scripts/``, ...) is not secret-looking, so collection would
    ship its bytes inside the signed release. Resolving the path
    first also catches a symlink outside the repo pointing in.
    A group- or world-readable key file is refused for the same
    reason the ceremony pins mode 0600: whoever can read it can
    sign releases as the maintainer. A key in a group- or
    world-writable directory (without the sticky bit), in a
    directory owned by someone else, or owned by someone else is
    refused too: mode 0600 stops reading, but a writable directory
    lets another user unlink the key and plant their own. A
    hard-linked key file is
    refused too: another path names the same file, that path could
    sit inside the repository under an innocent name (collection
    refuses hard links in walked directories, but a name at the
    repo root is one ``git add .`` from being committed), and the
    resolved-path check above cannot see it.
    """
    if repo_root is None:
        repo_root = Path(__file__).resolve().parent.parent
    resolved = path.expanduser().resolve()
    repo_root = repo_root.resolve()
    if resolved == repo_root or repo_root in resolved.parents:
        raise SystemExit(
            f"refusing to sign with a private release key inside the "
            f"repository: {resolved}. Move it outside {repo_root} "
            f"(for example ~/.cypherstack-release.key), and treat a "
            f"key that sat in the working tree as exposed: generate "
            f"a new one with --init-key if it was ever committed or "
            f"shipped in a release."
        )
    if not resolved.is_file():
        # Missing, a directory, a FIFO, a device: refuse by name.
        # Reading a FIFO would block forever waiting for a writer,
        # and the others used to surface as tracebacks.
        raise SystemExit(
            f"refusing to sign: --key-file is not a regular file: "
            f"{resolved}. Point it at the private key file created "
            f"by --init-key (docs/INIT_KEY_CEREMONY.md step 1)."
        )
    if os.name == "posix":
        # The directories holding the key must not let another user
        # replace it, and the file itself must be the maintainer's:
        # a key swapped in through a writable directory is owned by
        # whoever planted it. The ceremony checklist already says
        # "mode 600, owned by you" — enforce both halves.
        directory_error = _key_directory_error(resolved)
        if directory_error is not None:
            raise SystemExit(
                f"refusing to sign with a private release key in an "
                f"unsafe directory: {directory_error}. Move the key "
                f"to a directory only you can write to (for example "
                f"~/.cypherstack-release.key); if it sat in a "
                f"writable directory, check it still signs as the "
                f"published RELEASE_KEY.pub before trusting it."
            )
        owner = resolved.stat().st_uid
        if owner not in (os.geteuid(), 0):
            raise SystemExit(
                f"refusing to sign with a private release key owned "
                f"by uid {owner}, not by you: {resolved}. A key file "
                f"you do not own may have been planted in place of "
                f"yours; do not sign with it."
            )
        mode = resolved.stat().st_mode & 0o777
        if mode & 0o077:
            raise SystemExit(
                f"refusing to sign with a group/world-readable "
                f"release key: {resolved} is mode {mode:03o}. "
                f"Run: chmod 600 {resolved}"
            )
        links = resolved.stat().st_nlink
        if links > 1:
            raise SystemExit(
                f"refusing to sign with a hard-linked release key: "
                f"{resolved} has {links} links, so another path "
                f"names the same key file and could sit inside the "
                f"repository. Remove the other link(s); if one was "
                f"ever committed or shipped, treat the key as "
                f"exposed and generate a new one with --init-key."
            )
    if resolved.stat().st_size > 4096:
        # The --init-key format is 64 hex chars and a newline; a
        # larger file is not a key file, and reading it whole would
        # let a stray huge file exhaust memory before the format
        # check below can refuse it.
        raise SystemExit(
            f"cannot load release key from {path}: file is too "
            f"large to be a key file (expected exactly 64 hex chars "
            f"on one line, the --init-key format)"
        )
    try:
        text = resolved.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise SystemExit(
            f"cannot load release key from {path}: {exc}"
        ) from exc
    if not re.fullmatch(r"[0-9a-fA-F]{64}", text):
        raise SystemExit(
            f"cannot load release key from {path}: expected exactly "
            f"64 hex chars on one line (the --init-key format)"
        )
    try:
        return Identity.from_private_hex(text)
    except ValueError as exc:
        raise SystemExit(f"cannot load release key from {path}: {exc}") from exc


def check_signer_matches_published_key(
    identity: Identity, repo_root: Path
) -> str | None:
    """Refuse to sign with a key other than the published one.

    The ceremony publishes ``RELEASE_KEY.pub`` (step 2) before
    cutting a release (step 4), and that file ships inside the
    release. Signing with a different private key — an old key, a
    test key, the wrong file — would assemble a release whose own
    embedded trust anchor names a different signer than the
    manifest, and only the separate verify step would catch it.
    A present-but-malformed or symlinked ``RELEASE_KEY.pub`` is
    refused the same way. When no key is published yet, signing is
    allowed but the caller must warn: the signer was not checked
    against any published anchor.
    """
    pub_path = Path(repo_root) / "RELEASE_KEY.pub"
    if pub_path.is_symlink():
        raise SystemExit(
            "no release was cut: RELEASE_KEY.pub is a symlink; "
            "the published trust anchor must be a regular file "
            "naming exactly one key (docs/INIT_KEY_CEREMONY.md step 2)"
        )
    if not pub_path.exists():
        return (
            "WARNING: no RELEASE_KEY.pub at the repo root, so the "
            "signer was not checked against a published key. "
            "Publish the public key first "
            "(docs/INIT_KEY_CEREMONY.md step 2), then cut the release."
        )
    try:
        published = read_public_key_file(pub_path)
    except (ValueError, OSError) as exc:
        raise SystemExit(
            f"no release was cut: cannot read published key: {exc}"
        ) from exc
    if published != identity.public_key_hex:
        raise SystemExit(
            "no release was cut: --key-file signs as "
            f"{identity.public_key_hex}, but RELEASE_KEY.pub "
            f"publishes {published}. Either the wrong key file was "
            "given, or the published key is stale — do not just "
            "overwrite RELEASE_KEY.pub to match a stray key; follow "
            "the lost/compromised-key procedure in "
            "docs/INIT_KEY_CEREMONY.md if the key really changed."
        )
    return None


def check_no_private_key_leak(
    identity: Identity, repo_root: Path, manifest: dict
) -> None:
    """Refuse to sign a tree that carries the private key itself.

    The key file must live outside the repo, but its contents can
    still be copied into an innocent file (``docs/notes.md`` with
    the hex pasted as a backup note) — collection checks names,
    links, and modes, not contents, so that tree hashed, signed,
    and verified clean with the secret inside the signed release.
    Scan every file the manifest lists (names included) for this
    key before signing; name the offending paths, never the key.
    """
    try:
        leaks = private_key_leak_paths(
            repo_root,
            [entry["path"] for entry in manifest["files"]],
            identity.private_key_hex,
        )
    except ValueError as exc:
        # A shipped file that cannot be read cannot be cleared.
        raise SystemExit(f"no release was cut: {exc}") from exc
    if leaks:
        raise SystemExit(
            "no release was cut: the private release key itself "
            "appears in file(s) this release would ship: "
            + ", ".join(leaks)
            + ". Remove it, and treat the key as exposed — it sat "
            "in the working tree, so if it was ever committed or "
            "shipped, follow the compromised-key procedure in "
            "docs/INIT_KEY_CEREMONY.md and generate a new key "
            "instead of re-cutting with this one."
        )


def build_frontend(repo_root: Path, epoch: int) -> None:
    env = dict(os.environ)
    env["SOURCE_DATE_EPOCH"] = str(epoch)
    print("building frontend (npm run build) ...")
    result = subprocess.run(
        [shutil.which("npm") or "npm", "run", "build"],
        cwd=repo_root / "frontend",
        env=env,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(result.stdout, file=sys.stderr)
        print(result.stderr, file=sys.stderr)
        raise SystemExit("frontend build failed; no release was cut")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--key-file", type=Path, default=None)
    parser.add_argument("--init-key", type=Path, default=None)
    parser.add_argument("--epoch", type=int, default=None)
    parser.add_argument("--skip-frontend-build", action="store_true")
    args = parser.parse_args(argv)

    if args.init_key is not None:
        return init_key(args.init_key)

    repo_root = Path(__file__).resolve().parent.parent
    try:
        epoch = (
            args.epoch
            if args.epoch is not None
            else environment_epoch(int(time.time()))
        )
    except ValueError as exc:
        raise SystemExit(f"no release was cut: {exc}") from exc
    if epoch < 0:
        raise SystemExit(f"no release was cut: --epoch is negative: {epoch}")
    version = read_version(repo_root)
    out_dir = args.out or (repo_root / "release" / version)

    # Refuse a destination assembly would wipe unsafely, and an
    # unsafe key location, before building anything.
    try:
        check_release_dest(repo_root, out_dir)
        check_release_dest_wipe_safe(out_dir)
    except ValueError as exc:
        raise SystemExit(f"no release was cut: {exc}") from exc
    identity = load_key(args.key_file, repo_root) if args.key_file else None
    if identity is not None:
        warning = check_signer_matches_published_key(identity, repo_root)
        if warning is not None:
            print(warning, file=sys.stderr)

    if not args.skip_frontend_build:
        build_frontend(repo_root, epoch)

    try:
        manifest = build_manifest(repo_root, version, epoch)
    except ValueError as exc:
        raise SystemExit(f"no release was cut: {exc}") from exc
    if identity is not None:
        check_no_private_key_leak(identity, repo_root, manifest)
        manifest = sign_manifest(manifest, identity)
        print(f"signed manifest with key {args.key_file}")
    else:
        print("WARNING: no --key-file given; manifest is UNSIGNED.", file=sys.stderr)

    try:
        assemble_release_tree(repo_root, out_dir, manifest)
    except ValueError as exc:
        raise SystemExit(f"no release was cut: {exc}") from exc
    manifest_path = out_dir / MANIFEST_FILENAME
    print(
        f"release {version} assembled in {out_dir} "
        f"({len(manifest['files'])} files, epoch {epoch})"
    )
    print(f"manifest: {manifest_path}")
    print(
        "Verify it with: "
        f"python scripts/verify_release.py {out_dir} --pubkey-file RELEASE_KEY.pub"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
