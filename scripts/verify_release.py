#!/usr/bin/env python3
"""Verify a CypherStack release directory against its manifest.

Usage:

    python scripts/verify_release.py release/0.1.0 --pubkey-file RELEASE_KEY.pub
    python scripts/verify_release.py release/0.1.0 --pubkey <64-hex-chars>

Checks: the manifest format, the signature (when a public key is
given — the manifest's recorded signer must match it), and that
every file in the directory matches the manifest exactly, with no
missing, altered, or extra files. Exit code 0 means the release is
exactly what the key holder signed; anything else lists the problems.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cypherstack.release import (  # noqa: E402
    MANIFEST_FILENAME,
    load_manifest,
    read_public_key_file,
    verify_manifest_signature,
    verify_release_tree,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release_dir", type=Path)
    # Mutually exclusive: silently letting one win over the other
    # would verify against a different key than the user named.
    key_group = parser.add_mutually_exclusive_group()
    key_group.add_argument("--pubkey-file", type=Path, default=None)
    key_group.add_argument("--pubkey", default=None)
    args = parser.parse_args(argv)

    release_dir = args.release_dir
    manifest_path = release_dir / MANIFEST_FILENAME
    if not manifest_path.is_file():
        print(f"no {MANIFEST_FILENAME} in {release_dir}", file=sys.stderr)
        return 1
    try:
        manifest = load_manifest(manifest_path)
    except (ValueError, OSError) as exc:
        print(f"cannot load manifest: {exc}", file=sys.stderr)
        return 1

    expected_pubkey = args.pubkey
    if expected_pubkey is not None:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_pubkey):
            print(
                "--pubkey must be exactly 64 hex chars (32 bytes)",
                file=sys.stderr,
            )
            return 1
        expected_pubkey = expected_pubkey.lower()
    if args.pubkey_file is not None:
        # The trust anchor must come from outside the release being
        # verified: a RELEASE_KEY.pub inside the tree attests only
        # itself, so an attacker-signed tree carrying the attacker's
        # key would verify clean against its own embedded anchor.
        pubkey_resolved = args.pubkey_file.expanduser().resolve()
        release_resolved = release_dir.expanduser().resolve()
        if (
            pubkey_resolved == release_resolved
            or release_resolved in pubkey_resolved.parents
        ):
            print(
                "refusing --pubkey-file inside the release directory: "
                "the trust anchor must come from outside the release "
                "being verified (for example the RELEASE_KEY.pub in "
                "a clean checkout, or --pubkey with the announced "
                "fingerprint)",
                file=sys.stderr,
            )
            return 1
        try:
            expected_pubkey = read_public_key_file(args.pubkey_file)
        except (ValueError, OSError) as exc:
            print(f"cannot read public key: {exc}", file=sys.stderr)
            return 1

    errors = verify_release_tree(release_dir, manifest)
    signature = manifest.get("signature")
    if expected_pubkey is not None:
        if not isinstance(signature, dict):
            errors.append("manifest is unsigned, but a public key was given")
        elif (
            not isinstance(signature.get("public_key"), str)
            or signature["public_key"].lower() != expected_pubkey
        ):
            # repr unless it is plain hex: the signer string is
            # untrusted manifest text and must not carry terminal
            # escapes or bidi overrides into this report.
            signer = signature.get("public_key")
            shown = (
                signer.lower()
                if isinstance(signer, str)
                and re.fullmatch(r"[0-9a-fA-F]{64}", signer)
                else repr(signer)
            )
            errors.append(
                "manifest was signed by a different key than the expected one "
                f"(signed by {shown}, "
                f"expected {expected_pubkey})"
            )
        elif not verify_manifest_signature(manifest):
            errors.append("manifest signature is invalid")
    elif signature is None:
        print(
            "NOTE: manifest is unsigned — file hashes check out, but no "
            "signer is attested. Pass --pubkey-file to check the signature.",
            file=sys.stderr,
        )
    else:
        # A valid signature from an unnamed key attests nothing: the
        # signer was not compared with the expected release key.
        print(
            "NOTE: manifest is signed, but no expected public key was "
            "given, so the signer was not checked. Pass --pubkey-file "
            "RELEASE_KEY.pub to verify who signed it.",
            file=sys.stderr,
        )

    if errors:
        print(f"release verification FAILED ({len(errors)} problem(s)):", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(
        f"release {manifest.get('version')} verified: "
        f"{len(manifest['files'])} files match the manifest"
        + (" and the signature is valid." if signature else ".")
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
