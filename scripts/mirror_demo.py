"""Proof of concept: a site for plain browsers, sustained by nodes.

Creates two throwaway authors and a local store, exports the store
as a signed static mirror, deletes the store, verifies the mirror
offline, and leaves a folder any static file server can serve to a
reader who installs nothing. See docs/NODE_SUSTAINED_SITE.md for
what this proves and, just as carefully, what it does not: no live
network, no discovery, no name, no chain.

    python scripts/mirror_demo.py [output-folder]

The two demo authors are made from public, known seeds printed in
this file, so anyone can sign as them: they are throwaway voices for
a local demonstration, never identities, and a demo folder served
publicly proves nothing about who wrote its posts. The exporting
volunteer's key is fresh each run and its public half is printed, so
the snapshot can actually be pinned later.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cypherstack.identity import Identity          # noqa: E402
from cypherstack.mirror import export_mirror, verify_mirror  # noqa: E402
from cypherstack.post import Post                  # noqa: E402
from cypherstack.store import ContentStore         # noqa: E402


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "mirror-demo")
    with tempfile.TemporaryDirectory() as scratch:
        store = ContentStore(Path(scratch) / "node")
        for seed, title, body in (
            (b"a" * 32, "Served by anyone",
             "This post was signed by a key, addressed by its hash, "
             "and exported by one volunteer node.\n\nWhoever serves "
             "you this page cannot change a word of it and still "
             "pass verification: the pages are re-rendered from "
             "the signed posts and compared byte for byte."),
            (b"b" * 32, "No center to seize",
             "A second author, a second key. The mirror that carries "
             "us both is a folder of plain files; copy it and you "
             "are a mirror too."),
        ):
            assert store.put(Post.create(Identity.from_seed(seed),
                                         title, body))
        volunteer = Identity.generate()
        manifest = export_mirror(store.all(), volunteer, out)
    # The node that held the posts no longer exists. The mirror is
    # checked from the folder alone.
    checked = verify_mirror(out, expected_signer=volunteer.public_key_hex)
    print(f"Mirror written to {out}/  ({len(checked.posts)} posts)")
    print(f"Manifest {manifest['manifest_id']}")
    print(f"Exporting volunteer (pin this key to ask for this "
          f"snapshot again):")
    print(f"    {volunteer.public_key_hex}")
    print("Verified offline: every file hash, the manifest signature,")
    print("every post against its own author's key, and every page")
    print("byte for byte against a re-rendering of those signed posts.")
    print("The demo authors come from public known seeds -- anyone")
    print("can sign as them; this folder is a demonstration, not a")
    print("publication.")
    print()
    print("Read it in a plain browser, installing nothing:")
    print(f"    python -m http.server --bind 127.0.0.1 "
          f"--directory {out} 8000")
    print("    then open http://127.0.0.1:8000/")
    print("Copy the folder anywhere and serve it again: that is the")
    print("whole infrastructure. Somebody serves each visit; nobody")
    print("is the center.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
