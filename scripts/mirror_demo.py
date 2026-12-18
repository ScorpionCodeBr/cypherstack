"""Proof of concept: a site for plain browsers, sustained by nodes.

Creates two throwaway authors and a local store, exports the store
as a signed static mirror, deletes the store, verifies the mirror
offline, and leaves a folder any static file server can serve to a
reader who installs nothing. See docs/NODE_SUSTAINED_SITE.md for
what this proves and, just as carefully, what it does not: no live
network, no discovery, no name, no chain.

    python scripts/mirror_demo.py [output-folder]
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
             "you this page cannot change a word of it."),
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
    print("Verified offline: every file hash, the manifest signature,")
    print("and every post against its own author's key.")
    print()
    print("Read it in a plain browser, installing nothing:")
    print(f"    python -m http.server --directory {out} 8000")
    print("    then open http://127.0.0.1:8000/")
    print("Copy the folder anywhere and serve it again: that is the")
    print("whole infrastructure. Somebody serves each visit; nobody")
    print("is the center.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
