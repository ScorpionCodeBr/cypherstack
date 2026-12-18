"""The node-sustained site, smallest slice: a signed static mirror.

These tests are the proof of concept's evidence, and they state its
edges. Proven: a node exports what it holds as a static site with a
signed manifest; a stranger verifies it offline; altered files,
altered manifests, smuggled posts, extra files and a wrong pinned
signer are refused; the content is still readable, and importable
into a fresh store, after the origin store is deleted outright.
Not proven, and not claimed: a live network, discovery, updates
travelling between nodes, or a human-readable name. See
``docs/NODE_SUSTAINED_SITE.md``.
"""

import functools
import hashlib
import http.server
import json
import shutil
import threading
import urllib.request

import pytest

from cypherstack.identity import Identity
from cypherstack.mirror import (MirrorError, compute_manifest_id,
                                export_mirror, verify_mirror)
from cypherstack.post import Post
from cypherstack.store import ContentStore

NOW = 1_797_000_000


def _posts():
    alice = Identity.from_seed(b"a" * 32)
    bob = Identity.from_seed(b"b" * 32)
    return [
        Post.create(alice, "First essay", "Hello <script> & friends.\n\n"
                    "Second paragraph.", ["notes"], created_at=NOW - 200),
        Post.create(bob, "Second essay", "Another author, another key.",
                    [], created_at=NOW - 100),
    ]


def _mirror(tmp_path, signer=None):
    signer = signer or Identity.from_seed(b"n" * 32)
    posts = _posts()
    manifest = export_mirror(posts, signer, tmp_path / "mirror",
                             created_at=NOW)
    return signer, posts, manifest, tmp_path / "mirror"


def test_mirror_verifies_offline_and_posts_keep_their_authors(tmp_path):
    signer, posts, manifest, folder = _mirror(tmp_path)
    checked = verify_mirror(folder, expected_signer=signer.public_key_hex)
    assert checked.manifest_id == manifest["manifest_id"]
    assert {p.cid for p in checked.posts} == {p.cid for p in posts}
    assert {p.author for p in checked.posts} == {p.author for p in posts}
    index = (folder / "index.html").read_text(encoding="utf-8")
    for post in posts:
        assert f"posts/{post.cid}.html" in index
    page = (folder / "posts" / f"{posts[0].cid}.html").read_text(
        encoding="utf-8")
    assert "<script>" not in page          # author HTML never renders
    assert "&lt;script&gt;" in page


def test_content_survives_the_origin_store_being_deleted(tmp_path):
    origin = ContentStore(tmp_path / "origin")
    for post in _posts():
        assert origin.put(post)
    signer = Identity.from_seed(b"n" * 32)
    export_mirror(origin.all(), signer, tmp_path / "mirror", created_at=NOW)
    shutil.rmtree(tmp_path / "origin")     # the origin is simply gone

    checked = verify_mirror(tmp_path / "mirror")
    assert len(checked.posts) == 2
    # A second node that never met the first can take the snapshot in
    # and serve the same signed posts from its own store.
    successor = ContentStore(tmp_path / "successor")
    for post in checked.posts:
        assert successor.put(post)
    assert successor.cids() == {p.cid for p in _posts()}


def test_altered_file_is_refused(tmp_path):
    _, posts, _, folder = _mirror(tmp_path)
    page = folder / "posts" / f"{posts[0].cid}.html"
    page.write_text(page.read_text(encoding="utf-8").replace(
        "Hello", "Goodbye"), encoding="utf-8")
    with pytest.raises(MirrorError, match="altered after the snapshot"):
        verify_mirror(folder)


def test_altered_manifest_is_refused(tmp_path):
    _, _, manifest, folder = _mirror(tmp_path)
    manifest["created_at"] = NOW - 86_400   # backdate the receipt
    (folder / "manifest.json").write_text(json.dumps(manifest),
                                          encoding="utf-8")
    with pytest.raises(MirrorError, match="not the hash of its content"):
        verify_mirror(folder)


def test_resigned_snapshot_fails_a_pinned_signer(tmp_path):
    # An attacker can always export and sign their own snapshot; what
    # they cannot do is be the volunteer the reader pinned.
    signer, _, _, folder = _mirror(tmp_path)
    other = Identity.from_seed(b"x" * 32)
    export_mirror(_posts(), other, tmp_path / "other", created_at=NOW)
    assert verify_mirror(tmp_path / "other").signer == other.public_key_hex
    with pytest.raises(MirrorError, match="different key"):
        verify_mirror(tmp_path / "other",
                      expected_signer=signer.public_key_hex)
    assert verify_mirror(folder,
                         expected_signer=signer.public_key_hex)


def test_no_manifest_can_vouch_a_forged_post_into_existence(tmp_path):
    # The strongest case: the exporter signs a perfectly consistent
    # manifest over a post whose body was swapped. Hashes all match,
    # the manifest signature is genuine -- and the post still fails
    # against its own author's key.
    signer, posts, manifest, folder = _mirror(tmp_path)
    target = folder / "posts" / f"{posts[0].cid}.json"
    forged = json.loads(target.read_text(encoding="utf-8"))
    forged["body"] = "Words the author never signed."
    data = json.dumps(forged, sort_keys=True).encode("utf-8")
    target.write_bytes(data)
    manifest["files"][f"posts/{posts[0].cid}.json"] = \
        hashlib.sha256(data).hexdigest()
    unsigned = {k: manifest[k] for k in
                ("format", "signer", "created_at", "posts", "files")}
    manifest["manifest_id"] = compute_manifest_id(unsigned)
    manifest["signature"] = signer.sign(
        manifest["manifest_id"].encode("utf-8")).hex()
    (folder / "manifest.json").write_text(json.dumps(manifest),
                                          encoding="utf-8")
    with pytest.raises(MirrorError, match="author's key"):
        verify_mirror(folder)


def test_extra_missing_and_escaping_files_are_refused(tmp_path):
    _, posts, manifest, folder = _mirror(tmp_path)
    (folder / "extra.html").write_text("smuggled", encoding="utf-8")
    with pytest.raises(MirrorError, match="exactly the listed files"):
        verify_mirror(folder)
    (folder / "extra.html").unlink()
    (folder / "posts" / f"{posts[0].cid}.html").unlink()
    with pytest.raises(MirrorError, match="exactly the listed files"):
        verify_mirror(folder)

    _, _, manifest, folder = _mirror(tmp_path / "again")
    manifest["files"]["../outside.html"] = "0" * 64
    (folder / "manifest.json").write_text(json.dumps(manifest),
                                          encoding="utf-8")
    with pytest.raises(MirrorError, match="never followed"):
        verify_mirror(folder)


def test_export_refuses_unverified_empty_and_occupied(tmp_path):
    signer = Identity.from_seed(b"n" * 32)
    broken = _posts()[0]
    broken.body = "edited after signing"
    with pytest.raises(MirrorError, match="does not verify"):
        export_mirror([broken], signer, tmp_path / "a", created_at=NOW)
    with pytest.raises(MirrorError, match="no posts"):
        export_mirror([], signer, tmp_path / "b", created_at=NOW)
    occupied = tmp_path / "c"
    occupied.mkdir()
    (occupied / "old.txt").write_text("old", encoding="utf-8")
    with pytest.raises(MirrorError, match="new or empty"):
        export_mirror(_posts(), signer, occupied, created_at=NOW)


def _serve(folder):
    handler = functools.partial(
        http.server.SimpleHTTPRequestHandler, directory=str(folder))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def test_plain_http_reads_the_same_site_from_a_second_copy(tmp_path):
    # The reader this exists for installs nothing: a plain browser
    # speaking plain HTTP. Somebody still serves each visit -- the
    # point proven here is that it can be anybody, interchangeably,
    # and that the first server disappearing changes nothing.
    origin = ContentStore(tmp_path / "origin")
    for post in _posts():
        assert origin.put(post)
    export_mirror(origin.all(), Identity.from_seed(b"n" * 32),
                  tmp_path / "first", created_at=NOW)
    shutil.copytree(tmp_path / "first", tmp_path / "second")
    shutil.rmtree(tmp_path / "origin")
    shutil.rmtree(tmp_path / "first")      # first mirror gone too

    assert verify_mirror(tmp_path / "second")
    server, base = _serve(tmp_path / "second")
    try:
        index = urllib.request.urlopen(base + "/", timeout=5).read(
        ).decode("utf-8")
        assert "First essay" in index and "Second essay" in index
        cid = _posts()[0].cid
        page = urllib.request.urlopen(
            f"{base}/posts/{cid}.html", timeout=5).read().decode("utf-8")
        assert "Second paragraph." in page and cid in page
        document = urllib.request.urlopen(
            f"{base}/posts/{cid}.json", timeout=5).read().decode("utf-8")
        assert Post.from_json(document).verify()
    finally:
        server.shutdown()


def test_mirror_is_born_meeting_the_static_requirements(tmp_path):
    # One folder, every door: HTTPS mirror, hash-addressed copy
    # pinned by users' nodes, a name pointing at the hash, a gateway
    # fallback. That only works fully static, no backend, relative
    # links -- so it is checked, not assumed.
    from cypherstack.mirror import check_static_requirements
    _, _, _, folder = _mirror(tmp_path)
    assert check_static_requirements(folder) == []
    index = folder / "index.html"
    index.write_text(index.read_text(encoding="utf-8")
                     + '<a href="https://one-center.example/x">x</a>'
                     + '<script src="/app.js"></script>',
                     encoding="utf-8")
    problems = check_static_requirements(folder)
    assert any("not relative" in p for p in problems)
    assert any("<script" in p for p in problems)
