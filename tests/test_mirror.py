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


# -- regressions: the 2026-12-18 adversarial review --------------------
#
# That review kept genuine signed documents, replaced the HTML a
# plain-browser reader actually sees, re-signed the manifest, and was
# accepted. These tests are those attacks, now refused: verification
# re-renders every page from the author-verified posts and demands
# byte equality. The same review walked through the old regex static
# check thirteen ways and handed the verifier unbounded files.


def _resign(folder, manifest, signer):
    """A perfectly consistent manifest over whatever is on disk."""
    manifest = dict(manifest)
    manifest["signer"] = signer.public_key_hex
    manifest["files"] = {
        name: hashlib.sha256((folder / name).read_bytes()).hexdigest()
        for name in manifest["files"]}
    unsigned = {k: manifest[k] for k in
                ("format", "signer", "created_at", "posts", "files")}
    manifest["manifest_id"] = compute_manifest_id(unsigned)
    manifest["signature"] = signer.sign(
        manifest["manifest_id"].encode("utf-8")).hex()
    (folder / "manifest.json").write_text(json.dumps(manifest),
                                          encoding="utf-8")
    return manifest


def test_lying_html_resigned_by_an_attacker_is_refused(tmp_path):
    _, posts, manifest, folder = _mirror(tmp_path)
    page = folder / "posts" / f"{posts[0].cid}.html"
    page.write_text(
        "<h1>First essay</h1><p>The author endorses this scam.</p>"
        "<script>fetch('https://evil.example/')</script>",
        encoding="utf-8")
    attacker = Identity.from_seed(b"x" * 32)
    _resign(folder, manifest, attacker)   # hashes and signature genuine
    with pytest.raises(MirrorError, match="not the rendering"):
        verify_mirror(folder)


def test_lying_html_resigned_by_the_pinned_volunteer_is_refused(tmp_path):
    # Pinning stops a third party, not a malicious or compromised
    # volunteer. Re-rendering stops both.
    signer, posts, manifest, folder = _mirror(tmp_path)
    page = folder / "posts" / f"{posts[0].cid}.html"
    page.write_text(page.read_text(encoding="utf-8").replace(
        "Hello", "Send money"), encoding="utf-8")
    _resign(folder, manifest, signer)
    with pytest.raises(MirrorError, match="not the rendering"):
        verify_mirror(folder, expected_signer=signer.public_key_hex)


def test_swapped_author_pages_and_a_lying_index_are_refused(tmp_path):
    signer, posts, manifest, folder = _mirror(tmp_path)
    first = folder / "posts" / f"{posts[0].cid}.html"
    second = folder / "posts" / f"{posts[1].cid}.html"
    first_text = first.read_text(encoding="utf-8")
    first.write_text(second.read_text(encoding="utf-8"), encoding="utf-8")
    second.write_text(first_text, encoding="utf-8")
    _resign(folder, manifest, signer)
    with pytest.raises(MirrorError, match="not the rendering"):
        verify_mirror(folder)

    signer, posts, manifest, folder = _mirror(tmp_path / "again")
    index = folder / "index.html"
    index.write_text(index.read_text(encoding="utf-8").replace(
        "Second essay", "A title nobody signed"), encoding="utf-8")
    _resign(folder, manifest, signer)
    with pytest.raises(MirrorError, match="index.html is not"):
        verify_mirror(folder)


def test_pages_carry_dates_tags_and_a_policy_and_render_deterministically(
        tmp_path):
    signer, posts, _, folder = _mirror(tmp_path)
    page = (folder / "posts" / f"{posts[0].cid}.html").read_text(
        encoding="utf-8")
    index = (folder / "index.html").read_text(encoding="utf-8")
    assert "2026-12-11" in page and "#notes" in page
    assert "default-src 'none'" in page
    assert "2026-12-11" in index and str(NOW) not in index
    # Same signed data, posts handed over in the other order: the
    # same bytes, because verification compares bytes and rendering
    # may depend on nothing but the data.
    export_mirror(list(reversed(posts)), signer, tmp_path / "twin",
                  created_at=NOW)
    for entry in sorted(folder.rglob("*")):
        if entry.is_file():
            twin = tmp_path / "twin" / entry.relative_to(folder)
            assert twin.read_bytes() == entry.read_bytes()


@pytest.mark.parametrize("markup", [
    "<a href='https://evil.example/'>x</a>",           # single-quoted
    "<a href=https://evil.example/>x</a>",             # unquoted
    '<A HREF="https://evil.example/">x</A>',           # uppercase
    '<meta http-equiv="refresh" content="0;url=https://evil.example/">',
    '<img srcset="https://evil.example/a.png 1x">',
    '<a href="&#x2f;&#x2f;evil.example/">x</a>',       # entity slashes
    '<a href=" java\tscript:alert(1)">x</a>',          # tab in scheme
    "<svg onload=alert(1)></svg>",
    "<body onload=alert(1)>",
    '<a href="\\\\evil.example/">x</a>',               # backslash host
    '<img src="x.png" onerror=alert(1)>',
    "<details open ontoggle=alert(1)>x</details>",
    "<base href=https://evil.example/>",
    '<link rel="stylesheet" href="https://evil.example/a.css">',
    '<a href="/absolute">x</a>',
    '<a href="data:text/html,<script>alert(1)</script>">x</a>',
    "<style>@import 'https://evil.example/a.css';</style>",
    r"<style>body{background:u\72l(https://evil.example/)}</style>",
    '<p style="background:url(https://evil.example/)">x</p>',
    '<form action="posts/x.html"></form>',
    '<iframe src="posts/x.html"></iframe>',
])
def test_static_check_is_a_parser_not_a_regex(tmp_path, markup):
    from cypherstack.mirror import check_static_requirements
    (tmp_path / "page.html").write_text(
        f"<!DOCTYPE html><html><body>{markup}</body></html>",
        encoding="utf-8")
    assert check_static_requirements(tmp_path) != []


def test_static_check_allows_relative_pages(tmp_path):
    from cypherstack.mirror import check_static_requirements
    (tmp_path / "page.html").write_text(
        '<!DOCTYPE html><html><head><style>body{margin:0}</style>'
        '</head><body><a href="posts/x.html">x</a>'
        '<a href="../index.html#top">y</a><a href="#here">z</a>'
        "<p>A post may mention https://example.org/ in text.</p>"
        "</body></html>", encoding="utf-8")
    assert check_static_requirements(tmp_path) == []


def test_unbounded_files_and_nested_manifests_are_refused(tmp_path):
    from cypherstack.mirror import MAX_INDEX_BYTES, MAX_MANIFEST_BYTES
    _, _, _, folder = _mirror(tmp_path)
    (folder / "index.html").write_bytes(b"x" * (MAX_INDEX_BYTES + 1))
    with pytest.raises(MirrorError, match="refused on size alone"):
        verify_mirror(folder)

    _, _, _, folder = _mirror(tmp_path / "b")
    manifest = folder / "manifest.json"
    manifest.write_bytes(manifest.read_bytes()
                         + b" " * MAX_MANIFEST_BYTES)
    with pytest.raises(MirrorError, match="refused on size alone"):
        verify_mirror(folder)

    _, _, _, folder = _mirror(tmp_path / "c")
    (folder / "manifest.json").write_text(
        "[" * 200_000 + "]" * 200_000, encoding="utf-8")
    with pytest.raises(MirrorError):   # never a raw RecursionError
        verify_mirror(folder)


def test_a_stranger_cannot_choose_the_length_of_the_error(tmp_path):
    signer = Identity.from_seed(b"n" * 32)
    cids = sorted(f"cs1-{number:064x}" for number in range(1000))
    files = {"index.html": "0" * 64}
    for cid in cids:
        files[f"posts/{cid}.json"] = "0" * 64
        files[f"posts/{cid}.html"] = "0" * 64
    unsigned = {"format": "cypherstack-mirror/1",
                "signer": signer.public_key_hex, "created_at": NOW,
                "posts": cids, "files": files}
    manifest = dict(unsigned,
                    manifest_id=compute_manifest_id(unsigned))
    manifest["signature"] = signer.sign(
        manifest["manifest_id"].encode("utf-8")).hex()
    folder = tmp_path / "hollow"
    folder.mkdir()
    (folder / "manifest.json").write_text(json.dumps(manifest),
                                          encoding="utf-8")
    with pytest.raises(MirrorError) as caught:
        verify_mirror(folder)
    assert "more" in str(caught.value) and len(str(caught.value)) < 700


def test_retracted_posts_are_excluded_and_strangers_censor_nothing(
        tmp_path):
    from cypherstack.retract import create_retract_statement
    signer = Identity.from_seed(b"n" * 32)
    posts = _posts()
    alice = Identity.from_seed(b"a" * 32)
    tombstone = create_retract_statement(alice, posts[0].cid,
                                         created_at=NOW)
    export_mirror(posts, signer, tmp_path / "m", created_at=NOW,
                  retracts=[tombstone])
    checked = verify_mirror(tmp_path / "m")
    assert [p.cid for p in checked.posts] == [posts[1].cid]
    assert "First essay" not in (tmp_path / "m" / "index.html").read_text(
        encoding="utf-8")

    stranger = create_retract_statement(Identity.from_seed(b"x" * 32),
                                        posts[0].cid, created_at=NOW)
    export_mirror(posts, signer, tmp_path / "n", created_at=NOW,
                  retracts=[stranger])
    assert len(verify_mirror(tmp_path / "n").posts) == 2

    forged = create_retract_statement(alice, posts[0].cid, created_at=NOW)
    forged.signature = "0" * 128
    with pytest.raises(MirrorError, match="does not verify"):
        export_mirror(posts, signer, tmp_path / "o", created_at=NOW,
                      retracts=[forged])
    bob = Identity.from_seed(b"b" * 32)
    with pytest.raises(MirrorError, match="no posts"):
        export_mirror(posts, signer, tmp_path / "p", created_at=NOW,
                      retracts=[tombstone, create_retract_statement(
                          bob, posts[1].cid, created_at=NOW)])


def test_a_snapshot_stamped_1970_is_refused_both_ways(tmp_path):
    signer = Identity.from_seed(b"n" * 32)
    with pytest.raises(MirrorError, match="1970"):
        export_mirror(_posts(), signer, tmp_path / "a", created_at=0)
    _, _, manifest, folder = _mirror(tmp_path / "b")
    manifest["created_at"] = 0
    _resign(folder, manifest, signer)
    with pytest.raises(MirrorError, match="1970"):
        verify_mirror(folder)
