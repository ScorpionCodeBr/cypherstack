"""A read-only static mirror of the posts a node already holds.

Proof of concept for ``docs/NODE_SUSTAINED_SITE.md``: the smallest
executable slice of "the site is sustained by its own nodes". A
volunteer exports the signed posts already in a local store as a
plain static site -- an index, one page per post, the signed post
documents themselves -- plus one manifest listing the SHA-256 of
every file, signed by the exporting volunteer's own key. Anyone who
receives that folder, by any channel, can verify it offline and
serve it with any static file server, or open it from disk. No
central server takes part at any point.

What the signatures prove, exactly:

- Each *post* proves its own authorship, as everywhere in this
  protocol: the CID is the hash of the content and the author's key
  signed the CID (``cypherstack/post.py``). A mirror cannot edit a
  post, invent an author, or quietly swap a body.
- The *manifest* proves only that one named key exported exactly
  this set of files at a stated time. It is a snapshot receipt, not
  an authority: any volunteer may export a different snapshot, and
  a reader who cares *which* volunteer exported this one pins that
  key with ``expected_signer``. Without a pin, a mirror is still
  fully checked for internal consistency and every post in it is
  still author-verified -- what is missing is only a reason to
  believe the snapshot is complete or current.

What this is not: a live network, discovery, updating, or a name
anyone can type into a browser. A mirror is a photograph, and it
goes stale the moment it is taken. The design document says which
existing pieces would carry updates between nodes, and what remains
genuinely unsolved (the human-readable name). Nothing here contacts
a network, registers a name, or touches a chain.

Verification is strict about form, like every other document in this
codebase: exact fields, canonical keys and CIDs, bounded counts, no
path a manifest could use to point outside the folder, no extra or
missing file, no symlinks. A mirror is untrusted input, just like a
peer's gossip or a community archive.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import time
from pathlib import Path
from typing import Iterable, NamedTuple

from .identity import Identity
from .post import (Post, canonical_bytes, check_exact_fields,
                   is_canonical_author, is_canonical_cid,
                   is_canonical_signature, is_sane_timestamp,
                   loads_strict_json)
# The one safe body rendering in the codebase: escaped text with
# paragraph breaks, no author HTML ever reaches a browser. A mirror
# must not grow a second, weaker renderer.
from .publication import _markdown_as_safe_html

FORMAT = "cypherstack-mirror/1"
MANIFEST_NAME = "manifest.json"
MANIFEST_ID_PREFIX = "csm1-"

#: A proof-of-concept bound, stated as one: verification hashes every
#: listed file, so an unbounded manifest would be an unbounded job
#: handed to whoever checks a stranger's folder.
MAX_MIRROR_POSTS = 10_000

_MANIFEST_FIELDS = frozenset({
    "format", "signer", "created_at", "posts", "files",
    "manifest_id", "signature",
})
_MANIFEST_ID_RE = re.compile(r"^csm1-[0-9a-f]{64}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class MirrorError(ValueError):
    """A mirror that must be refused, with the reason in plain words."""


class VerifiedMirror(NamedTuple):
    signer: str                 # exporting volunteer's public key, hex
    created_at: int             # snapshot time the signer stated
    manifest_id: str            # csm1-<sha256 of the unsigned manifest>
    posts: list[Post]           # every post, author-verified


def _esc(text: str) -> str:
    return html.escape(text, quote=True)


def _page(title: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:38rem;margin:2rem auto;padding:0 1rem;line-height:1.5}}code{{word-break:break-all}}</style>
</head>
<body>
{body}
</body>
</html>
"""


def _post_page(post: Post) -> str:
    return _page(f"{post.title} — {post.pseudonym}", f"""<p><a href="../index.html">All posts in this mirror</a></p>
<h1>{_esc(post.title)}</h1>
<p>By {_esc(post.pseudonym)}</p>
{_markdown_as_safe_html(post.body)}
<p><small>Content ID: <code>{_esc(post.cid)}</code> — the address is the
hash of the content, signed by the author's key. The signed document
itself is <a href="{_esc(post.cid)}.json">beside this page</a>; verify it
and you do not have to trust whoever served you this copy.</small></p>""")


def _index_page(posts: list[Post], created_at: int) -> str:
    # Newest first by the date each author claimed. A static snapshot
    # has no receipt record of its own, so the page says "claimed"
    # rather than borrowing authority it does not have (reliable time
    # is a live node's local record, docs/RELIABLE_TIME.md).
    ordered = sorted(posts, key=lambda p: (p.created_at, p.cid),
                     reverse=True)
    items = "\n".join(
        f'<li><a href="posts/{_esc(p.cid)}.html">{_esc(p.title)}</a>'
        f" — {_esc(p.pseudonym)}</li>"
        for p in ordered)
    return _page("CypherStack mirror", f"""<h1>CypherStack mirror</h1>
<p>A read-only snapshot of {len(posts)} signed post(s), exported by one
volunteer node (snapshot time {created_at}, Unix seconds). No server is
the source of truth here: every post is addressed by its hash and signed
by its author's key, and <code>manifest.json</code> lists the hash of
every file in this folder. A snapshot goes stale; it cannot lie about
what its authors signed.</p>
<ul>
{items}
</ul>
<p><small>Ordered by the date each author claimed.</small></p>""")


def _expected_files(cids: list[str]) -> set[str]:
    names = {"index.html"}
    for cid in cids:
        names.add(f"posts/{cid}.json")
        names.add(f"posts/{cid}.html")
    return names


def compute_manifest_id(unsigned: dict) -> str:
    digest = hashlib.sha256(canonical_bytes(unsigned)).hexdigest()
    return f"{MANIFEST_ID_PREFIX}{digest}"


def export_mirror(posts: Iterable[Post], signer: Identity,
                  dest: str | Path,
                  created_at: int | None = None) -> dict:
    """Write a signed static mirror of verified posts. Returns the
    manifest.

    Refuses, rather than skips, a post that does not verify: silently
    dropping one would let an export claim a completeness it never
    checked. The destination must be new or empty, so a mirror never
    mixes with files a manifest does not list.
    """
    by_cid: dict[str, Post] = {}
    for post in posts:
        if not post.verify():
            raise MirrorError(
                f"post {post.cid!r} does not verify; a mirror exports "
                "only signed, unaltered posts")
        by_cid.setdefault(post.cid, post)
    if not by_cid:
        raise MirrorError("a mirror of no posts proves nothing; "
                          "export a store that holds something")
    if len(by_cid) > MAX_MIRROR_POSTS:
        raise MirrorError(
            f"this proof of concept mirrors at most {MAX_MIRROR_POSTS} "
            "posts per snapshot")
    stamp = int(created_at if created_at is not None else time.time())
    if not is_sane_timestamp(stamp):
        raise MirrorError("created_at must be a sane Unix timestamp")

    root = Path(dest)
    if root.exists() and (not root.is_dir() or any(root.iterdir())):
        raise MirrorError(
            "destination must be a new or empty directory, so the "
            "manifest can list every file that is there")
    (root / "posts").mkdir(parents=True, exist_ok=True)

    held = list(by_cid.values())
    contents: dict[str, bytes] = {
        "index.html": _index_page(held, stamp).encode("utf-8"),
    }
    for post in held:
        contents[f"posts/{post.cid}.json"] = \
            post.to_json().encode("utf-8")
        contents[f"posts/{post.cid}.html"] = \
            _post_page(post).encode("utf-8")
    for name, data in contents.items():
        (root / name).write_bytes(data)

    unsigned = {
        "format": FORMAT,
        "signer": signer.public_key_hex,
        "created_at": stamp,
        "posts": sorted(by_cid),
        "files": {name: hashlib.sha256(data).hexdigest()
                  for name, data in sorted(contents.items())},
    }
    manifest = dict(unsigned)
    manifest["manifest_id"] = compute_manifest_id(unsigned)
    manifest["signature"] = signer.sign(
        manifest["manifest_id"].encode("utf-8")).hex()
    (root / MANIFEST_NAME).write_text(
        json.dumps(manifest, sort_keys=True, indent=2,
                   ensure_ascii=False) + "\n",
        encoding="utf-8")
    return manifest


def verify_mirror(path: str | Path,
                  expected_signer: str | None = None) -> VerifiedMirror:
    """Verify a mirror folder offline, or refuse it with the reason.

    Checks, in order: the manifest's exact form, its ID against its
    content, its signature against its stated signer (and against
    ``expected_signer`` when the reader pins one), that the folder
    holds exactly the listed files and no others, every file's hash,
    and finally every post document against its own author's key.
    The last step is the one that matters most: even a manifest
    signed by a stranger cannot smuggle in a post its author never
    signed.
    """
    root = Path(path)
    manifest_file = root / MANIFEST_NAME
    if manifest_file.is_symlink() or not manifest_file.is_file():
        raise MirrorError("no manifest.json in this folder")
    try:
        manifest = loads_strict_json(
            manifest_file.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise MirrorError(f"manifest is not strict JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise MirrorError("manifest must be a JSON object")
    try:
        check_exact_fields(manifest, _MANIFEST_FIELDS, "mirror manifest")
    except ValueError as exc:
        raise MirrorError(str(exc)) from exc

    signer = manifest["signer"]
    cids = manifest["posts"]
    files = manifest["files"]
    if manifest["format"] != FORMAT:
        raise MirrorError(f"unknown mirror format {manifest['format']!r}")
    if not is_canonical_author(signer):
        raise MirrorError("signer is not a canonical public key")
    if expected_signer is not None and signer != expected_signer:
        raise MirrorError(
            "this snapshot was exported by a different key than the "
            "one you pinned; its posts may still be genuine, but it "
            "is not the snapshot you asked for")
    if not is_sane_timestamp(manifest["created_at"]):
        raise MirrorError("created_at is not a sane Unix timestamp")
    if (not isinstance(cids, list) or not cids
            or len(cids) > MAX_MIRROR_POSTS
            or not all(is_canonical_cid(c) for c in cids)
            or cids != sorted(set(cids))):
        raise MirrorError(
            "posts must be a non-empty, sorted list of unique "
            "canonical CIDs, within the stated bound")
    if (not isinstance(files, dict)
            or set(files) != _expected_files(cids)
            or not all(isinstance(h, str) and _SHA256_RE.match(h)
                       for h in files.values())):
        raise MirrorError(
            "files must list exactly the index and one page plus one "
            "signed document per post, each with a SHA-256; a path "
            "outside that set is refused, never followed")
    if not (isinstance(manifest["manifest_id"], str)
            and _MANIFEST_ID_RE.match(manifest["manifest_id"])
            and is_canonical_signature(manifest["signature"])):
        raise MirrorError("manifest_id or signature is malformed")
    unsigned = {k: manifest[k] for k in
                ("format", "signer", "created_at", "posts", "files")}
    if compute_manifest_id(unsigned) != manifest["manifest_id"]:
        raise MirrorError(
            "manifest was altered after it was addressed: its ID is "
            "not the hash of its content")
    if not Identity.verify(bytes.fromhex(signer),
                           manifest["manifest_id"].encode("utf-8"),
                           bytes.fromhex(manifest["signature"])):
        raise MirrorError("manifest signature does not match its signer")

    on_disk: set[str] = set()
    for entry in root.rglob("*"):
        if entry.is_symlink():
            raise MirrorError(
                f"{entry.relative_to(root)} is a symlink; a mirror is "
                "plain files, so what was verified is what is served")
        if entry.is_file():
            on_disk.add(entry.relative_to(root).as_posix())
    if on_disk != set(files) | {MANIFEST_NAME}:
        raise MirrorError(
            "folder does not hold exactly the listed files "
            f"(missing {sorted(set(files) - on_disk)}, "
            f"extra {sorted(on_disk - set(files) - {MANIFEST_NAME})})")
    for name, digest in files.items():
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != digest:
            raise MirrorError(f"{name} was altered after the snapshot")

    posts = []
    for cid in cids:
        try:
            post = Post.from_json(
                (root / f"posts/{cid}.json").read_text(encoding="utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise MirrorError(f"posts/{cid}.json is not a post: {exc}") \
                from exc
        if post.cid != cid or not post.verify():
            raise MirrorError(
                f"posts/{cid}.json does not verify against its "
                "author's key; no manifest can vouch a post into "
                "existence")
        posts.append(post)
    return VerifiedMirror(signer=signer,
                          created_at=manifest["created_at"],
                          manifest_id=manifest["manifest_id"],
                          posts=posts)


_LINK_RE = re.compile(r"""(?:href|src)\s*=\s*"([^"]*)\"""")


def check_static_requirements(path: str | Path) -> list[str]:
    """Problems that would stop this folder being a centerless site.

    The requirements are the same for every door a reader might use
    -- a volunteer's HTTPS mirror, a hash-addressed copy kept pinned
    by users' nodes, a chain-registered name pointing at that hash,
    a gateway as a fallback: fully static, no backend, and every
    link relative, so the identical folder works under any name, any
    path, and no name at all. An absolute link quietly reintroduces
    a center; a script or a form quietly reintroduces a backend.
    Author text is not policed here -- a post may *mention* any
    address; only the page's own links and machinery are checked.
    """
    root = Path(path)
    problems: list[str] = []
    for page in sorted(root.rglob("*.html")):
        text = page.read_text(encoding="utf-8")
        name = page.relative_to(root).as_posix()
        for tag in ("<script", "<form", "<iframe"):
            if tag in text.lower():
                problems.append(f"{name}: contains {tag}, so it is not "
                                "a purely static page")
        for link in _LINK_RE.findall(text):
            if (link.startswith(("/", "//")) or "://" in link
                    or link.lower().startswith(("javascript:", "data:"))):
                problems.append(
                    f"{name}: link {link!r} is not relative, so this "
                    "folder would break under another name or path")
    return problems
