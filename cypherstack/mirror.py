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
- Each *page* is checked against the posts, not merely against the
  manifest: verification re-renders every post page and the index
  from the author-verified posts, with the same deterministic
  rendering the exporter used, and demands byte equality with the
  files on disk. That is the surface a plain-browser reader actually
  sees, so a volunteer who keeps genuine signed documents but
  replaces the HTML -- a lying body, a script, another author's page
  -- and re-signs the manifest with their own key is refused, pinned
  or not. A consequence, intended before any release shipped this:
  a folder exported by older proof-of-concept code, whose pages
  differ by so much as a missing date, does not verify under newer
  code. Re-export it; the signed posts themselves are unaffected.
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
codebase: exact fields, canonical keys and CIDs, bounded counts *and*
bounded bytes for every file read, no path a manifest could use to
point outside the folder, no extra or missing file, no symlinks. A
mirror is untrusted input, just like a peer's gossip or a community
archive.

Two absences, stated rather than implied. Encrypted envelopes are
not in a mirror at all -- a static public folder is the wrong door
for paid or private text -- so "what the node holds" here means its
plain signed posts only. And a snapshot never updates: an author
retraction drops the post from a live node's store, and
``export_mirror`` accepts verified tombstones so a direct caller
excludes retracted posts too, but a mirror exported *before* the
retraction keeps the text until whoever serves it replaces the
folder. Deletion-that-sticks ends at a stale mirror's door.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Iterable, NamedTuple

from .identity import Identity
from .post import (MAX_BODY_BYTES, Post, canonical_bytes,
                   check_exact_fields, is_canonical_author,
                   is_canonical_cid, is_canonical_signature,
                   is_sane_timestamp, loads_strict_json)
from .retract import RetractStatement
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

#: Byte bounds, each derived generously from what honest code can
#: produce, and each enforced *while* reading (never after a whole
#: stranger's file is already in memory). A manifest is at most
#: MAX_MIRROR_POSTS CIDs plus two file entries per post -- a few
#: hundred bytes per post indented; 1 KiB per post is slack, not a
#: squeeze. A post document or page is one bounded body, worst-case
#: JSON- or HTML-escaped at six bytes per byte, plus small fields;
#: eight times the body bound plus 64 KiB covers it. An index is one
#: short line per post (an escaped 300-character title is under
#: 2 KiB); 4 KiB per post covers it, and a 64 MiB "index" is refused
#: on size alone. The total job is still posts times post size --
#: that is what verifying a snapshot means -- but no single file,
#: and no manifest, is unbounded.
MAX_MANIFEST_BYTES = MAX_MIRROR_POSTS * 1024 + 64 * 1024
MAX_POST_FILE_BYTES = MAX_BODY_BYTES * 8 + 64 * 1024
MAX_INDEX_BYTES = MAX_MIRROR_POSTS * 4096 + 64 * 1024

#: A snapshot stamp before 2020 is not a stated time, it is a broken
#: or hostile clock: this format did not exist, and ``created_at=0``
#: presenting as 1970 helps no reader. Export and verification apply
#: the same floor, so honest code never produces what it refuses.
#: Within the window a stamp can still be backdated -- it is the
#: exporter's stated time, never proof of when anything happened.
MIN_MIRROR_TIMESTAMP = 1_577_836_800        # 2020-01-01 00:00 UTC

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


def _utc(stamp: int, *, with_time: bool = False) -> str:
    """One timestamp as a human date, byte-identical everywhere.

    Verification re-renders pages and compares bytes, so rendering
    may depend on nothing but the signed data: UTC always, numeric
    fields assembled by hand, no locale, no local timezone, no clock.
    """
    moment = datetime.fromtimestamp(stamp, tz=timezone.utc)
    date = (f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}")
    if not with_time:
        return date
    return (f"{date} {moment.hour:02d}:{moment.minute:02d}:"
            f"{moment.second:02d} UTC")


def _page(title: str, body: str) -> str:
    # The content-security policy is defense in depth, not the
    # defense: verified pages are byte-exact re-renders with every
    # author byte escaped, so there is no script to stop. It costs
    # one line to also tell the browser so. ``default-src 'none'``
    # with inline style allowed is exactly this page -- one <style>
    # block, no scripts, images, fonts or fetches; ordinary links
    # still navigate. base-uri and form-action do not fall back to
    # default-src, so they are named.
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>{_esc(title)}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:38rem;margin:2rem auto;padding:0 1rem;line-height:1.5}}code{{word-break:break-all}}</style>
</head>
<body>
{body}
</body>
</html>
"""


def _post_page(post: Post) -> str:
    # Date and tags are signed fields, shown in signed order; the
    # date is labelled claimed, because a signature proves the key
    # stated it, not that the clock was honest.
    tags = (f"<p><small>Tags: "
            f"{' '.join('#' + _esc(tag) for tag in post.tags)}"
            f"</small></p>\n" if post.tags else "")
    return _page(f"{post.title} — {post.pseudonym}", f"""<p><a href="../index.html">All posts in this mirror</a></p>
<h1>{_esc(post.title)}</h1>
<p>By {_esc(post.pseudonym)} · {_utc(post.created_at)} (UTC, date claimed by the author)</p>
{tags}{_markdown_as_safe_html(post.body)}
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
        f" — {_esc(p.pseudonym)}, {_utc(p.created_at)}</li>"
        for p in ordered)
    return _page("CypherStack mirror", f"""<h1>CypherStack mirror</h1>
<p>A read-only snapshot of {len(posts)} signed post(s), exported by one
volunteer node (snapshot time {_utc(created_at, with_time=True)}, as
stated by the exporter). No server is the source of truth here: every
post is addressed by its hash and signed by its author's key,
<code>manifest.json</code> lists the hash of every file in this folder,
and verification re-renders these pages from the signed posts and
demands the same bytes. A snapshot goes stale, and a verified one
cannot lie about what its authors signed -- but a page you were simply
handed is verified only once somebody checks the folder.</p>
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
                  created_at: int | None = None,
                  retracts: Iterable[RetractStatement] = ()) -> dict:
    """Write a signed static mirror of verified posts. Returns the
    manifest.

    Refuses, rather than skips, a post that does not verify: silently
    dropping one would let an export claim a completeness it never
    checked. The destination must be new or empty, so a mirror never
    mixes with files a manifest does not list.

    ``retracts`` are author-signed tombstones (``cypherstack/
    retract.py``), not a bare list of CIDs somebody asserts: each
    must verify, and it excludes a post only when its signer is that
    post's own author, exactly as a live node reconciles its store.
    A stranger's tombstone censors nothing; a tombstone for content
    not being exported (an encrypted envelope, say -- envelopes are
    never in a mirror) is simply beside the point. A live node's
    store already drops retracted posts, so this parameter is for
    the direct caller -- a stale store, an archive -- who must not
    resurrect retracted text into a folder that then never updates.
    If every post is retracted, the empty mirror is refused below.
    """
    by_cid: dict[str, Post] = {}
    for post in posts:
        if not post.verify():
            raise MirrorError(
                f"post {post.cid!r} does not verify; a mirror exports "
                "only signed, unaltered posts")
        by_cid.setdefault(post.cid, post)
    for statement in retracts:
        if not statement.verify():
            raise MirrorError(
                "a retract statement does not verify; an export does "
                "not act on a tombstone nobody signed")
        held = by_cid.get(statement.cid)
        if held is not None and held.author == statement.author:
            del by_cid[statement.cid]
    if not by_cid:
        raise MirrorError("a mirror of no posts proves nothing; "
                          "export a store that holds something")
    if len(by_cid) > MAX_MIRROR_POSTS:
        raise MirrorError(
            f"this proof of concept mirrors at most {MAX_MIRROR_POSTS} "
            "posts per snapshot")
    stamp = int(created_at if created_at is not None else time.time())
    if not is_sane_timestamp(stamp) or stamp < MIN_MIRROR_TIMESTAMP:
        raise MirrorError(
            "created_at must be a sane Unix timestamp no earlier "
            "than 2020; a snapshot stamped 1970 is a broken clock, "
            "not a stated time")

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


def _read_capped(file: Path, cap: int, name: str) -> bytes:
    """One file's bytes, refused the moment they pass ``cap``.

    Reads at most ``cap + 1`` bytes, so the bound holds while reading
    rather than after: no stat-then-read race, no multi-gigabyte file
    in memory before anyone notices. The caller hashes, parses and
    compares these same bytes -- each file is read exactly once, so
    what was hashed is what was checked.
    """
    with file.open("rb") as handle:
        data = handle.read(cap + 1)
    if len(data) > cap:
        raise MirrorError(
            f"{name} is larger than {cap} bytes, more than honest "
            "code can produce for it; refused on size alone")
    return data


def _few(names: Iterable[str]) -> str:
    """At most five names plus a count: an error is a sentence, not
    a ten-thousand-line inventory a stranger chose the length of."""
    listed = sorted(names)
    if len(listed) <= 5:
        return str(listed)
    return f"{listed[:5]} and {len(listed) - 5} more"


def verify_mirror(path: str | Path,
                  expected_signer: str | None = None) -> VerifiedMirror:
    """Verify a mirror folder offline, or refuse it with the reason.

    Checks, in order: the manifest's exact form, its ID against its
    content, its signature against its stated signer (and against
    ``expected_signer`` when the reader pins one), that the folder
    holds exactly the listed files and no others, every file's hash,
    every post document against its own author's key, and finally
    every page -- each post page and the index -- byte for byte
    against a fresh deterministic re-rendering of those verified
    posts. The last two steps are the ones that matter most: even a
    manifest signed by a stranger cannot smuggle in a post its
    author never signed, and no volunteer, malicious or compromised,
    can keep the genuine documents while serving a reader different
    HTML. Hashing the HTML against the exporter's own manifest never
    proved that; re-rendering does. Each file is read once, within
    its byte bound, and the same bytes are hashed, parsed and
    compared. What this cannot do is freeze the folder afterwards:
    whoever serves it could change files between this check and a
    visit, which is why the check belongs to whoever takes the
    folder in, and why many mirrors matter.
    """
    root = Path(path)
    manifest_file = root / MANIFEST_NAME
    if manifest_file.is_symlink() or not manifest_file.is_file():
        raise MirrorError("no manifest.json in this folder")
    try:
        manifest = loads_strict_json(_read_capped(
            manifest_file, MAX_MANIFEST_BYTES,
            MANIFEST_NAME).decode("utf-8"))
    except MirrorError:
        raise
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        # RecursionError named here as well as wherever the strict
        # parser handles it: a deeply nested manifest is a refusal
        # with a reason, never a crash in a caller catching
        # MirrorError.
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
    if (not is_sane_timestamp(manifest["created_at"])
            or manifest["created_at"] < MIN_MIRROR_TIMESTAMP):
        raise MirrorError(
            "created_at is not a sane Unix timestamp in or after "
            "2020; a snapshot stamped 1970 is refused, not presented")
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
    entries = 0
    for entry in root.rglob("*"):
        entries += 1
        if entries > len(files) + 2:   # the files, manifest, posts/
            raise MirrorError(
                "folder does not hold exactly the listed files "
                "(more entries than the manifest lists; the walk "
                "stops there rather than inventorying a stranger's "
                "folder without bound)")
        if entry.is_symlink():
            raise MirrorError(
                f"{entry.relative_to(root)} is a symlink; a mirror is "
                "plain files, so what was verified is what is served")
        if entry.is_dir():
            if entry.relative_to(root).as_posix() != "posts":
                raise MirrorError(
                    "folder does not hold exactly the listed files "
                    f"(unexpected directory "
                    f"{entry.relative_to(root).as_posix()!r})")
        elif entry.is_file():
            on_disk.add(entry.relative_to(root).as_posix())
        else:
            raise MirrorError(
                f"{entry.relative_to(root)} is not a plain file; a "
                "mirror holds nothing else")
    if on_disk != set(files) | {MANIFEST_NAME}:
        raise MirrorError(
            "folder does not hold exactly the listed files "
            f"(missing {_few(set(files) - on_disk)}, "
            f"extra {_few(on_disk - set(files) - {MANIFEST_NAME})})")

    def checked_bytes(name: str, cap: int) -> bytes:
        data = _read_capped(root / name, cap, name)
        if hashlib.sha256(data).hexdigest() != files[name]:
            raise MirrorError(f"{name} was altered after the snapshot")
        return data

    posts = []
    for cid in cids:
        document = checked_bytes(f"posts/{cid}.json",
                                 MAX_POST_FILE_BYTES)
        try:
            post = Post.from_json(document.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError) as exc:
            raise MirrorError(f"posts/{cid}.json is not a post: {exc}") \
                from exc
        if post.cid != cid or not post.verify():
            raise MirrorError(
                f"posts/{cid}.json does not verify against its "
                "author's key; no manifest can vouch a post into "
                "existence")
        page = checked_bytes(f"posts/{cid}.html", MAX_POST_FILE_BYTES)
        if page != _post_page(post).encode("utf-8"):
            raise MirrorError(
                f"posts/{cid}.html is not the rendering of the "
                "signed post beside it; a mirror may not keep the "
                "genuine document and show a reader other words")
        posts.append(post)
    index = checked_bytes("index.html", MAX_INDEX_BYTES)
    if index != _index_page(posts, manifest["created_at"]).encode("utf-8"):
        raise MirrorError(
            "index.html is not the rendering of the signed posts in "
            "this folder; a mirror may not list, omit, rename or "
            "re-date them in HTML its manifest happens to bless")
    return VerifiedMirror(signer=signer,
                          created_at=manifest["created_at"],
                          manifest_id=manifest["manifest_id"],
                          posts=posts)

# -- the static-requirements check --------------------------------------
#
# A parser, not a regular expression. The first version of this check
# matched lowercase double-quoted href/src and three tag names, and an
# adversarial review walked through it thirteen ways out of fourteen:
# single-quoted, unquoted and uppercase attributes, entity-encoded
# slashes, a tab inside "javascript:", meta refresh, srcset, <base>,
# and every event handler. html.parser normalises tag and attribute
# names and decodes entities in values, which closes those classes by
# construction rather than by enumeration.

#: Machinery a purely static page has no business carrying. ``base``
#: is here because one element silently re-roots every relative link
#: on the page -- a center reintroduced in a single tag.
_FORBIDDEN_TAGS = frozenset({
    "script", "form", "iframe", "frame", "frameset", "object",
    "embed", "applet", "base",
})

#: Attributes a browser resolves as an address. ``srcset`` and
#: ``imagesrcset`` hold a candidate list and are split first.
_URL_ATTRIBUTES = frozenset({
    "href", "src", "action", "formaction", "cite", "background",
    "poster", "data", "xlink:href", "ping", "manifest", "longdesc",
    "profile",
})
_SRCSET_ATTRIBUTES = frozenset({"srcset", "imagesrcset"})
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


def _is_relative(value: str) -> bool:
    """True only for an address that stays inside this folder's path.

    Normalised the way a browser normalises before resolving: tabs
    and newlines removed anywhere (``java<TAB>script:`` is a scheme
    to a browser, so it is one here), leading and trailing control
    characters and spaces stripped. Then refused: any scheme at all
    (``https:``, ``javascript:``, ``data:``, ``file:`` -- a relative
    link needs none), a leading slash or backslash (absolute,
    protocol-relative, and the backslash spellings browsers treat as
    slashes), and a backslash anywhere before the query, where it is
    a path separator in disguise. An empty value or a bare fragment
    goes nowhere and is fine.
    """
    cleaned = re.sub(r"[\t\r\n]", "", value).strip(
        "".join(chr(code) for code in range(0x21)))
    if not cleaned or cleaned.startswith("#"):
        return True
    if _SCHEME_RE.match(cleaned) or cleaned[0] in "/\\":
        return False
    return "\\" not in re.split(r"[?#]", cleaned, maxsplit=1)[0]


def _css_reaches_out(css: str) -> bool:
    """True when a style reaches outside the page or runs anything.

    Deliberately blunt: ``url(``, ``@import``, ``expression(``, a
    scheme, or any backslash -- CSS escapes are how those words are
    spelled past a substring check, and a mirror's one style block
    needs no escapes. Blunt is the honest setting for a checker that
    is not a CSS engine.
    """
    lowered = re.sub(r"\s+", "", css.lower())
    return ("\\" in css or "url(" in lowered or "@import" in lowered
            or "expression(" in lowered or "javascript:" in lowered
            or "data:" in lowered)


class _StaticCheck(HTMLParser):
    """One page's machinery and addresses, as a parser sees them."""

    def __init__(self, name: str) -> None:
        super().__init__(convert_charrefs=True)
        self.name = name
        self.problems: list[str] = []
        self._in_style = False

    def _problem(self, words: str) -> None:
        self.problems.append(f"{self.name}: {words}")

    def handle_starttag(self, tag, attrs):
        self._tag(tag, attrs)

    def handle_startendtag(self, tag, attrs):
        self._tag(tag, attrs)

    def handle_endtag(self, tag):
        if tag == "style":
            self._in_style = False

    def handle_data(self, data):
        if self._in_style and _css_reaches_out(data):
            self._problem("a <style> block reaches outside the page "
                          "or hides a reference in escapes")

    def _tag(self, tag: str, attrs: list) -> None:
        if tag in _FORBIDDEN_TAGS:
            self._problem(f"contains <{tag}, so it is not a purely "
                          "static page")
        if tag == "style":
            self._in_style = True
        values = {}
        for key, value in attrs:        # names arrive lowercased,
            value = value or ""         # entities already decoded
            values.setdefault(key, value)
            if key.startswith("on"):
                self._problem(f"<{tag} {key}=...> is an event "
                              "handler, so the page runs code")
            elif key in _URL_ATTRIBUTES and not _is_relative(value):
                self._problem(
                    f"link {value!r} is not relative, so this folder "
                    "would break under another name or path")
            elif key in _SRCSET_ATTRIBUTES:
                for candidate in value.split(","):
                    address = candidate.strip().split()
                    if address and not _is_relative(address[0]):
                        self._problem(
                            f"link {address[0]!r} is not relative, so "
                            "this folder would break under another "
                            "name or path")
            elif key == "style" and _css_reaches_out(value):
                self._problem("a style attribute reaches outside "
                              "the page or hides a reference in "
                              "escapes")
        if (tag == "meta"
                and values.get("http-equiv", "").strip().lower()
                == "refresh"):
            self._problem("a meta refresh sends the reader "
                          "elsewhere, so the page is a doorway, not "
                          "a document")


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

    What this is, exactly: a parser-based check of tags, attributes,
    event handlers, refreshes and styles, useful on any folder --
    including one nobody has verified. It is not a browser, and a
    browser is the only complete judge of HTML; parser quirks and
    future machinery are its honest edge. A *verified* mirror does
    not rest on it at all: ``verify_mirror`` re-renders every page
    from the signed posts and demands byte equality, which no
    spelling of a script survives. This check exists so the static
    property is also stated and testable on its own, for folders and
    doors where re-rendering is not the question.
    """
    root = Path(path)
    problems: list[str] = []
    for page in sorted(root.rglob("*.html")):
        name = page.relative_to(root).as_posix()
        try:
            text = _read_capped(page, MAX_INDEX_BYTES,
                                name).decode("utf-8")
        except (MirrorError, UnicodeDecodeError, OSError) as exc:
            problems.append(f"{name}: not readable as a bounded "
                            f"UTF-8 page ({exc})")
            continue
        check = _StaticCheck(name)
        check.feed(text)
        check.close()
        problems.extend(check.problems)
    return problems
