"""Documentation consistency: links resolve, stated facts stay true.

The external reviewer package and the README are the entry points
for a first reader; a relative link that points at a path that does
not exist (``frontend/README.md`` linking ``docs/...`` instead of
``../docs/...``) sends that reader to a dead end and undermines the
package's credibility. The same goes for stale facts: a test count
the suite has outgrown, or a credential class the release scanner
refuses that the reviewer package never claims. These tests walk
the shipped Markdown files and pin the stated counts and the
claimed credential classes to the code.
"""

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")


def _shipped_markdown() -> list[Path]:
    files = sorted(ROOT.glob("*.md"))
    files += sorted((ROOT / "docs").rglob("*.md"))
    files.append(ROOT / "frontend" / "README.md")
    return files


def test_relative_markdown_links_resolve() -> None:
    broken: list[str] = []
    for md in _shipped_markdown():
        text = md.read_text(encoding="utf-8")
        for match in _LINK_RE.finditer(text):
            target = match.group(1).strip().split("#", 1)[0]
            if not target or "://" in target or target.startswith("mailto:"):
                continue
            if not (md.parent / target).exists():
                broken.append(f"{md.relative_to(ROOT)} -> {match.group(1)}")
    assert broken == []


def _normalized(path: Path) -> str:
    return re.sub(r"\s+", " ", path.read_text(encoding="utf-8"))


def _test_function_count() -> int:
    # Collected tests, not just functions: a parametrized test is
    # one collected test per case (the desktop suite introduced
    # parametrization, and a function count would understate the
    # suite the docs claim). Case lists must stay literals for this
    # to see them; a computed list fails loudly here instead of
    # silently miscounting.
    count = 0
    for path in sorted((ROOT / "tests").glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not (isinstance(node, (ast.FunctionDef,
                                      ast.AsyncFunctionDef))
                    and node.name.startswith("test_")):
                continue
            cases = 1
            for decorator in node.decorator_list:
                if (isinstance(decorator, ast.Call)
                        and isinstance(decorator.func, ast.Attribute)
                        and decorator.func.attr == "parametrize"):
                    values = decorator.args[1]
                    assert isinstance(values, (ast.List, ast.Tuple)), (
                        f"{path.name}:{node.name}: parametrize cases "
                        "must be a literal list so the stated test "
                        "count can be checked")
                    cases *= len(values.elts)
            count += cases
    return count


def test_stated_test_counts_match_suite() -> None:
    actual = str(_test_function_count())
    readme = _normalized(ROOT / "README.md")
    assert re.findall(r"(\d+) Python tests passing", readme) == [actual]
    review = _normalized(ROOT / "docs" / "EXTERNAL_REVIEW.md")
    assert re.findall(r"has (\d+) tests, all passing", review) == [actual]
    assert re.findall(r"the (\d+) figure assumes", review) == [actual]
    assert re.findall(r"Full test suite \((\d+) tests;", review) == [actual]


def test_reviewer_package_claims_every_credential_class() -> None:
    # docs/RELEASES.md describes what the release scanner refuses;
    # the reviewer package must claim the same classes, or a
    # reviewer tests a narrower claim than the code makes.
    releases = _normalized(ROOT / "docs" / "RELEASES.md")
    review = _normalized(ROOT / "docs" / "EXTERNAL_REVIEW.md")
    for phrase in (
        "prefixed credential token",
        "service credential",
        "bearer credential",
        "SaaS/OAuth token",
        "platform/deploy token",
        "payment/commerce secret",
        "developer-service token",
        "communication-service token",
        "AI/search-service token",
        "CI/infrastructure-service token",
        "model-platform token",
        "business-service token",
        "operator/messaging credential",
        "payment-access token",
        "workspace/app-service token",
        "cloud/ops-access token",
        "identity/commerce-access token",
        "service-platform-access token",
        "connection-string password",
        "128 KiB overlap",
        "UTF-16/UTF-32",
        "base64/hex-encoded",
        "base32/base85-encoded",
        "base58/Crockford/Z85-encoded",
        "escape-encoded",
        "Unicode-folded",
        "byte-array-encoded",
        "uuencode/xxencode-encoded",
        "base45-encoded",
        "BinHex-encoded",
        "yEnc-encoded",
        "ROT13-encoded",
        "ROT47-encoded",
        "Atbash-encoded",
        "UTF-7-encoded",
        "reversed-encoded",
        "keyboard-shifted-encoded",
    ):
        assert phrase in releases, phrase
        assert phrase in review, phrase


def test_reviewer_package_is_complete() -> None:
    # The independent review is the next milestone, and the package
    # must stay self-contained for a reviewer who has never seen the
    # project: scope, threat model, run commands, review-first
    # priorities, an adversarial prompt, the valid-finding criterion,
    # and reviewer channels. The release-key ceremony stays the
    # maintainer's own step and must never read as a reviewer task.
    review = _normalized(ROOT / "docs" / "EXTERNAL_REVIEW.md")
    for phrase in (
        "next milestone",
        "Threat model in one page",
        "Review these first",
        "Anti-spam",
        "Deletion that sticks",
        "Key revocation",
        "Reliable time",
        "Adversarial prompt (copy, paste, adapt)",
        "You are an independent security reviewer",
        "What counts as a valid finding",
        "reproduce it",
        "Who could review this (suggestions, nobody contacted)",
        "nobody should generate one on his behalf",
        "throwaway test keys",
    ):
        assert phrase in review, phrase
    roadmap = _normalized(ROOT / "ROADMAP.md")
    assert "next milestone" in roadmap
    assert "whenever he chooses" in roadmap
    # The spec is the declared authority and the freeze is the other
    # half of the current milestone: it must state the implemented
    # local-deletion mechanism (review question 2 judges it) and
    # name what still blocks freezing, so neither silently drifts.
    spec = _normalized(ROOT / "docs" / "SPEC.md")
    for phrase in (
        "frozen at v1",
        "no HTTP delete endpoint",
        "denylist is never gossiped",
        "fails closed",
        "no network-wide delete",
        "v1 freeze",
        "Anti-spam is hybrid",
        "author-signed retract",
        "key revocation/rotation",
        # The freeze gate must not silently drift back to waiting on
        # an external reviewer, nor claim the implemented local
        # halves are still undecided: internal review + emulation
        # substitute by maintainer decision, labelled not
        # independent, and every format already carries a version.
        "did not wait on an independent",
        "**not** an independent third-party review",
        "Reliable time is hybrid",
        "Anti-spam is hybrid",
        "Author-signed retract exists",
        "min(created_at, first_seen)",
        "no format in this spec is unversioned",
    ):
        assert phrase in spec, phrase
