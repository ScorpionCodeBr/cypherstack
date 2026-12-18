"""Reader wiring for work export/import and draft autosave failure.

The archive module already packs a large body of work into parts
import will accept, and the draft and cache modules already return
false when a save is refused — but none of that helps if the
component ignores it. It did, three ways: export wrote one
unbounded, indented file its own import refused (or truncated); a
file of a few hundred genuinely signed spam texts by a stranger
merged straight into the bounded offline cache, replaced every
text kept here, was offered to the node, and a failed cache save
(quota) was still reported as plain success; and a refused draft
autosave (too large, storage full) was silent, so an older stored
draft — encrypt toggle and all — quietly came back on reload in
place of the text on screen.

These are the wiring half a module harness cannot run, in the
style of the second test in tests/test_legacy_cache.py: static
assertions on the component, including that the confirmation gate
stands before any merge, save or publish, and that cancelling
touches nothing but the pending state. The modules' own behavior
(parts inside both import limits, refused saves returning false)
is covered by their own tests.

Run with:  .venv/bin/python -m pytest tests/test_app_archive_wiring.py -v
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = (ROOT / "frontend" / "src" / "App.tsx").read_text(encoding="utf-8")
I18N = (ROOT / "frontend" / "src" / "lib" / "i18n.ts").read_text(
    encoding="utf-8")


def _section(start: str, end: str) -> str:
    return APP[APP.index(start):APP.index(end, APP.index(start))]


def test_export_downloads_importable_parts():
    """Export goes through buildArchiveParts + serializeArchive —
    never the unbounded archive or an indented serialization the
    size limit was not measured against — numbers the files only
    when there is more than one, and says how many to expect."""
    assert not re.search(r"\bbuildArchive\(", APP)
    assert "JSON.stringify(archive" not in APP
    export = _section("const exportWork", "const importWork")
    assert "buildArchiveParts(identity, posts, encryptedPosts)" in export
    assert "serializeArchive(part)" in export
    # Suffix and file count only when N > 1; an ordinary export
    # keeps its one plain name.
    assert "parts.length > 1 ? `-parte-${index + 1}-de-${parts.length}` : ''" \
        in export
    assert "t('work.exportedParts', { n: parts.length })" in export
    assert "t('work.none')" in export  # nothing to export stays said


def test_stranger_or_oversized_import_waits_for_an_explicit_yes():
    """The gate stands before the merge: the file-reading half
    verifies, counts authors and totals against the real cache
    caps, and either parks the import as pending or hands it to
    the merging half — it never merges, saves or publishes itself.
    Cancelling clears only the pending state, and a failed cache
    save in the merging half is reported, not swallowed."""
    reading = _section("const importWork", "const applyWorkImport")
    assert "author !== identity?.publicKeyHex" in reading
    assert "postTotal > MAX_CACHED_POSTS" in reading
    assert "lockedTotal > MAX_CACHED_ENCRYPTED" in reading
    assert "setPendingWorkImport({" in reading
    for mutation in ("unionPosts(", "mergeEncryptedPosts(", "applyPosts(",
                     "applyEncryptedPosts(", "saveCachedPosts(",
                     "saveCachedEncryptedPosts(", ".publish(",
                     ".publishEncrypted("):
        assert mutation not in reading, mutation

    merging = _section("const applyWorkImport", "// Advanced only")
    assert "const postsSaved = saveCachedPosts(" in merging
    assert "const lockedSaved = saveCachedEncryptedPosts(" in merging
    assert "!postsSaved || !lockedSaved ? t('work.cacheFailed')" in merging

    # The confirmation names the counts and the consequence, in the
    # same warn-box pattern as the identity import; the yes button
    # is the only other door into the merging half, and cancel
    # changes nothing but the pending state.
    assert "t('work.confirm', {" in APP
    assert "t('work.confirmAuthors', {" in APP
    assert "t('work.confirmBody')" in APP
    assert "onClick={() => setPendingWorkImport(null)}" in APP
    assert APP.count("applyWorkImport(") == 2  # own-work path, and the yes


def test_refused_draft_autosave_warns_until_a_save_succeeds():
    """The autosave effect reads saveDraft's answer: a refused
    non-empty draft shows the warning (in place of the hint that
    would otherwise claim the draft survives), and the same line
    clears it when a later save succeeds. Every new string exists
    in both languages."""
    assert "const saved = saveDraft(localStorage, {" in APP
    assert ("setDraftSaveFailed(!saved && "
            "!isEmptyDraft({ title, body, tags }))") in APP
    writer = _section("{draftSaveFailed ? (", "publish-bar")
    assert "t('write.draftSaveFailed')" in writer
    assert 'role="alert"' in writer
    assert "t('write.draft')" in writer  # the honest hint, only otherwise

    for key in ("write.draftSaveFailed", "work.exportedParts",
                "work.confirm", "work.confirm_one", "work.confirmAuthors",
                "work.confirmAuthors_one", "work.confirmBody",
                "work.confirmYes", "work.cacheFailed"):
        assert I18N.count(f"'{key}':") == 2, key  # pt and en
