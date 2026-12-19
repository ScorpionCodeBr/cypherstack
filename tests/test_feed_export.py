"""Testes unitários para cypherstack.feed_export."""
from __future__ import annotations

import hashlib
from types import SimpleNamespace
import xml.etree.ElementTree as ET

import pytest

from cypherstack.feed_export import ATOM_NS, CS_NS, export_atom_feed


def _fake_post(title: str, body: str, created_at: int, cid: str, author: str = "ab" * 32, tags=None):
    return SimpleNamespace(
        author=author,
        title=title,
        body=body,
        created_at=created_at,
        tags=list(tags or []),
        signature="cd" * 64,
        cid=cid,
    )


def test_export_atom_feed_deterministico_e_ordenado():
    p1 = _fake_post("Antigo", "corpo 1", 1_700_000_000, "cs1-aaa", tags=["z", "a"])
    p2 = _fake_post("Novo", "corpo 2", 1_700_000_500, "cs1-bbb", tags=["bitcoin"])

    xml1, sha1 = export_atom_feed([p1, p2])
    xml2, sha2 = export_atom_feed([p2, p1])

    assert sha1 == sha2
    assert xml1 == xml2

    root = ET.fromstring(xml1)
    entries = root.findall(f"{{{ATOM_NS}}}entry")
    assert len(entries) == 2
    assert entries[0].findtext(f"{{{ATOM_NS}}}id") == "cs1-bbb"
    assert entries[1].findtext(f"{{{ATOM_NS}}}id") == "cs1-aaa"
    assert entries[0].findtext(f"{{{CS_NS}}}contentSha256") == hashlib.sha256(b"corpo 2").hexdigest()
    assert entries[0].findtext(f"{{{CS_NS}}}authorPubkey") == "ab" * 32


def test_export_atom_feed_escapa_xml_e_respeita_max_entries():
    p1 = _fake_post("A <script> & B", "texto <tag> & 'aspas'", 100, "cs1-1")
    p2 = _fake_post("Segundo", "ok", 200, "cs1-2")
    xml_str, _ = export_atom_feed([p1, p2], max_entries=1)

    root = ET.fromstring(xml_str)
    entries = root.findall(f"{{{ATOM_NS}}}entry")
    assert len(entries) == 1
    assert entries[0].findtext(f"{{{ATOM_NS}}}id") == "cs1-2"

    xml_escaped, _ = export_atom_feed([p1])
    assert "<script>" not in xml_escaped
    parsed = ET.fromstring(xml_escaped)
    assert parsed.find(f"{{{ATOM_NS}}}entry/{{{ATOM_NS}}}title").text == "A <script> & B"


def test_export_atom_feed_valida_parametros():
    with pytest.raises(ValueError):
        export_atom_feed([], feed_title="   ")
    with pytest.raises(ValueError):
        export_atom_feed([], feed_id="")
    with pytest.raises(ValueError):
        export_atom_feed([], max_entries=0)
