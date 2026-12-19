"""Exportador determinístico de feed Atom 1.0 offline para o CypherStack.

Gera um arquivo XML Atom 1.0 autocontido a partir de uma lista de ``Post``
já verificados localmente, sem rede, sem servidor central e com escape XML
completo. Cada ``<entry>`` preserva o identificador de conteúdo (``cid``),
a chave pública do autor e o hash ``SHA-256`` canônico do texto Markdown
para que leitores offline possam conferir integridade depois.
"""
from __future__ import annotations

import hashlib
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Iterable

if TYPE_CHECKING:
    from .post import Post

ATOM_NS = "http://www.w3.org/2005/Atom"
CS_NS = "urn:cypherstack:feed:1"

ET.register_namespace("", ATOM_NS)
ET.register_namespace("cs", CS_NS)


def _iso_utc(timestamp: int) -> str:
    return datetime.fromtimestamp(int(timestamp), tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _content_sha256(post: Post) -> str:
    return hashlib.sha256(post.body.encode("utf-8")).hexdigest()


def _tag(ns: str, name: str) -> str:
    return f"{{{ns}}}{name}"


def export_atom_feed(
    posts: Iterable[Post],
    *,
    feed_title: str = "CypherStack — Feed Offline",
    feed_id: str = "urn:cypherstack:offline-feed",
    max_entries: int = 100,
) -> tuple[str, str]:
    """Constrói um feed Atom 1.0 determinístico e retorna ``(xml_str, sha256_hex)``."""
    if not isinstance(feed_title, str) or not feed_title.strip():
        raise ValueError("feed_title deve ser uma string não vazia")
    if not isinstance(feed_id, str) or not feed_id.strip():
        raise ValueError("feed_id deve ser uma string não vazia")
    if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries <= 0:
        raise ValueError("max_entries deve ser um inteiro positivo")

    items = list(posts)
    # Ordenação determinística: mais recentes primeiro, desempate por CID.
    items.sort(key=lambda p: (-int(p.created_at), str(p.cid)))
    selected = items[:max_entries]

    latest_ts = max((int(p.created_at) for p in selected), default=0)

    feed = ET.Element(_tag(ATOM_NS, "feed"))
    ET.SubElement(feed, _tag(ATOM_NS, "id")).text = feed_id.strip()
    ET.SubElement(feed, _tag(ATOM_NS, "title")).text = feed_title.strip()
    ET.SubElement(feed, _tag(ATOM_NS, "updated")).text = _iso_utc(latest_ts)
    ET.SubElement(feed, _tag(ATOM_NS, "generator")).text = "cypherstack-feed-export/1"

    for post in selected:
        entry = ET.SubElement(feed, _tag(ATOM_NS, "entry"))
        entry_id = post.cid.strip() if post.cid else f"urn:cypherstack:sha256:{_content_sha256(post)}"
        ET.SubElement(entry, _tag(ATOM_NS, "id")).text = entry_id
        ET.SubElement(entry, _tag(ATOM_NS, "title")).text = post.title
        ET.SubElement(entry, _tag(ATOM_NS, "updated")).text = _iso_utc(post.created_at)
        ET.SubElement(entry, _tag(ATOM_NS, "published")).text = _iso_utc(post.created_at)

        author = ET.SubElement(entry, _tag(ATOM_NS, "author"))
        ET.SubElement(author, _tag(ATOM_NS, "name")).text = post.author[:16]

        for tag in sorted(set(post.tags)):
            if tag:
                ET.SubElement(entry, _tag(ATOM_NS, "category"), {"term": tag})

        content = ET.SubElement(entry, _tag(ATOM_NS, "content"), {"type": "text"})
        content.text = post.body

        ET.SubElement(entry, _tag(CS_NS, "authorPubkey")).text = post.author
        ET.SubElement(entry, _tag(CS_NS, "contentSha256")).text = _content_sha256(post)
        if post.cid:
            ET.SubElement(entry, _tag(CS_NS, "cid")).text = post.cid
        if post.signature:
            ET.SubElement(entry, _tag(CS_NS, "signature")).text = post.signature

    xml_bytes = ET.tostring(feed, encoding="utf-8", xml_declaration=True)
    digest = hashlib.sha256(xml_bytes).hexdigest()
    return xml_bytes.decode("utf-8"), digest
