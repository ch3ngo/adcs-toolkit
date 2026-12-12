"""Heading anchor generation for Jekyll posts.

Chirpy runs kramdown with the GFM parser, so GitHub-style ids are what the
rendered site actually uses. kramdown's own ``basic_generate_id`` is kept as a
second candidate family because the two differ on leading digits and
underscores, and a link that works under either one is not broken.

Both sluggers strip inline markdown first, because the id is generated from the
rendered heading text, not from the source line.
"""

from __future__ import annotations

import re

# Inline constructs that do not survive into the rendered heading text.
_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\([^)]*\)")
_LINK_RE = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_HTML_RE = re.compile(r"<[^>]+>")
_EMPHASIS_RE = re.compile(r"(\*\*|__|\*|_|~~|`)")
_ENTITY = {
    "&amp;": "&",
    "&lt;": "<",
    "&gt;": ">",
    "&quot;": '"',
    "&#39;": "'",
    "&nbsp;": " ",
}

# GitHub keeps letters, numbers, marks and connector punctuation (underscore),
# plus spaces and hyphens. Python's \w is a close approximation for this corpus.
_GFM_STRIP = re.compile(r"[^\w\s-]", re.UNICODE)
_KRAMDOWN_STRIP = re.compile(r"[^A-Za-z0-9 \-]")


def strip_inline_markdown(text: str) -> str:
    """Return the text a reader sees for an inline-markdown heading."""
    text = _IMAGE_RE.sub(r"\1", text)
    text = _LINK_RE.sub(r"\1", text)
    text = _HTML_RE.sub("", text)
    text = _EMPHASIS_RE.sub("", text)
    for entity, char in _ENTITY.items():
        text = text.replace(entity, char)
    return text.strip()


def gfm_slug(text: str) -> str:
    """GitHub / kramdown-GFM anchor id."""
    slug = strip_inline_markdown(text).strip().lower()
    slug = _GFM_STRIP.sub("", slug)
    slug = slug.replace(" ", "-")
    return slug


def kramdown_slug(text: str) -> str:
    """kramdown ``basic_generate_id`` anchor id."""
    slug = strip_inline_markdown(text)
    slug = re.sub(r"^[^A-Za-z]+", "", slug)
    slug = _KRAMDOWN_STRIP.sub("", slug)
    slug = slug.replace(" ", "-").lower()
    return slug


def _dedupe(base: str, seen: dict[str, int]) -> str:
    """Append -1, -2... the way both sluggers do for repeated headings."""
    if not base:
        base = "section"
    count = seen.get(base, 0)
    seen[base] = count + 1
    return base if count == 0 else f"{base}-{count}"


def anchors_for(headings: list[tuple[int, str, str | None]]) -> set[str]:
    """Return every anchor id that could be produced for these headings.

    ``headings`` items are (line_number, heading_text, explicit_id_or_None).
    Explicit ``{#id}`` attributes win in kramdown and are added verbatim.
    """
    anchors: set[str] = set()
    gfm_seen: dict[str, int] = {}
    kd_seen: dict[str, int] = {}
    for _line, text, explicit in headings:
        if explicit:
            anchors.add(explicit)
            continue
        anchors.add(_dedupe(gfm_slug(text), gfm_seen))
        anchors.add(_dedupe(kramdown_slug(text), kd_seen))
    return anchors


def anchor_lookup(headings: list[tuple[int, str, str | None]]) -> dict[str, str]:
    """Lowercased anchor -> real anchor, for case-mismatch suggestions."""
    return {a.lower(): a for a in anchors_for(headings)}


def slugify(text: str, style: str = "gfm") -> str:
    """Convenience wrapper used by tests and by the report."""
    if style == "gfm":
        return gfm_slug(text)
    if style == "kramdown":
        return kramdown_slug(text)
    raise ValueError(f"unknown slug style: {style}")
