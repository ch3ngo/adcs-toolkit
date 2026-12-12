"""Markdown link extraction and target resolution."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

# A link or image: [text](target "title") / ![alt](target)
# The target pattern allows one level of balanced parentheses, which covers
# the URLs this corpus uses. Multi-line links are not supported on purpose.
LINK_RE = re.compile(
    r"(!?)\[([^\]\n]*)\]\("
    r"\s*(<[^>\n]*>|[^()\s]+(?:\([^()\s]*\)[^()\s]*)*)"
    r"(?:\s+[\"'][^\"']*[\"'])?\s*\)"
)

REF_DEF_RE = re.compile(r"^\s{0,3}\[([^\]]+)\]:\s*(\S+)")

EXTERNAL_PREFIXES = (
    "http://",
    "https://",
    "mailto:",
    "ftp://",
    "ftps://",
    "tel:",
    "data:",
    "javascript:",
    "//",
)

ABS_FS_PREFIXES = ("file:", "/mnt/", "/home/", "/Users/", "/root/", "/tmp/", "~/")
_WIN_ABS = re.compile(r"^[A-Za-z]:[\\/]")


def is_external(target: str) -> bool:
    low = target.strip().lower()
    return low.startswith(EXTERNAL_PREFIXES)


def is_absolute_fs(target: str) -> bool:
    """True for links that point at the author's local filesystem."""
    raw = target.strip()
    low = raw.lower()
    if low.startswith(ABS_FS_PREFIXES):
        return True
    return bool(_WIN_ABS.match(raw))


def split_target(target: str) -> tuple[str, str]:
    """Split 'path#frag?q' into (path, fragment). Query strings are dropped."""
    target = target.strip()
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1]
    path, _, fragment = target.partition("#")
    path = path.split("?", 1)[0]
    fragment = fragment.split("?", 1)[0]
    return unquote(path), unquote(fragment)


def resolve_target(
    post_path: Path, target: str, site_root: Path | None = None
) -> tuple[Path, str]:
    """Resolve a non-external link target.

    Returns (resolved_path, kind) where kind is ``relative`` or
    ``site-absolute``. A leading ``/`` is a Jekyll site path, not a filesystem
    path; it is resolved against ``site_root`` when one is given.
    """
    path, _fragment = split_target(target)
    if not path:
        return post_path, "self"
    if path.startswith("/"):
        root = site_root or post_path.parent
        return (root / path.lstrip("/")).resolve(), "site-absolute"
    return (post_path.parent / path).resolve(), "relative"


def iter_links(line: str) -> list[tuple[int, str, str]]:
    """Return (column, text, target) for every link/image on one line."""
    found: list[tuple[int, str, str]] = []
    for match in LINK_RE.finditer(line):
        found.append((match.start(), match.group(2), match.group(3)))
    ref = REF_DEF_RE.match(line)
    if ref:
        found.append((ref.start(), ref.group(1), ref.group(2)))
    return found
