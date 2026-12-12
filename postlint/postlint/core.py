"""Core checks for the AD CS post linter."""

from __future__ import annotations

import difflib
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .links import (
    is_absolute_fs,
    is_external,
    iter_links,
    resolve_target,
    split_target,
)
from .slug import anchor_lookup, anchors_for

# --------------------------------------------------------------------------
# Configuration that encodes the series conventions and the lab facts.
# --------------------------------------------------------------------------

REQUIRED_KEYS = (
    "title",
    "date",
    "categories",
    "tags",
    "author",
    "description",
)

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4}$")
ISO_DATE_RE = re.compile(r"\b(20\d{2})-(\d{2})-(\d{2})\b")

LAB_DOMAIN = "lab.local"
ALLOWED_DOMAINS = {"lab.local", "evil.lab"}
ALLOWED_CA_CN = "LAB-CA01-CA"
LAB_HOSTS = {"10.0.0.1", "10.0.0.10", "10.0.0.11",
             "10.0.0.12", "10.0.0.50"}
MGMT_HOSTS = {"10.0.1.1", "10.0.1.136", "10.0.1.154"}
HOST_IPS = {
    "DC01": {"10.0.0.10"},
    "CA01": {"10.0.0.11"},
    "SRV01": {"10.0.0.12"},
    "Kali": {"10.0.0.50", "10.0.1.154"},
}

# OID arcs that look like IPv4 dotted quads if you are careless.
OID_PREFIXES = (
    "0.9.", "1.0.", "1.1.", "1.2.", "1.3.", "1.4.", "1.9.",
    "2.5.", "2.16.", "2.23.", "2.999.",
)
IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

MARKER_RE = re.compile(r"\b(TODO|PENDING|UNVERIFIED)\b")
OLD_PASSWORD = "P@ssw0rd"

DIAGRAM_TYPES = {
    "flowchart", "graph", "sequencediagram", "classdiagram",
    "classdiagram-v2", "statediagram", "statediagram-v2", "erdiagram",
    "journey", "gantt", "pie", "quadrantchart", "requirementdiagram",
    "gitgraph", "c4context", "c4container", "c4component", "c4dynamic",
    "c4deployment", "mindmap", "timeline", "zenuml", "sankey",
    "sankey-beta", "xychart", "xychart-beta", "block", "block-beta",
    "packet", "packet-beta", "architecture", "architecture-beta",
    "kanban", "radar-beta", "treemap", "treemap-beta", "info",
}

ALT_USERS = {"dave", "eve", "frank", "grace", "mallory", "trent",
             "john", "jane", "testuser", "user1"}

SEVERITIES = ("ERROR", "WARNING", "INFO")


@dataclass
class Finding:
    post: str
    check: str
    severity: str
    message: str
    line: int | None = None

    def sort_key(self):
        return (self.post, self.line or 0, SEVERITIES.index(self.severity),
                self.check, self.message)


@dataclass
class CodeBlock:
    start: int  # 0-based line index of the opening fence
    end: int    # 0-based line index of the closing fence, or last line
    info: str
    closed: bool

    def lines(self, all_lines: list[str]) -> list[str]:
        return all_lines[self.start + 1:self.end]


@dataclass
class Post:
    path: Path
    rel: str
    text: str
    lines: list[str]
    visible_lines: list[str]
    front: dict
    front_error: str | None
    body_start: int
    blocks: list[CodeBlock]
    headings: list[tuple[int, str, str | None]]
    anchors: set[str] = field(default_factory=set)
    words: int = 0

    @property
    def code_lines(self) -> set[int]:
        covered: set[int] = set()
        for block in self.blocks:
            covered.update(range(block.start, min(block.end, len(self.lines) - 1) + 1))
        return covered

    def anchor_set(self) -> set[str]:
        if not self.anchors:
            self.anchors = anchors_for(self.headings)
        return self.anchors

    def anchor_lookup(self) -> dict[str, str]:
        return anchor_lookup(self.headings)


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

_FENCE_OPEN = re.compile(r"^( {0,3})(`{3,}|~{3,})(.*)$")
_HEADING_RE = re.compile(r"^ {0,3}(#{1,6})\s+(.+?)\s*#*\s*$")
_EXPLICIT_ID_RE = re.compile(r"\s*\{#([^}]+)\}\s*$")
_INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
_LINK_DEST_RE = re.compile(r"\]\([^)\n]*\)")
_AUTOLINK_RE = re.compile(r"<https?://[^>\n]+>")


def parse_frontmatter(lines: list[str]) -> tuple[dict, str | None, int]:
    """Return (frontmatter, error, index of first body line)."""
    if not lines or lines[0].strip() != "---":
        return {}, "file does not start with a frontmatter block", 0
    closing = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            closing = i
            break
    if closing is None:
        return {}, "frontmatter block is not closed", 0
    raw = "\n".join(lines[1:closing])
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        first = str(exc).splitlines()[0] if str(exc) else "invalid YAML"
        return {}, f"frontmatter is not valid YAML: {first}", closing + 1
    if not isinstance(data, dict):
        return {}, "frontmatter is not a YAML mapping", closing + 1
    return data, None, closing + 1


def find_code_blocks(lines: list[str], start: int = 0) -> list[CodeBlock]:
    blocks: list[CodeBlock] = []
    i = start
    while i < len(lines):
        match = _FENCE_OPEN.match(lines[i])
        if not match:
            i += 1
            continue
        _indent, fence, info = match.groups()
        char, width = fence[0], len(fence)
        if char == "`" and "`" in info:
            # Not a fence: a line of inline code that starts with a backtick.
            i += 1
            continue
        closer = re.compile(rf"^ {{0,3}}{re.escape(char)}{{{width},}}\s*$")
        j = i + 1
        closed = False
        while j < len(lines):
            if closer.match(lines[j]):
                closed = True
                break
            j += 1
        end = j if closed else len(lines) - 1
        blocks.append(CodeBlock(i, end, info.strip(), closed))
        i = j + 1 if closed else len(lines)
    return blocks


def extract_headings(
    lines: list[str], blocks: list[CodeBlock], start: int
) -> list[tuple[int, str, str | None]]:
    covered: set[int] = set()
    for block in blocks:
        covered.update(range(block.start, min(block.end, len(lines) - 1) + 1))
    headings: list[tuple[int, str, str | None]] = []
    for i in range(start, len(lines)):
        if i in covered:
            continue
        match = _HEADING_RE.match(lines[i])
        if not match:
            continue
        text = match.group(2)
        explicit = None
        id_match = _EXPLICIT_ID_RE.search(text)
        if id_match:
            explicit = id_match.group(1).strip()
            text = text[:id_match.start()]
        headings.append((i + 1, text, explicit))
    return headings


def _blank(text: str) -> str:
    """Replace every non-newline character with a space, preserving offsets."""
    return re.sub(r"[^\n]", " ", text)


def mask_html_comments(text: str) -> str:
    """Blank out HTML comments while keeping line numbers and columns stable."""
    out: list[str] = []
    in_comment = False
    for line in text.splitlines(keepends=True):
        pieces: list[str] = []
        pos = 0
        while pos < len(line):
            if in_comment:
                end = line.find("-->", pos)
                if end < 0:
                    pieces.append(_blank(line[pos:]))
                    break
                pieces.append(_blank(line[pos:end + 3]))
                pos = end + 3
                in_comment = False
            else:
                start = line.find("<!--", pos)
                if start < 0:
                    pieces.append(line[pos:])
                    break
                pieces.append(line[pos:start])
                end = line.find("-->", start + 4)
                if end < 0:
                    pieces.append(_blank(line[start:]))
                    in_comment = True
                    break
                pieces.append(_blank(line[start:end + 3]))
                pos = end + 3
        out.append("".join(pieces))
    return "".join(out)


def load_post(path: Path) -> Post:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    visible = mask_html_comments(text).splitlines()
    front, error, body_start = parse_frontmatter(lines)
    blocks = find_code_blocks(lines, body_start)
    headings = extract_headings(lines, blocks, body_start)
    body = "\n".join(lines[body_start:])
    words = len(re.findall(r"\S+", body))
    return Post(
        path=path,
        rel=path.name,
        text=text,
        lines=lines,
        visible_lines=visible,
        front=front,
        front_error=error,
        body_start=body_start,
        blocks=blocks,
        headings=headings,
        words=words,
    )


# --------------------------------------------------------------------------
# Check 1: frontmatter
# --------------------------------------------------------------------------

def check_frontmatter(post: Post, findings: list[Finding]) -> None:
    add = lambda sev, msg, line=None: findings.append(  # noqa: E731
        Finding(post.rel, "frontmatter", sev, msg, line)
    )
    if post.front_error:
        add("ERROR", post.front_error, 1)
        return
    for key in REQUIRED_KEYS:
        value = post.front.get(key)
        if value is None or value == "" or value == []:
            add("ERROR", f"missing required frontmatter key: {key}", 2)
    date = post.front.get("date")
    if date is not None:
        rendered = date.strftime("%Y-%m-%d %H:%M:%S %z") if hasattr(date, "strftime") else str(date)
        if not DATE_RE.match(rendered):
            add("ERROR", f"date is not 'YYYY-MM-DD HH:MM:SS +ZZZZ': {rendered!r}", 3)
    for key in ("categories", "tags"):
        value = post.front.get(key)
        if value is not None and not isinstance(value, list):
            add("ERROR", f"{key} must be a YAML list, got {type(value).__name__}", 2)
    title = post.front.get("title")
    if title is not None and not str(title).strip():
        add("ERROR", "title is empty", 2)
    description = post.front.get("description")
    if description is not None and not str(description).strip():
        add("ERROR", "description is empty", 2)

    has_mermaid = any(b.info.lower().split()[0:1] == ["mermaid"] for b in post.blocks)
    if has_mermaid and post.front.get("mermaid") is not True:
        add(
            "ERROR",
            "post contains a mermaid block but frontmatter does not set mermaid: true "
            f"(value: {post.front.get('mermaid')!r})",
            2,
        )
    if post.front.get("mermaid") is True and not has_mermaid:
        add("INFO", "mermaid: true but no mermaid block in the post", 2)


def check_series_frontmatter(posts: list[Post], findings: list[Finding]) -> None:
    # Unique titles.
    titles = Counter(str(p.front.get("title", "")).strip() for p in posts
                     if not p.front_error)
    for post in posts:
        title = str(post.front.get("title", "")).strip()
        if title and titles[title] > 1:
            others = [p.rel for p in posts
                      if p is not post and str(p.front.get("title", "")).strip() == title]
            findings.append(Finding(
                post.rel, "frontmatter", "ERROR",
                f"duplicate title {title!r} (also in {', '.join(others)})", 2))

    # Consistent categories across the series.
    cats = Counter()
    for post in posts:
        if not post.front_error:
            cats[tuple(post.front.get("categories") or [])] += 1
    if len(cats) > 1:
        expected, _count = cats.most_common(1)[0]
        for post in posts:
            if post.front_error:
                continue
            actual = tuple(post.front.get("categories") or [])
            if actual != expected:
                findings.append(Finding(
                    post.rel, "frontmatter", "WARNING",
                    f"categories {list(actual)} differ from the series "
                    f"{list(expected)}", 4))


# --------------------------------------------------------------------------
# Check 2: house rules
# --------------------------------------------------------------------------

def prose_line(line: str) -> str:
    """Strip inline code, link destinations and autolinks from a prose line."""
    line = _INLINE_CODE_RE.sub("", line)
    line = _LINK_DEST_RE.sub("]", line)
    line = _AUTOLINK_RE.sub("", line)
    return line


def check_house_rules(post: Post, findings: list[Finding]) -> None:
    add = lambda sev, msg, line=None: findings.append(  # noqa: E731
        Finding(post.rel, "house-rules", sev, msg, line)
    )
    # Em dash / en dash anywhere, frontmatter included.
    dash_lines = []
    for i, line in enumerate(post.lines, start=1):
        if "\u2014" in line or "\u2013" in line:
            dash_lines.append(i)
    if dash_lines:
        add("ERROR", f"em/en dash found on {len(dash_lines)} line(s): "
                     f"{format_lines(dash_lines)}", dash_lines[0])

    # ISO dates in prose only.
    code = post.code_lines
    iso = []
    for i in range(post.body_start, len(post.visible_lines)):
        if i in code:
            continue
        text = prose_line(post.visible_lines[i])
        for match in ISO_DATE_RE.finditer(text):
            iso.append((i + 1, match.group(0)))
    if iso:
        sample = ", ".join(f"{value} (line {line})" for line, value in iso[:8])
        more = "" if len(iso) <= 8 else f"; {len(iso) - 8} more"
        add("WARNING", f"ISO date(s) in prose, use DD/MM/YYYY: {sample}{more}",
            iso[0][0])

    # Pending markers, counted, not failed.
    markers = []
    for i, line in enumerate(post.lines, start=1):
        for match in MARKER_RE.finditer(line):
            markers.append((match.group(1), i))
    if markers:
        by_token = Counter(token for token, _ in markers)
        detail = ", ".join(f"{token} {count}" for token, count in sorted(by_token.items()))
        lines = [line for _token, line in markers]
        add("INFO", f"pending markers: {len(markers)} ({detail}); lines "
                    f"{format_lines(lines)}", lines[0])


def format_lines(lines: list[int], limit: int = 10) -> str:
    unique = sorted(set(lines))
    shown = ", ".join(str(n) for n in unique[:limit])
    if len(unique) > limit:
        shown += f", ... (+{len(unique) - limit})"
    return shown


# --------------------------------------------------------------------------
# Check 3: links
# --------------------------------------------------------------------------

def check_links(post: Post, findings: list[Finding],
                site_root: Path | None, anchor_cache: dict) -> None:
    add = lambda sev, msg, line=None: findings.append(  # noqa: E731
        Finding(post.rel, "links", sev, msg, line)
    )
    code = post.code_lines
    own_anchors = post.anchor_set()
    own_lookup = post.anchor_lookup()

    for index, line in enumerate(post.visible_lines):
        if index in code:
            continue
        for _column, text, target in iter_links(line):
            line_no = index + 1
            target = target.strip()
            if not target or is_external(target):
                continue
            if is_absolute_fs(target):
                add("ERROR", f"absolute filesystem link {target!r} "
                             f"(text {text[:40]!r})", line_no)
                continue

            path, fragment = split_target(target)
            if not path:
                if fragment and fragment not in own_anchors:
                    _anchor_finding(add, fragment, own_anchors, own_lookup,
                                    post.rel, line_no, "this post")
                continue

            resolved, kind = resolve_target(post.path, target, site_root)
            if not resolved.exists():
                suggestion = _suggest(resolved)
                extra = f"; did you mean {suggestion}?" if suggestion else ""
                add("ERROR", f"broken relative link {target!r} "
                             f"(resolved to {resolved}){extra}", line_no)
                continue
            if resolved.is_dir():
                add("WARNING", f"link points at a directory, not a file: {target!r}",
                    line_no)
                continue
            if kind == "site-absolute":
                add("WARNING", f"site-absolute link {target!r} resolves under the "
                               f"site root; verify it in the built site", line_no)
            if fragment and resolved.suffix.lower() in {".md", ".markdown", ".html"}:
                anchors, lookup = _cached_anchors(resolved, anchor_cache)
                if fragment not in anchors:
                    _anchor_finding(add, fragment, anchors, lookup,
                                    resolved.name, line_no, target)


def _cached_anchors(path: Path, cache: dict) -> tuple[set[str], dict[str, str]]:
    if path not in cache:
        text = path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        front, _error, body_start = parse_frontmatter(lines)
        blocks = find_code_blocks(lines, body_start)
        headings = extract_headings(lines, blocks, body_start)
        cache[path] = (anchors_for(headings), anchor_lookup(headings))
    return cache[path]


def _anchor_finding(add, fragment: str, anchors: set[str],
                    lookup: dict[str, str], where: str, line_no: int,
                    target: str) -> None:
    if fragment.lower() in lookup:
        add("WARNING", f"anchor #{fragment} in {where} has a case mismatch; "
                       f"the real id is #{lookup[fragment.lower()]}", line_no)
        return
    similar = difflib.get_close_matches(fragment, sorted(anchors), n=1, cutoff=0.75)
    extra = f"; closest heading id is #{similar[0]}" if similar else ""
    add("ERROR", f"anchor #{fragment} does not match any heading in {where}{extra}",
        line_no)


def _suggest(path: Path) -> str | None:
    if not path.parent.exists():
        return None
    names = [p.name for p in path.parent.iterdir()]
    matches = difflib.get_close_matches(path.name, names, n=1, cutoff=0.85)
    return str(path.parent / matches[0]) if matches else None


# --------------------------------------------------------------------------
# Check 4: code blocks and secrets
# --------------------------------------------------------------------------

def check_code_blocks(post: Post, findings: list[Finding]) -> None:
    add = lambda sev, msg, line=None: findings.append(  # noqa: E731
        Finding(post.rel, "code-blocks", sev, msg, line)
    )
    untagged: list[int] = []
    for block in post.blocks:
        line_no = block.start + 1
        if not block.closed:
            add("ERROR", f"unclosed code fence opened at line {line_no}", line_no)
        if not block.info:
            untagged.append(line_no)
    if untagged:
        add("WARNING",
            f"{len(untagged)} code fence(s) without a language tag (lines "
            f"{format_lines(untagged, 12)})", untagged[0])


def _is_oid(ip: str) -> bool:
    return any(ip.startswith(prefix) for prefix in OID_PREFIXES)


def _valid_ipv4(ip: str) -> bool:
    parts = ip.split(".")
    return len(parts) == 4 and all(p.isdigit() and int(p) <= 255 for p in parts)


_DOC_CONTEXT_RE = re.compile(
    r"(?:rfc\s*\d*|section|appendix(?:\s+[a-z])?|ms-[a-z]+|§|idl,?)\s*[-:]?\s*$"
)


def _ip_is_artifact(line: str, start: int) -> bool:
    """Version strings and document section numbers that look like IPv4.

    Covers ``Chrome/136.0.0.0``, ``RFC 5280 4.2.1.9`` and ``MS-CSRA 3.1.1.7``,
    none of which are addresses.
    """
    before = line[:start]
    if before.endswith("/") or re.search(r"/v?\d*$", before[-8:]):
        return True
    # A section cross-reference in link text, e.g. [4.2.1.3](https://...).
    if before.rfind("[") > before.rfind("]"):
        if re.match(r"\d{1,3}(?:\.\d{1,3}){3}\]\(", line[start:]):
            return True
    return bool(_DOC_CONTEXT_RE.search(before[-30:].lower()))


def check_secrets(post: Post, findings: list[Finding]) -> None:
    add = lambda sev, msg, line=None: findings.append(  # noqa: E731
        Finding(post.rel, "secrets", sev, msg, line)
    )
    ip_lines: dict[str, list[int]] = defaultdict(list)
    for index, line in enumerate(post.visible_lines, start=1):
        for match in IPV4_RE.finditer(line):
            ip = match.group(0)
            if not _valid_ipv4(ip) or _is_oid(ip) or _ip_is_artifact(line, match.start()):
                continue
            if ip.startswith("10.0.0.") or ip.startswith("10.0.1."):
                continue
            if ip in {"127.0.0.1", "0.0.0.0", "255.255.255.255"}:
                continue
            if ip.startswith("255.255."):
                continue  # netmask
            ip_lines[ip].append(index)
    if ip_lines:
        parts = [f"{ip} (lines {format_lines(lines, 3)})"
                 for ip, lines in sorted(ip_lines.items())[:8]]
        add("WARNING", f"non-lab IPv4 address(es) outside 10.0.0.0/24 and "
                       f"10.0.1.x: {', '.join(parts)}",
            min(min(v) for v in ip_lines.values()))

    emails: dict[str, list[int]] = defaultdict(list)
    for index, line in enumerate(post.visible_lines, start=1):
        for match in EMAIL_RE.finditer(line):
            address = match.group(0)
            domain = address.rsplit("@", 1)[1].lower()
            if any(allowed in domain for allowed in ALLOWED_DOMAINS):
                continue
            emails[address].append(index)
    if emails:
        parts = [f"{addr} (lines {format_lines(lines, 3)})"
                 for addr, lines in sorted(emails.items())[:8]]
        add("WARNING", f"email address(es) outside the lab domain: "
                       f"{', '.join(parts)}",
            min(min(v) for v in emails.values()))

    for needle in ("gmail",):
        hits = [i for i, line in enumerate(post.visible_lines, start=1)
                if needle in line.lower()]
        if hits:
            add("WARNING", f"leak marker {needle!r} on line(s) {format_lines(hits)}",
                hits[0])


# --------------------------------------------------------------------------
# Check 5: mermaid
# --------------------------------------------------------------------------

def mermaid_diagram_type(content: list[str]) -> tuple[str | None, int]:
    for offset, line in enumerate(content):
        stripped = line.strip()
        if not stripped or stripped.startswith("%%"):
            continue
        token = stripped.split()[0].rstrip(";")
        return token, offset
    return None, 0


def check_mermaid(post: Post, findings: list[Finding]) -> None:
    add = lambda sev, msg, line=None: findings.append(  # noqa: E731
        Finding(post.rel, "mermaid", sev, msg, line)
    )
    for block in post.blocks:
        if block.info.lower().split()[0:1] != ["mermaid"]:
            continue
        content = block.lines(post.lines)
        start_line = block.start + 2  # first content line, 1-based
        diagram, offset = mermaid_diagram_type(content)
        if diagram is None:
            add("ERROR", "empty mermaid block", block.start + 1)
            continue
        if diagram.lower() not in DIAGRAM_TYPES:
            add("ERROR", f"unknown mermaid diagram type {diagram!r} "
                         f"(line {start_line + offset})", start_line + offset)

        subgraphs = 0
        for offset, line in enumerate(content):
            line_no = start_line + offset
            if line.strip().startswith("%%"):
                continue
            unquoted = re.sub(r'"[^"]*"', '""', line)
            if unquoted.count('"') % 2:
                add("ERROR", "unbalanced double quote in mermaid line", line_no)
            for opener, closer in (("[", "]"), ("(", ")"), ("{", "}")):
                if unquoted.count(opener) != unquoted.count(closer):
                    add("ERROR",
                        f"unbalanced {opener}{closer} in mermaid line "
                        f"({unquoted.count(opener)} vs {unquoted.count(closer)})",
                        line_no)
            for quoted in re.findall(r'"([^"]*)"', line):
                if "--" in quoted:
                    add("WARNING", "literal '--' inside a mermaid node label "
                                   "breaks the parser; use '&#45;&#45;' or reword",
                        line_no)
            for label in re.findall(r"\[([^\]]*)\]", unquoted):
                if "--" in label:
                    add("WARNING", "literal '--' inside a mermaid node label "
                                   "breaks the parser", line_no)
            if diagram.lower() in {"flowchart", "graph"}:
                if line.strip().startswith("subgraph"):
                    subgraphs += 1
                elif line.strip() == "end":
                    subgraphs -= 1
        if subgraphs:
            add("WARNING", f"mermaid subgraph/end imbalance ({subgraphs:+d})",
                block.start + 1)


# --------------------------------------------------------------------------
# Check 7: series consistency
# --------------------------------------------------------------------------

_CA_RE = re.compile(r"\bESC[-_ ]?CA\d{2}[-_ ]?CA\b", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"\b[a-z0-9][a-z0-9-]*\.(?:lab|local|corp|internal|test)\b",
                        re.IGNORECASE)
_HOST_RE = re.compile(r"(?<![-_A-Za-z0-9])(DC01|CA01|SRV01|Kali)\b(?![-_])")
_PAIR_RE = re.compile(
    r"^[\s`(:=,-]*(?:at\s+|on\s+|is\s+)?[\s`(:=,-]*"
    r"(192\.168\.(?:56|77)\.\d{1,3})\b"
)


def host_ip_pairs(line: str) -> list[tuple[str, str]]:
    """Host/IP pairs stated next to each other, e.g. ``DC01 `10.0.0.10```.

    Only explicit pairings count. A sentence such as "CA01, 4624: DC01$ from
    10.0.0.50" must not pair CA01 with the Kali address, so the text
    between the host and the address must be separators only.
    """
    pairs: list[tuple[str, str]] = []
    for match in _HOST_RE.finditer(line):
        tail = line[match.end():match.end() + 18]
        pair = _PAIR_RE.match(tail)
        if pair:
            ip = pair.group(1)
            if _valid_ipv4(ip) and not _is_oid(ip):
                pairs.append((match.group(1), ip))
    return pairs


def inventory(post: Post) -> dict:
    ca = Counter()
    domains = Counter()
    ips56 = Counter()
    ips77 = Counter()
    host_pairs = Counter()
    users = Counter()
    for line in post.visible_lines:
        for match in _CA_RE.finditer(line):
            ca[match.group(0)] += 1
        for match in _DOMAIN_RE.finditer(line):
            domains[match.group(0).lower()] += 1
        for match in IPV4_RE.finditer(line):
            ip = match.group(0)
            if not _valid_ipv4(ip) or _is_oid(ip) or _ip_is_artifact(line, match.start()):
                continue
            if ip.startswith("10.0.0."):
                ips56[ip] += 1
            elif ip.startswith("10.0.1."):
                ips77[ip] += 1
        for host, ip in host_ip_pairs(line):
            host_pairs[(host, ip)] += 1
        for user in ("alice", "bob", "carol"):
            count = len(re.findall(rf"\b{user}\b", line, re.IGNORECASE))
            if count:
                users[user] += count
    return {
        "ca": ca, "domains": domains, "ips56": ips56,
        "ips77": ips77, "host_pairs": host_pairs, "users": users,
    }


def check_series_consistency(posts: list[Post], findings: list[Finding]) -> dict:
    inventory_by_post = {p.rel: inventory(p) for p in posts}
    for post in posts:
        inv = inventory_by_post[post.rel]
        add = lambda sev, msg, line=None: findings.append(  # noqa: E731
            Finding(post.rel, "series-consistency", sev, msg, line)
        )
        allowed_ca = {ALLOWED_CA_CN}
        odd_ca = [cn for cn in inv["ca"] if cn not in allowed_ca]
        if odd_ca:
            add("WARNING", "CA name differs from the series "
                           f"{ALLOWED_CA_CN!r}: {', '.join(sorted(odd_ca))}")
        odd_domains = [d for d in inv["domains"] if d not in ALLOWED_DOMAINS]
        if odd_domains:
            add("WARNING", "domain name outside the series "
                           f"({', '.join(sorted(ALLOWED_DOMAINS))}): "
                           f"{', '.join(sorted(odd_domains))}")
        odd56 = [ip for ip in inv["ips56"]
                 if ip not in LAB_HOSTS and not ip.endswith((".0", ".255"))]
        if odd56:
            add("WARNING", "unexpected address in the lab.local subnet "
                           f"10.0.0.0/24: {', '.join(sorted(odd56))}")
        odd77 = [ip for ip in inv["ips77"] if ip not in MGMT_HOSTS]
        if odd77:
            add("WARNING", "undocumented management address in 10.0.1.x: "
                           f"{', '.join(sorted(odd77))}")
        for (host, ip), count in inv["host_pairs"].items():
            expected = HOST_IPS.get(host, set())
            if expected and ip not in expected:
                add("WARNING", f"{host} paired with {ip} but the lab manifest "
                               f"says {', '.join(sorted(expected))} "
                               f"({count} occurrence(s))")
        alt = sorted({u for u in ALT_USERS
                      if re.search(rf"\b{u}\b", post.text, re.IGNORECASE)})
        if alt:
            add("WARNING", f"principal name(s) outside the alice/bob/carol cast: "
                           f"{', '.join(alt)}")
    return inventory_by_post


def check_password(post: Post, findings: list[Finding]) -> None:
    lines = [i for i, line in enumerate(post.lines, start=1)
             if OLD_PASSWORD in line]
    if lines:
        findings.append(Finding(
            post.rel, "series-consistency", "INFO",
            f"old shared password {OLD_PASSWORD!r} for alice/bob/carol still "
            f"appears {len(lines)} time(s) on lines {format_lines(lines)}; fine "
            f"in historical evidence, prefer a per-user password or a placeholder "
            f"in reader-facing commands", lines[0]))


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

def lint(posts: list[Post], site_root: Path | None) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    anchor_cache: dict = {}
    for post in posts:
        check_frontmatter(post, findings)
        check_house_rules(post, findings)
        check_links(post, findings, site_root, anchor_cache)
        check_code_blocks(post, findings)
        check_secrets(post, findings)
        check_mermaid(post, findings)
        check_password(post, findings)
    check_series_frontmatter(posts, findings)
    inventory_by_post = check_series_consistency(posts, findings)
    findings.sort(key=lambda f: f.sort_key())
    return findings, inventory_by_post


def totals(posts: list[Post], findings: list[Finding]) -> dict:
    counts = Counter(f.severity for f in findings)
    return {
        "posts": len(posts),
        "words": sum(p.words for p in posts),
        "errors": counts.get("ERROR", 0),
        "warnings": counts.get("WARNING", 0),
        "info": counts.get("INFO", 0),
    }
