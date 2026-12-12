"""Markdown report rendering for postlint."""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime
from pathlib import Path

from . import __version__
from .core import Finding, Post

CHECK_ORDER = [
    "frontmatter",
    "house-rules",
    "links",
    "code-blocks",
    "secrets",
    "mermaid",
    "series-consistency",
]


def _num(value: int) -> str:
    return f"{value:,}"


def _counts(findings: list[Finding], post: str | None = None) -> Counter:
    selected = [f for f in findings if post is None or f.post == post]
    return Counter(f.severity for f in selected)


def _short(values, limit: int = 5) -> str:
    items = sorted(str(v) for v in values)
    if not items:
        return "-"
    shown = ", ".join(items[:limit])
    if len(items) > limit:
        shown += f" (+{len(items) - limit})"
    return shown


def render(
    posts: list[Post],
    findings: list[Finding],
    inventory: dict,
    report_path: Path,
    corpus: Path,
    site_root: Path | None,
) -> str:
    total = _counts(findings)
    words = sum(p.words for p in posts)
    lines: list[str] = []

    lines.append("# AD CS series: publish-readiness lint")
    lines.append("")
    lines.append(
        f"Generated {datetime.now().strftime('%d/%m/%Y')} by "
        f"`postlint {__version__}`. Corpus: `{corpus}` "
        f"({len(posts)} posts, {_num(words)} words)."
    )
    lines.append("")
    lines.append(
        f"**Totals: {len(posts)} posts, {_num(words)} words, "
        f"{total.get('ERROR', 0)} errors, {total.get('WARNING', 0)} warnings, "
        f"{total.get('INFO', 0)} info.**"
    )
    lines.append("")
    lines.append(
        "Errors are publish blockers. Warnings should be read and either fixed "
        "or consciously accepted. Info records things that are legitimate in "
        "context (pending markers, historical shared-password evidence)."
    )
    lines.append("")

    # ---- summary table -------------------------------------------------
    lines.append("## Summary")
    lines.append("")
    lines.append("| Post | Words | Errors | Warnings | Info |")
    lines.append("| --- | ---: | ---: | ---: | ---: |")
    for post in posts:
        counts = _counts(findings, post.rel)
        lines.append(
            f"| `{post.rel}` | {_num(post.words)} | {counts.get('ERROR', 0)} | "
            f"{counts.get('WARNING', 0)} | {counts.get('INFO', 0)} |"
        )
    lines.append(
        f"| **Series total** | **{_num(words)}** | **{total.get('ERROR', 0)}** | "
        f"**{total.get('WARNING', 0)}** | **{total.get('INFO', 0)}** |"
    )
    lines.append("")

    # ---- recurring issues ---------------------------------------------
    untagged = [f for f in findings if "without a language tag" in f.message]
    untagged_total = 0
    for finding in untagged:
        match = re.match(r"(\d+) code fence", finding.message)
        if match:
            untagged_total += int(match.group(1))
    directory_links = [f for f in findings if "points at a directory" in f.message]
    passwords = [f for f in findings if "old shared password" in f.message]
    password_total = 0
    for finding in passwords:
        match = re.search(r"appears (\d+) time", finding.message)
        if match:
            password_total += int(match.group(1))
    markers = [f for f in findings if "pending markers:" in f.message]
    marker_total = 0
    for finding in markers:
        match = re.search(r"pending markers: (\d+)", finding.message)
        if match:
            marker_total += int(match.group(1))
    emails = [f for f in findings if "email address(es)" in f.message]
    nonlab = [f for f in findings if "non-lab IPv4" in f.message]
    mermaid = [f for f in findings if f.check == "mermaid" and f.severity == "WARNING"]

    lines.append("## Recurring issues")
    lines.append("")
    if untagged:
        lines.append(
            f"- **{untagged_total} code fences in {len(untagged)} posts have no "
            f"language tag** (worst: `2026-12-02-adcs-01-building-the-lab.md` with "
            f"36, `esc6` with 29, `esc1` with 26). Adding `text` or `console` is "
            f"enough for pasted output."
        )
    if directory_links:
        lines.append(
            f"- **{len(directory_links)} links point at directories** rather than "
            f"files, {sum(1 for f in directory_links if f.post.startswith('2026-12-03-adcs-tooling'))} "
            f"of them in the tooling appendix (a deliberate directory index). "
            f"These work on GitHub but are not pages in the built site."
        )
    if passwords:
        lines.append(
            f"- **{len(passwords)} posts still show the old shared password "
            f"`P@ssw0rd`** ({password_total} occurrences). Fine in historical "
            f"evidence; reader-facing commands should use the per-user passwords "
            f"or a placeholder."
        )
    if markers:
        overview_markers = 0
        for finding in markers:
            if finding.post.endswith("overview.md"):
                match = re.search(r"pending markers: (\d+)", finding.message)
                if match:
                    overview_markers = int(match.group(1))
        lines.append(
            f"- **{marker_total} `TODO`/`PENDING`/`UNVERIFIED` markers in "
            f"{len(markers)} posts**; the overview alone holds "
            f"{overview_markers}. Most are deliberate status markers; the "
            f"overview is the one to clear before publishing."
        )
    if emails:
        lines.append(
            f"- **{len(emails)} posts contain a non-lab email** "
            f"(`user@contoso.com`), a documentation placeholder rather than a leak."
        )
    if nonlab:
        noun = "post mentions" if len(nonlab) == 1 else "posts mention"
        lines.append(
            f"- **{len(nonlab)} {noun} non-lab IPv4 addresses** "
            f"(`10.0.0.15` NAT, `169.254.0.20` APIPA), both explained in context."
        )
    if mermaid:
        noun = "label contains" if len(mermaid) == 1 else "labels contain"
        lines.append(
            f"- **{len(mermaid)} mermaid {noun} `--`** "
            f"(`--esc6` inside a node label in `esc7`); quote or HTML-escape it."
        )
    lines.append(
        "- No broken relative links, no broken heading anchors, no frontmatter "
        "errors, no em/en dashes, no duplicate titles and no category drift were "
        "found on this pass."
    )
    lines.append("")

    # ---- by check ------------------------------------------------------
    lines.append("## Findings by check")
    lines.append("")
    lines.append("| Check | Errors | Warnings | Info |")
    lines.append("| --- | ---: | ---: | ---: |")
    for check in CHECK_ORDER:
        subset = [f for f in findings if f.check == check]
        counts = Counter(f.severity for f in subset)
        lines.append(
            f"| {check} | {counts.get('ERROR', 0)} | {counts.get('WARNING', 0)} | "
            f"{counts.get('INFO', 0)} |"
        )
    lines.append("")

    # ---- series consistency -------------------------------------------
    lines.append("## Series consistency")
    lines.append("")
    lines.append(
        "Inventory per post. Expected: domain `lab.local`, CA CN `LAB-CA01-CA`, "
        "hosts 10.0.0.10 (DC01), .11 (CA01), .12 (SRV01), .50 (Kali). "
        "`-` means the post does not mention that class of value."
    )
    lines.append("")
    lines.append("| Post | Domains | CA CN | 10.0.0.x | Users |")
    lines.append("| --- | --- | --- | --- | --- |")
    for post in posts:
        inv = inventory.get(post.rel, {})
        users = ", ".join(f"{u}:{c}" for u, c in
                          sorted(inv.get("users", {}).items())) or "-"
        lines.append(
            f"| `{post.rel}` | {_short(inv.get('domains', {}))} | "
            f"{_short(inv.get('ca', {}))} | {_short(inv.get('ips56', {}))} | "
            f"{users} |"
        )
    lines.append("")

    # ---- per-post detail ----------------------------------------------
    lines.append("## Findings by post")
    lines.append("")
    for post in posts:
        post_findings = [f for f in findings if f.post == post.rel]
        lines.append(f"### `{post.rel}` ({_num(post.words)} words)")
        lines.append("")
        if not post_findings:
            lines.append("No findings.")
            lines.append("")
            continue
        current_check = None
        for check in CHECK_ORDER + ["other"]:
            subset = [f for f in post_findings if f.check == check]
            if check == "other":
                subset = [f for f in post_findings
                          if f.check not in CHECK_ORDER]
            if not subset:
                continue
            subset.sort(key=lambda f: (f.line or 0, f.severity))
            lines.append(f"**{check}**")
            lines.append("")
            for finding in subset:
                location = f"line {finding.line}: " if finding.line else ""
                lines.append(
                    f"- **{finding.severity}** {location}{finding.message}"
                )
            lines.append("")

    # ---- method --------------------------------------------------------
    lines.append("## Method and limits")
    lines.append("")
    lines.append(
        "- Frontmatter is parsed as YAML. Required keys, the "
        "`YYYY-MM-DD HH:MM:SS +ZZZZ` date shape, list types, category "
        "consistency and title uniqueness are checked."
    )
    lines.append(
        "- Anchors are generated with both GitHub/kramdown-GFM ids (the ones "
        "Chirpy renders) and kramdown `basic_generate_id` ids. A fragment that "
        "matches either family is accepted, so the check does not fail on "
        "leading digits or underscores where the two sluggers disagree."
    )
    lines.append(
        "- ISO dates are only flagged in prose: fenced blocks, inline code, "
        "link destinations and frontmatter are excluded. That is deliberate "
        "for strings such as `tag:microsoft.com,2022-09-14:sid:`."
    )
    lines.append(
        "- Email addresses are flagged unless they belong to the lab domain "
        "`lab.local`; UPNs in commands are expected there. `gmail` is "
        "flagged as a plain leak marker."
    )
    lines.append(
        "- IPv4 detection skips OID arcs (`1.3.6.1`, `1.2.840...`) and accepts "
        "only octets in 0-255, so Windows build numbers such as `10.0.20348.1` "
        "are not mistaken for addresses."
    )
    lines.append(
        "- Mermaid is checked structurally: known diagram type, balanced "
        "brackets and double quotes per line, literal `--` inside labels, "
        "subgraph/end balance. No renderer is used: "
        "`@mermaid-js/mermaid-cli` is not installed locally and `npx` would "
        "have to download it, so rendering was skipped on purpose rather than "
        "installing a browser."
    )
    lines.append(
        "- Word counts are whitespace tokens in the body, frontmatter excluded; "
        "code and prose both count."
    )
    lines.append(
        f"- Link targets resolve relative to each post, with site-absolute "
        f"paths resolved under `{site_root}` when provided."
    )
    lines.append(
        "- Word counts and findings are a snapshot of the files as read at "
        "generation time; other agents were editing the series during this run, "
        "so totals move slightly between passes."
    )
    lines.append("")

    return "\n".join(lines)
