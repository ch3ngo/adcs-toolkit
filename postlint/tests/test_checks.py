"""End-to-end checks against a deliberately broken post."""

from pathlib import Path

from postlint.core import lint, load_post


def write_post(tmp_path: Path, body: str, frontmatter: str | None = None) -> Path:
    fm = frontmatter or (
        "---\n"
        'title: "Broken post"\n'
        "date: 2026-12-02 09:00:00 +0100\n"
        "categories: [Active Directory, AD CS]\n"
        "tags: [adcs]\n"
        "author: diego\n"
        "description: A test post.\n"
        "---\n"
    )
    path = tmp_path / "2026-12-02-adcs-test.md"
    path.write_text(fm + body, encoding="utf-8")
    return path


def messages(findings, severity=None):
    return [f.message for f in findings
            if severity is None or f.severity == severity]


def test_broken_links_and_anchor(tmp_path):
    target = tmp_path / "target.md"
    target.write_text("# Target\n\n## Real heading\n", encoding="utf-8")
    post = write_post(tmp_path, (
        "[missing](./missing.md)\n"
        "[bad](./target.md#nope)\n"
        "[good](./target.md#real-heading)\n"
    ))
    findings, _ = lint([load_post(post)], tmp_path)
    errors = messages(findings, "ERROR")
    assert any("broken relative link" in m for m in errors)
    assert any("anchor #nope" in m for m in errors)
    assert not any("#real-heading" in m for m in errors)


def test_em_dash_and_iso_date(tmp_path):
    post = write_post(tmp_path, "A dash \u2014 here on 2026-12-02.\n")
    findings, _ = lint([load_post(post)], tmp_path)
    errors = messages(findings, "ERROR")
    warnings = messages(findings, "WARNING")
    assert any("em/en dash" in m for m in errors)
    assert any("ISO date" in m for m in warnings)


def test_code_fences_balanced_and_tagged(tmp_path):
    post = write_post(tmp_path, "```python\nprint(1)\n```\n\n```\nplain\n```\n")
    findings, _ = lint([load_post(post)], tmp_path)
    warnings = messages(findings, "WARNING")
    assert any("without a language tag" in m for m in warnings)


def test_unclosed_fence(tmp_path):
    post = write_post(tmp_path, "```bash\necho hi\n")
    findings, _ = lint([load_post(post)], tmp_path)
    assert any("unclosed code fence" in m for m in messages(findings, "ERROR"))


def test_mermaid_requires_frontmatter_flag(tmp_path):
    body = "```mermaid\nflowchart LR\n  A --> B\n```\n"
    post = write_post(tmp_path, body)
    findings, _ = lint([load_post(post)], tmp_path)
    assert any("mermaid: true" in m for m in messages(findings, "ERROR"))


def test_mermaid_unknown_type_and_unbalanced(tmp_path):
    fm = (
        "---\n"
        'title: "Mermaid"\n'
        "date: 2026-12-02 09:00:00 +0100\n"
        "categories: [Active Directory, AD CS]\n"
        "tags: [adcs]\n"
        "author: diego\n"
        "description: Test.\n"
        "mermaid: true\n"
        "---\n"
    )
    body = (
        "```mermaid\nnotadiagram\n  A --> B\n```\n"
        "```mermaid\nflowchart LR\n  A[broken --> B\n```\n"
    )
    post = write_post(tmp_path, body, fm)
    findings, _ = lint([load_post(post)], tmp_path)
    errors = messages(findings, "ERROR")
    assert any("unknown mermaid diagram type" in m for m in errors)
    assert any("unbalanced" in m for m in errors)
