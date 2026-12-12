"""Tests for heading slug generation (GFM and kramdown families)."""

from postlint.slug import (
    anchor_lookup,
    anchors_for,
    gfm_slug,
    kramdown_slug,
    strip_inline_markdown,
)


def test_gfm_basic():
    assert gfm_slug("Why AD CS matters to an attacker") == \
        "why-ad-cs-matters-to-an-attacker"


def test_gfm_bold_heading():
    assert gfm_slug("**TL;DR**") == "tldr"


def test_gfm_punctuation_and_apostrophes():
    assert gfm_slug("What Bob's write achieves on its own") == \
        "what-bobs-write-achieves-on-its-own"
    assert gfm_slug("ESC1: enrollee-supplied subject") == \
        "esc1-enrollee-supplied-subject"


def test_gfm_keeps_leading_digits():
    assert gfm_slug("3. NTAuth is required for a self-signed CA too (I got this wrong first)") == \
        "3-ntauth-is-required-for-a-self-signed-ca-too-i-got-this-wrong-first"


def test_gfm_inline_code_and_links():
    assert gfm_slug("The `EditFlags` value") == "the-editflags-value"
    assert gfm_slug("See [the lab](./x.md) first") == "see-the-lab-first"


def test_kramdown_strips_leading_digits_and_underscores():
    assert kramdown_slug("3. NTAuth is required") == "ntauth-is-required"
    assert kramdown_slug("The _fast_ path") == "the-fast-path"


def test_strip_inline_markdown_entities():
    assert strip_inline_markdown("A &amp; B") == "A & B"


def test_anchor_dedupe_and_explicit_id():
    headings = [
        (1, "Same heading", None),
        (2, "Same heading", None),
        (3, "Custom", "hand-written-id"),
    ]
    anchors = anchors_for(headings)
    assert "same-heading" in anchors
    assert "same-heading-1" in anchors
    assert "hand-written-id" in anchors


def test_anchor_lookup_lowercases():
    headings = [(1, "Mixed Case Heading", None)]
    lookup = anchor_lookup(headings)
    assert lookup["mixed-case-heading"] == "mixed-case-heading"
