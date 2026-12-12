"""Tests for link classification and resolution."""

from pathlib import Path

from postlint.links import (
    is_absolute_fs,
    is_external,
    iter_links,
    resolve_target,
    split_target,
)


def test_external_detection():
    assert is_external("https://example.com/a#b")
    assert is_external("mailto:x@example.com")
    assert is_external("//cdn.example.com/x.js")
    assert not is_external("./2026-12-02-adcs-esc1.md")


def test_absolute_filesystem_detection():
    assert is_absolute_fs("/home/user/x.md")
    assert is_absolute_fs("C:\\data\\x.md")
    assert is_absolute_fs("file:///etc/passwd")
    assert is_absolute_fs("~/notes.md")
    assert not is_absolute_fs("./lab/build.sh")
    assert not is_absolute_fs("/assets/img/x.png")


def test_split_target_anchor_and_query():
    assert split_target("./a.md#b?x=1") == ("./a.md", "b")
    assert split_target("#local") == ("", "local")
    assert split_target("<./a b.md>") == ("./a b.md", "")


def test_split_target_percent_decoding():
    assert split_target("./evidence/a%20b.txt")[0] == "./evidence/a b.txt"


def test_resolve_relative_to_post(tmp_path):
    post = tmp_path / "posts" / "2026-01-01-x.md"
    post.parent.mkdir(parents=True)
    post.write_text("x")
    target = tmp_path / "posts" / "results" / "esc1.md"
    target.parent.mkdir()
    target.write_text("y")
    resolved, kind = resolve_target(post, "./results/esc1.md")
    assert resolved == target
    assert kind == "relative"
    assert resolved.exists()


def test_resolve_parent_directory(tmp_path):
    post = tmp_path / "posts" / "x.md"
    post.parent.mkdir()
    post.write_text("x")
    sibling = tmp_path / "results" / "esc1.md"
    sibling.parent.mkdir()
    sibling.write_text("y")
    resolved, _kind = resolve_target(post, "../results/esc1.md")
    assert resolved == sibling


def test_resolve_site_absolute(tmp_path):
    site = tmp_path / "blog"
    post = site / "adcs" / "x.md"
    post.parent.mkdir(parents=True)
    post.write_text("x")
    asset = site / "assets" / "img" / "a.png"
    asset.parent.mkdir(parents=True)
    asset.write_text("z")
    resolved, kind = resolve_target(post, "/assets/img/a.png", site_root=site)
    assert kind == "site-absolute"
    assert resolved == asset


def test_iter_links_and_images():
    line = 'See [esc1](./a.md#x) and ![alt](img/b.png).'
    links = iter_links(line)
    assert ("esc1", "./a.md#x") in [(t, x) for _c, t, x in links]
    assert ("alt", "img/b.png") in [(t, x) for _c, t, x in links]


def test_reference_definition():
    links = iter_links('[lab]: ./lab/build.sh "Lab"')
    assert links and links[0][2] == "./lab/build.sh"
