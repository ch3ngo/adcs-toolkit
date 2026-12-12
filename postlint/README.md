# postlint

Publish-readiness linter for the AD CS blog series. Read-only: it never edits a
post, it only reports.

## Usage

```bash
cd postlint
python3 -m postlint                       # every 2026-*.md in the series' post folder
python3 -m postlint --fail-on error       # exit 1 if any error is found
python3 -m pytest -q                      # slug, link resolver and check tests
```

The report is written to `POSTLINT-REPORT.md` in the post folder.

Options:

```
--report PATH     markdown report destination
--site-root PATH  Jekyll site root for /site-absolute links (default: current directory)
--json PATH       machine-readable findings dump
--fail-on error|warning
```

Requires Python 3.10+ and PyYAML. Everything else is the standard library.

## What it checks

| Check | Severity | Rule |
| --- | --- | --- |
| frontmatter | ERROR | valid YAML; title, date, categories, tags, author, description present; date is `YYYY-MM-DD HH:MM:SS +ZZZZ`; `mermaid: true` whenever a mermaid block exists |
| frontmatter | ERROR/WARNING | unique titles; categories identical across the series |
| house-rules | ERROR | no em dash (U+2014) or en dash (U+2013) anywhere |
| house-rules | WARNING | ISO dates in prose, not in code, inline code, links, comments or frontmatter |
| house-rules | INFO | `TODO` / `PENDING` / `UNVERIFIED` counts and line numbers per post |
| links | ERROR | relative link target must exist; fragment must match a heading |
| links | WARNING | link points at a directory; site-absolute link needs a built-site check |
| links | ERROR | `file:`, `/mnt/`, `/home/`, `C:\` and similar local filesystem paths |
| code-blocks | ERROR | unclosed fence |
| code-blocks | WARNING | fence without a language tag (aggregated per post) |
| secrets | WARNING | email outside `lab.local`/`evil.lab`, `gmail`, IPv4 outside the lab ranges |
| mermaid | ERROR | unknown diagram type, unbalanced brackets or double quotes, unclosed block |
| mermaid | WARNING | literal `--` inside a node label, subgraph/end imbalance |
| series-consistency | WARNING | CA name, domain, host/IP pairing or principal name that deviates |
| series-consistency | INFO | old shared password `P@ssw0rd` still present |

## Anchor rules

Chirpy renders kramdown with the GFM parser, so GitHub-style ids are the ones
that work. The checker generates both GFM ids (`esc1-enrollee-supplied-subject`,
leading digits kept) and kramdown `basic_generate_id` ids (`ntauth-...`, leading
digits stripped) and accepts a fragment that matches either, plus explicit
`{#id}` attributes.

## Lab facts encoded

- Domain `lab.local`, test domain `evil.lab`.
- CA common name `LAB-CA01-CA`.
- `10.0.0.0/24`: DC01 `.10`, CA01 `.11`, SRV01 `.12`, Kali `.50`, gateway `.1`.
- `10.0.1.x`: host `.136`, Kali bridged `.154`, gateway `.1`.
- Principals: alice, bob, carol, administrator, service accounts.

These live at the top of `postlint/core.py`; change them there if the lab
manifest changes.

## Design notes

- HTML comments are masked before link, date and secret scanning, so an
  editorial `<!-- PENDING: ... -->` does not create phantom findings. Dashes
  are still checked in comments because they are source hygiene.
- IPv4 detection validates octets, skips ASN.1 OID arcs, document section
  numbers (`RFC 5280 4.2.1.9`, `MS-CSRA 3.1.1.7`) and version strings
  (`Chrome/136.0.0.0`).
- Mermaid is checked structurally. No renderer is used: `mmdc` is not
  installed and `npx` would download it, which this tool deliberately does
  not do.
