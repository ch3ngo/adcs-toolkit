# Fixtures

`dirty_ca.json` and `clean_ca.json` are copies of
`escaudit/tests/fixtures/` taken on 01/12/2026. They are the escaudit
collection documents (schema 1.0) used by the T2 acceptance tests:

- `dirty_ca.json`: `ESC4-Template` with `flags = 0x1080` (IS_CA plus
  DONOTPERSISTINDB), `name_flags = 0x1`, Server Authentication EKU and
  Domain Users GenericAll; CA `edit_flags = 0x48000` (H3 plus ESC6).
- `clean_ca.json`: no template carries the H1/H2/H6 bits, no low-privileged
  principal controls a PKI object, and the CA `edit_flags = 0x4` with an empty
  `DisableExtensionList`.

If the escaudit fixtures change, re-copy and re-run the suite; do not edit
these copies in place.
