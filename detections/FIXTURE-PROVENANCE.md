# AD CS fixture provenance

Offline review on 10/12/2026. Fixture paths below are relative to
[`tests/fixtures/`](tests/fixtures/).

## Row 34: Certighost legacy request attributes

[`adcs_request_legacy_attributes/positive_certighost.json`](tests/fixtures/adcs_request_legacy_attributes/positive_certighost.json)
is derived from request 65 in
`evidence/03-attacks/certighost/events-4886.txt`, lines 4–12 (lab evidence, not published).
The saved Security 4886 message records receipt at 02:43:30 on 03/12/2026
(local time, timezone unspecified). The fixture retains the `cdc:` and `rmd:`
markers used by the rule. Their values are redacted; the template, SAN,
requester and request ID are omitted from the event payload, and `Computer`
is a placeholder. The capture has no event record ID. The original positive
and negative examples are synthetic.

The same export contains a separate 4886 for request 64 at 02:41:39.
It establishes that the CA received that request. Its run attribution and
disposition remain open.

## Row 37: ESC15 Application Policies

[`adcs_esc15_application_policies_request/positive.json`](tests/fixtures/adcs_esc15_application_policies_request/positive.json)
is Security 4886 record 12541, request 52. The request outcome appears in
`evidence/03-attacks/esc15/q27-noess.txt` (lab evidence, not published): Q27 with ESS
off, rejected by the CA with `CERTSRV_E_BAD_REQUESTSUBJECT`. The positive
fixture covers receipt of the `ApplicationPolicies` attribute. The saved
request and certificate transcripts do not supply a matching 4886 for a
successful request, so the replacement remains open.

## Row 44: Shadow Credentials

`evidence/03-attacks/shadow/02-5136-rendering.txt` (lab evidence, not published)
corroborates record 17454, the existing positive for a third-party
`msDS-KeyCredentialLink` write. The later records in that file are from the
same Shadow Credentials test activity and do not establish the benign writer
represented by
[`adcs_shadow_credentials_keycredentiallink/negative.json`](tests/fixtures/adcs_shadow_credentials_keycredentiallink/negative.json).
The negative remains explicitly synthetic.

## Row 49: H1 template flags and key usage

The existing captured fixture pair in
[`adcs_template_flags_is_ca/`](tests/fixtures/adcs_template_flags_is_ca/)
records Security 5136 value additions: record 18182 (`flags=0`, negative) and
18184 (`flags=66234`, positive). These agree with the
`results/h1.md`, section Detection (lab evidence, not published), but
`evidence/04-hypotheses/h1/detection/a1-5136.txt` (lab evidence, not published) contains
only the query header and completion marker. The original event export remains
missing.

The Sigma rule already selects `pKIKeyUsage` value additions, and the KQL
companion already includes a key-usage branch. `positive_keyusage.json` covers
the Sigma selection with synthetic data. Its `86 00` value is illustrative:
the saved 4898 event, `evidence/04-hypotheses/h1/detection/a4-4898-content.txt` (lab evidence, not published),
renders a different template state, and there is no saved 5136 confirming
how Windows renders the binary attribute.
