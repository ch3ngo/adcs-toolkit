Hi,

I am publishing an AD CS series starting 14/12/2026 that includes Sigma rules for techniques not currently covered in the SigmaHQ collection:

- **Certighost:** legacy SAN request attribute detection in 4886
- **Shadow credentials:** `msDS-KeyCredentialLink` 5136 with improved filtering (SubjectUserName, join-event correlation, SACL description)
- **ESC13:** OID-to-group link creation via 5136 on `msPKI-Enterprise-Oid`
- **ESC15:** application policies in certificate requests (4886)
- **CA configuration changes:** ESC6/H3/H8 `EditFlags` via registry
- **Template flag manipulation:** ESC4-class 5136 patterns for specific flag attributes

All rules are tested against lab fixtures (positive and negative) and are Apache 2.0. I would like to submit them as PRs once the series is live, but I wanted to flag the coverage gap in advance so you can review and decide whether to accept contributions.

Happy to share the rules and fixtures before publication if that helps the review.

Best regards
