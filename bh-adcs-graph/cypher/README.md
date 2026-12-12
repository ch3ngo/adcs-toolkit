# bh-adcs-graph Cypher queries

Saved BloodHound Cypher queries for the AD CS edges bh-adcs-graph adds to the graph (ADCSIssuesCA, ADCSUnrevocable and the rest) alongside the stock ESC edges. Paste them into the BloodHound query box; queries that name a group or principal say what to replace in their header comment.

| File | Description |
|---|---|
| `01_domain_users_to_domain_admins.cypher` | Shortest path from Domain Users to Domain Admins. |
| `02_all_issues_ca.cypher` | Every ADCSIssuesCA edge: enrollment in a template the CA accepts as a CA certificate source (H1). |
| `03_all_esc5.cypher` | Every ADCSESC5 edge: control of a PKI object rather than a template. |
| `04_esc2_and_esc17.cypher` | ADCSESC2 and ESC17 edges: Any Purpose, no EKU or SubCA-shaped templates a low-privileged principal can enroll in. |
| `05_unrevocable_and_renew.cypher` | Revocation evasion: unrecorded certificates (H2) and renewal paths that survive remediation (H6). |
| `06_weak_ca_config.cypher` | CA configuration that weakens issuance: ESC6, H3, H8, H10 and the request attribute datums. |
| `07_principal_reach.cypher` | Everything one principal can reach through the new AD CS edges. |
