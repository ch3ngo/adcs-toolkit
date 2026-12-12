Hi,

I am publishing a blog series on AD CS (ESC1 through ESC17 and beyond) starting 14/12/2026, which includes a detection analysis post covering Sigma, KQL and Splunk rules. During the research I found gaps in some detection rules that I wanted to flag before publication so you have time to review them.

The gaps I measured in a lab (Windows Server 2022, unpatched and patched builds):

- **Certighost (CVE-2022-26923 variant):** the 4886 request-attribute detection does not fire when the attacker uses the legacy `san:dns=` attribute format instead of the X.509 SAN extension. Both formats are accepted by the CA on unpatched builds.
- **Shadow credentials:** the 5136 rule matches on the operation type but does not distinguish benign `msDS-KeyCredentialLink` writes (such as WHfB provisioning or domain joins) from attacker writes. SubjectUserName and join-event correlation would reduce false positives.
- **ESC13 OID-to-group link:** no existing rule covers the 5136 event when an attacker creates or modifies an `msPKI-Enterprise-Oid` object to add an `msDS-OIDToGroupLink` attribute. This is the core ESC13 action.
- **Template modification (ESC4-class):** template modification via 5136 on `pKICertificateTemplate` objects is covered, but several ESC4-class attribute changes (`msPKI-Certificate-Name-Flag`, `msPKI-Enrollment-Flag`, specific flag bit patterns) produce no alert.

I am happy to share the specific rule names, the lab evidence and the Sigma rules I wrote for these cases. The detection post will reference the gap and the upstream status at time of writing.

Best regards
