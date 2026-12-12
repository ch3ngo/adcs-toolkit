// Revocation evasion: a certificate the CA never records (H2, flags 0x1000)
// and a template whose renewal path survives remediation (H6).
MATCH (principal)-[r:ADCSUnrevocable]->(t:CertTemplate)
RETURN 'unrevocable' AS edge,
       principal.name AS principal,
       t.name AS template,
       r.flags AS flags,
       r.enrollment_flags AS enrollment_flags,
       r.evidence AS evidence
UNION
MATCH (principal)-[r:ADCSRenewPersist]->(t:CertTemplate)
RETURN 'renew-persist' AS edge,
       principal.name AS principal,
       t.name AS template,
       r.flags AS flags,
       r.enrollment_flags AS enrollment_flags,
       r.evidence AS evidence
ORDER BY edge, principal, template
