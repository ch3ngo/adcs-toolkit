// Every ADCSIssuesCA edge: a principal that can enroll in a template the CA
// will accept as a CA certificate source (H1, template flags 0x80 / 0x800).
MATCH p = (:Base)-[:ADCSIssuesCA]->(t:CertTemplate)
RETURN p
ORDER BY t.name

// Tabular view with the property bag.
MATCH (principal)-[r:ADCSIssuesCA]->(t:CertTemplate)
RETURN principal.name AS principal,
       t.name AS template,
       r.template AS template_property,
       r.ca AS ca,
       r.flags AS flags,
       r.enrollment_flags AS enrollment_flags,
       r.name_flags AS name_flags,
       r.evidence AS evidence
ORDER BY principal, template
