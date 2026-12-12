// ADCSESC2: Any Purpose EKU, no EKU, or a SubCA-shaped template that a
// low-privileged principal can enroll in.
MATCH (principal)-[r:ADCSESC2]->(t:CertTemplate)
RETURN principal.name AS principal,
       t.name AS template,
       r.ca AS ca,
       r.flags AS flags,
       r.name_flags AS name_flags,
       r.evidence AS evidence
ORDER BY principal, template

// ADCSESC17: enrollee-supplied SAN plus a server-auth-capable EKU.
MATCH (principal)-[r:ADCSESC17]->(t:CertTemplate)
RETURN principal.name AS principal,
       t.name AS template,
       r.ca AS ca,
       r.name_flags AS name_flags,
       r.evidence AS evidence
ORDER BY principal, template
