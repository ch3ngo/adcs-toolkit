// Everything one principal can reach through the new AD CS edges.
//
// Replace the SID with the target principal's objectid. The id is the same
// value BloodHound shows as objectid, so a SID for users, groups and
// computers, and a GUID for PKI objects.
MATCH p = (start {objectid: 'S-1-5-21-1111111111-2222222222-3333333333-1105'})
          -[:ADCSESC2|ADCSESC5|ADCSESC17|ADCSIssuesCA|ADCSUnrevocable|ADCSRenewPersist|ADCSWeakCAConfig*1..4]->(target)
RETURN p
ORDER BY length(p)

// Compact summary: edge kind, target kind, target name.
MATCH (start {objectid: 'S-1-5-21-1111111111-2222222222-3333333333-1105'})
      -[r:ADCSESC2|ADCSESC5|ADCSESC17|ADCSIssuesCA|ADCSUnrevocable|ADCSRenewPersist|ADCSWeakCAConfig]->(target)
RETURN type(r) AS edge,
       labels(target) AS target_kinds,
       target.name AS target,
       r.evidence AS evidence
ORDER BY edge, target
