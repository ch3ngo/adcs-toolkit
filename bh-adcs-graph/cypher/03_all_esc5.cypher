// Every ADCSESC5 edge: control of a PKI object rather than a template.
//
// Targets are EnterpriseCA, NTAuthStore, IssuancePolicy, ADCSKRA,
// ADCSContainer (templates/AIA/CDP/OID containers) and the CA host Computer.
MATCH p = (:Base)-[:ADCSESC5]->(target)
RETURN p
ORDER BY target.name

// Which object class is reachable, and by whom.
MATCH (principal)-[r:ADCSESC5]->(target)
RETURN labels(target) AS target_kinds,
       target.name AS target,
       principal.name AS principal,
       r.rights AS rights,
       r.ca AS ca,
       r.evidence AS evidence
ORDER BY target_kinds, target, principal
