// Shortest path from Domain Users to Domain Admins.
//
// BloodHound stores group names as "NAME@DOMAIN". Replace both names with the
// target domain before running. The path is allowed to use the new AD CS edges
// plus the built-in AD CS and membership edges, so it only returns rows when
// the graph already contains the supporting structure.
//
// If it returns nothing, use 07_principal_reach.cypher to inspect what Domain
// Users can reach through the new edges directly.
MATCH (start:Group {name: 'DOMAIN USERS@lab.local'})
MATCH (target:Group {name: 'DOMAIN ADMINS@lab.local'})
MATCH p = shortestPath((start)-[:ADCSESC1|ADCSESC2|ADCSESC3|ADCSESC4|ADCSESC5|ADCSESC6a|ADCSESC6b|ADCSESC9a|ADCSESC9b|ADCSESC13|ADCSESC16|ADCSESC17|ADCSIssuesCA|ADCSUnrevocable|ADCSRenewPersist|ADCSWeakCAConfig|MemberOf|GenericAll|WriteDacl|WriteOwner|Owns*1..10]->(target))
RETURN p
