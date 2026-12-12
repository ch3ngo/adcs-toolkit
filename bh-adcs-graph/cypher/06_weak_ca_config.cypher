// CA-side configuration that weakens issuance: ESC6 SAN2 (0x40000),
// H3 AttributeEKU (0x8000), H8 LDAP referrals (0x80000), H10 an armed
// DisableExtensionList, and the Accept_Request_Attributes_* datums.
MATCH (ca:EnterpriseCA)-[r:ADCSWeakCAConfig]->(cfg:ADCSWeakCAConfig)
RETURN ca.name AS ca,
       cfg.edit_flags AS edit_flags,
       cfg.interface_flags AS interface_flags,
       cfg.reasons AS reasons,
       r.evidence AS evidence
ORDER BY ca

// Which CAs currently accept SAN2, the ESC6 prerequisite.
MATCH (ca:EnterpriseCA)-[r:ADCSWeakCAConfig]->(:ADCSWeakCAConfig)
WHERE r.edit_flags & 0x40000 <> 0
RETURN ca.name AS ca, r.edit_flags AS edit_flags
