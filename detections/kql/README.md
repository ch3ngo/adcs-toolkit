# Detection pack: KQL

Microsoft Sentinel and Defender KQL versions of the AD CS detection rules, one file per rule, named to match the Sigma rule in [../sigma/](../sigma/README.md). The KQL copies carry correlations Sigma cannot express (Subject versus Requester, joins against the CA issuance inventory). Each file's header comment lists the audit prerequisites and the field mapping caveats.

| File | Description |
|---|---|
| `adcs_ca_key_backup.kql` | CA private key export, keyed on who opened the key and from which process. |
| `adcs_esc1_esc3_issued_with_supplied_san.kql` | 4887 for a request with a supplied SAN, with the Subject/Requester comparison. |
| `adcs_esc1_request_san_attribute.kql` | ESC1/ESC6 request shape: a supplied SAN attribute in a request. |
| `adcs_esc2_any_purpose_eku_template.kql` | Any Purpose EKU in a loaded or updated template (4898/4899). |
| `adcs_esc3_esc7_ca_role_change.kql` | CA permissions, audit filter or certificate manager settings changed (4885 and related). |
| `adcs_esc3_on_behalf_of_4887.kql` | On-behalf-of issuance: 4887 whose Subject differs from the Requester. |
| `adcs_esc4_template_attribute_modified.kql` | Security-relevant template attribute modified, real time via 5136. |
| `adcs_esc4_template_security_updated.kql` | CA-side view: template security descriptor replaced (4900). |
| `adcs_esc5_pki_object_modified.kql` | Writes to PKI trust objects such as NTAuthCertificates. |
| `adcs_esc6_editflags_modified.kql` | EditFlags changed through the registry (4657) or the CA API (4891). |
| `adcs_esc8_web_enrollment_ntlm.kql` | Machine certificate issued from the certsrv web enrollment form. |
| `adcs_esc9_esc10_identity_swap.kql` | Identity attributes rewritten for certificate mapping abuse. |
| `adcs_esc9_esc10_upn_change_4738.kql` | Identity swap at the account layer: 4738 with a rewritten UPN. |
| `adcs_esc11_icpr_enrollment_ntlm.kql` | Machine certificate issued over ICPR with no web form marker or CES proxy. |
| `adcs_esc13_oid_to_group_link.kql` | Issuance policy linked to a group, and the certificates that carry it. |
| `adcs_esc14_altsecurityidentities_modified.kql` | Explicit certificate mapping written to an account. |
| `adcs_esc15_application_policies_request.kql` | Application Policies extension referenced in a request. |
| `adcs_esc16_disableextensionlist_modified.kql` | DisableExtensionList changed to include the SID security extension OID. |
| `adcs_esc17_server_auth_to_user.kql` | A user principal requested a certificate with a supplied DNS SAN. |
| `adcs_golden_certificate_unrecorded_serial.kql` | PKINIT TGTs whose certificate has no row in the CA issuance inventory. |
| `adcs_kdc_cert_mapping_events.kql` | KDC certificate mapping events from the System log. |
| `adcs_request_legacy_attributes.kql` | Legacy MS-WCCE request attributes modern clients do not send. |
| `adcs_shadow_credentials_keycredentiallink.kql` | Key material written to an account, then a PKINIT logon. |
| `adcs_template_enrollment_flag_no_security_extension.kql` | Template enrollment flags changed, with the ESC1 and Certifried bits decoded. |
| `adcs_template_flags_is_ca.kql` | Template flags or key usage changed, with IS_CA, IS_CROSS_CA and DONOTPERSISTINDB decoded. |
