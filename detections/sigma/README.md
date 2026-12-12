# Detection pack: Sigma

Sigma rules for the AD CS attacks covered in the series, one file per rule. Each rule has a KQL counterpart with the same name in [../kql/](../kql/README.md). The table lists each rule's `title`; the YAML carries the log source, the audit prerequisites and the known false positives.

| File | Description |
|---|---|
| `adcs_ca_key_backup.yml` | AD CS CA private key export. |
| `adcs_esc1_esc3_issued_with_supplied_san.yml` | AD CS certificate issued for a request with a supplied SAN. |
| `adcs_esc1_request_san_attribute.yml` | AD CS request carrying a requester-supplied SAN attribute. |
| `adcs_esc2_any_purpose_eku_template.yml` | AD CS Any Purpose EKU template loaded or updated. |
| `adcs_esc3_esc7_ca_role_change.yml` | AD CS CA permissions, auditing or officer roles changed. |
| `adcs_esc3_on_behalf_of_4887.yml` | AD CS certificate issued to a different account than the requester. |
| `adcs_esc4_template_attribute_modified.yml` | AD CS certificate template security-relevant attribute modified. |
| `adcs_esc4_template_security_updated.yml` | AD CS certificate template security descriptor updated by the CA. |
| `adcs_esc5_pki_object_modified.yml` | AD CS PKI container object modified. |
| `adcs_esc6_editflags_modified.yml` | AD CS EditFlags changed to add a request-attribute policy. |
| `adcs_esc8_web_enrollment_ntlm.yml` | AD CS machine certificate issued from the web enrollment form to a machine account. |
| `adcs_esc9_esc10_identity_swap.yml` | Identity attribute rewritten for certificate mapping abuse. |
| `adcs_esc9_esc10_upn_change_4738.yml` | AD CS userPrincipalName changed on an account (4738). |
| `adcs_esc11_icpr_enrollment_ntlm.yml` | AD CS machine certificate issued over ICPR with no web form marker. |
| `adcs_esc13_oid_to_group_link.yml` | AD CS issuance policy linked to a group. |
| `adcs_esc14_altsecurityidentities_modified.yml` | altSecurityIdentities modified on an account. |
| `adcs_esc15_application_policies_request.yml` | AD CS request carrying a Microsoft Application Policies extension. |
| `adcs_esc16_disableextensionlist_modified.yml` | AD CS CA DisableExtensionList modified. |
| `adcs_esc17_server_auth_to_user.yml` | AD CS server authentication certificate requested with a supplied DNS SAN. |
| `adcs_golden_certificate_unrecorded_serial.yml` | AD CS authentication with a certificate that has no CA request context. |
| `adcs_kdc_cert_mapping_events.yml` | KDC certificate mapping events (weak mapping, predating certificate, SID mismatch). |
| `adcs_request_legacy_attributes.yml` | AD CS request with legacy MS-WCCE request attributes. |
| `adcs_shadow_credentials_keycredentiallink.yml` | AD CS shadow credential key material written to an account. |
| `adcs_template_enrollment_flag_no_security_extension.yml` | AD CS template enrollment flag modified. |
| `adcs_template_flags_is_ca.yml` | AD CS template flags or key usage changed (IS_CA / IS_CROSS_CA / keyCertSign). |
