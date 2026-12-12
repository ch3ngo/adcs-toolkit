#!/usr/bin/env python3
"""Generate the synthetic fixtures for the AD CS detection pack.

The lab wave replaces these files with events captured on CA01 and DC01; most
positive fixtures are now real captures. A fixture that is still synthetic
carries "synthetic": true so a consumer can never mistake one for a real
capture. Do not run this after the lab wave: it rewrites every case as
synthetic, including the captured fixtures. Run from anywhere:

    python3 tests/generate_fixtures.py

The events use the Windows event XML Data names (Requester, Attributes,
ObjectDN, AttributeLDAPDisplayName, ...) as flat keys, plus EventID, Channel,
Computer and Provider. Raw XML rendering differs per collector; the fixtures
are the input contract for the pytest check and for the lab replacement.
"""

from __future__ import annotations

import json
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures"

SECURITY = "Microsoft-Windows-Security-Auditing"


def ev(event_id: int, computer: str, **data) -> dict:
    event = {
        "EventID": event_id,
        "Channel": "Security",
        "Computer": computer,
        "Provider": SECURITY,
    }
    event.update(data)
    return event


CA = "CA01.lab.local"
DC = "DC01.lab.local"
TEMPLATE_DN = "CN=ESC4-Template,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local"

CASES: dict[str, dict] = {}


def case(stem: str, positive: dict, negative: dict, note: str,
         extras: dict | None = None) -> None:
    CASES[stem] = {"positive": positive, "negative": negative, "note": note,
                   "extras": extras or {}}


case(
    "adcs_esc1_request_san_attribute",
    ev(4886, CA, RequestId="42", Requester=r"LAB\alice", Subject="CN=alice",
       Attributes="CertificateTemplate:User\nSAN:upn=alice@lab.local\n"),
    ev(4886, CA, RequestId="43", Requester=r"LAB\bob", Subject="CN=bob",
       Attributes="CertificateTemplate:User\n"),
    "ESC1 request with a UPN SAN attribute, against a normal User request.",
)

case(
    "adcs_esc1_esc3_issued_with_supplied_san",
    ev(4887, CA, RequestId="44", Requester=r"LAB\alice", Subject="CN=Administrator",
       SerialNumber="6100000001A1B2C3D4E5F6", Disposition="3",
       Attributes="CertificateTemplate:User\nSAN:upn=administrator@lab.local\n"),
    ev(4887, CA, RequestId="45", Requester=r"LAB\alice", Subject="CN=alice",
       SerialNumber="6100000001A1B2C3D4E5F7", Disposition="3",
       Attributes="CertificateTemplate:User\n"),
    "Issued certificate for a SAN request with Subject != Requester.",
)

case(
    "adcs_esc2_any_purpose_eku_template",
    ev(4899, CA, TemplateName="ESC2-Template",
       NewTemplateContent="msPKI-Certificate-Name-Flag: 0\npKIExtendedKeyUsage: 2.5.29.37.0\n"),
    ev(4899, CA, TemplateName="User",
       NewTemplateContent="msPKI-Certificate-Name-Flag: 0\npKIExtendedKeyUsage: 1.3.6.1.5.5.7.3.2\n"),
    "Any Purpose EKU present in NewTemplateContent, against a client-auth template.",
)

case(
    "adcs_esc4_template_attribute_modified",
    ev(5136, DC, ObjectDN=TEMPLATE_DN, ObjectClass="pKICertificateTemplate",
       AttributeLDAPDisplayName="msPKI-Certificate-Name-Flag", AttributeValue="1",
       OperationType="%%14674", SubjectAccount=r"LAB\alice", SubjectUserName="alice"),
    ev(5136, DC, ObjectDN=TEMPLATE_DN, ObjectClass="pKICertificateTemplate",
       AttributeLDAPDisplayName="displayName", AttributeValue="ESC4-Template",
       OperationType="%%14674", SubjectAccount=r"LAB\administrator", SubjectUserName="administrator"),
    "ESC4 name-flag write, against a harmless displayName edit on the same object.",
)

case(
    "adcs_esc4_template_security_updated",
    ev(4900, CA, TemplateName="ESC4-Template",
       OldSecurityDescriptor="O:BAD:(A;;0x1;;;S-1-5-11)",
       NewSecurityDescriptor="O:BAD:(A;;0x1;;;S-1-5-11)(A;;0x1;;;S-1-5-21-1-2-3-1104)"),
    ev(4899, CA, TemplateName="ESC4-Template",
       NewTemplateContent="msPKI-Certificate-Name-Flag: 0\n"),
    "Template security descriptor replaced, against a content-only template update.",
)

case(
    "adcs_esc5_pki_object_modified",
    ev(5136, DC, ObjectDN="CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local",
       ObjectClass="certificationAuthority", AttributeLDAPDisplayName="cACertificate",
       AttributeValue="308205A2...", OperationType="%%14674",
       SubjectAccount=r"LAB\alice", SubjectUserName="alice"),
    ev(5136, DC, ObjectDN="CN=alice,CN=Users,DC=lab,DC=local", ObjectClass="user",
       AttributeLDAPDisplayName="description", AttributeValue="test",
       OperationType="%%14674", SubjectAccount=r"LAB\administrator", SubjectUserName="administrator"),
    "Rogue CA added to NTAuthCertificates, against a normal user attribute edit.",
)

case(
    "adcs_esc6_editflags_modified",
    ev(4657, CA, ObjectName=r"HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA\Policy",
       ObjectValueName="EditFlags", OldValue="1090558", NewValue="1352126",
       OperationType="%%1905", SubjectUserName="alice"),
    ev(4657, CA, ObjectName=r"HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA",
       ObjectValueName="AuditFilter", OldValue="127", NewValue="127",
       OperationType="%%1905", SubjectUserName="administrator"),
    "EDITF_ATTRIBUTESUBJECTALTNAME2 bit added to EditFlags, against an AuditFilter touch.",
)

case(
    "adcs_esc3_esc7_ca_role_change",
    ev(4890, CA, CA="LAB-CA01-CA", SubjectUserName="alice",
       Role="Officer", Setting="Add"),
    ev(4887, CA, RequestId="46", Requester=r"LAB\alice", Subject="CN=alice",
       SerialNumber="6100000001A1B2C3D4E5F8", Disposition="3",
       Attributes="CertificateTemplate:User\n"),
    "Certificate manager role granted, against an ordinary issuance.",
)

case(
    "adcs_esc8_web_enrollment_ntlm",
    ev(4887, CA, RequestId="47", Requester="DC01$", Subject="CN=DC01",
       SerialNumber="6100000001A1B2C3D4E5F9", Disposition="3",
       AuthenticationService="NTLM", DCOMorRPC="DCOM",
       Attributes="CertificateTemplate:Machine\n"),
    ev(4887, CA, RequestId="48", Requester="SRV01$", Subject="CN=SRV01",
       SerialNumber="6100000001A1B2C3D4E5FA", Disposition="3",
       AuthenticationService="Kerberos", DCOMorRPC="DCOM",
       Attributes="CertificateTemplate:Machine\n"),
    "Machine certificate issued over NTLM, against the normal Kerberos autoenrollment.",
)

case(
    "adcs_esc11_icpr_enrollment_ntlm",
    ev(4887, CA, RequestId="49", Requester="SRV01$", Subject="CN=SRV01",
       SerialNumber="6100000001A1B2C3D4E5FB", Disposition="3",
       AuthenticationService="NTLM", DCOMorRPC="RPC",
       Attributes="CertificateTemplate:Machine\n"),
    ev(4887, CA, RequestId="50", Requester="SRV01$", Subject="CN=SRV01",
       SerialNumber="6100000001A1B2C3D4E5FC", Disposition="3",
       AuthenticationService="NTLM", DCOMorRPC="DCOM",
       Attributes="CertificateTemplate:Machine\n"),
    "ICPR request over NTLM and RPC, against NTLM over DCOM.",
)

case(
    "adcs_esc13_oid_to_group_link",
    ev(5136, DC,
       ObjectDN="CN=106.3B5680B782D74F918AF0D3E1A8C6B620,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local",
       ObjectGUID="{00000000-0000-0000-0000-000000000005}",
       ObjectClass="msPKI-Enterprise-Oid",
       AttributeLDAPDisplayName="msDS-OIDToGroupLink",
       AttributeValue="CN=ESC13-Admins,OU=Groups,DC=lab,DC=local",
       AttributeSyntaxOID="2.5.5.1", OperationType="%%14674",
       SubjectUserSid="S-1-5-21-1111111111-2222222222-3333333333-500",
       SubjectAccount=r"LAB\Administrator", SubjectUserName="Administrator",
       SubjectDomainName="LAB", SubjectLogonId="0x42e82",
       DSName="lab.local", DSType="%%14676",
       OpCorrelationID="{00000000-0000-0000-0000-000000000006}",
       AppCorrelationID="-"),
    ev(5136, DC, ObjectDN="CN=1.3.6.1.4.1.311.21.8.1.1.1,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local",
       ObjectClass="msPKI-Enterprise-Oid", AttributeLDAPDisplayName="msPKI-Certificate-Policy",
       AttributeValue="1.3.6.1.4.1.311.21.8.1.1.1", OperationType="%%14674",
       SubjectAccount=r"LAB\administrator", SubjectUserName="administrator"),
    "Synthetic, corrected 03/12/2026 (retest R1 item 38): the only real "
    "capture of this write, record 18417, is the delete half (%%14675, the "
    "link removal), and no %%14674 add capture exists. The field values are "
    "record 18417's with OperationType corrected to the measured "
    "Value Added code.",
)

case(
    "adcs_esc14_altsecurityidentities_modified",
    ev(5136, DC, ObjectDN="CN=Bob,CN=Users,DC=lab,DC=local", ObjectClass="user",
       AttributeLDAPDisplayName="altSecurityIdentities",
       AttributeValue="X509:<I>DC=local,DC=lab,CN=LAB-CA01-CA<SR>6100000001A1B2C3D4E5FD",
       OperationType="%%14674", SubjectAccount=r"LAB\alice", SubjectUserName="alice"),
    ev(5136, DC, ObjectDN="CN=Bob,CN=Users,DC=lab,DC=local", ObjectClass="user",
       AttributeLDAPDisplayName="userPrincipalName", AttributeValue="bob@lab.local",
       OperationType="%%14674", SubjectAccount=r"LAB\administrator", SubjectUserName="administrator"),
    "Explicit weak certificate mapping written to Bob, against a normal UPN edit.",
)

case(
    "adcs_esc15_application_policies_request",
    ev(4886, CA, RequestId="51", Requester=r"LAB\alice", Subject="CN=alice",
       Attributes="CertificateTemplate:User\nApplicationPolicies:1.3.6.1.4.1.311.21.10\n"),
    ev(4886, CA, RequestId="52", Requester=r"LAB\alice", Subject="CN=alice",
       Attributes="CertificateTemplate:User\n"),
    "Request referencing the Application Policies extension, against a plain request.",
)

case(
    "adcs_esc16_disableextensionlist_modified",
    ev(4657, CA, ObjectName=r"HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy",
       ObjectValueName="DisableExtensionList", OldValue="", NewValue="1.3.6.1.4.1.311.25.2",
       OperationType="%%1905", SubjectUserName="alice"),
    ev(4657, CA, ObjectName=r"HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\LAB-CA01-CA\Policy",
       ObjectValueName="EditFlags", OldValue="1090558", NewValue="1090558",
       OperationType="%%1905", SubjectUserName="administrator"),
    "SID extension disabled, against a no-op EditFlags write.",
)

case(
    "adcs_esc17_server_auth_to_user",
    ev(4886, CA, RequestId="53", Requester=r"LAB\alice", Subject="CN=alice",
       Attributes="CertificateTemplate:WebServer\n"),
    ev(4886, CA, RequestId="54", Requester="SRV01$", Subject="CN=SRV01",
       Attributes="CertificateTemplate:WebServer\n"),
    "User requesting the WebServer template, against the legitimate machine enrollment.",
)

case(
    "adcs_template_flags_is_ca",
    ev(5136, DC, ObjectDN=TEMPLATE_DN, ObjectClass="pKICertificateTemplate",
       AttributeLDAPDisplayName="flags", AttributeValue="128", OperationType="%%14674",
       SubjectAccount=r"LAB\alice", SubjectUserName="alice"),
    ev(5136, DC, ObjectDN=TEMPLATE_DN, ObjectClass="pKICertificateTemplate",
       AttributeLDAPDisplayName="flags", AttributeValue=0, OperationType="%%14674",
       SubjectAccount=r"LAB\administrator", SubjectUserName="administrator"),
    "CT_FLAG_IS_CA set on the template flags attribute, against a reset to 0.",
    extras={
        "positive_keyusage": {
            "event": ev(5136, DC, ObjectDN=TEMPLATE_DN,
                        ObjectClass="pKICertificateTemplate",
                        AttributeLDAPDisplayName="pKIKeyUsage",
                        AttributeValue="86 00", OperationType="%%14674",
                        SubjectAccount=r"LAB\alice", SubjectUserName="alice"),
            "note": "Synthetic: the paired H1 pKIKeyUsage write (keyCertSign). "
                    "The 5136 rendering of this binary attribute is unconfirmed, "
                    "so the value is hex bytes as 4898 renders it.",
        },
    },
)

case(
    "adcs_template_enrollment_flag_no_security_extension",
    ev(5136, DC, ObjectDN=TEMPLATE_DN, ObjectClass="pKICertificateTemplate",
       AttributeLDAPDisplayName="msPKI-Enrollment-Flag", AttributeValue="524288",
       OperationType="%%14674", SubjectAccount=r"LAB\alice", SubjectUserName="alice"),
    ev(5136, DC, ObjectDN=TEMPLATE_DN, ObjectClass="pKICertificateTemplate",
       AttributeLDAPDisplayName="msPKI-Enrollment-Flag", AttributeValue=0,
       OperationType="%%14674", SubjectAccount=r"LAB\administrator", SubjectUserName="administrator"),
    "CT_FLAG_NO_SECURITY_EXTENSION set, against a reset to 0.",
)

case(
    "adcs_request_legacy_attributes",
    ev(4886, CA, RequestId="55", Requester=r"LAB\alice", Subject="CN=alice",
       Attributes="CertificateTemplate:User\ncertfile:MIICpjCCAZ6gAwIBAgIQ...\ncdc:0\nrmd:0\n"),
    ev(4886, CA, RequestId="56", Requester=r"LAB\bob", Subject="CN=bob",
       Attributes="CertificateTemplate:User\n"),
    "Request carrying certfile/cdc/rmd, against a plain request.",
)

case(
    "adcs_golden_certificate_unrecorded_serial",
    ev(4768, DC, TargetUserName="administrator@lab.local", TargetDomainName="LAB",
       IpAddress="10.0.0.50", Status="0x0",
       CertIssuerName="LAB-CA01-CA",
       CertSerialNumber="680000001BC3F6A10D9594F85600000000001B",
       CertThumbprint="0F1E2D3C4B5A69788796A5B4C3D2E1F00A1B2C3D"),
    ev(4768, DC, TargetUserName="alice", TargetDomainName="LAB",
       IpAddress="10.0.0.20", Status="0x0"),
    "PKINIT TGT carrying certificate data (serial, thumbprint, issuer) to "
    "reconcile against the CA inventory, against a password TGT with no "
    "certificate fields. Synthetic: no 4768 for the golden or the ESC12 "
    "forged certificate exists in the evidence. The serial is the real "
    "golden certificate's (esc5c/golden.txt, cloned from request 27, which "
    "is why a serial-only reconcile treats the forgery as issued); the "
    "thumbprint is illustrative and stands for the value that is not in the "
    "inventory (retest R1 item 46).",
)

case(
    "adcs_shadow_credentials_keycredentiallink",
    ev(5136, DC, ObjectDN="CN=Bob,CN=Users,DC=lab,DC=local", ObjectClass="user",
       AttributeLDAPDisplayName="msDS-KeyCredentialLink",
       AttributeValue="B:828:1a2b3c4d5e6f", OperationType="%%14674",
       SubjectAccount=r"LAB\alice", SubjectUserName="alice"),
    ev(5136, DC, ObjectDN="CN=Bob,CN=Users,DC=lab,DC=local", ObjectClass="user",
       AttributeLDAPDisplayName="msDS-KeyCredentialLink",
       AttributeValue="B:828:0a1b2c3d4e5f", OperationType="%%14674",
       SubjectAccount=r"LAB\AADConnect$", SubjectUserName="AADConnect$"),
    "Alice writes key material to Bob, against the AAD Connect service account writer.",
)

case(
    "adcs_ca_key_backup",
    ev(5058, CA, KeyName="LAB-CA01-CA", KeyType="%%2499",
       ClientProcessId="2808", SubjectUserName="Administrator",
       SubjectDomainName="CA01", Operation="%%2458", ReturnCode="0x0"),
    ev(5058, CA, KeyName="LAB-CA01-CA", KeyType="%%2499",
       ClientProcessId="2284", SubjectUserName="CA01$",
       SubjectDomainName="LAB", Operation="%%2458", ReturnCode="0x0"),
    "certutil -backupkey: a human account opens the CA machine key, against "
    "the CertSvc start where the machine account opens it from certsrv.",
    extras={
        "positive_certipy_backup": {
            "event": ev(5058, CA, KeyName="LAB-CA01-CA", KeyType="%%2499",
                        ClientProcessId="4560", SubjectUserName="CA01$",
                        SubjectDomainName="LAB", Operation="%%2458",
                        ReturnCode="0x0"),
            "note": "certipy ca -backup: the machine account opens the CA key "
                    "from a process that is not certsrv. Matches the KQL "
                    "companion's certsrv-PID join, not the Sigma condition.",
        },
    },
)

case(
    "adcs_esc9_esc10_identity_swap",
    ev(5136, DC, ObjectDN="CN=alice,CN=Users,DC=lab,DC=local", ObjectClass="user",
       AttributeLDAPDisplayName="userPrincipalName", AttributeValue="alice",
       OperationType="%%14674", SubjectAccount=r"LAB\administrator", SubjectUserName="administrator"),
    ev(5136, DC, ObjectDN="CN=alice,CN=Users,DC=lab,DC=local", ObjectClass="user",
       AttributeLDAPDisplayName="userPrincipalName", AttributeValue="alice@lab.local",
       OperationType="%%14674", SubjectAccount=r"LAB\alice", SubjectUserName="alice"),
    "UPN rewritten without a domain part (ESC9), against a normal UPN change.",
)

case(
    "adcs_esc9_esc10_upn_change_4738",
    ev(4738, DC, SubjectUserName="alice", SubjectDomainName="LAB",
       TargetUserName="bob", TargetDomainName="LAB",
       TargetSid="S-1-5-21-1111111111-2222222222-3333333333-1105",
       UserPrincipalName="administrator", SamAccountName="bob",
       OldUacValue="0x10", NewUacValue="0x10"),
    ev(4738, DC, SubjectUserName="alice", SubjectDomainName="LAB",
       TargetUserName="bob", TargetDomainName="LAB",
       TargetSid="S-1-5-21-1111111111-2222222222-3333333333-1105",
       UserPrincipalName="bob@lab.local", SamAccountName="bob",
       OldUacValue="0x10", NewUacValue="0x10"),
    "4738 with the UPN rewritten to a bare sAMAccountName (ESC9), against a "
    "normal UPN change. Synthetic: the 4738 rendering of the same write the "
    "5136 capture shows.",
)

case(
    "adcs_esc3_on_behalf_of_4887",
    ev(4887, CA, RequestId="57", Requester=r"LAB\alice",
       Subject="CN=bob, CN=Users, DC=lab, DC=local",
       Attributes="CertificateTemplate:User", Disposition="3"),
    ev(4887, CA, RequestId="58", Requester=r"LAB\bob",
       Subject="CN=bob, CN=Users, DC=lab, DC=local",
       Attributes="CertificateTemplate:User", Disposition="3"),
    "Issued certificate whose Subject names a different account than the "
    "Requester (ESC3 on-behalf-of), against a normal self-enrollment where "
    "the two agree.",
)

KDC = "Microsoft-Windows-Kerberos-Key-Distribution-Center"


def system_ev(event_id: int, computer: str, **data) -> dict:
    event = {
        "EventID": event_id,
        "Channel": "System",
        "Computer": computer,
        "Provider": KDC,
    }
    event.update(data)
    return event


case(
    "adcs_kdc_cert_mapping_events",
    system_ev(41, DC, Level="Error", AccountName="Administrator",
              AccountSid="S-1-5-21-1111111111-2222222222-3333333333-500",
              CertificateSid="S-1-5-21-1111111111-2222222222-3333333333-1103",
              Subject="CN=administrator", Issuer="LAB-CA01-CA",
              SerialNumber="680000001F49B8F5613C7422EB00000000001F",
              Thumbprint="2BC356B24F1BA15152E1B2A4BA817DEA075EFF31"),
    {
        "EventID": 41,
        "Channel": "System",
        "Computer": DC,
        "Provider": "Microsoft-Windows-Kernel-Power",
        "Level": "Error",
    },
    "KDC 41: the certificate SID extension belongs to a different account "
    "than the one it maps to, against the Kernel-Power event 41 that shares "
    "the id.",
    extras={
        "positive_39": {
            "event": system_ev(39, DC, Level="Error",
                               Subject="CN=bob, CN=Users, DC=lab, DC=local",
                               Issuer="LAB-CA01-CA",
                               Thumbprint="E6A01434B6744B5853B405AF0BE3C714C3BDC48A",
                               AccountName="bob",
                               SerialNumber="680000001F49B8F5613C7422EB00000000001F"),
            "note": "KDC 39 Error: weak mapping refused, no 4768 in the "
                    "window. The same certificate yields 39 Warning with a "
                    "4768 in compatibility mode.",
        },
        "positive_40": {
            "event": system_ev(40, DC, Level="Error", AccountName="r1late",
                              IssuanceTime="134407731950000000",
                              Thumbprint="6A31C1BD0DA0E17C510E3751DF79E4331AECF288",
                              AccountCreationTime="134407846690000000",
                              Subject="CN=Alice", Issuer="LAB-CA01-CA",
                              SerialNumber="680000001E7513904ED51E5EC300000000001E"),
            "note": "KDC 40: the certificate predates the account; "
                    "compatibility-mode refusal only, never at enforcement "
                    "level 2.",
        },
    },
)


def main() -> None:
    rule_stems = {path.stem for path in (FIXTURES.parent.parent / "sigma").glob("*.yml")}
    unknown = set(CASES) - rule_stems
    missing = rule_stems - set(CASES)
    if unknown or missing:
        raise SystemExit(f"fixture/rule mismatch: unknown={sorted(unknown)} missing={sorted(missing)}")

    for stem, payload in CASES.items():
        directory = FIXTURES / stem
        directory.mkdir(parents=True, exist_ok=True)
        for kind in ("positive", "negative"):
            document = {
                "synthetic": True,
                "rule": stem,
                "kind": kind,
                "captured": None,
                "note": payload["note"],
                "event": payload[kind],
            }
            target = directory / f"{kind}.json"
            target.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        # Extra fixtures carry an additional positive case for the same rule,
        # for example the second branch of a two-attribute detection. They are
        # always synthetic and always kind=positive.
        for name, extra in payload["extras"].items():
            document = {
                "synthetic": True,
                "rule": stem,
                "kind": "positive",
                "captured": None,
                "note": extra["note"],
                "event": extra["event"],
            }
            target = directory / f"{name}.json"
            target.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(CASES) * 2} fixtures under {FIXTURES}")


if __name__ == "__main__":
    main()
