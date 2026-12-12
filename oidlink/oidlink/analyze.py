"""Findings for T11 / H18.

Four kinds, matching the spec:

* `esc13_link`: an enrollable template lists an issuance policy OID that has
  `msDS-OIDToGroupLink`.
* `link_on_emitted_oid`: a link sits on an OID that is emitted independently
  of a template's explicit policy list, namely in the CA certificate's
  Certificate Policies or in an issued certificate from `--certlog`.
* `nonempty_link_group`: the linked group has members, which AD should have
  rejected when the link was created. Reported, not assumed impossible.
* `template_0x20000_selectable_policy`: the template has
  `CT_FLAG_ISSUANCE_POLICIES_FROM_REQUEST` and its policy list contains a
  linked OID, so the requester can select it.
"""

from __future__ import annotations

from collections import Counter, defaultdict

from . import __version__
from . import acl, collect, der
from .constants import CLIENT_AUTH_EKUS, CT_FLAG_ISSUANCE_POLICIES_FROM_REQUEST

SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
_SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}


def analyze(document: dict, extra_principals: list[str] | None = None, certlog: dict | None = None) -> dict:
    doc = collect.normalise(document)
    ca = doc["ca"]
    unassessable: list[dict] = []
    for error in doc.get("errors") or []:
        unassessable.append({"id": "collection", "reason": str(error)})

    published_names = {name.casefold() for name in ca.get("certificate_templates") or []}
    ca_policies, ca_policy_errors = _ca_certificate_policies(ca.get("ca_certificates") or [])
    for error in ca_policy_errors:
        unassessable.append({"id": "ca_certificate", "reason": error})

    issued_counts: Counter = Counter()
    certlog_records = []
    if certlog:
        certlog_records = certlog.get("records") or []
        for record in certlog_records:
            for oid in record.get("policies") or []:
                issued_counts[oid] += 1
        for error in certlog.get("errors") or []:
            unassessable.append({"id": "certlog", "reason": str(error)})

    group_map = {
        (group.get("dn") or "").casefold(): group
        for group in doc.get("groups") or []
        if group.get("dn")
    }

    linked: dict[str, dict] = {}
    for oid_object in doc.get("oids") or []:
        oid = (oid_object.get("oid") or "").strip()
        if oid and oid_object.get("link_group"):
            linked[oid] = oid_object

    emitted: dict[str, dict] = {}
    template_records = []
    for template in doc.get("templates") or []:
        holders = acl.enrollable_by(template, extra_principals)
        acl_known = bool(template.get("aces") or template.get("sddl"))
        if not acl_known:
            unassessable.append(
                {
                    "id": f"template:{template.get('name')}",
                    "reason": template.get("acl_error")
                    or "no nTSecurityDescriptor collected; enrollability cannot be decided",
                }
            )
        published = None
        if published_names:
            published = (template.get("name") or "").casefold() in published_names
        record = {
            "name": template.get("name"),
            "display_name": template.get("display_name"),
            "policy_oids": template.get("policy_oids") or [],
            "ra_policy_oids": template.get("ra_policy_oids") or [],
            "enrollment_flags": template.get("enrollment_flags") or 0,
            "flags_hex": f"0x{(template.get('enrollment_flags') or 0):08x}",
            "ekus": template.get("ekus") or [],
            "client_auth": bool(set(template.get("ekus") or []) & CLIENT_AUTH_EKUS),
            "enrollable_by": holders,
            "acl_known": acl_known,
            "published": published,
        }
        record["linked_policy_oids"] = [oid for oid in record["policy_oids"] if oid in linked]
        template_records.append(record)
        for oid in record["policy_oids"]:
            entry = emitted.setdefault(oid, {"templates": [], "ca_certificate": False, "issued_certificates": 0})
            if record["name"] not in entry["templates"]:
                entry["templates"].append(record["name"])
    for oid in ca_policies:
        emitted.setdefault(oid, {"templates": [], "ca_certificate": False, "issued_certificates": 0})["ca_certificate"] = True
    for oid, count in issued_counts.items():
        emitted.setdefault(oid, {"templates": [], "ca_certificate": False, "issued_certificates": 0})["issued_certificates"] = count

    findings: list[dict] = []

    # 1. ESC13: enrollable template, linked policy it issues.
    for template in template_records:
        for oid in template["policy_oids"]:
            if oid not in linked:
                continue
            if not template["acl_known"] or not template["enrollable_by"]:
                continue
            group = _group_info(group_map, linked[oid].get("link_group"))
            exploitable = template["published"] is not False and template["client_auth"]
            findings.append(
                _finding(
                    "esc13_link",
                    "HIGH" if exploitable else "MEDIUM",
                    "Enrollable template issues an OID linked to a group",
                    template=template["name"],
                    oid=oid,
                    group=group.get("dn"),
                    group_name=group.get("name"),
                    group_members=group.get("member_count"),
                    group_scope=group.get("scope"),
                    enrollable_by=template["enrollable_by"],
                    published=template["published"],
                    client_auth=template["client_auth"],
                    emits_by_default=not bool(template["enrollment_flags"] & CT_FLAG_ISSUANCE_POLICIES_FROM_REQUEST),
                    ra_policy=False,
                )
            )

    # 2. Link on an OID emitted outside a template's explicit policy list.
    for oid, oid_object in linked.items():
        entry = emitted.get(oid)
        if not entry:
            continue
        reasons = []
        if entry["ca_certificate"]:
            reasons.append("ca_certificate")
        if entry["issued_certificates"] and not entry["templates"]:
            reasons.append("issued_certificates")
        if not reasons:
            continue
        group = _group_info(group_map, oid_object.get("link_group"))
        emitting = [template for template in template_records if oid in template["policy_oids"]]
        findings.append(
            _finding(
                "link_on_emitted_oid",
                "HIGH",
                "OID linked to a group is already emitted outside the template that declares it",
                oid=oid,
                group=group.get("dn"),
                group_name=group.get("name"),
                group_members=group.get("member_count"),
                group_scope=group.get("scope"),
                reasons=reasons,
                emitted_by={
                    "templates": entry["templates"],
                    "ca_certificate": entry["ca_certificate"],
                    "issued_certificates": entry["issued_certificates"],
                },
                enrollable_emitters=[template["name"] for template in emitting if template["enrollable_by"]],
            )
        )

    # 3. Linked group with members (AD is supposed to reject this).
    oids_by_group: dict[str, list[str]] = defaultdict(list)
    for oid, oid_object in linked.items():
        oids_by_group[(oid_object.get("link_group") or "").casefold()].append(oid)
    for key, oids in sorted(oids_by_group.items()):
        group = group_map.get(key)
        if group is None:
            unassessable.append(
                {
                    "id": f"group:{key or 'unknown'}",
                    "reason": f"linked group not collected for {', '.join(oids)}; membership unknown",
                }
            )
            continue
        if group.get("member_count"):
            templates = sorted(
                {
                    template["name"]
                    for template in template_records
                    if any(oid in template["policy_oids"] for oid in oids)
                }
            )
            findings.append(
                _finding(
                    "nonempty_link_group",
                    "MEDIUM",
                    "Linked OID group has members; AD should reject this link",
                    group=group.get("dn"),
                    group_name=group.get("name"),
                    group_members=group.get("member_count"),
                    group_scope=group.get("scope"),
                    group_security=group.get("security"),
                    scope_ok=group.get("scope") == "Universal",
                    member_sample=(group.get("members") or [])[:25],
                    oids=oids,
                    templates=templates,
                )
            )

    # 4. 0x20000: the linked policy is selectable by the requester.
    for template in template_records:
        if not template["enrollment_flags"] & CT_FLAG_ISSUANCE_POLICIES_FROM_REQUEST:
            continue
        hits = [oid for oid in template["policy_oids"] if oid in linked]
        if not hits:
            continue
        exploitable = bool(template["enrollable_by"]) and template["client_auth"] and template["published"] is not False
        findings.append(
            _finding(
                "template_0x20000_selectable_policy",
                "HIGH" if exploitable else "MEDIUM",
                "Template with 0x20000 has a linked policy the requester can select",
                template=template["name"],
                oids=hits,
                selectable=True,
                emits_by_default=False,
                enrollable_by=template["enrollable_by"],
                published=template["published"],
                client_auth=template["client_auth"],
            )
        )

    findings.sort(key=lambda finding: (-_SEVERITY_RANK.get(finding["severity"], 0), finding["kind"], finding.get("template") or finding.get("oid") or finding.get("group") or ""))
    by_kind = Counter(finding["kind"] for finding in findings)
    by_severity = Counter(finding["severity"] for finding in findings)

    template_output = []
    for template in template_records:
        template_output.append(
            {
                "name": template["name"],
                "display_name": template["display_name"],
                "policy_oids": template["policy_oids"],
                "ra_policy_oids": template["ra_policy_oids"],
                "enrollment_flags": template["enrollment_flags"],
                "flags_hex": template["flags_hex"],
                "linked_policy_oids": template["linked_policy_oids"],
                "enrollable_by": template["enrollable_by"],
                "acl_known": template["acl_known"],
                "published": template["published"],
                "client_auth": template["client_auth"],
            }
        )

    oid_output = []
    seen_oids: set[str] = set()
    for oid_object in doc.get("oids") or []:
        oid = (oid_object.get("oid") or "").strip()
        if not oid or oid in seen_oids:
            continue
        seen_oids.add(oid)
        entry = emitted.get(oid, {"templates": [], "ca_certificate": False, "issued_certificates": 0})
        is_linked = oid in linked
        group = _group_info(group_map, oid_object.get("link_group")) if is_linked else {
            "dn": None,
            "name": None,
            "member_count": None,
            "scope": None,
        }
        oid_output.append(
            {
                "oid": oid,
                "cn": oid_object.get("cn"),
                "display_name": oid_object.get("display_name"),
                "linked": is_linked,
                "link_group": oid_object.get("link_group"),
                "group_name": group.get("name"),
                "group_members": group.get("member_count"),
                "group_scope": group.get("scope"),
                "emitted_templates": entry["templates"],
                "emitted_by_ca_certificate": entry["ca_certificate"],
                "issued_certificates": entry["issued_certificates"],
            }
        )

    return {
        "tool": "oidlink",
        "version": __version__,
        "domain": doc.get("domain"),
        "source": doc.get("source"),
        "ca": {
            "name": ca.get("name"),
            "certificate_templates": ca.get("certificate_templates") or [],
            "ca_certificate_policy_oids": ca_policies,
        },
        "templates": template_output,
        "oids": oid_output,
        "groups": doc.get("groups") or [],
        "certlog": {
            "path": (certlog or {}).get("path"),
            "records": len(certlog_records),
            "policy_counts": dict(issued_counts),
        },
        "findings": findings,
        "summary": {
            "total": len(findings),
            "by_kind": dict(by_kind),
            "by_severity": {name: by_severity[name] for name in SEVERITIES if by_severity[name]},
        },
        "unassessable": unassessable,
    }


def _finding(kind: str, severity: str, title: str, **fields) -> dict:
    identity = ":".join(
        str(value)
        for value in (
            fields.get("template"),
            fields.get("oid") or ",".join(fields.get("oids") or []) or None,
            fields.get("group"),
        )
        if value
    )
    return {
        "id": f"{kind}:{identity}",
        "kind": kind,
        "severity": severity,
        "title": title,
        **fields,
    }


def _group_info(group_map: dict, dn: str | None) -> dict:
    if not dn:
        return {"dn": None, "name": None, "member_count": None, "scope": None, "security": None}
    return group_map.get(dn.casefold()) or {"dn": dn, "name": None, "member_count": None, "scope": None, "security": None}


def _ca_certificate_policies(values: list) -> tuple[list[str], list[str]]:
    policies: list[str] = []
    errors: list[str] = []
    for index, value in enumerate(values):
        try:
            found = der.extract_policy_oids(der.certificate_bytes(value))
        except der.DerError as exc:
            errors.append(f"CA certificate {index}: {exc}")
            continue
        for oid in found:
            if oid not in policies:
                policies.append(oid)
    return policies, errors


__all__ = ["SEVERITIES", "analyze"]
