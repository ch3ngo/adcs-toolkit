"""H16 evaluation rules.

Rule set, per T10:
  (a) the template the profile uses is EnrolleeSuppliesSubject plus Client Auth
  (b) the SAN format contains a variable a device owner can spoof
  (c) the resulting SAN sits in the on-prem AD domain
  (d) the connector/service account can enroll, and whether it is a gMSA
  (e) the live NDES probe, run separately (see probe.py)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from .certipy import Template
from .profiles import Profile

# Microsoft SAN variables that a device owner controls. The documented set for
# Intune certificate profiles includes these; AAD_Device_ID and the other
# tenant-side variables are chosen by Intune, not by the device.
SPOOFABLE_VARIABLES = ("DeviceName", "IMEI", "SerialNumber", "FullyQualifiedDomainName")

VARIABLE_RE = re.compile(r"\{\{\s*([A-Za-z][A-Za-z0-9_]*)\s*\}\}")

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass
class Evaluation:
    profile: str
    profile_id: str
    kind: str
    template: str | None
    spoofable_field: str | None = None
    spoofable_token: str | None = None
    san_format: str | None = None
    san_domain: str | None = None
    domain: str | None = None
    domain_match: bool | None = None
    template_esc1: bool | None = None
    template_reasons: list[str] = field(default_factory=list)
    connector_account: str | None = None
    connector_enroll: bool | None = None
    gmsa: bool | None = None
    severity: str = "INFO"
    exploitable: bool = False
    reasons: list[str] = field(default_factory=list)
    source: str = "profile"

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "profile": self.profile,
            "profile_id": self.profile_id,
            "kind": self.kind,
            "template": self.template,
            "spoofable_field": self.spoofable_field,
            "spoofable_token": self.spoofable_token,
            "san_format": self.san_format,
            "san_domain": self.san_domain,
            "domain": self.domain,
            "domain_match": self.domain_match,
            "template_esc1": self.template_esc1,
            "template_reasons": self.template_reasons,
            "connector_account": self.connector_account,
            "connector_enroll": self.connector_enroll,
            "gmsa": self.gmsa,
            "severity": self.severity,
            "exploitable": self.exploitable,
            "reasons": self.reasons,
        }


def bare_account(name: str) -> str:
    """LAB\\svc-ndes$ / svc-ndes$@lab.local / svc-ndes$ -> svc-ndes$."""
    value = name.strip().lower()
    if "\\" in value:
        value = value.split("\\", 1)[1]
    if "@" in value:
        value = value.split("@", 1)[0]
    return value


def san_domain(format_string: str | None) -> str | None:
    """Extract the DNS suffix a SAN template places the device in.

    ``{{DeviceName}}.corp.local`` -> ``corp.local``
    ``CN={{DeviceName}},DC=corp,DC=local`` -> ``corp.local``
    ``AAD_Device_ID`` -> ``None`` (no domain in the template)
    """
    if not format_string or not format_string.strip():
        return None

    dc_parts = re.findall(r"DC=([^,]+)", format_string, flags=re.IGNORECASE)
    if dc_parts:
        return ".".join(part.strip() for part in dc_parts).lower()

    without_variables = VARIABLE_RE.sub(" ", format_string)
    candidates = []
    for token in re.split(r"[\s,;/=@\\]+", without_variables):
        token = token.strip(".")
        if re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", token):
            candidates.append(token.lower())
    if not candidates:
        return None
    return candidates[-1]


def domain_matches(san: str | None, domain: str | None) -> bool | None:
    if not san or not domain:
        return None
    san_l, dom_l = san.lower(), domain.lower()
    return san_l == dom_l or san_l.endswith("." + dom_l)


def spoofable_tokens(format_string: str | None) -> list[str]:
    if not format_string:
        return []
    return [name for name in VARIABLE_RE.findall(format_string) if name in SPOOFABLE_VARIABLES]


def template_reasons(template: Template | None) -> list[str]:
    if template is None:
        return ["template not present in the Certipy dump"]
    reasons: list[str] = []
    if template.enrollee_supplies_subject:
        reasons.append("EnrolleeSuppliesSubject")
    if template.client_auth:
        reasons.append("Client Authentication EKU")
    if not template.enabled:
        reasons.append("template disabled")
    if template.requires_manager_approval:
        reasons.append("manager approval required")
    if template.authorized_signatures:
        reasons.append(f"{template.authorized_signatures} authorized signature(s)")
    return reasons


def _connector_enroll(template: Template | None, account: str | None) -> tuple[bool | None, str | None]:
    if template is None:
        return None, None
    if not account:
        if template.enroll_principals:
            return None, "no connector account supplied; template enrolls: " + ", ".join(template.enroll_principals)
        return None, "no connector account supplied and the dump lists no enrollment principals"

    wanted = bare_account(account)
    principals = {bare_account(p) for p in template.enroll_principals}
    if not principals:
        return None, "the dump lists no enrollment principals for this template"
    if wanted in principals:
        return True, None

    broad = {"domain users", "domain computers", "authenticated users", "everyone", "users"}
    if principals & broad:
        return True, "connector account not listed directly, but the template grants Enroll to " + \
            ", ".join(sorted(principals & broad))

    return False, "connector account not in the template enrollment principals"


def evaluate_profile(
    profile: Profile,
    templates: dict[str, Template],
    domain: str | None,
    connector_account: str | None = None,
    connector_is_gmsa: bool | None = None,
) -> Evaluation:
    template = templates.get(profile.template.lower()) if profile.template else None

    field_name: str | None = None
    tokens = spoofable_tokens(profile.san_format)
    if tokens:
        field_name = "subjectAlternativeNameFormatString"
    else:
        tokens = spoofable_tokens(profile.subject_format)
        if tokens:
            field_name = "subjectNameFormatString"

    effective_format = profile.san_format if field_name == "subjectAlternativeNameFormatString" else profile.subject_format
    san_dom = san_domain(effective_format)
    match = domain_matches(san_dom, domain)

    esc1 = template.esc1 if template is not None else None
    enroll, enroll_note = _connector_enroll(template, connector_account)

    gmsa: bool | None = connector_is_gmsa
    if gmsa is None and connector_account:
        gmsa = None  # needs an AD lookup; ends with $ only says machine account

    evaluation = Evaluation(
        profile=profile.label,
        profile_id=profile.id,
        kind=profile.kind,
        template=profile.template,
        spoofable_field=field_name,
        spoofable_token=("{{" + tokens[0] + "}}") if tokens else None,
        san_format=effective_format,
        san_domain=san_dom,
        domain=domain,
        domain_match=match,
        template_esc1=esc1,
        template_reasons=template_reasons(template),
        connector_account=connector_account,
        connector_enroll=enroll,
        gmsa=gmsa,
    )

    reasons = list(evaluation.template_reasons)
    if tokens:
        reasons.append("spoofable SAN variable " + ", ".join("{{%s}}" % t for t in tokens))
    else:
        reasons.append("no spoofable SAN variable")
    if san_dom:
        reasons.append("SAN domain " + san_dom + (" matches " + domain if match else " does not match " + str(domain)))
    else:
        reasons.append("no domain in the SAN template")
    if enroll_note:
        reasons.append(enroll_note)
    elif enroll is True:
        reasons.append("connector account has Enroll")
    elif enroll is False:
        reasons.append("connector account has no Enroll right on the template")

    needs_template = bool(tokens) and (match is True or (match is None and "FullyQualifiedDomainName" in tokens))
    if needs_template and esc1 is True and enroll is True:
        evaluation.exploitable = True
        evaluation.severity = "HIGH"
    elif needs_template and esc1 is True and enroll is None:
        evaluation.exploitable = True
        evaluation.severity = "MEDIUM"
        reasons.append("template is ESC1; connector Enroll right not established")
    elif needs_template and esc1 is True and enroll is False:
        evaluation.severity = "LOW"
        reasons.append("connector account cannot enroll, so this profile is not exploitable through it")
    elif needs_template and esc1 is None:
        evaluation.exploitable = True
        evaluation.severity = "MEDIUM"
        reasons.append("template missing from the dump: confirm EnrolleeSuppliesSubject and Client Auth")
    elif needs_template and esc1 is False:
        evaluation.severity = "LOW"
        reasons.append("spoofable SAN but the template is not ESC1")

    if match is None and "FullyQualifiedDomainName" in tokens:
        reasons.append("device supplies the full FQDN, so the device chooses the domain; confirm it lands in AD")

    evaluation.reasons = reasons
    return evaluation


def evaluate_template_only(
    templates: dict[str, Template],
    referenced: Iterable[str],
    connector_keywords: Iterable[str] = ("intune", "ndes", "scep", "connector", "mdm"),
) -> list[Evaluation]:
    """ESC1-capable templates that no profile references and whose name looks
    like an Intune/NDES connector template."""
    referenced_l = {name.lower() for name in referenced if name}
    keywords = tuple(k.lower() for k in connector_keywords)
    out: list[Evaluation] = []
    for key, template in sorted(templates.items()):
        if key in referenced_l or not template.esc1:
            continue
        if keywords and not any(word in key for word in keywords):
            continue
        out.append(
            Evaluation(
                profile=template.name,
                profile_id=template.name,
                kind="template",
                template=template.name,
                template_esc1=True,
                connector_enroll=None,
                severity="MEDIUM",
                exploitable=True,
                source="certipy",
                template_reasons=template_reasons(template),
                reasons=["ESC1-capable connector-looking template with no Intune profile reference"]
                + template_reasons(template),
            )
        )
    return out


def max_severity(evaluations: Iterable[Evaluation]) -> str:
    best = "INFO"
    for evaluation in evaluations:
        if SEVERITY_ORDER.get(evaluation.severity, 0) > SEVERITY_ORDER.get(best, 0):
            best = evaluation.severity
    return best


def meets_threshold(severity: str, threshold: str | None) -> bool:
    if not threshold or threshold.lower() == "none":
        return False
    return SEVERITY_ORDER.get(severity, 0) >= SEVERITY_ORDER.get(threshold.upper(), 99)
