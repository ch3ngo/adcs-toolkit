"""Readers for Intune certificate profile exports.

Two Graph shapes are supported:

* ``deviceConfigurations`` derived types, documented as
  ``microsoft.graph.windows10PkcsCertificateProfile`` and
  ``microsoft.graph.windows10SCEPCertificateProfile`` (and the iOS/Android
  equivalents). Relevant fields, per the Graph resource documentation:
  ``certificateTemplateName``, ``certificationAuthority`` /
  ``certificationAuthorityName``, ``subjectNameFormat``,
  ``subjectNameFormatString``, ``subjectAlternativeNameType``,
  ``subjectAlternativeNameFormatString``, ``customSubjectAlternativeNames``,
  ``extendedKeyUsages``. Source:
  https://learn.microsoft.com/en-us/graph/api/resources/intune-deviceconfig-windows10pkcscertificateprofile
* Settings catalog ``configurationPolicies``, where each policy carries
  ``settings[].settingInstance`` with a ``settingDefinitionId`` and a scalar
  value. The certificate profile settings are matched by definition id
  substring, because Microsoft does not publish a stable list of those ids.

The Graph field names above are documented; the settings-catalog mapping is
heuristic and marked UNVERIFIED in the README.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Iterable


@dataclass
class Profile:
    id: str
    name: str
    kind: str
    template: str | None = None
    san_format: str | None = None
    subject_format: str | None = None
    subject_name_format: str | None = None
    san_type: str | None = None
    ca: str | None = None
    eku_oids: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return self.name or self.id or "(unnamed profile)"


def _str(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _first(mapping: dict[str, Any], *names: str) -> Any:
    for name in names:
        if name in mapping and mapping[name] not in (None, ""):
            return mapping[name]
    return None


def _eku_oids(profile: dict[str, Any]) -> list[str]:
    oids: list[str] = []
    for key in ("extendedKeyUsages", "extended_key_usages"):
        value = profile.get(key)
        if isinstance(value, list):
            for eku in value:
                if isinstance(eku, dict):
                    oid = _str(_first(eku, "objectIdentifier", "oid"))
                    if oid:
                        oids.append(oid)
                elif isinstance(eku, str):
                    oids.append(eku)
    return oids


def _is_profile_dict(node: dict[str, Any]) -> bool:
    keys = {str(k).lower() for k in node}
    if "@odata.type" in keys:
        odata = str(node.get("@odata.type", "")).lower()
        if "certificateprofile" in odata or "certificate" in odata and "profile" in odata:
            return True
    return bool(keys & {"certificatetemplatename", "subjectalternative nameformatstring",
                        "subjectalternative name format string", "subjectalternativeformatstring"})


def _profile_from_graph(node: dict[str, Any], index: int) -> Profile:
    template = _str(_first(node, "certificateTemplateName", "certificate_template_name"))
    san = _str(_first(node, "subjectAlternativeNameFormatString",
                      "subject_alternative_name_format_string"))
    subject = _str(_first(node, "subjectNameFormatString", "subject_name_format_string"))
    subject_format = _str(_first(node, "subjectNameFormat", "subject_name_format"))
    san_type = _str(_first(node, "subjectAlternativeNameType", "subject_alternative_name_type"))
    ca = _str(_first(node, "certificationAuthorityName", "certificationAuthority",
                     "certification_authority_name"))
    odata = str(node.get("@odata.type", ""))
    kind = "pkcs" if "pkcs" in odata.lower() else "scep" if "scep" in odata.lower() else "profile"
    return Profile(
        id=_str(_first(node, "id", "displayName", "name")) or f"profile-{index}",
        name=_str(_first(node, "displayName", "name")) or f"profile-{index}",
        kind=kind,
        template=template,
        san_format=san,
        subject_format=subject,
        subject_name_format=subject_format,
        san_type=san_type,
        ca=ca,
        eku_oids=_eku_oids(node),
        raw=node,
    )


def _scalar_from_setting(node: Any) -> str | None:
    """Extract the string value out of a settings-catalog settingInstance."""
    if isinstance(node, dict):
        for key in ("simpleSettingValue", "choiceSettingValue", "groupSettingValue"):
            value = node.get(key)
            if isinstance(value, dict):
                scalar = _str(value.get("value"))
                if scalar:
                    return scalar
                nested = _scalar_from_setting(value)
                if nested:
                    return nested
            elif isinstance(value, str) and value.strip():
                return value.strip()
        for value in node.values():
            nested = _scalar_from_setting(value)
            if nested:
                return nested
    elif isinstance(node, list):
        for item in node:
            nested = _scalar_from_setting(item)
            if nested:
                return nested
    return None


def _settings_catalog_profile(policy: dict[str, Any], index: int) -> Profile | None:
    settings = policy.get("settings")
    if not isinstance(settings, list):
        return None

    found: dict[str, str] = {}
    for setting in settings:
        if not isinstance(setting, dict):
            continue
        for instance in (setting.get("settingInstance"), setting):
            if not isinstance(instance, dict):
                continue
            definition = str(instance.get("settingDefinitionId", "")).lower()
            if not definition:
                continue
            value = _scalar_from_setting(instance)
            if not value:
                continue
            if "certificatetemplate" in definition:
                found.setdefault("template", value)
            elif "subjectalternative" in definition and "format" in definition:
                found.setdefault("san", value)
            elif "subjectnameformatstring" in definition:
                found.setdefault("subject", value)
            elif "subjectnameformat" in definition:
                found.setdefault("subject_format", value)

    if not found:
        return None

    reference = policy.get("templateReference") or {}
    kind_name = ""
    if isinstance(reference, dict):
        kind_name = str(reference.get("templateDisplayName") or reference.get("templateId") or "")

    return Profile(
        id=_str(_first(policy, "id")) or f"policy-{index}",
        name=_str(_first(policy, "name", "displayName")) or f"policy-{index}",
        kind="settings-catalog " + kind_name.lower() if kind_name else "settings-catalog",
        template=found.get("template"),
        san_format=found.get("san"),
        subject_format=found.get("subject"),
        subject_name_format=found.get("subject_format"),
        raw=policy,
    )


def _walk(node: Any) -> Iterable[dict[str, Any]]:
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _walk(value)
    elif isinstance(node, list):
        for item in node:
            yield from _walk(item)


def load_profiles(path: str) -> list[Profile]:
    """Load a Graph export and return every certificate profile it contains."""
    with open(path, encoding="utf-8") as handle:
        doc = json.load(handle)

    profiles: list[Profile] = []
    seen: set[tuple[str, str, str]] = set()

    def add(profile: Profile | None) -> None:
        if profile is None:
            return
        key = (profile.id, profile.template or "", profile.san_format or "")
        if key in seen:
            return
        seen.add(key)
        profiles.append(profile)

    for node in _walk(doc):
        if _is_profile_dict(node):
            add(_profile_from_graph(node, len(profiles)))

    for node in _walk(doc):
        if isinstance(node, dict) and isinstance(node.get("settings"), list):
            add(_settings_catalog_profile(node, len(profiles)))

    return profiles
