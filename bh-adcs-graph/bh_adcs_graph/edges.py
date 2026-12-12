"""Edge rules: ADCSESC2, ADCSESC5, ADCSESC17 and the four CA-side edges.

The builder consumes the escaudit collection document (SCHEMA.md 1.x). It
never invents a fact the document does not carry: an absent CA-side key means
"not collected" and produces no ADCSWeakCAConfig edge.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from . import acl, constants as C
from .collection import ObjectIndex, control_principals
from .model import Graph, normalise_id, synthetic_id


@dataclass
class BuildOptions:
    include_high_priv: bool = False
    declare_bh_nodes: bool = True
    unrevocable_template_bits: int = C.TEMPLATE_FLAGS_UNREVOCABLE
    unrevocable_enrollment_bits: int = C.ENROLLMENT_FLAGS_UNREVOCABLE
    renewal_bits: int = C.ENROLLMENT_FLAGS_RENEW
    weak_edit_bits: dict[int, str] = field(default_factory=lambda: dict(C.WEAK_EDIT_BITS))


@dataclass
class BuildResult:
    graph: Graph
    warnings: list[str] = field(default_factory=list)
    external_ids: dict[str, str] = field(default_factory=dict)  # id -> kind
    stats: dict[str, Any] = field(default_factory=dict)


def _hex(value: int) -> str:
    return f"0x{value:08x}"


def _names(value: int, table: dict[int, str]) -> str:
    names = [name for bit, name in sorted(table.items()) if value & bit]
    return ", ".join(names) if names else "no named bits"


def _ekus(template: dict[str, Any]) -> set[str]:
    values: set[str] = set()
    for key in ("eku", "application_policies"):
        for oid in template.get(key) or []:
            if isinstance(oid, str) and oid.strip():
                values.add(oid.strip())
    return values


def _has_eku(template: dict[str, Any]) -> bool:
    return bool(_ekus(template))


@dataclass
class _Ref:
    id: str
    kind: str
    from_collection: bool


class _Resolver:
    """Resolves an AD CS object to a BloodHound objectid with fallbacks."""

    def __init__(self, index: ObjectIndex | None, graph: Graph, options: BuildOptions):
        self.index = index
        self.graph = graph
        self.options = options
        self.synthetic: list[str] = []

    def ref(self, kind: str, keys: Iterable[str | None], label: str) -> _Ref:
        keys = [k for k in keys if k]
        if self.index and keys:
            found = self.index.resolve(kind, *keys)
            if found:
                return _Ref(normalise_id(found), kind, True)
        id_key = keys[0] if keys else label
        if keys and len(keys) > 1:
            # Prefer the DN, then the label, for stability.
            id_key = next((k for k in keys if k.upper().startswith("CN=")), keys[0])
        node_id = synthetic_id(kind, id_key)
        self.synthetic.append(node_id)
        return _Ref(node_id, kind, False)

    def declare(self, ref: _Ref, properties: dict[str, Any]) -> None:
        if ref.from_collection and not self.options.declare_bh_nodes:
            return
        self.graph.add_node(ref.id, ref.kind, properties)


def _prune_principals(principals: dict[str, str], options: BuildOptions) -> dict[str, str]:
    if options.include_high_priv:
        return dict(principals)
    return {sid: name for sid, name in principals.items() if not acl.is_high_priv(sid)}


def _collect_principals(doc: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for key in ("templates", "cas", "containers", "oid_objects", "kra_objects", "ntauth", "enrollment_services"):
        for entry in doc.get(key) or []:
            if isinstance(entry, dict):
                out.update(acl.trustee_principals(entry.get("aces") or []))
    return out


def _findings_index(doc: dict[str, Any]) -> dict[tuple[str, str], list[str]]:
    index: dict[tuple[str, str], list[str]] = {}
    for finding in doc.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        key = (str(finding.get("asset_type") or ""), str(finding.get("asset") or ""))
        if finding.get("id"):
            index.setdefault(key, []).append(str(finding["id"]))
    return index


def _edge_properties(
    *,
    template: str = "",
    ca: str = "",
    flags: int = 0,
    enrollment_flags: int = 0,
    name_flags: int = 0,
    edit_flags: int = 0,
    evidence: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    props: dict[str, Any] = {
        "template": template,
        "ca": ca,
        "flags": int(flags),
        "enrollment_flags": int(enrollment_flags),
        "name_flags": int(name_flags),
        "edit_flags": int(edit_flags),
        "evidence": evidence,
    }
    if extra:
        props.update(extra)
    return props


def _template_publication(template: dict[str, Any], cas: list[dict[str, Any]]) -> list[str]:
    published = [c for c in template.get("published_on") or [] if isinstance(c, str)]
    if published:
        return published
    name = template.get("name")
    out = []
    for ca in cas:
        if isinstance(ca, dict) and name in (ca.get("certificate_templates") or []):
            out.append(str(ca.get("name") or ""))
    return [c for c in out if c]


def build(
    doc: dict[str, Any],
    index: ObjectIndex | None = None,
    options: BuildOptions | None = None,
) -> BuildResult:
    options = options or BuildOptions()
    if doc.get("kind") not in (None, "collection", "analysis"):
        raise ValueError(f"unsupported escaudit document kind: {doc.get('kind')!r}")
    if doc.get("kind") == "analysis" and not doc.get("templates"):
        raise ValueError(
            "analysis documents carry findings, not object data; pass the escaudit "
            "collection document (kind=collection, written by escaudit --json)"
        )

    graph = Graph()
    warnings: list[str] = []
    resolver = _Resolver(index, graph, options)
    findings = _findings_index(doc)

    templates = [t for t in doc.get("templates") or [] if isinstance(t, dict)]
    cas = [c for c in doc.get("cas") or [] if isinstance(c, dict)]
    principal_sids = _prune_principals(_collect_principals(doc), options)
    all_principals = _collect_principals(doc)

    # Every principal referenced by an edge is an external id: the node
    # already exists in BloodHound with objectid = SID.
    external_ids = {
        sid: acl.principal_kind(sid, name) for sid, name in principal_sids.items()
    }
    for key in ("kra_objects", "oid_objects"):
        for entry in doc.get(key) or []:
            for sid, name in acl.trustee_principals(entry.get("aces") or []).items():
                external_ids.setdefault(sid, acl.principal_kind(sid, name))
    if index:
        external_ids.update({oid: obj.kind for oid, obj in index.objects.items()})

    published_by_template = {
        str(t.get("name")): _template_publication(t, cas) for t in templates
    }

    ca_refs: dict[str, _Ref] = {}
    for ca in cas:
        name = str(ca.get("name") or "unnamed-ca")
        ref = resolver.ref(
            C.KIND_ENTERPRISE_CA,
            [name, ca.get("dn"), ca.get("dns_host_name")],
            name,
        )
        ca_refs[name] = ref
        resolver.declare(
            ref,
            {
                "name": name,
                "dnshostname": ca.get("dns_host_name") or "",
                "distinguishedname": ca.get("dn") or "",
            },
        )
        certificate = ca.get("ca_certificate") or {}
        subject = certificate.get("subject")
        issuer = certificate.get("issuer")
        if (
            index
            and certificate.get("basic_constraints_ca")
            and subject
            and issuer
            and subject == issuer
        ):
            root_id = index.resolve(C.KIND_ROOT_CA, str(subject), str(issuer))
            if root_id:
                graph.add_node(
                    normalise_id(root_id),
                    C.KIND_ROOT_CA,
                    {"name": str(subject)},
                )

    template_refs: dict[str, _Ref] = {}
    for template in templates:
        name = str(template.get("name") or "unnamed-template")
        ref = resolver.ref(
            C.KIND_CERT_TEMPLATE,
            [name, template.get("dn")],
            name,
        )
        template_refs[name] = ref
        resolver.declare(
            ref,
            {
                "name": name,
                "displayname": template.get("display_name") or name,
                "distinguishedname": template.get("dn") or "",
            },
        )

    def finding_evidence(asset: str) -> str:
        ids = findings.get(("template", asset), [])
        return f"; findings: {','.join(ids)}" if ids else ""

    # ------------------------------------------------------------------
    # Template edges: ADCSIssuesCA, ADCSUnrevocable, ADCSRenewPersist,
    # ADCSESC2, ADCSESC17
    # ------------------------------------------------------------------
    for template in templates:
        name = str(template.get("name") or "unnamed-template")
        ref = template_refs[name]
        flags = int(template.get("flags") or 0)
        enrollment_flags = int(template.get("enrollment_flags") or 0)
        name_flags = int(template.get("name_flags") or 0)
        published = published_by_template.get(name) or []
        ca_name = published[0] if published else ""
        enrollable = {
            sid: acl.grants_enroll(template.get("aces") or [], sid)[1]
            for sid in principal_sids
        }
        enrollable = {sid: rights for sid, rights in enrollable.items() if rights}
        if not enrollable and not options.include_high_priv:
            # Explicitly warn when only privileged principals hold Enroll.
            privileged = [
                sid
                for sid in all_principals
                if acl.is_high_priv(sid) and acl.grants_enroll(template.get("aces") or [], sid)[0]
            ]
            if privileged:
                warnings.append(
                    f"template {name}: only privileged principals hold Enroll; no edge emitted"
                )
        tail = finding_evidence(name)

        # ADCSIssuesCA: H1, flags 0x80 / 0x800 plus Enroll.
        issues_bits = flags & C.TEMPLATE_FLAGS_ISSUES_CA
        if issues_bits:
            for sid, rights in sorted(enrollable.items()):
                graph.add_edge(
                    C.EDGE_ISSUES_CA,
                    sid,
                    ref.id,
                    _edge_properties(
                        template=name,
                        ca=ca_name,
                        flags=flags,
                        enrollment_flags=enrollment_flags,
                        name_flags=name_flags,
                        evidence=(
                            f"template flags {_hex(flags)} ({flags}) contains "
                            f"{_names(issues_bits, C.TEMPLATE_FLAG_NAMES)}; Enroll granted via "
                            f"{','.join(rights)}; published on {ca_name or 'no CA'}{tail}"
                        ),
                        extra={"principal": principal_sids.get(sid, sid)},
                    ),
                )

        # ADCSUnrevocable: H2/H13.
        unrevocable = (
            flags & options.unrevocable_template_bits
            or enrollment_flags & options.unrevocable_enrollment_bits
        )
        if unrevocable:
            evidence_bits = []
            if flags & options.unrevocable_template_bits:
                evidence_bits.append(
                    f"flags {_hex(flags)} contains "
                    f"{_names(flags & options.unrevocable_template_bits, C.TEMPLATE_FLAG_NAMES)}"
                )
            if enrollment_flags & options.unrevocable_enrollment_bits:
                evidence_bits.append(
                    f"enrollment_flags {_hex(enrollment_flags)} contains "
                    f"{_names(enrollment_flags & options.unrevocable_enrollment_bits, C.ENROLLMENT_FLAG_NAMES)}"
                )
            for sid, rights in sorted(enrollable.items()):
                graph.add_edge(
                    C.EDGE_UNREVOCABLE,
                    sid,
                    ref.id,
                    _edge_properties(
                        template=name,
                        ca=ca_name,
                        flags=flags,
                        enrollment_flags=enrollment_flags,
                        name_flags=name_flags,
                        evidence=(
                            "certificate issuance is not persisted or carries no revocation "
                            f"information ({'; '.join(evidence_bits)}); Enroll via "
                            f"{','.join(rights)}{tail}"
                        ),
                        extra={"principal": principal_sids.get(sid, sid)},
                    ),
                )

        # ADCSRenewPersist: H6.
        renew_bits = enrollment_flags & options.renewal_bits
        if renew_bits:
            bypass = bool(enrollment_flags & C.ENROLLMENT_FLAG_RENEW_BYPASSES_ENROLL)
            sources = set(enrollable)
            if bypass:
                # 0x10000 bypasses the Enroll check on renewal. Without issuance
                # data, only principals that already hold a right on the template
                # are modelled.
                for sid in principal_sids:
                    if acl.grants_enroll(template.get("aces") or [], sid)[0] or any(
                        ace.get("trustee_sid") == sid for ace in template.get("aces") or []
                    ):
                        sources.add(sid)
            for sid in sorted(sources):
                graph.add_edge(
                    C.EDGE_RENEW_PERSIST,
                    sid,
                    ref.id,
                    _edge_properties(
                        template=name,
                        ca=ca_name,
                        flags=flags,
                        enrollment_flags=enrollment_flags,
                        name_flags=name_flags,
                        evidence=(
                            f"enrollment_flags {_hex(enrollment_flags)} contains "
                            f"{_names(renew_bits, C.ENROLLMENT_FLAG_NAMES)}; renewal persists "
                            "beyond revocation of the requirement to hold Enroll"
                            + (" (0x10000 bypasses the Enroll ACE)" if bypass else "")
                            + "; requires a previously issued certificate"
                            + tail
                        ),
                        extra={"principal": principal_sids.get(sid, sid)},
                    ),
                )

        ekus = _ekus(template)
        any_purpose = C.EKU_ANY_PURPOSE in ekus
        no_eku = not ekus
        subca = no_eku and C.OID_BASIC_CONSTRAINTS in (template.get("critical_extensions") or [])
        has_basic_constraints = C.OID_BASIC_CONSTRAINTS in (
            template.get("critical_extensions") or []
        )
        server_auth_capable = bool(ekus & C.SERVER_AUTH_CAPABLE_EKUS) or no_eku

        # ADCSESC2: Any Purpose, no EKU, or SubCA, and enrollable.
        if published and (any_purpose or no_eku):
            kind_bits = []
            if any_purpose:
                kind_bits.append(f"Any Purpose EKU {C.EKU_ANY_PURPOSE}")
            if no_eku:
                kind_bits.append("no EKU")
            if subca:
                kind_bits.append("basic constraints critical (SubCA)")
            elif no_eku and has_basic_constraints:
                kind_bits.append("basic constraints present")
            for sid, rights in sorted(enrollable.items()):
                graph.add_edge(
                    C.EDGE_ESC2,
                    sid,
                    ref.id,
                    _edge_properties(
                        template=name,
                        ca=ca_name,
                        flags=flags,
                        enrollment_flags=enrollment_flags,
                        name_flags=name_flags,
                        evidence=(
                            f"{'; '.join(kind_bits)}; Enroll via {','.join(rights)}; "
                            f"published on {ca_name}{tail}"
                        ),
                        extra={"principal": principal_sids.get(sid, sid)},
                    ),
                )

        # ADCSESC17: enrollee-supplied SAN plus a server-auth-capable EKU.
        if (
            published
            and name_flags & C.NAME_FLAG_ENROLLEE_SUPPLIES_SUBJECT
            and server_auth_capable
        ):
            for sid, rights in sorted(enrollable.items()):
                graph.add_edge(
                    C.EDGE_ESC17,
                    sid,
                    ref.id,
                    _edge_properties(
                        template=name,
                        ca=ca_name,
                        flags=flags,
                        enrollment_flags=enrollment_flags,
                        name_flags=name_flags,
                        evidence=(
                            f"name_flags {_hex(name_flags)} contains "
                            f"{_names(name_flags & C.NAME_FLAG_ENROLLEE_SUPPLIES_SUBJECT, C.NAME_FLAG_NAMES)}; "
                            f"server-auth-capable EKU set {{{', '.join(sorted(ekus)) or 'none'}}}; "
                            f"Enroll via {','.join(rights)}; published on {ca_name}{tail}"
                        ),
                        extra={"principal": principal_sids.get(sid, sid)},
                    ),
                )

    # ------------------------------------------------------------------
    # ADCSESC5: control of a PKI object
    # ------------------------------------------------------------------
    # The CA's own machine account holds full control of its objects by
    # default; that is the CA itself, not an attacker.
    ca_hosts = {
        str(ca.get("dns_host_name") or "").split(".", 1)[0].casefold()
        for ca in cas
    } - {""}
    ca_machine_sids = {
        sid
        for sid, name in all_principals.items()
        if str(name or "").endswith("$")
        and str(name).rstrip("$").split(".", 1)[0].casefold() in ca_hosts
    }

    esc5_paths: dict[tuple[str, str], dict[str, Any]] = {}

    def esc5(target: _Ref, aces: list[dict[str, Any]], label: str, ca: str = "") -> None:
        # Inherited ACEs are defaults from the Configuration NC, not a grant
        # an operator placed on the PKI object.
        clean = [
            ace
            for ace in aces or []
            if isinstance(ace, dict) and not ace.get("inherited")
        ]
        for sid in principal_sids:
            if sid in ca_machine_sids:
                continue
            if acl.is_noise_principal(sid, principal_sids.get(sid)):
                continue
            granted, rights = acl.grants_control(clean, sid)
            if not granted:
                continue
            record = esc5_paths.setdefault(
                (sid, target.id),
                {"target": target, "ca": ca, "rights": set(), "labels": []},
            )
            record["rights"].update(rights)
            if label not in record["labels"]:
                record["labels"].append(label)
            if ca:
                record["ca"] = ca

    # Containers, NTAuth, KRA, OID.
    ntauth_entries = [n for n in doc.get("ntauth") or [] if isinstance(n, dict)]
    ntauth_ref: _Ref | None = None
    if ntauth_entries:
        first = ntauth_entries[0]
        ntauth_ref = resolver.ref(
            C.KIND_NTAUTH_STORE,
            [first.get("name") or "NTAuthCertificates", first.get("dn")],
            "NTAuthCertificates",
        )
        resolver.declare(
            ntauth_ref,
            {
                "name": first.get("name") or "NTAuthCertificates",
                "distinguishedname": first.get("dn") or "",
                "certificatecount": int(first.get("certificate_count") or 0),
            },
        )

    for container in doc.get("containers") or []:
        if not isinstance(container, dict):
            continue
        if not acl.is_container_entry(container):
            continue
        label = str(container.get("name") or "")
        kind = C.CONTAINER_KIND_BY_LABEL.get(label, C.KIND_CONTAINER)
        if kind == C.KIND_NTAUTH_STORE and ntauth_ref is not None:
            target = ntauth_ref
        else:
            target = resolver.ref(kind, [label], label)
            resolver.declare(
                target,
                {"name": label, "kind": label},
            )
        esc5(target, container.get("aces") or [], f"container {label}")

    for oid_obj in doc.get("oid_objects") or []:
        if not isinstance(oid_obj, dict):
            continue
        oid = str(oid_obj.get("oid") or oid_obj.get("name") or "")
        target = resolver.ref(
            C.KIND_ISSUANCE_POLICY, [oid, oid_obj.get("dn"), oid_obj.get("name")], oid
        )
        resolver.declare(
            target,
            {
                "name": oid_obj.get("display_name") or oid,
                "oid": oid,
                "distinguishedname": oid_obj.get("dn") or "",
                "grouplink": oid_obj.get("group_link") or "",
            },
        )
        esc5(target, oid_obj.get("aces") or [], f"issuance policy {oid}")

    for kra in doc.get("kra_objects") or []:
        if not isinstance(kra, dict):
            continue
        label = str(kra.get("name") or "KRA")
        target = resolver.ref(C.KIND_KRA, [label, kra.get("dn")], label)
        resolver.declare(target, {"name": label, "distinguishedname": kra.get("dn") or ""})
        esc5(target, kra.get("aces") or [], f"KRA object {label}")

    # CA object and its host computer.
    for ca in cas:
        name = str(ca.get("name") or "unnamed-ca")
        ref = ca_refs[name]
        esc5(ref, ca.get("aces") or [], f"enterprise CA {name}", ca=name)

    for service in doc.get("enrollment_services") or []:
        if not isinstance(service, dict):
            continue
        name = str(service.get("name") or "")
        ref = ca_refs.get(name)
        if ref is None:
            ref = resolver.ref(C.KIND_ENTERPRISE_CA, [name], name)
            ca_refs[name] = ref
        esc5(ref, service.get("aces") or [], f"enrollment service {name}", ca=name)

    for (sid, target_id), record in esc5_paths.items():
        graph.add_edge(
            C.EDGE_ESC5,
            sid,
            target_id,
            _edge_properties(
                ca=record["ca"],
                evidence=(
                    f"principal holds {','.join(sorted(record['rights']))} on "
                    f"{', '.join(record['labels'])}; object control lets an "
                    "attacker rewrite the PKI object"
                ),
                extra={
                    "principal": principal_sids.get(sid, sid),
                    "rights": sorted(record["rights"]),
                },
            ),
        )

    if index:
        seen_hosts: set[str] = set()
        for ca in cas:
            host = ca.get("dns_host_name")
            if not host:
                continue
            computer_id = index.resolve(C.KIND_COMPUTER, str(host))
            if not computer_id or computer_id in seen_hosts:
                continue
            seen_hosts.add(computer_id)
            computer = index.get(computer_id)
            if computer is None:
                continue
            for sid in control_principals(computer):
                if sid not in principal_sids:
                    continue
                if sid in ca_machine_sids:
                    continue
                if acl.is_noise_principal(sid, principal_sids.get(sid)):
                    continue
                graph.add_edge(
                    C.EDGE_ESC5,
                    sid,
                    normalise_id(computer_id),
                    _edge_properties(
                        ca=str(ca.get("name") or ""),
                        evidence=(
                            f"principal holds control on the CA host computer "
                            f"{computer.short_name or computer_id} ({computer_id}); "
                            "CA key material and the service account are on this host"
                        ),
                        extra={
                            "principal": principal_sids.get(sid, sid),
                            "rights": sorted(computer.rights_by_sid.get(sid, [])),
                        },
                    ),
                )
                graph.add_node(
                    normalise_id(computer_id),
                    C.KIND_COMPUTER,
                    {"name": computer.short_name or str(host), "dnshostname": str(host)},
                )

    # ------------------------------------------------------------------
    # ADCSWeakCAConfig: CA -> synthetic config node
    # ------------------------------------------------------------------
    for ca in cas:
        config = ca.get("config")
        if not isinstance(config, dict):
            continue
        name = str(ca.get("name") or "unnamed-ca")
        ref = ca_refs[name]
        edit_flags = int(config.get("edit_flags") or 0)
        reasons: list[str] = []
        bit_labels: list[str] = []
        for bit, label in sorted(options.weak_edit_bits.items()):
            if edit_flags & bit:
                reasons.append(label)
                bit_labels.append(label.split(" ", 1)[0])
        disable_policy = config.get("disable_extension_list_policy") or []
        disable_module = config.get("disable_extension_list_module") or []
        if (disable_policy or disable_module) and edit_flags & C.EDITF_DISABLEEXTENSIONLIST:
            reasons.append("H10 DisableExtensionList armed (EditFlags bit 0x4 plus a list entry)")
            bit_labels.append("H10")
        for key, label in (
            ("accept_request_attributes_cert_path", "H4 CertPath request attribute accepted"),
            ("accept_request_attributes_validity_time", "H5 ValidityTime request attribute accepted"),
            ("accept_request_attributes_eku", "H3 EKU request attribute accepted"),
        ):
            if config.get(key) is True:
                reasons.append(label)
                bit_labels.append(label.split(" ", 1)[0])
        if not reasons:
            continue

        config_id = synthetic_id(C.KIND_WEAK_CA_CONFIG, name)
        graph.add_node(
            config_id,
            C.KIND_WEAK_CA_CONFIG,
            {
                "name": f"{name} weak CA configuration",
                "ca": name,
                "edit_flags": edit_flags,
                "interface_flags": int(config.get("interface_flags") or 0),
                "reasons": reasons,
                "source": str(config.get("source") or "escaudit"),
            },
        )
        graph.add_edge(
            C.EDGE_WEAK_CA_CONFIG,
            ref.id,
            config_id,
            _edge_properties(
                ca=name,
                edit_flags=edit_flags,
                evidence=(
                    f"CA policy configuration weakens issuance: {'; '.join(reasons)} "
                    f"(edit_flags {_hex(edit_flags)} ({edit_flags}))"
                ),
                extra={"weak_bits": sorted(set(bit_labels))},
            ),
        )

    if index:
        resolved = set(index.ids())
        if resolver.synthetic:
            warnings.append(
                f"{len(resolver.synthetic)} object(s) had no objectid in the collection and "
                "use deterministic synthetic ids; include them in the collection zip to merge "
                "with existing BloodHound nodes"
            )
        if not resolved:
            warnings.append("collection zip contained no recognised AD CS objects")

    stats = {
        "nodes": len(graph.nodes),
        "edges": len(graph.edges),
        "edge_kinds": graph.edge_kinds(),
        "templates": len(templates),
        "cas": len(cas),
        "principals": len(principal_sids),
        "synthetic_ids": len(resolver.synthetic),
    }
    return BuildResult(
        graph=graph,
        warnings=warnings,
        external_ids=external_ids,
        stats=stats,
    )
