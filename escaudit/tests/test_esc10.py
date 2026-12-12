"""ESC10 rule: severity by SCBE/CMM combination (lab 2x2, results/esc10.md, lab notes, not published)."""

from escaudit.model import Document
from escaudit.rules import Context
from escaudit.rules import esc10


def _run(dc_config):
    ctx = Context(Document({"dc_config": dc_config}))
    return ctx, esc10.evaluate(ctx)


def test_no_dc_registry_is_unassessable():
    ctx, findings = _run({})
    assert findings == []
    assert any(item["id"] == "ESC10" for item in ctx.unassessable)


def test_scbe_zero_is_high_and_confirmed():
    _ctx, findings = _run(
        {"dc": "DC01", "strong_certificate_binding_enforcement": 0,
         "certificate_mapping_methods": 0x18}
    )
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.confidence == "confirmed"
    assert finding.preconditions_unmet == []
    assert "0" in finding.title
    assert {item["attribute"] for item in finding.evidence} == {
        "StrongCertificateBindingEnforcement",
        "CertificateMappingMethods",
    }


def test_scbe_one_is_high():
    _ctx, findings = _run(
        {"dc": "DC01", "strong_certificate_binding_enforcement": 1,
         "certificate_mapping_methods": "0x18"}
    )
    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert findings[0].confidence == "confirmed"


def test_scbe_two_with_default_mask_is_clean():
    _ctx, findings = _run(
        {"dc": "DC01", "strong_certificate_binding_enforcement": 2,
         "certificate_mapping_methods": 0x18}
    )
    assert findings == []


def test_scbe_two_keeps_cmm_0x4_as_low_context():
    _ctx, findings = _run(
        {"dc": "DC01", "strong_certificate_binding_enforcement": 2,
         "certificate_mapping_methods": 0x4}
    )
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "LOW"
    assert finding.confidence == "latent"
    assert finding.preconditions_unmet
    assert "0x4" in finding.title


def test_cmm_0x4_does_not_add_a_second_finding_when_scbe_is_weak():
    _ctx, findings = _run(
        {"dc": "DC01", "strong_certificate_binding_enforcement": 0,
         "certificate_mapping_methods": 0x4}
    )
    assert len(findings) == 1
    assert findings[0].severity == "HIGH"


def test_cmm_0x18_is_not_required_for_the_finding():
    """The lab mapped with the default 0x18, so a missing or 0x18 mask must not suppress it."""
    for config in (
        {"dc": "DC01", "strong_certificate_binding_enforcement": 1},
        {"dc": "DC01", "strong_certificate_binding_enforcement": 1,
         "certificate_mapping_methods": 0x18},
    ):
        _ctx, findings = _run(config)
        assert len(findings) == 1
        assert findings[0].severity == "HIGH"


def test_explicit_absent_value_is_latent_high():
    _ctx, findings = _run(
        {"dc": "DC01", "strong_certificate_binding_enforcement": "absent",
         "certificate_mapping_methods": 0x18}
    )
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.confidence == "latent"
    assert finding.preconditions_unmet
    assert any("build" in reason for reason in finding.preconditions_unmet)


def test_missing_scbe_with_other_registry_data_is_medium_latent():
    _ctx, findings = _run({"dc": "DC01", "certificate_mapping_methods": 0x4})
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "MEDIUM"
    assert finding.confidence == "latent"
    assert finding.preconditions_unmet
    assert any("not collected" in reason for reason in finding.preconditions_unmet)


def test_hex_strings_are_parsed():
    _ctx, findings = _run(
        {"dc": "DC01", "strong_certificate_binding_enforcement": "0x2",
         "certificate_mapping_methods": "0x00000004"}
    )
    assert len(findings) == 1
    assert findings[0].severity == "LOW"
