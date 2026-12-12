"""CLI helpers: template resolution against a CEP policy."""

from __future__ import annotations

from argparse import Namespace

from cesmap import cli, transport


def _args(**overrides) -> Namespace:
    values = dict(
        cep_url="https://ca01.lab.local/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP",
        template="Machine",
        template_oid=None,
        auth="wsse",
        username="alice",
        password="P@ssw0rd",
        domain="lab.local",
        timeout=10,
        verify=False,
    )
    values.update(overrides)
    return Namespace(**values)


def test_resolve_template_from_policy(policies_xml, monkeypatch):
    def fake_post(url, body, action, **kwargs):
        assert "UsernameToken" in body
        return transport.Response(status=200, body=policies_xml)

    monkeypatch.setattr(transport, "post", fake_post)
    name, oid = cli._resolve_template(_args())
    assert name == "Machine"
    assert oid == "1.3.6.1.4.1.311.21.8.1.2.3.4"


def test_resolve_template_unpublished(monkeypatch, policies_xml):
    monkeypatch.setattr(transport, "post", lambda *a, **k: transport.Response(status=200, body=policies_xml))
    name, oid = cli._resolve_template(_args(template="NoSuchTemplate"))
    assert name == "NoSuchTemplate"
    assert oid is None


def test_resolve_template_oid_skips_policy(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("must not call the CEP")

    monkeypatch.setattr(transport, "post", fail)
    name, oid = cli._resolve_template(_args(template="1.3.6.1.4.1.311.21.8.1.2.3.4", cep_url=None))
    assert name is None
    assert oid == "1.3.6.1.4.1.311.21.8.1.2.3.4"
    name, oid = cli._resolve_template(_args(template_oid="1.3.6.1.4.1.311.21.8.9.9.9.9", cep_url=None))
    assert oid == "1.3.6.1.4.1.311.21.8.9.9.9.9"


def test_resolve_template_policy_refuses(monkeypatch):
    monkeypatch.setattr(transport, "post", lambda *a, **k: transport.Response(status=401, body=""))
    name, oid = cli._resolve_template(_args())
    assert name == "Machine"
    assert oid is None
