"""ESC14: explicit altSecurityIdentities mapping abuse.

The primitive is a per-principal attribute plus an enrollment template, so a
CA/template collector alone cannot decide it. The rule states that plainly
instead of guessing from template flags.
"""

from __future__ import annotations

from .base import Context, Finding

RULE_ID = "ESC14"
TITLE = "Explicit certificate mapping (altSecurityIdentities) abuse"
SEVERITY = "HIGH"


def evaluate(ctx: Context) -> list[Finding]:
    holders = [
        obj
        for obj in (ctx.doc.data.get("alt_sec_ids") or [])
        if isinstance(obj, dict) and obj.get("mappings")
    ]
    if not holders:
        ctx.note_unassessable(
            RULE_ID,
            "requires per-principal altSecurityIdentities write rights and target mappings; collect with --alt-sec-ids",
        )
        return []

    findings: list[Finding] = []
    for entry in holders:
        findings.append(
            Finding(
                id=RULE_ID,
                title=TITLE,
                severity=SEVERITY,
                confidence="confirmed" if entry.get("writable_by_low_priv") else "latent",
                asset_type="principal",
                asset=str(entry.get("name") or entry.get("dn")),
                principal=str(entry.get("name") or entry.get("dn")),
                evidence=[
                    {"attribute": "altSecurityIdentities", "value": ", ".join(str(m) for m in entry["mappings"])},
                    {
                        "attribute": "writable_by_low_priv",
                        "value": "true" if entry.get("writable_by_low_priv") else "false",
                    },
                ],
                preconditions_unmet=["an enrollable template the attacker can use as the victim identity was not correlated"],
                recommendation="Restrict write access to altSecurityIdentities to tier 0 and audit existing strong mappings.",
                references=["research/esc14.md"],
            )
        )
    return findings
