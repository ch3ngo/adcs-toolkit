"""Rule registry. One module per issue, in report order."""

from __future__ import annotations

from . import (
    esc1,
    esc2,
    esc3,
    esc4,
    esc5,
    esc6,
    esc7,
    esc8,
    esc9,
    esc10,
    esc11,
    esc12,
    esc13,
    esc14,
    esc15,
    esc16,
    esc17,
    h1,
    h2,
    h3,
    h4,
    h5,
    h6,
    h7,
    h8,
    h9,
    h10,
    h11,
    h12,
    h13,
)
from .base import Context, Finding

RULE_MODULES = (
    esc1,
    esc2,
    esc3,
    esc4,
    esc5,
    esc6,
    esc7,
    esc8,
    esc9,
    esc10,
    esc11,
    esc12,
    esc13,
    esc14,
    esc15,
    esc16,
    esc17,
    h1,
    h2,
    h3,
    h4,
    h5,
    h6,
    h7,
    h8,
    h9,
    h10,
    h11,
    h12,
    h13,
)

RULE_IDS = tuple(module.RULE_ID for module in RULE_MODULES)


def evaluate_all(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for module in RULE_MODULES:
        findings.extend(module.evaluate(ctx))
    return findings


__all__ = ["Context", "Finding", "RULE_IDS", "RULE_MODULES", "evaluate_all"]
