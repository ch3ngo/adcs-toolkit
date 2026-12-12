"""Diff the AD copy and the registry copy of the CA security descriptor."""

from __future__ import annotations

from collections import Counter

from . import rights as ca_rights


def ace_key(ace: dict) -> tuple:
    """Identity of an ACE for the three-way diff.

    Trustee SID, ACE type, access mask and object type. Names and flags are
    deliberately excluded: a display-name difference is not an ACL difference.
    """
    return (
        (ace.get("trustee_sid") or "").casefold(),
        (ace.get("type") or "").casefold(),
        int(ace.get("mask") or 0),
        (ace.get("object_type") or "").casefold(),
    )


def diff_aces(ad_aces: list[dict], registry_aces: list[dict]) -> dict:
    registry_keys = Counter(ace_key(ace) for ace in registry_aces)
    remaining_registry = Counter(registry_keys)

    both: list[dict] = []
    ad_only: list[dict] = []
    for ace in ad_aces:
        key = ace_key(ace)
        if remaining_registry[key] > 0:
            remaining_registry[key] -= 1
            both.append(dict(ace, in_ad=True, in_registry=True))
        else:
            ad_only.append(dict(ace, in_ad=True, in_registry=False))

    used_in_both = Counter(ace_key(ace) for ace in both)
    registry_only: list[dict] = []
    for ace in registry_aces:
        key = ace_key(ace)
        if used_in_both[key] > 0:
            used_in_both[key] -= 1
        else:
            registry_only.append(dict(ace, in_ad=False, in_registry=True))

    for group in (both, ad_only, registry_only):
        group.sort(key=lambda ace: (ace.get("trustee_sid") or "", ace.get("type") or "", int(ace.get("mask") or 0)))
        for ace in group:
            decoded = ca_rights.decode_mask(ace.get("mask") or 0)
            ace["rights"] = ca_rights.right_names(ace.get("mask") or 0)
            ace["mask_hex"] = decoded["hex"]
            ace["has_unknown_bits"] = decoded["has_unknown"]

    return {
        "both": both,
        "ad_only": ad_only,
        "registry_only": registry_only,
        "has_diff": bool(ad_only or registry_only),
        "summary": {
            "ad_total": len(ad_aces),
            "registry_total": len(registry_aces),
            "both": len(both),
            "ad_only": len(ad_only),
            "registry_only": len(registry_only),
        },
    }


def filter_inherited(aces: list[dict]) -> list[dict]:
    """Drop inherited-only ACEs for a cleaner baseline comparison."""
    return [ace for ace in aces if not ace.get("inherit_only") and not ace.get("inherited")]


__all__ = ["ace_key", "diff_aces", "filter_inherited"]
