"""Stock Active Directory and Samba access that is reviewed, not scored.

Baseline ``stock-ad-1`` (version 1). A later baseline gets a new id. The
notes and the citations live in ``docs/explained/default-ace-baseline.md``.
"""

from __future__ import annotations

from ad_attack_path_audit.constants import (
    BUILTIN_ACCOUNT_OPERATORS,
    ENTERPRISE_DOMAIN_CONTROLLERS,
)
from ad_attack_path_audit.models import Directory, Node
from ad_attack_path_audit.util import embedded_sid, group_label, rid_of

BASELINE_ID = "stock-ad-1"
BASELINE_VERSION = "1"

_CONTROL_RIGHTS = frozenset({"GenericAll", "WriteDacl", "WriteOwner", "GenericWrite"})
_KEY_ADMIN_RIDS = frozenset({526, 527})


def stock_baseline(directory: Directory, principal: str, right: str, target: Node) -> str | None:
    """Return the baseline entry id when this ACE is a stock default, else None."""
    canonical = embedded_sid(principal)
    if (
        canonical == BUILTIN_ACCOUNT_OPERATORS
        and right == "GenericAll"
        and target.kind in {"user", "group", "computer"}
    ):
        return "ao-genericall-default"
    if _is_named(directory, principal, "dnsadmins") and right in _CONTROL_RIGHTS:
        if _has_rdn(target.dn, "cn=microsoftdns"):
            return "dnsadmins-microsoftdns"
    if canonical == ENTERPRISE_DOMAIN_CONTROLLERS and right in _CONTROL_RIGHTS:
        if _has_rdn(target.dn, "cn=keys") or _has_rdn(target.dn, "cn=microsoftdns"):
            return "enterprise-dc-keys-or-dns"
    if right in _CONTROL_RIGHTS and _has_rdn(target.dn, "cn=keys"):
        if _is_key_admin(directory, principal, canonical):
            return "key-admins-keys"
    return None


def _has_rdn(dn: str, rdn: str) -> bool:
    return rdn in _relative_rdns(dn)


def _relative_rdns(dn: str) -> list[str]:
    parts = [part.strip().casefold() for part in dn.split(",") if part.strip()]
    while parts and parts[-1].startswith("dc="):
        parts.pop()
    return parts


def _is_key_admin(directory: Directory, principal: str, canonical: str) -> bool:
    rid = rid_of(canonical)
    if rid in _KEY_ADMIN_RIDS:
        return True
    name = _principal_name(directory, principal)
    return name in {"key admins", "enterprise key admins"}


def _is_named(directory: Directory, principal: str, name: str) -> bool:
    return _principal_name(directory, principal) == name


def _principal_name(directory: Directory, principal: str) -> str:
    node = directory.nodes.get(principal)
    if node is None:
        node = directory.nodes.get(embedded_sid(principal))
    if node is None:
        return ""
    return group_label(node.name, node.sam)
