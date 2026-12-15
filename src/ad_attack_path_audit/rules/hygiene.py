"""Stale privileged accounts and edges that cut the most Tier 0 paths."""

from __future__ import annotations

from datetime import datetime

from ad_attack_path_audit.attack import (
    ACCOUNT_MANIPULATION,
    AUTH_CERTIFICATES,
    DCSYNC,
    KERBEROS_TICKETS,
)
from ad_attack_path_audit.graph.build import GraphState
from ad_attack_path_audit.models import AttackRef, ChokePoint, Finding, edge_object_key
from ad_attack_path_audit.rules.catalog import RULE_BY_ID
from ad_attack_path_audit.util import rid_of

_CHOKE_ATTACK: dict[str, AttackRef] = {
    "AdcsEscalation": AUTH_CERTIFICATES,
    "DCSync": DCSYNC,
    "AllowedToDelegate": KERBEROS_TICKETS,
    "AllowedToAct": ACCOUNT_MANIPULATION,
    "ManageCA": AUTH_CERTIFICATES,
    "ManageCertificates": AUTH_CERTIFICATES,
}


def stale_findings(state: GraphState, *, as_of: datetime, stale_days: int) -> list[Finding]:
    findings: list[Finding] = []
    rule = RULE_BY_ID["STALE_PRIVILEGED"]
    for node in state.directory.by_kind("user"):
        if (
            not node.enabled
            or node.gmsa
            or rid_of(node.id) == 502
            or node.sam.casefold() == "krbtgt"
        ):
            continue
        if node.id not in state.privileged and node.id not in state.tier0:
            continue
        stale, age = _is_stale(node.created, node.last_logon, as_of, stale_days)
        if not stale:
            continue
        findings.append(
            Finding(
                rule_id=rule.id,
                severity="high" if node.id in state.tier0 else "medium",
                object_key=node.label.casefold(),
                title=f"{rule.name}: {node.label}",
                summary=(
                    f"{node.label} is enabled and privileged"
                    + (
                        f", with no authentication in {age} days."
                        if age is not None
                        else ", and has never authenticated."
                    )
                ),
                remediation=rule.remediation,
                attack=rule.attack,
                evidence={"account": node.label, "age_days": age, "threshold_days": stale_days},
                source=node.source,
            )
        )
    return findings


def choke_findings(state: GraphState, chokes: list[ChokePoint]) -> list[Finding]:
    findings: list[Finding] = []
    rule = RULE_BY_ID["CHOKEPOINT"]
    for choke in chokes:
        if choke.disconnects < 2:
            continue
        edge = choke.edge
        attack = _CHOKE_ATTACK.get(edge.kind, ACCOUNT_MANIPULATION)
        src = state.label(edge.src)
        dst = state.label(edge.dst)
        detail = f" ({edge.detail})" if edge.detail else ""
        findings.append(
            Finding(
                rule_id=rule.id,
                severity="high" if choke.disconnects >= 3 else "medium",
                object_key=edge_object_key(edge, state.names),
                title=f"Choke point: {src} -{edge.kind}{detail}-> {dst}",
                summary=(
                    f"Removing {edge.kind}{detail} from {src} to {dst} disconnects "
                    f"{choke.disconnects} principals from Tier 0."
                ),
                remediation=rule.remediation,
                attack=attack,
                evidence={
                    "source": src,
                    "target": dst,
                    "kind": edge.kind,
                    "detail": edge.detail,
                    "disconnects": choke.disconnects,
                    "on_shortest_paths": choke.shortest_path_count,
                },
                source="",
                edge_keys=[edge.key],
                paths_cut=choke.disconnects,
            )
        )
    return findings


def _is_stale(
    created: datetime | None,
    last_logon: datetime | None,
    as_of: datetime,
    stale_days: int,
) -> tuple[bool, int | None]:
    if last_logon is not None:
        age = (as_of - last_logon).days
        return age >= stale_days, age
    if created is not None and (as_of - created).days < stale_days:
        return False, (as_of - created).days
    if created is None:
        return True, None
    return True, (as_of - created).days
