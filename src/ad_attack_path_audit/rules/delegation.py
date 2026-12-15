"""Delegation relationships that are not required for a domain controller."""

from __future__ import annotations

from ad_attack_path_audit.graph.build import (
    GraphState,
    is_control_principal,
    is_tier0_sid,
    resolve_delegation_target,
)
from ad_attack_path_audit.models import Finding
from ad_attack_path_audit.rules.catalog import RULE_BY_ID


def delegation_findings(state: GraphState) -> list[Finding]:
    findings: list[Finding] = []
    for node in state.directory.nodes.values():
        if node.kind not in {"user", "computer"} or not node.enabled:
            continue
        if node.unconstrained and not node.is_dc:
            rule = RULE_BY_ID["UNCONSTRAINED_DELEGATION"]
            findings.append(
                Finding(
                    rule_id=rule.id,
                    severity="high",
                    object_key=node.label.casefold(),
                    title=f"{rule.name}: {node.label}",
                    summary=f"{node.label} is trusted for unconstrained Kerberos delegation. {rule.summary}",
                    remediation=rule.remediation,
                    attack=rule.attack,
                    evidence={"account": node.label, "kind": node.kind},
                    source=node.source,
                )
            )
        constrained = _constrained(state, node)
        if constrained is not None:
            findings.append(constrained)
        if node.kind == "computer" and node.allowed_to_act:
            rbcd = _rbcd(state, node)
            if rbcd is not None:
                findings.append(rbcd)
    return findings


def _constrained(state: GraphState, node: object) -> Finding | None:
    from ad_attack_path_audit.models import Node

    if not isinstance(node, Node) or not node.allowed_to_delegate:
        return None
    tier0_targets: list[str] = []
    other_targets: list[str] = []
    unresolved: list[str] = []
    for token in node.allowed_to_delegate:
        target = resolve_delegation_target(token, state.directory)
        if target is None:
            unresolved.append(token)
            continue
        if target in state.tier0 or is_tier0_sid(target):
            tier0_targets.append(token)
        else:
            other_targets.append(token)
    if tier0_targets and node.trusted_to_auth:
        severity = "critical"
    elif tier0_targets:
        severity = "high"
    elif node.trusted_to_auth and (other_targets or unresolved):
        severity = "medium"
    else:
        return None
    rule = RULE_BY_ID["CONSTRAINED_DELEGATION"]
    detail = "protocol-transition" if node.trusted_to_auth else "existing-authentication"
    edge_keys = []
    for token in tier0_targets:
        target = resolve_delegation_target(token, state.directory)
        if target is not None:
            edge_keys.append((node.id, "AllowedToDelegate", target, detail))
    return Finding(
        rule_id=rule.id,
        severity=severity,
        object_key=node.label.casefold(),
        title=f"{rule.name}: {node.label}",
        summary=(
            f"{node.label} may delegate to {', '.join(tier0_targets or other_targets or unresolved)}. "
            f"{rule.summary}"
        ),
        remediation=rule.remediation,
        attack=rule.attack,
        evidence={
            "account": node.label,
            "protocol_transition": node.trusted_to_auth,
            "tier0_targets": tier0_targets,
            "other_targets": other_targets,
            "unresolved": unresolved,
        },
        source=node.source,
        edge_keys=edge_keys,
    )


def _rbcd(state: GraphState, node: object) -> Finding | None:
    from ad_attack_path_audit.models import Node

    if not isinstance(node, Node):
        return None
    principals = [
        principal
        for principal in node.allowed_to_act
        if not is_control_principal(principal, state.tier0)
    ]
    if not principals:
        return None
    rule = RULE_BY_ID["RBCD_DELEGATION"]
    shown = [state.label(principal) for principal in principals]
    severity = "critical" if node.id in state.tier0 or node.is_dc else "medium"
    return Finding(
        rule_id=rule.id,
        severity=severity,
        object_key=node.label.casefold(),
        title=f"{rule.name}: {node.label}",
        summary=f"{', '.join(shown)} can act on behalf of {node.label}. {rule.summary}",
        remediation=rule.remediation,
        attack=rule.attack,
        evidence={"target": node.label, "principals": shown},
        source=node.source,
        edge_keys=[(principal, "AllowedToAct", node.id, "") for principal in principals],
    )
