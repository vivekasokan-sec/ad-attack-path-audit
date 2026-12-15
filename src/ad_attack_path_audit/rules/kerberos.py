"""Kerberoastable and AS-REP roastable user accounts."""

from __future__ import annotations

from ad_attack_path_audit.graph.build import GraphState
from ad_attack_path_audit.models import Finding
from ad_attack_path_audit.rules.catalog import RULE_BY_ID
from ad_attack_path_audit.util import rid_of


def kerberos_findings(state: GraphState, reaches: set[str]) -> list[Finding]:
    findings: list[Finding] = []
    for node in state.directory.by_kind("user"):
        if not node.enabled or node.gmsa or _krbtgt(node):
            continue
        if node.spns:
            privileged = node.id in state.privileged or node.id in state.tier0 or node.id in reaches
            rule_id = "KERBEROAST_PRIVILEGED" if privileged else "KERBEROAST_SERVICE"
            severity = "critical" if privileged else "medium"
            rule = RULE_BY_ID[rule_id]
            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity=severity,
                    object_key=node.label.casefold(),
                    title=f"{rule.name}: {node.label}",
                    summary=f"{node.label} is enabled and has service principal names. {rule.summary}",
                    remediation=rule.remediation,
                    attack=rule.attack,
                    evidence={
                        "account": node.label,
                        "spns": list(node.spns),
                        "privileged": privileged,
                    },
                    source=node.source,
                )
            )
        if node.no_preauth:
            privileged = node.id in state.privileged or node.id in state.tier0
            rule = RULE_BY_ID["ASREP_ROASTABLE"]
            findings.append(
                Finding(
                    rule_id="ASREP_ROASTABLE",
                    severity="high" if privileged else "medium",
                    object_key=node.label.casefold(),
                    title=f"{rule.name}: {node.label}",
                    summary=f"{node.label} does not require Kerberos pre-authentication. {rule.summary}",
                    remediation=rule.remediation,
                    attack=rule.attack,
                    evidence={"account": node.label, "privileged": privileged},
                    source=node.source,
                )
            )
    return findings


def _krbtgt(node: object) -> bool:
    from ad_attack_path_audit.models import Node

    if not isinstance(node, Node):
        return False
    return rid_of(node.id) == 502 or node.sam.casefold() == "krbtgt"
