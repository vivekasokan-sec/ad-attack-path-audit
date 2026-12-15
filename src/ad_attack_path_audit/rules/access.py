"""Dangerous ACEs and directory-replication rights."""

from __future__ import annotations

from collections import defaultdict

from ad_attack_path_audit.attack import ADDITIONAL_GROUPS
from ad_attack_path_audit.constants import DANGEROUS_RIGHTS
from ad_attack_path_audit.graph.build import GraphState, is_control_principal
from ad_attack_path_audit.models import Finding
from ad_attack_path_audit.rules.baseline import BASELINE_ID, BASELINE_VERSION, stock_baseline
from ad_attack_path_audit.rules.catalog import RULE_BY_ID
from ad_attack_path_audit.rules.pki import is_pki_object


def access_findings(state: GraphState, *, include_defaults: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    for node in state.directory.nodes.values():
        if is_pki_object(node):
            continue
        seen: set[tuple[str, str]] = set()
        for ace in node.aces:
            if ace.right not in DANGEROUS_RIGHTS or ace.principal == node.id:
                continue
            key = (ace.principal, ace.right)
            if key in seen:
                continue
            entry = stock_baseline(state.directory, ace.principal, ace.right, node)
            if entry is None and is_control_principal(ace.principal, state.tier0):
                continue
            seen.add(key)
            findings.append(
                _ace_finding(
                    state,
                    node.id,
                    ace.principal,
                    ace.right,
                    ace.inherited,
                    node.source,
                    baseline=entry,
                    include_defaults=include_defaults,
                )
            )
    return findings


def _ace_finding(
    state: GraphState,
    target: str,
    principal: str,
    right: str,
    inherited: bool,
    source: str,
    *,
    baseline: str | None,
    include_defaults: bool,
) -> Finding:
    rule = RULE_BY_ID["DANGEROUS_ACE"]
    target_node = state.directory.nodes.get(target)
    principal_name = state.label(principal)
    target_name = state.label(target)
    if target in state.tier0 or (target_node is not None and target_node.id in state.tier0):
        severity = "critical"
    elif target in state.privileged:
        severity = "high"
    else:
        severity = "medium"
    review = baseline is not None and not include_defaults
    if review:
        severity = "info"
    attack = ADDITIONAL_GROUPS if right in {"AddMember", "AddSelf"} else rule.attack
    summary = (
        f"{principal_name} holds {right} on {target_name}. "
        "That right is enough to take control of the target or to rewrite its access."
    )
    evidence: dict[str, object] = {
        "principal": principal_name,
        "right": right,
        "target": target_name,
        "inherited": inherited,
    }
    if baseline is not None:
        evidence["review"] = "default-but-review"
        evidence["baseline"] = BASELINE_ID
        evidence["baseline_version"] = BASELINE_VERSION
        evidence["baseline_entry"] = baseline
        if review:
            summary = (
                f"{principal_name} holds {right} on {target_name}. "
                f"This matches stock baseline {BASELINE_ID} ({baseline}) and is reported "
                "for review. It is not counted as an attack finding."
            )
    return Finding(
        rule_id=rule.id,
        severity=severity,
        object_key=f"{principal_name}|{right}|{target_name}".casefold(),
        title=f"{right} on {target_name}",
        summary=summary,
        remediation=rule.remediation,
        attack=attack,
        evidence=evidence,
        source=source,
        edge_keys=[] if review else [(principal, right, target, "")],
    )


def dcsync_findings(state: GraphState) -> list[Finding]:
    findings: list[Finding] = []
    rule = RULE_BY_ID["DCSYNC"]
    for domain in state.directory.by_kind("domain"):
        held: dict[str, set[str]] = defaultdict(set)
        for ace in domain.aces:
            if ace.right in {"GetChanges", "GetChangesAll"}:
                held[ace.principal].add(ace.right)
        for principal, rights in sorted(held.items()):
            if not {"GetChanges", "GetChangesAll"} <= rights:
                continue
            if is_control_principal(principal, state.tier0):
                continue
            name = state.label(principal)
            findings.append(
                Finding(
                    rule_id=rule.id,
                    severity="critical",
                    object_key=name.casefold(),
                    title=f"{rule.name}: {name}",
                    summary=(
                        f"{name} holds Replicating Directory Changes and Replicating Directory Changes All "
                        f"on {domain.label}."
                    ),
                    remediation=rule.remediation,
                    attack=rule.attack,
                    evidence={"principal": name, "domain": domain.label},
                    source=domain.source,
                    edge_keys=[(principal, "DCSync", domain.id, "")],
                )
            )
    return findings
