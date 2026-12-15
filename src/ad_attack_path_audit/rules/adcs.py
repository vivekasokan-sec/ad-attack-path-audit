"""AD CS misconfigurations detectable from an offline export.

Numbering follows the SpecterOps Certify escalation list (ESC1–ESC11 and
ESC13–ESC16). ESC6 and ESC8 need CA registry fields SharpHound collects; an
LDAP LDIF export does not carry them. ESC10, ESC11, ESC12, and ESC16 are not
inferred: they depend on Schannel registry, RPC interface flags, CA host
access, or a CA extension disable list that a normal directory export omits.
"""

from __future__ import annotations

from ad_attack_path_audit.constants import EKU_ENROLLMENT_AGENT
from ad_attack_path_audit.graph.build import is_control_principal
from ad_attack_path_audit.models import Directory, Edge, Finding, Node
from ad_attack_path_audit.rules.catalog import RULE_BY_ID
from ad_attack_path_audit.rules.pki import (
    anchor_for,
    any_purpose,
    authentication_enabled,
    effective_ekus,
    enroll_agents,
    is_pki_object,
    low_priv_enroll,
    manager_approval,
    no_security_extension,
    open_template,
    published,
    schema_version,
    supplies_subject,
    template_names,
)
from ad_attack_path_audit.util import as_bool, as_str, as_str_list

_TEMPLATE_CONTROL = frozenset({"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns"})


def adcs_edges_and_findings(
    directory: Directory,
    tier0: set[str],
    names: dict[str, str],
) -> tuple[list[Edge], list[Finding]]:
    edges: list[Edge] = []
    findings: list[Finding] = []
    templates = directory.by_kind("certtemplate")
    for template in templates:
        holders = low_priv_enroll(template, tier0)
        issuable = open_template(template) and published(template, directory) and bool(holders)
        subject = supplies_subject(template)
        auth = authentication_enabled(template)
        purpose = any_purpose(template)
        anchor = anchor_for(template, directory)
        if issuable and subject is True and auth is True:
            keys = _escalate(edges, holders, anchor, "ESC1", 2)
            findings.append(_finding("ADCS_ESC1", "critical", template, holders, names, keys))
        elif issuable and purpose is True:
            keys = _escalate(edges, holders, anchor, "ESC2", 2)
            findings.append(_finding("ADCS_ESC2", "critical", template, holders, names, keys))
        if issuable and enroll_agents(template):
            target = _agent_target(templates, template, directory)
            severity = "critical" if target is not None else "high"
            keys = _escalate(edges, holders, anchor, "ESC3", 3) if target is not None else []
            finding = _finding("ADCS_ESC3", severity, template, holders, names, keys)
            if target is not None:
                finding.evidence["on_behalf_template"] = target.label
            findings.append(finding)
        writers = _writers(template, tier0)
        if writers and published(template, directory):
            keys = _escalate(edges, writers, anchor, "ESC4", 3)
            findings.append(
                _finding("ADCS_ESC4", "high", template, writers, names, keys, control=True)
            )
        if (
            issuable
            and no_security_extension(template) is True
            and auth is True
            and subject is not True
        ):
            findings.append(_finding("ADCS_ESC9", "high", template, holders, names, []))
        if issuable and schema_version(template) == 1 and subject is True and auth is not True:
            keys = _escalate(edges, holders, anchor, "ESC15", 4)
            findings.append(_finding("ADCS_ESC15", "high", template, holders, names, keys))
        extra_edges, extra_findings = _esc13(
            template, directory, tier0, names, holders, issuable, auth, purpose
        )
        edges.extend(extra_edges)
        findings.extend(extra_findings)

    for node in directory.nodes.values():
        if node.kind == "certtemplate" or not is_pki_object(node):
            continue
        if node.kind == "enterpriseca":
            findings.extend(_esc7(node, tier0, names))
            findings.extend(_esc6(node, templates, directory, tier0, names, edges))
            endpoint = _esc8(node)
            if endpoint is not None:
                findings.append(endpoint)
        manage = {
            ace.principal for ace in node.aces if ace.right in {"ManageCA", "ManageCertificates"}
        }
        writers = [principal for principal in _writers(node, tier0) if principal not in manage]
        if writers:
            anchor = anchor_for(node, directory)
            keys = _escalate(edges, writers, anchor, "ESC5", 3)
            findings.append(_finding("ADCS_ESC5", "high", node, writers, names, keys, control=True))
    findings.extend(_esc14(directory, tier0, names))
    return edges, findings


def _escalate(
    edges: list[Edge],
    principals: list[str],
    anchor: str | None,
    detail: str,
    cost: int,
) -> list[tuple[str, str, str, str]]:
    if anchor is None:
        return []
    keys: list[tuple[str, str, str, str]] = []
    for principal in principals:
        if principal == anchor:
            continue
        edge = Edge(principal, anchor, "AdcsEscalation", cost, detail)
        edges.append(edge)
        keys.append(edge.key)
    return keys


def _writers(node: Node, tier0: set[str]) -> list[str]:
    found: list[str] = []
    for ace in node.aces:
        if ace.right not in _TEMPLATE_CONTROL or ace.principal in found:
            continue
        if is_control_principal(ace.principal, tier0):
            continue
        found.append(ace.principal)
    return found


def _agent_target(templates: list[Node], agent: Node, directory: Directory) -> Node | None:
    for template in templates:
        if template.id == agent.id or not published(template, directory):
            continue
        if manager_approval(template) is not False or authentication_enabled(template) is not True:
            continue
        signatures = as_int_signatures(template)
        policies = {
            item.casefold() for item in as_str_list(template.raw.get("applicationpolicies"))
        }
        if (
            signatures is not None
            and signatures >= 1
            and EKU_ENROLLMENT_AGENT.casefold() in policies
        ):
            return template
    return None


def as_int_signatures(template: Node) -> int | None:
    from ad_attack_path_audit.rules.pki import authorized_signatures

    return authorized_signatures(template)


def _finding(
    rule_id: str,
    severity: str,
    node: Node,
    principals: list[str],
    names: dict[str, str],
    edge_keys: list[tuple[str, str, str, str]],
    *,
    control: bool = False,
) -> Finding:
    rule = RULE_BY_ID[rule_id]
    shown = [names.get(principal, principal) for principal in principals]
    verb = "can control" if control else "can enroll"
    return Finding(
        rule_id=rule_id,
        severity=severity,
        object_key=node.label.casefold(),
        title=f"{rule.name}: {node.label}",
        summary=f"{', '.join(shown) or 'A non-Tier-0 principal'} {verb} {node.label}. {rule.summary}",
        remediation=rule.remediation,
        attack=rule.attack,
        evidence={
            "object": node.label,
            "principals": shown,
            "schema_version": schema_version(node),
            "ekus": effective_ekus(node),
        },
        source=node.source,
        edge_keys=edge_keys,
    )


def _esc7(node: Node, tier0: set[str], names: dict[str, str]) -> list[Finding]:
    by_right: dict[str, list[str]] = {"ManageCA": [], "ManageCertificates": []}
    for ace in node.aces:
        if (
            ace.right in by_right
            and ace.principal not in tier0
            and ace.principal not in by_right[ace.right]
        ):
            by_right[ace.right].append(ace.principal)
    rule = RULE_BY_ID["ADCS_ESC7"]
    if by_right["ManageCA"]:
        right = "ManageCA"
        severity = "critical"
    elif by_right["ManageCertificates"]:
        right = "ManageCertificates"
        severity = "high"
    else:
        return []
    shown = [names.get(principal, principal) for principal in by_right[right]]
    return [
        Finding(
            rule_id="ADCS_ESC7",
            severity=severity,
            object_key=node.label.casefold(),
            title=f"{rule.name}: {node.label}",
            summary=f"{', '.join(shown)} has {right} on {node.label}.",
            remediation=rule.remediation,
            attack=rule.attack,
            evidence={"object": node.label, "principals": shown, "right": right},
            source=node.source,
            edge_keys=[(principal, right, node.id, "") for principal in by_right[right]],
        )
    ]


def _esc6(
    ca: Node,
    templates: list[Node],
    directory: Directory,
    tier0: set[str],
    names: dict[str, str],
    edges: list[Edge],
) -> list[Finding]:
    if not ca.enabled or as_bool(ca.raw.get("isuserspecifiessanenabled")) is not True:
        return []
    listed = {item.casefold() for item in as_str_list(ca.raw.get("certificatetemplates"))}
    holders: list[str] = []
    for template in templates:
        if listed and not (template_names(template) & listed):
            continue
        if manager_approval(template) is not False or as_int_signatures(template) != 0:
            continue
        if authentication_enabled(template) is not True:
            continue
        for principal in low_priv_enroll(template, tier0):
            if principal not in holders:
                holders.append(principal)
    if not holders:
        return []
    keys = _escalate(edges, holders, anchor_for(ca, directory), "ESC6", 2)
    rule = RULE_BY_ID["ADCS_ESC6"]
    shown = [names.get(principal, principal) for principal in holders]
    return [
        Finding(
            rule_id="ADCS_ESC6",
            severity="critical",
            object_key=ca.label.casefold(),
            title=f"{rule.name}: {ca.label}",
            summary=(
                f"{ca.label} allows requesters to supply a subject alternative name "
                f"(EDITF_ATTRIBUTESUBJECTALTNAME2). {', '.join(shown)} can enroll a published "
                "authentication template on it."
            ),
            remediation=rule.remediation,
            attack=rule.attack,
            evidence={"object": ca.label, "principals": shown},
            source=ca.source,
            edge_keys=keys,
        )
    ]


def _esc8(ca: Node) -> Finding | None:
    endpoints = as_str_list(ca.raw.get("httpenrollmentendpoints"))
    if as_bool(ca.raw.get("hasvulnerableendpoint")) is not True and not endpoints:
        return None
    rule = RULE_BY_ID["ADCS_ESC8"]
    return Finding(
        rule_id="ADCS_ESC8",
        severity="high",
        object_key=ca.label.casefold(),
        title=f"{rule.name}: {ca.label}",
        summary=(
            f"{ca.label} has a web enrollment endpoint that accepts HTTP, or HTTPS without extended protection."
        ),
        remediation=rule.remediation,
        attack=rule.attack,
        evidence={"object": ca.label, "endpoints": endpoints},
        source=ca.source,
    )


def _esc13(
    template: Node,
    directory: Directory,
    tier0: set[str],
    names: dict[str, str],
    holders: list[str],
    issuable: bool,
    auth: bool | None,
    purpose: bool | None,
) -> tuple[list[Edge], list[Finding]]:
    if not issuable or not (auth is True or purpose is True):
        return [], []
    policies = {item.casefold() for item in as_str_list(template.raw.get("certificatepolicy"))}
    if not policies:
        return [], []
    edges: list[Edge] = []
    findings: list[Finding] = []
    rule = RULE_BY_ID["ADCS_ESC13"]
    for policy in directory.by_kind("issuancepolicy"):
        oid = as_str(policy.raw.get("oid")).casefold()
        link = as_str(policy.raw.get("grouplink"))
        if not oid or oid not in policies or not link:
            continue
        target_id = link.upper() if link.upper().startswith("S-") else link
        if target_id not in directory.nodes and link in directory.nodes:
            target_id = link
        group_name = names.get(target_id, target_id)
        shown = [names.get(principal, principal) for principal in holders]
        keys = _escalate(edges, holders, target_id, "ESC13", 2)
        severity = "critical" if target_id in tier0 else "high"
        findings.append(
            Finding(
                rule_id="ADCS_ESC13",
                severity=severity,
                object_key=template.label.casefold(),
                title=f"{rule.name}: {template.label}",
                summary=(
                    f"{', '.join(shown)} can enroll {template.label}, whose issuance policy links "
                    f"authentication to {group_name}."
                ),
                remediation=rule.remediation,
                attack=rule.attack,
                evidence={
                    "object": template.label,
                    "principals": shown,
                    "group": group_name,
                    "oid": oid,
                },
                source=template.source,
                edge_keys=keys,
            )
        )
    return edges, findings


def _esc14(directory: Directory, tier0: set[str], names: dict[str, str]) -> list[Finding]:
    _ = names
    findings: list[Finding] = []
    rule = RULE_BY_ID["ADCS_ESC14"]
    nodes = directory.by_kind("user") + directory.by_kind("computer")
    for node in nodes:
        weak = [
            value
            for value in as_str_list(node.raw.get("altsecurityidentities"))
            if _weak_mapping(value)
        ]
        if not weak:
            continue
        findings.append(
            Finding(
                rule_id="ADCS_ESC14",
                severity="high" if node.id in tier0 else "medium",
                object_key=node.label.casefold(),
                title=f"{rule.name}: {node.label}",
                summary=f"{node.label} has a subject-only or RFC822 altSecurityIdentities mapping.",
                remediation=rule.remediation,
                attack=rule.attack,
                evidence={"object": node.label, "mappings": weak},
                source=node.source,
            )
        )
    return findings


def _weak_mapping(value: str) -> bool:
    upper = value.strip().upper()
    if not upper.startswith("X509:"):
        return False
    if "<RFC822>" in upper:
        return True
    return (
        "<S>" in upper
        and "<SR>" not in upper
        and "<SKI>" not in upper
        and "<SHA1-PUKEY>" not in upper
    )
