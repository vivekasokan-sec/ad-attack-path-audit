"""Run every check and attach path context to the findings."""

from __future__ import annotations

from dataclasses import dataclass, field

from ad_attack_path_audit.graph.analyze import choke_points, likely_and_shortest
from ad_attack_path_audit.graph.build import GraphState, build_graph
from ad_attack_path_audit.models import (
    SEVERITY_RANK,
    AuditOptions,
    ChokePoint,
    Directory,
    Finding,
    ResolvedPath,
)
from ad_attack_path_audit.rules.access import access_findings, dcsync_findings
from ad_attack_path_audit.rules.adcs import adcs_edges_and_findings
from ad_attack_path_audit.rules.delegation import delegation_findings
from ad_attack_path_audit.rules.hygiene import choke_findings, stale_findings
from ad_attack_path_audit.rules.kerberos import kerberos_findings


@dataclass
class AuditResult:
    directory: Directory
    graph: GraphState
    findings: list[Finding]
    likely_paths: list[ResolvedPath]
    shortest_paths: dict[str, ResolvedPath]
    chokes: list[ChokePoint]
    options: AuditOptions
    sources_with_paths: int
    choke_approximated: bool
    warnings: list[str] = field(default_factory=list)


def audit_directory(directory: Directory, options: AuditOptions) -> AuditResult:
    graph = build_graph(directory, include_defaults=options.include_defaults)
    extra_edges, adcs = adcs_edges_and_findings(directory, graph.tier0, graph.names)
    graph.edges.extend(extra_edges)
    sources = [
        node.id
        for node in directory.nodes.values()
        if node.enabled and node.kind in {"user", "computer"} and node.id not in graph.tier0
    ]
    likely, shortest = likely_and_shortest(graph.edges, sources, graph.tier0)
    chokes, approximated = choke_points(graph.edges, sources, graph.tier0, shortest)
    reaches = set(likely) | set(shortest)
    findings = [
        *adcs,
        *kerberos_findings(graph, reaches),
        *delegation_findings(graph),
        *access_findings(graph, include_defaults=options.include_defaults),
        *dcsync_findings(graph),
        *stale_findings(graph, as_of=options.as_of, stale_days=options.stale_days),
    ]
    cuts = {choke.edge.key: choke.disconnects for choke in chokes}
    for finding in findings:
        if finding.edge_keys:
            finding.paths_cut = max(
                finding.paths_cut, max(cuts.get(key, 0) for key in finding.edge_keys)
            )
    findings.extend(choke_findings(graph, chokes))
    findings.sort(
        key=lambda item: (
            -item.paths_cut,
            SEVERITY_RANK[item.severity],
            item.rule_id,
            item.object_key,
        )
    )
    ordered = sorted(
        likely.values(), key=lambda path: (path.cost, path.hops, graph.label(path.source))
    )
    return AuditResult(
        directory=directory,
        graph=graph,
        findings=findings,
        likely_paths=ordered[: options.max_paths],
        shortest_paths=shortest,
        chokes=[choke for choke in chokes if choke.disconnects >= 2][:10],
        options=options,
        sources_with_paths=len(reaches),
        choke_approximated=approximated,
        warnings=list(directory.warnings),
    )


def failing(result: AuditResult) -> bool:
    threshold = result.options.fail_on
    if threshold == "none":
        return False
    minimum = SEVERITY_RANK[threshold]
    return any(SEVERITY_RANK[finding.severity] <= minimum for finding in result.findings)
