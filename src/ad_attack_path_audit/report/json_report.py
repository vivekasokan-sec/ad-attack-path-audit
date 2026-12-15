"""Machine-readable audit report."""

from __future__ import annotations

import json

from ad_attack_path_audit import __version__
from ad_attack_path_audit.audit import AuditResult
from ad_attack_path_audit.constants import AUTHORIZED_USE
from ad_attack_path_audit.models import ResolvedPath
from ad_attack_path_audit.rules.baseline import BASELINE_ID, BASELINE_VERSION


def render_json(result: AuditResult) -> str:
    payload: dict[str, object] = {
        "tool": "ad-attack-path-audit",
        "version": __version__,
        "authorized_use": AUTHORIZED_USE,
        "as_of": result.options.as_of.isoformat(),
        "stale_days": result.options.stale_days,
        "fail_on": result.options.fail_on,
        "inputs": list(result.directory.sources),
        "warnings": list(result.warnings),
        "summary": {
            "objects": len(result.directory.nodes),
            "tier0": len(result.graph.tier0),
            "edges": len(result.graph.edges),
            "sources_with_paths": result.sources_with_paths,
            "findings": sum(1 for finding in result.findings if finding.severity != "info"),
            "default_review": sum(1 for finding in result.findings if finding.severity == "info"),
            "baseline": BASELINE_ID,
            "baseline_version": BASELINE_VERSION,
            "choke_approximated": result.choke_approximated,
        },
        "findings": [
            {
                "priority": index,
                "rule": finding.rule_id,
                "severity": finding.severity,
                "object": finding.object_key,
                "title": finding.title,
                "summary": finding.summary,
                "remediation": finding.remediation,
                "paths_cut": finding.paths_cut,
                "attack": {
                    "technique": finding.attack.technique,
                    "name": finding.attack.name,
                    "tactic": finding.attack.tactic,
                    "url": finding.attack.url,
                },
                "evidence": finding.evidence,
                "source": finding.source,
            }
            for index, finding in enumerate(result.findings, start=1)
        ],
        "choke_points": [
            {
                "source": result.graph.label(choke.edge.src),
                "target": result.graph.label(choke.edge.dst),
                "kind": choke.edge.kind,
                "detail": choke.edge.detail,
                "disconnects": choke.disconnects,
                "on_shortest_paths": choke.shortest_path_count,
            }
            for choke in result.chokes
        ],
        "paths": [_path(result, path) for path in result.likely_paths],
    }
    return json.dumps(payload, indent=2) + "\n"


def _path(result: AuditResult, path: ResolvedPath) -> dict[str, object]:
    nodes = path.node_ids
    steps: list[dict[str, str]] = []
    for index, (kind, detail) in enumerate(zip(path.edge_kinds, path.edge_details, strict=False)):
        steps.append(
            {
                "from": result.graph.label(nodes[index]),
                "to": result.graph.label(nodes[index + 1]),
                "kind": kind,
                "detail": detail,
            }
        )
    short = result.shortest_paths.get(path.source)
    shortest: dict[str, object] | None = None
    if short is not None and (short.hops, short.node_ids) != (path.hops, path.node_ids):
        shortest = {
            "source": result.graph.label(short.source),
            "target": result.graph.label(short.target),
            "hops": short.hops,
            "cost": short.cost,
        }
    return {
        "source": result.graph.label(path.source),
        "target": result.graph.label(path.target),
        "hops": path.hops,
        "cost": path.cost,
        "steps": steps,
        "shortest": shortest,
    }
