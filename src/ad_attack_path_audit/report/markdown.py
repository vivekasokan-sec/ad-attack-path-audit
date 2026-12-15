"""Remediation-first Markdown report."""

from __future__ import annotations

from collections import Counter

from ad_attack_path_audit.audit import AuditResult
from ad_attack_path_audit.constants import AUTHORIZED_USE
from ad_attack_path_audit.models import Finding, ResolvedPath
from ad_attack_path_audit.report.escape import (
    markdown_cell,
    markdown_code,
    markdown_text,
    markdown_value,
)
from ad_attack_path_audit.rules.catalog import RULES

_LIMITS = (
    "Deny and audit ACEs are not evaluated, so an allow that a deny would block is still reported. "
    "Tier 0 is computed from objects in the export plus well-known SIDs; a group that was not exported "
    "is invisible. Edge costs are a fixed ranking, not a probability. Interactive logon sessions are "
    "not treated as paths. Last-logon timestamps can lag by the domain's replication interval. "
    "ESC6 and ESC8 are reported only when the export contains CA registry or web-enrollment fields. "
    "ESC10, ESC11, ESC12, and ESC16 are out of scope for a directory export. ESC15 cannot see whether "
    "the November 2024 CA update is installed. Stock default ACEs from baseline stock-ad-1 are listed "
    "under Default but review and are not counted in the finding total or the exit code unless "
    "--include-defaults is set."
)


def render_markdown(result: AuditResult) -> str:
    lines: list[str] = [
        "# Active Directory attack-path audit",
        "",
        AUTHORIZED_USE,
        "",
        "## Dataset",
        "",
        f"- As of: {result.options.as_of.isoformat()}",
        f"- Stale window: {result.options.stale_days} days",
        f"- Objects: {len(result.directory.nodes)}",
        f"- Tier 0 objects: {len(result.graph.tier0)}",
        f"- Relationships: {len(result.graph.edges)}",
        f"- Principals with a path to Tier 0: {result.sources_with_paths}",
        "- Inputs: "
        + (
            ", ".join(markdown_text(source) for source in result.directory.sources)
            if result.directory.sources
            else "(in memory)"
        ),
        "",
        "## Summary",
        "",
    ]
    scored = [finding for finding in result.findings if finding.severity != "info"]
    defaults = [finding for finding in result.findings if finding.severity == "info"]
    counts = Counter(finding.severity for finding in scored)
    if not scored:
        lines.append("No findings at the checked severities.")
    else:
        lines.append(
            f"{len(scored)} findings: "
            + ", ".join(
                f"{counts[name]} {name}"
                for name in ("critical", "high", "medium", "low")
                if counts[name]
            )
            + "."
        )
    lines.extend(
        [
            "",
            "Work the table from the top. `paths cut` is how many principals lose every path to Tier 0 if that relationship is removed.",
            "",
        ]
    )
    lines.append("| Priority | Severity | Rule | Object | Paths cut |")
    lines.append("| --- | --- | --- | --- | --- |")
    for index, finding in enumerate(scored, start=1):
        lines.append(
            f"| {index} | {finding.severity} | {finding.rule_id} | {markdown_cell(finding.object_key)} | {finding.paths_cut} |"
        )
    if result.choke_approximated:
        lines.extend(
            [
                "",
                "Choke-point counts were limited to edges that already sit on a shortest path because the graph was large.",
            ]
        )
    lines.extend(["", "## Choke points", ""])
    if not result.chokes:
        lines.append("No relationship disconnects more than one principal.")
    else:
        lines.append("| Relationship | Principals disconnected | On shortest paths |")
        lines.append("| --- | --- | --- |")
        for choke in result.chokes:
            edge = choke.edge
            detail = f" ({markdown_cell(edge.detail)})" if edge.detail else ""
            lines.append(
                f"| {markdown_cell(result.graph.label(edge.src))} -{edge.kind}{detail}-> "
                f"{markdown_cell(result.graph.label(edge.dst))} "
                f"| {choke.disconnects} | {choke.shortest_path_count} |"
            )
    lines.extend(["", "## Paths to Tier 0", ""])
    if not result.likely_paths:
        lines.append("No enabled non-Tier-0 user or computer has a path to Tier 0 in this export.")
    else:
        lines.append(
            "The first path is the lowest-cost path. A second path is shown when fewer hops exist at a higher cost."
        )
        lines.append("")
        for path in result.likely_paths:
            lines.append(f"### {markdown_text(result.graph.label(path.source))}")
            lines.append("")
            lines.append(_format_path(result, path, "lowest cost"))
            short = result.shortest_paths.get(path.source)
            if short is not None and (short.hops, short.node_ids) != (path.hops, path.node_ids):
                lines.append("")
                lines.append(_format_path(result, short, "fewest hops"))
            lines.append("")
    lines.extend(["", "## Findings", ""])
    by_rule: dict[str, list[Finding]] = {rule.id: [] for rule in RULES}
    for finding in scored:
        by_rule.setdefault(finding.rule_id, []).append(finding)
    for rule in RULES:
        items = by_rule.get(rule.id, [])
        if not items:
            continue
        lines.append(f"### {rule.id}")
        lines.append("")
        lines.append(rule.summary)
        lines.append("")
        lines.append(f"ATT&CK: [{rule.attack.technique}]({rule.attack.url}) {rule.attack.name}.")
        lines.append("")
        lines.append(f"Remediation: {rule.remediation}")
        lines.append("")
        for finding in items:
            lines.append(
                f"- **{finding.severity}** {markdown_code(finding.object_key)} — {markdown_text(finding.summary)}"
            )
            if finding.evidence:
                rendered = ", ".join(
                    f"{markdown_text(key)}={markdown_value(value)}"
                    for key, value in finding.evidence.items()
                )
                lines.append(f"  Evidence: {rendered}")
        lines.append("")
    if defaults:
        lines.extend(["## Default but review", ""])
        lines.append(
            "These match stock baseline stock-ad-1. They are severity info, they do not change "
            "the exit code, and `ad-audit measure` does not count them. Pass `--include-defaults` "
            "to score them as findings. See docs/explained/default-ace-baseline.md."
        )
        lines.append("")
        for finding in defaults:
            entry = finding.evidence.get("baseline_entry", "")
            lines.append(
                f"- **info** {markdown_code(finding.object_key)} — {markdown_text(str(entry))}"
            )
        lines.append("")
    lines.extend(["## Limits", "", _LIMITS, ""])
    if result.warnings:
        lines.extend(["## Collection warnings", ""])
        for warning in result.warnings:
            lines.append(f"- {markdown_text(warning)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _format_path(result: AuditResult, path: ResolvedPath, label: str) -> str:
    steps: list[str] = []
    nodes = path.node_ids
    for index, (kind, detail) in enumerate(zip(path.edge_kinds, path.edge_details, strict=False)):
        extra = f" ({markdown_text(detail)})" if detail else ""
        steps.append(
            f"{markdown_text(result.graph.label(nodes[index]))} -{kind}{extra}-> "
            f"{markdown_text(result.graph.label(nodes[index + 1]))}"
        )
    body = "; ".join(steps)
    return f"- {label}: cost {path.cost}, {path.hops} hop(s). {body}"
