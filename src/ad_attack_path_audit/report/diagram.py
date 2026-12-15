"""Text path diagrams. No Graphviz binary is required or invoked."""

from __future__ import annotations

from ad_attack_path_audit.audit import AuditResult
from ad_attack_path_audit.models import ResolvedPath
from ad_attack_path_audit.report.escape import dot_label, mermaid_label


def render_mermaid(result: AuditResult) -> str:
    lines = ["flowchart LR"]
    ids: dict[str, str] = {}
    if not result.likely_paths:
        lines.append("  empty[No path to Tier 0]")
        return "\n".join(lines) + "\n"
    for path in result.likely_paths:
        _append_path(lines, result, path, ids, mermaid=True)
    return "\n".join(lines) + "\n"


def render_dot(result: AuditResult) -> str:
    lines = ["digraph paths {", "  rankdir=LR;"]
    ids: dict[str, str] = {}
    if not result.likely_paths:
        lines.append('  empty [label="No path to Tier 0"];')
    else:
        for path in result.likely_paths:
            _append_path(lines, result, path, ids, mermaid=False)
    lines.append("}")
    return "\n".join(lines) + "\n"


def _append_path(
    lines: list[str],
    result: AuditResult,
    path: ResolvedPath,
    ids: dict[str, str],
    *,
    mermaid: bool,
) -> None:
    nodes = path.node_ids
    for index, (kind, detail) in enumerate(zip(path.edge_kinds, path.edge_details, strict=False)):
        left = nodes[index]
        right = nodes[index + 1]
        left_id = _ident(ids, left)
        right_id = _ident(ids, right)
        extra = f" ({detail})" if detail else ""
        label = f"{kind}{extra}"
        if mermaid:
            lines.append(f"  {left_id}[{mermaid_label(result.graph.label(left))}]")
            lines.append(f"  {right_id}[{mermaid_label(result.graph.label(right))}]")
            lines.append(f"  {left_id} -->|{mermaid_label(label)}| {right_id}")
        else:
            lines.append(f"  {left_id} [label={dot_label(result.graph.label(left))}];")
            lines.append(f"  {right_id} [label={dot_label(result.graph.label(right))}];")
            lines.append(f"  {left_id} -> {right_id} [label={dot_label(label)}];")


def _ident(ids: dict[str, str], node: str) -> str:
    existing = ids.get(node)
    if existing is not None:
        return existing
    token = f"n{len(ids) + 1}"
    ids[node] = token
    return token
