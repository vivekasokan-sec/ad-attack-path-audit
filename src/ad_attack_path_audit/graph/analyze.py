"""Shortest paths, lowest-cost paths, and edges whose removal disconnects them."""

from __future__ import annotations

from collections import defaultdict, deque

import networkx as nx

from ad_attack_path_audit.constants import CHOKE_EXACT_EDGE_LIMIT
from ad_attack_path_audit.models import ChokePoint, Edge, ResolvedPath

_SINK = "__tier0_sink__"


def likely_and_shortest(
    edges: list[Edge],
    sources: list[str],
    targets: set[str],
) -> tuple[dict[str, ResolvedPath], dict[str, ResolvedPath]]:
    likely = _paths(edges, sources, targets, weighted=True)
    shortest = _paths(edges, sources, targets, weighted=False)
    return likely, shortest


def choke_points(
    edges: list[Edge],
    sources: list[str],
    targets: set[str],
    shortest: dict[str, ResolvedPath],
) -> tuple[list[ChokePoint], bool]:
    """Return bridge edges and whether the disconnect count was approximated."""
    if not sources or not targets:
        return [], False
    reaching = _can_reach(edges, targets)
    live_sources = [source for source in sources if source in reaching]
    if not live_sources:
        return [], False
    on_shortest: dict[tuple[str, str, str, str], int] = defaultdict(int)
    for path in shortest.values():
        nodes = path.node_ids
        for index, (kind, detail) in enumerate(
            zip(path.edge_kinds, path.edge_details, strict=False)
        ):
            on_shortest[(nodes[index], kind, nodes[index + 1], detail)] += 1
    candidates = [
        edge
        for edge in edges
        if edge.src in reaching and edge.dst in reaching and edge.src != edge.dst
    ]
    approximate = False
    if len(candidates) > CHOKE_EXACT_EDGE_LIMIT:
        approximate = True
        candidates = [edge for edge in candidates if edge.key in on_shortest]
    base = len(live_sources)
    found: list[ChokePoint] = []
    seen: set[tuple[str, str, str, str]] = set()
    for edge in candidates:
        if edge.key in seen:
            continue
        seen.add(edge.key)
        still = _can_reach(edges, targets, skip=edge.key)
        disconnects = base - sum(1 for source in live_sources if source in still)
        if disconnects <= 0:
            continue
        found.append(ChokePoint(edge, disconnects, on_shortest.get(edge.key, 0)))
    found.sort(
        key=lambda item: (
            -item.disconnects,
            -item.shortest_path_count,
            item.edge.kind,
            item.edge.src,
        )
    )
    return found, approximate


def _paths(
    edges: list[Edge],
    sources: list[str],
    targets: set[str],
    *,
    weighted: bool,
) -> dict[str, ResolvedPath]:
    if not targets or not sources:
        return {}
    graph = _nx_graph(edges, weighted=weighted)
    for target in targets:
        graph.add_node(target)
        graph.add_edge(target, _SINK, weight=0, kind="sink", detail="", cost=0)
    if _SINK not in graph:
        return {}
    _lengths, raw_paths = nx.single_source_dijkstra(
        graph.reverse(copy=True), _SINK, weight="weight"
    )
    resolved: dict[str, ResolvedPath] = {}
    source_set = set(sources)
    for node_id, rev_path in raw_paths.items():
        if node_id not in source_set or len(rev_path) < 3:
            continue
        forward = list(reversed(rev_path[1:]))
        kinds: list[str] = []
        details: list[str] = []
        cost = 0
        for left, right in zip(forward, forward[1:], strict=False):
            data = graph[left][right]
            kinds.append(str(data["kind"]))
            details.append(str(data["detail"]))
            cost += int(data["cost"])
        resolved[node_id] = ResolvedPath(
            source=node_id,
            target=forward[-1],
            node_ids=tuple(forward),
            edge_kinds=tuple(kinds),
            edge_details=tuple(details),
            hops=len(forward) - 1,
            cost=cost,
        )
    return resolved


def _nx_graph(edges: list[Edge], *, weighted: bool) -> nx.DiGraph:
    best: dict[tuple[str, str], Edge] = {}
    for edge in edges:
        pair = (edge.src, edge.dst)
        current = best.get(pair)
        if current is None or (edge.cost, edge.kind, edge.detail) < (
            current.cost,
            current.kind,
            current.detail,
        ):
            best[pair] = edge
    graph: nx.DiGraph = nx.DiGraph()
    for edge in best.values():
        graph.add_edge(
            edge.src,
            edge.dst,
            weight=edge.cost if weighted else 1,
            kind=edge.kind,
            detail=edge.detail,
            cost=edge.cost,
        )
    return graph


def _can_reach(
    edges: list[Edge],
    targets: set[str],
    *,
    skip: tuple[str, str, str, str] | None = None,
) -> set[str]:
    reverse: dict[str, list[str]] = defaultdict(list)
    for edge in edges:
        if skip is not None and edge.key == skip:
            continue
        reverse[edge.dst].append(edge.src)
    seen: set[str] = set()
    queue: deque[str] = deque()
    for target in targets:
        if target not in seen:
            seen.add(target)
            queue.append(target)
    while queue:
        current = queue.popleft()
        for source in reverse.get(current, []):
            if source not in seen:
                seen.add(source)
                queue.append(source)
    return seen
