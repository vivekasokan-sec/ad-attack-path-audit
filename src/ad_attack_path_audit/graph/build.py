"""Turn a directory snapshot into explicit privilege and attack edges."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from ad_attack_path_audit.constants import (
    DANGEROUS_RIGHTS,
    EDGE_COSTS,
    IGNORED_PRINCIPALS,
    PRIVILEGED_GROUP_NAMES,
    PRIVILEGED_RIDS,
    PRIVILEGED_SIDS,
    TIER0_GROUP_NAMES,
    TIER0_RIDS,
    TIER0_SIDS,
)
from ad_attack_path_audit.models import Directory, Edge, Node
from ad_attack_path_audit.util import embedded_sid, group_label, rid_of


@dataclass
class GraphState:
    directory: Directory
    edges: list[Edge] = field(default_factory=list)
    tier0: set[str] = field(default_factory=set)
    privileged: set[str] = field(default_factory=set)
    names: dict[str, str] = field(default_factory=dict)

    def label(self, identifier: str) -> str:
        return self.names.get(identifier, identifier)


def build_graph(directory: Directory, *, include_defaults: bool = False) -> GraphState:
    state = GraphState(directory=directory)
    for node in directory.nodes.values():
        state.names[node.id] = node.label
    membership = _membership_edges(directory)
    state.edges.extend(membership)
    members = _members_of(membership)
    state.tier0 = _close_tier0(directory, members)
    state.privileged = _close_privileged(directory, members, state.tier0)
    state.edges.extend(_attack_edges(directory, state.tier0, include_defaults=include_defaults))
    return state


def is_tier0_sid(sid: str) -> bool:
    canonical = embedded_sid(sid)
    if canonical in TIER0_SIDS:
        return True
    rid = rid_of(canonical)
    return rid in TIER0_RIDS


def is_privileged_sid(sid: str) -> bool:
    canonical = embedded_sid(sid)
    if canonical in PRIVILEGED_SIDS or is_tier0_sid(canonical):
        return True
    rid = rid_of(canonical)
    return rid in PRIVILEGED_RIDS


def is_control_principal(sid: str, tier0: set[str]) -> bool:
    """True for Tier 0 and for principals that are not an outsider.

    SYSTEM (S-1-5-18), Enterprise Domain Controllers (S-1-5-9), and every
    domain controller computer are Tier 0. Creator Owner and Principal Self
    are ignored in every check as well.
    """
    if sid in tier0 or sid in IGNORED_PRINCIPALS:
        return True
    canonical = embedded_sid(sid)
    return canonical in tier0 or canonical in IGNORED_PRINCIPALS or is_tier0_sid(canonical)


def resolve_delegation_target(token: str, directory: Directory) -> str | None:
    if token.upper().startswith("S-"):
        identifier = token.upper()
        return identifier if identifier in directory.nodes else identifier
    host = _spn_host(token)
    if host is None:
        return None
    host_key = host.casefold()
    short = host_key.split(".", 1)[0]
    exact: list[str] = []
    shorts: list[str] = []
    for node in directory.by_kind("computer"):
        dns = str(node.raw.get("dnshostname") or "").casefold()
        if host_key in {dns, node.name.casefold()}:
            exact.append(node.id)
        elif node.sam.casefold().rstrip("$") == short:
            shorts.append(node.id)
    if exact:
        return exact[0]
    if len(shorts) == 1:
        return shorts[0]
    return None


def _spn_host(spn: str) -> str | None:
    if "/" not in spn:
        return None
    host = spn.split("/", 1)[1].split("/", 1)[0].split(":", 1)[0].strip()
    return host or None


def _membership_edges(directory: Directory) -> list[Edge]:
    edges: list[Edge] = []
    seen: set[tuple[str, str]] = set()

    def add(member: str, group: str) -> None:
        if not member or not group or member == group:
            return
        key = (member, group)
        if key in seen:
            return
        seen.add(key)
        edges.append(Edge(member, group, "MemberOf", EDGE_COSTS["MemberOf"]))

    for node in directory.nodes.values():
        for member in node.members:
            add(member, node.id)
        if node.primary_group:
            add(node.id, node.primary_group)
    return edges


def _members_of(edges: list[Edge]) -> dict[str, list[str]]:
    members: dict[str, list[str]] = defaultdict(list)
    for edge in edges:
        if edge.kind == "MemberOf":
            members[edge.dst].append(edge.src)
    return members


def _expand(seeds: set[str], members: dict[str, list[str]]) -> set[str]:
    seen = set(seeds)
    stack = list(seeds)
    while stack:
        current = stack.pop()
        for member in members.get(current, []):
            if member not in seen:
                seen.add(member)
                stack.append(member)
    return seen


def _close_tier0(directory: Directory, members: dict[str, list[str]]) -> set[str]:
    seeds: set[str] = set()
    for node in directory.nodes.values():
        if _tier0_seed(node):
            seeds.add(node.id)
    tier0 = _expand(seeds, members)
    changed = True
    while changed:
        changed = False
        for node in directory.nodes.values():
            if node.id in tier0:
                continue
            if any(sid in tier0 or is_tier0_sid(sid) for sid in node.sid_history):
                tier0.add(node.id)
                changed = True
        if changed:
            tier0 = _expand(tier0, members)
    return tier0


def _tier0_seed(node: Node) -> bool:
    if node.highvalue or is_tier0_sid(node.id):
        return True
    if node.kind == "domain" or node.kind == "enterpriseca" or node.is_dc:
        return True
    if node.kind == "group" and group_label(node.name, node.sam) in TIER0_GROUP_NAMES:
        return True
    return rid_of(node.id) in {500, 502}


def _close_privileged(
    directory: Directory, members: dict[str, list[str]], tier0: set[str]
) -> set[str]:
    seeds = set(tier0)
    for node in directory.nodes.values():
        if is_privileged_sid(node.id):
            seeds.add(node.id)
        if node.kind == "group" and group_label(node.name, node.sam) in PRIVILEGED_GROUP_NAMES:
            seeds.add(node.id)
    privileged = _expand(seeds, members)
    for node in directory.nodes.values():
        if any(sid in privileged or is_privileged_sid(sid) for sid in node.sid_history):
            privileged.add(node.id)
    return _expand(privileged, members)


def _attack_edges(directory: Directory, tier0: set[str], *, include_defaults: bool) -> list[Edge]:
    from ad_attack_path_audit.rules.baseline import stock_baseline

    edges: list[Edge] = []

    def add(src: str, dst: str, kind: str, *, cost: int | None = None, detail: str = "") -> None:
        if not src or not dst or src == dst:
            return
        if is_control_principal(src, tier0):
            return
        target = directory.nodes.get(dst)
        if (
            not include_defaults
            and target is not None
            and stock_baseline(directory, src, kind, target) is not None
        ):
            return
        edges.append(Edge(src, dst, kind, EDGE_COSTS[kind] if cost is None else cost, detail))

    for node in directory.nodes.values():
        paired: dict[str, set[str]] = defaultdict(set)
        for ace in node.aces:
            if ace.right in {"GetChanges", "GetChangesAll"} and node.kind == "domain":
                paired[ace.principal].add(ace.right)
                continue
            if ace.right in {
                "Enroll",
                "AutoEnroll",
                "GetChanges",
                "GetChangesAll",
                "GetChangesInFilteredSet",
            }:
                continue
            if ace.right not in DANGEROUS_RIGHTS and ace.right not in {
                "ManageCA",
                "ManageCertificates",
            }:
                continue
            add(ace.principal, node.id, ace.right)
        for principal, rights in paired.items():
            if {"GetChanges", "GetChangesAll"} <= rights:
                add(principal, node.id, "DCSync")
        if node.owner and node.owner not in {node.id, *IGNORED_PRINCIPALS}:
            add(node.owner, node.id, "Owns")
        admins = node.raw.get("local_admins")
        if isinstance(admins, list):
            for principal in admins:
                if isinstance(principal, str):
                    add(principal, node.id, "AdminTo")
        for principal in node.allowed_to_act:
            add(principal, node.id, "AllowedToAct")
        if not node.enabled:
            continue
        for token in node.allowed_to_delegate:
            target = resolve_delegation_target(token, directory)
            if target is None or target not in tier0:
                continue
            cost = 3 if node.trusted_to_auth else 5
            detail = "protocol-transition" if node.trusted_to_auth else "existing-authentication"
            add(node.id, target, "AllowedToDelegate", cost=cost, detail=detail)
    return edges
