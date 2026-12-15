"""In-memory directory, graph, and finding records."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Ace:
    principal: str
    right: str
    inherited: bool = False


@dataclass
class Node:
    id: str
    kind: str
    name: str
    sam: str = ""
    domain: str = ""
    dn: str = ""
    enabled: bool = True
    source: str = ""
    aces: list[Ace] = field(default_factory=list)
    members: list[str] = field(default_factory=list)
    primary_group: str | None = None
    allowed_to_delegate: list[str] = field(default_factory=list)
    allowed_to_act: list[str] = field(default_factory=list)
    unconstrained: bool = False
    trusted_to_auth: bool = False
    is_dc: bool = False
    no_preauth: bool = False
    spns: list[str] = field(default_factory=list)
    sid_history: list[str] = field(default_factory=list)
    owner: str | None = None
    created: datetime | None = None
    last_logon: datetime | None = None
    password_last_set: datetime | None = None
    gmsa: bool = False
    admin_count: bool = False
    highvalue: bool = False
    raw: dict[str, object] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return self.name or self.sam or self.id


@dataclass
class Directory:
    nodes: dict[str, Node] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    def add(self, node: Node) -> None:
        existing = self.nodes.get(node.id)
        if existing is None:
            self.nodes[node.id] = node
            return
        _merge(existing, node)

    def by_kind(self, kind: str) -> list[Node]:
        return [node for node in self.nodes.values() if node.kind == kind]


def _merge(into: Node, extra: Node) -> None:
    if not into.sam and extra.sam:
        into.sam = extra.sam
    if into.name == into.id and extra.name:
        into.name = extra.name
    if not into.dn and extra.dn:
        into.dn = extra.dn
    if not into.domain and extra.domain:
        into.domain = extra.domain
    if not into.source and extra.source:
        into.source = extra.source
    into.enabled = into.enabled and extra.enabled
    into.unconstrained = into.unconstrained or extra.unconstrained
    into.trusted_to_auth = into.trusted_to_auth or extra.trusted_to_auth
    into.is_dc = into.is_dc or extra.is_dc
    into.no_preauth = into.no_preauth or extra.no_preauth
    into.gmsa = into.gmsa or extra.gmsa
    into.admin_count = into.admin_count or extra.admin_count
    into.highvalue = into.highvalue or extra.highvalue
    if into.primary_group is None:
        into.primary_group = extra.primary_group
    if into.owner is None:
        into.owner = extra.owner
    if into.created is None:
        into.created = extra.created
    if extra.last_logon is not None and (
        into.last_logon is None or extra.last_logon > into.last_logon
    ):
        into.last_logon = extra.last_logon
    if into.password_last_set is None:
        into.password_last_set = extra.password_last_set
    _extend_unique(into.members, extra.members)
    _extend_unique(into.allowed_to_delegate, extra.allowed_to_delegate)
    _extend_unique(into.allowed_to_act, extra.allowed_to_act)
    _extend_unique(into.spns, extra.spns)
    _extend_unique(into.sid_history, extra.sid_history)
    seen = {(ace.principal, ace.right, ace.inherited) for ace in into.aces}
    for ace in extra.aces:
        key = (ace.principal, ace.right, ace.inherited)
        if key not in seen:
            into.aces.append(ace)
            seen.add(key)
    for raw_key, value in extra.raw.items():
        into.raw.setdefault(raw_key, value)


def _extend_unique(into: list[str], extra: list[str]) -> None:
    seen = set(into)
    for item in extra:
        if item not in seen:
            into.append(item)
            seen.add(item)


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    kind: str
    cost: int
    detail: str = ""

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (self.src, self.kind, self.dst, self.detail)


@dataclass(frozen=True)
class AttackRef:
    technique: str
    name: str
    tactic: str
    url: str


@dataclass
class Finding:
    rule_id: str
    severity: str
    object_key: str
    title: str
    summary: str
    remediation: str
    attack: AttackRef
    evidence: dict[str, object]
    source: str
    edge_keys: list[tuple[str, str, str, str]] = field(default_factory=list)
    paths_cut: int = 0


@dataclass(frozen=True)
class ResolvedPath:
    source: str
    target: str
    node_ids: tuple[str, ...]
    edge_kinds: tuple[str, ...]
    edge_details: tuple[str, ...]
    hops: int
    cost: int


@dataclass(frozen=True)
class ChokePoint:
    edge: Edge
    disconnects: int
    shortest_path_count: int


@dataclass
class AuditOptions:
    as_of: datetime
    stale_days: int = 90
    max_paths: int = 25
    fail_on: str = "high"
    include_defaults: bool = False


SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def object_key_for(name: str) -> str:
    return name.casefold()


def edge_object_key(edge: Edge, names: dict[str, str]) -> str:
    src = names.get(edge.src, edge.src)
    dst = names.get(edge.dst, edge.dst)
    return "|".join((src, edge.kind, dst, edge.detail)).casefold()
