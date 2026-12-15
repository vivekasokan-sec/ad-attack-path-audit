"""Small in-memory directories for rule tests."""

from __future__ import annotations

from datetime import UTC, datetime

from ad_attack_path_audit.audit import AuditResult, audit_directory
from ad_attack_path_audit.models import Ace, AuditOptions, Directory, Node

DOMAIN = "S-1-5-21-1000000001-1000000002-1000000003"
AS_OF = datetime(2026, 6, 1, tzinfo=UTC)
RECENT = datetime(2026, 5, 20, tzinfo=UTC)


def sid(rid: int) -> str:
    return f"{DOMAIN}-{rid}"


def user(rid: int, name: str, **overrides: object) -> Node:
    values: dict[str, object] = {
        "id": sid(rid),
        "kind": "user",
        "name": f"{name}@viveka.lab",
        "sam": name,
        "domain": "viveka.lab",
        "enabled": True,
        "created": datetime(2020, 1, 1, tzinfo=UTC),
        "last_logon": RECENT,
    }
    values.update(overrides)
    return Node(**values)  # type: ignore[arg-type]


def group(rid: int | str, name: str, members: list[str] | None = None, **overrides: object) -> Node:
    identifier = rid if isinstance(rid, str) else sid(rid)
    values: dict[str, object] = {
        "id": identifier,
        "kind": "group",
        "name": f"{name}@viveka.lab",
        "sam": name,
        "domain": "viveka.lab",
        "members": members or [],
    }
    values.update(overrides)
    return Node(**values)  # type: ignore[arg-type]


def computer(rid: int, name: str, **overrides: object) -> Node:
    values: dict[str, object] = {
        "id": sid(rid),
        "kind": "computer",
        "name": f"{name}.viveka.lab",
        "sam": f"{name}$",
        "domain": "viveka.lab",
        "enabled": True,
    }
    values.update(overrides)
    return Node(**values)  # type: ignore[arg-type]


def template(name: str, **raw: object) -> Node:
    body: dict[str, object] = {
        "templatename": name,
        "requiresmanagerapproval": False,
        "authorizedsignatures": 0,
        "schemaversion": 2,
        "enrolleesuppliessubject": False,
        "ekus": ["1.3.6.1.5.5.7.3.2"],
    }
    body.update(raw)
    return Node(
        id=f"template:{name.casefold()}",
        kind="certtemplate",
        name=f"{name}@viveka.lab",
        domain="viveka.lab",
        raw=body,
    )


def directory(*nodes: Node) -> Directory:
    collected = Directory()
    for node in nodes:
        collected.add(node)
    return collected


def run(*nodes: Node, **options: object) -> AuditResult:
    values: dict[str, object] = {"as_of": AS_OF, "fail_on": "none"}
    values.update(options)
    return audit_directory(directory(*nodes), AuditOptions(**values))  # type: ignore[arg-type]


def da() -> Node:
    return group(512, "Domain Admins")


def domain() -> Node:
    return Node(id=DOMAIN, kind="domain", name="viveka.lab", domain="viveka.lab")


def found(result: AuditResult, rule: str, obj: str, severity: str) -> bool:
    return any(
        item.rule_id == rule and item.object_key == obj.casefold() and item.severity == severity
        for item in result.findings
    )


def enroll(principal: str) -> Ace:
    return Ace(principal, "Enroll")
