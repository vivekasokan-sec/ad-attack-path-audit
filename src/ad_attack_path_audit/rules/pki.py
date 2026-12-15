"""Shared certificate-template predicates."""

from __future__ import annotations

from ad_attack_path_audit.constants import (
    AUTH_EKUS,
    CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
    CT_FLAG_NO_SECURITY_EXTENSION,
    CT_FLAG_PEND_ALL_REQUESTS,
    EKU_ANY_PURPOSE,
    EKU_ENROLLMENT_AGENT,
)
from ad_attack_path_audit.graph.build import is_control_principal
from ad_attack_path_audit.models import Directory, Node
from ad_attack_path_audit.util import as_bool, as_int, as_str, as_str_list, rid_of


def is_pki_object(node: Node) -> bool:
    if node.kind in {"certtemplate", "enterpriseca", "ntauthstore", "rootca", "aiaca"}:
        return True
    if node.kind in {"container", "ou"}:
        text = f"{node.dn} {node.name}".casefold()
        return (
            "public key services" in text
            or "certificate templates" in text
            or "ntauthcertificates" in text
        )
    return False


def template_names(node: Node) -> set[str]:
    names = {node.name.split("@", 1)[0].casefold()}
    for key in ("templatename", "cn", "displayname"):
        value = as_str(node.raw.get(key))
        if value:
            names.add(value.casefold())
    if node.sam:
        names.add(node.sam.casefold())
    return {name for name in names if name}


def published(template: Node, directory: Directory) -> bool:
    authorities = directory.by_kind("enterpriseca")
    if not authorities:
        return True
    names = template_names(template)
    for ca in authorities:
        if not ca.enabled:
            continue
        listed = {item.casefold() for item in as_str_list(ca.raw.get("certificatetemplates"))}
        if names & listed:
            return True
    return False


def supplies_subject(node: Node) -> bool | None:
    explicit = as_bool(node.raw.get("enrolleesuppliessubject"))
    if explicit is not None:
        return explicit
    flag = as_int(node.raw.get("certificatenameflag"))
    if flag is None:
        return None
    return (flag & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT) != 0


def manager_approval(node: Node) -> bool | None:
    explicit = as_bool(node.raw.get("requiresmanagerapproval"))
    if explicit is not None:
        return explicit
    flag = as_int(node.raw.get("enrollmentflag"))
    if flag is None:
        return None
    return (flag & CT_FLAG_PEND_ALL_REQUESTS) != 0


def authorized_signatures(node: Node) -> int | None:
    return as_int(node.raw.get("authorizedsignatures"))


def no_security_extension(node: Node) -> bool | None:
    explicit = as_bool(node.raw.get("nosecurityextension"))
    if explicit is not None:
        return explicit
    flag = as_int(node.raw.get("enrollmentflag"))
    if flag is None:
        return None
    return (flag & CT_FLAG_NO_SECURITY_EXTENSION) != 0


def schema_version(node: Node) -> int | None:
    return as_int(node.raw.get("schemaversion"))


def effective_ekus(node: Node) -> list[str] | None:
    explicit = as_str_list(node.raw.get("effectiveekus"))
    if explicit:
        return explicit
    ekus = as_str_list(node.raw.get("ekus"))
    application = as_str_list(node.raw.get("certificateapplicationpolicy"))
    version = schema_version(node)
    if "effectiveekus" in node.raw and not explicit:
        return []
    if version == 1 and ekus:
        return ekus
    if application:
        return application
    if ekus:
        return ekus
    if "ekus" in node.raw or "certificateapplicationpolicy" in node.raw:
        return []
    return None


def authentication_enabled(node: Node) -> bool | None:
    explicit = as_bool(node.raw.get("authenticationenabled"))
    if explicit is not None:
        return explicit
    ekus = effective_ekus(node)
    if ekus is None:
        return None
    if not ekus:
        return True
    return any(item in AUTH_EKUS for item in ekus)


def any_purpose(node: Node) -> bool | None:
    ekus = effective_ekus(node)
    if ekus is None:
        return None
    return not ekus or EKU_ANY_PURPOSE in ekus


def enroll_agents(node: Node) -> bool:
    ekus = effective_ekus(node) or []
    return EKU_ENROLLMENT_AGENT in ekus


def low_priv_enroll(node: Node, tier0: set[str]) -> list[str]:
    found: list[str] = []
    for ace in node.aces:
        if ace.right not in {"Enroll", "AutoEnroll"}:
            continue
        if is_control_principal(ace.principal, tier0):
            continue
        if ace.principal not in found:
            found.append(ace.principal)
    return found


def anchor_for(node: Node, directory: Directory) -> str | None:
    domain = node.domain.casefold()
    for group in directory.by_kind("group"):
        if rid_of(group.id) == 512 and (not domain or group.domain.casefold() == domain):
            return group.id
    for domain_node in directory.by_kind("domain"):
        if (
            not domain
            or domain_node.domain.casefold() == domain
            or domain_node.name.casefold() == domain
        ):
            return domain_node.id
    return None


def open_template(node: Node) -> bool:
    """True when approval, signature, and publication evidence says the template is issuable."""
    approval = manager_approval(node)
    signatures = authorized_signatures(node)
    return approval is False and signatures == 0
