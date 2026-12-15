"""Stock principals are Tier 0, and stock ACEs are informational."""

from tests.factory import computer, da, directory, domain, found, group, run, sid, template, user

from ad_attack_path_audit.audit import failing
from ad_attack_path_audit.constants import (
    BUILTIN_ACCOUNT_OPERATORS,
    ENTERPRISE_DOMAIN_CONTROLLERS,
    LOCAL_SYSTEM,
)
from ad_attack_path_audit.graph.build import is_control_principal, is_tier0_sid
from ad_attack_path_audit.measure import Label, score_audit
from ad_attack_path_audit.models import Ace, Node


def test_system_enterprise_dcs_and_domain_controllers_are_tier0() -> None:
    assert is_tier0_sid(LOCAL_SYSTEM)
    assert is_tier0_sid(ENTERPRISE_DOMAIN_CONTROLLERS)
    assert is_tier0_sid("essos.local-s-1-5-18")
    assert is_tier0_sid("ESSOS.LOCAL-S-1-5-9")
    dc = computer(1101, "viveka-dc", is_dc=True)
    state_nodes = directory(domain(), dc)
    from ad_attack_path_audit.graph.build import build_graph

    graph = build_graph(state_nodes)
    assert dc.id in graph.tier0
    assert is_control_principal(dc.id, graph.tier0)
    assert is_control_principal(LOCAL_SYSTEM, graph.tier0)


def test_system_writer_is_not_an_adcs_finding() -> None:
    holder = user(1130, "carol")
    writable = template("VivekaUser", ekus=["1.3.6.1.5.5.7.3.2"])
    writable.aces = [Ace(LOCAL_SYSTEM, "GenericAll"), Ace(holder.id, "Enroll")]
    result = run(domain(), da(), holder, writable)
    assert not any(item.rule_id == "ADCS_ESC4" for item in result.findings)


def test_account_operators_on_a_default_container_is_informational() -> None:
    carol = user(
        1103,
        "carol",
        dn="CN=carol,CN=Users,DC=viveka,DC=lab",
        aces=[Ace(BUILTIN_ACCOUNT_OPERATORS, "GenericAll")],
    )
    result = run(domain(), da(), group(BUILTIN_ACCOUNT_OPERATORS, "Account Operators"), carol)
    assert found(
        result,
        "DANGEROUS_ACE",
        "account operators@viveka.lab|GenericAll|carol@viveka.lab",
        "info",
    )
    assert not failing(result)
    score = score_audit(
        result,
        [Label("DANGEROUS_ACE", "nobody@viveka.lab", "medium", False)],
    )
    assert score.false_positives == 0
    assert score.unexpected == []
    promoted = run(
        domain(),
        da(),
        group(BUILTIN_ACCOUNT_OPERATORS, "Account Operators"),
        carol,
        include_defaults=True,
    )
    assert found(
        promoted,
        "DANGEROUS_ACE",
        "account operators@viveka.lab|GenericAll|carol@viveka.lab",
        "medium",
    )


def test_account_operators_genericall_is_the_class_default_in_any_ou() -> None:
    custom = user(
        1115,
        "fiona",
        dn="CN=fiona,OU=Staff,DC=viveka,DC=lab",
        aces=[
            Ace(BUILTIN_ACCOUNT_OPERATORS, "GenericAll"),
            Ace(BUILTIN_ACCOUNT_OPERATORS, "WriteDacl"),
        ],
    )
    result = run(domain(), da(), group(BUILTIN_ACCOUNT_OPERATORS, "Account Operators"), custom)
    assert found(
        result,
        "DANGEROUS_ACE",
        "account operators@viveka.lab|GenericAll|fiona@viveka.lab",
        "info",
    )
    assert found(
        result,
        "DANGEROUS_ACE",
        "account operators@viveka.lab|WriteDacl|fiona@viveka.lab",
        "medium",
    )


def test_a_non_operator_genericall_in_users_stays_critical_on_tier0() -> None:
    admin = user(500, "administrator", dn="CN=Administrator,CN=Users,DC=viveka,DC=lab")
    fiona = user(1115, "fiona")
    admin.aces = [Ace(fiona.id, "GenericAll")]
    result = run(domain(), da(), admin, fiona)
    assert found(
        result,
        "DANGEROUS_ACE",
        "fiona@viveka.lab|GenericAll|administrator@viveka.lab",
        "critical",
    )


def test_prefixed_builtin_sid_matches_the_baseline() -> None:
    carol = user(1103, "carol", dn="CN=carol,CN=Users,DC=essos,DC=local")
    carol.aces = [Ace("essos.local-s-1-5-32-548", "GenericAll")]
    operators = group("essos.local-s-1-5-32-548", "Account Operators")
    result = run(domain(), da(), operators, carol)
    assert any(
        item.severity == "info" and item.evidence.get("baseline_entry") == "ao-genericall-default"
        for item in result.findings
    )


def test_dns_and_key_defaults_are_informational() -> None:
    dns_admins = Node(
        id=sid(1101),
        kind="group",
        name="DnsAdmins@viveka.lab",
        sam="DnsAdmins",
        domain="viveka.lab",
    )
    zone = Node(
        id="dns:microsoft",
        kind="container",
        name="CN=MicrosoftDNS,CN=System,DC=viveka,DC=lab",
        dn="CN=MicrosoftDNS,CN=System,DC=viveka,DC=lab",
        domain="viveka.lab",
        aces=[Ace(dns_admins.id, "WriteDacl"), Ace(ENTERPRISE_DOMAIN_CONTROLLERS, "WriteDacl")],
    )
    keys = Node(
        id="keys",
        kind="container",
        name="CN=Keys,DC=viveka,DC=lab",
        dn="CN=Keys,DC=viveka,DC=lab",
        domain="viveka.lab",
        aces=[
            Ace(sid(526), "GenericAll"),
            Ace(sid(527), "GenericAll"),
            Ace(ENTERPRISE_DOMAIN_CONTROLLERS, "GenericAll"),
        ],
    )
    result = run(domain(), da(), dns_admins, zone, keys)
    entries = {
        item.evidence.get("baseline_entry") for item in result.findings if item.severity == "info"
    }
    assert entries == {
        "dnsadmins-microsoftdns",
        "enterprise-dc-keys-or-dns",
        "key-admins-keys",
    }
    assert not failing(result)
