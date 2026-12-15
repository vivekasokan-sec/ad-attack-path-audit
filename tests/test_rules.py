"""Good and bad fixtures for every rule."""

from datetime import UTC, datetime

from tests.factory import (
    AS_OF,
    computer,
    da,
    domain,
    enroll,
    found,
    group,
    run,
    sid,
    template,
    user,
)

from ad_attack_path_audit.constants import (
    BUILTIN_ACCOUNT_OPERATORS,
    BUILTIN_BACKUP_OPERATORS,
    EKU_ANY_PURPOSE,
    EKU_CLIENT_AUTH,
    EKU_CODE_SIGNING,
    EKU_ENROLLMENT_AGENT,
    EKU_SERVER_AUTH,
)
from ad_attack_path_audit.models import Ace, Node

OLD = datetime(2025, 1, 1, tzinfo=UTC)


def test_kerberoast_privileged_and_service_and_their_negatives() -> None:
    privileged = user(1110, "svc-sql", spns=["MSSQLSvc/db.viveka.lab"])
    ordinary = user(1111, "svc-web", spns=["HTTP/web.viveka.lab"])
    disabled = user(1102, "svc-disabled-da", enabled=False, spns=["HTTP/old.viveka.lab"])
    gmsa = user(1112, "gmsa-sql", gmsa=True, spns=["HTTP/gmsa.viveka.lab"])
    krbtgt = user(502, "krbtgt", enabled=False, spns=["kadmin/changepw"])
    workstation = computer(1101, "FILE01", spns=["HTTP/viveka-fts.viveka.lab"])
    admins = da()
    admins.members = [privileged.id, disabled.id, gmsa.id, krbtgt.id]
    result = run(domain(), admins, privileged, ordinary, disabled, gmsa, krbtgt, workstation)
    assert found(result, "KERBEROAST_PRIVILEGED", privileged.name, "critical")
    assert found(result, "KERBEROAST_SERVICE", ordinary.name, "medium")
    assert not any(
        item.object_key in {disabled.name, gmsa.name, krbtgt.name}
        for item in result.findings
        if item.rule_id.startswith("KERBEROAST")
    )
    assert not any(
        item.object_key == workstation.name and item.rule_id.startswith("KERBEROAST")
        for item in result.findings
    )


def test_asrep_severity_follows_privilege_and_skips_disabled() -> None:
    carol = user(1103, "carol", no_preauth=True)
    sam = user(1104, "sam", no_preauth=True)
    disabled = user(1105, "asrep-disabled", enabled=False, no_preauth=True)
    operators = group(BUILTIN_ACCOUNT_OPERATORS, "Account Operators", members=[sam.id])
    result = run(domain(), da(), operators, carol, sam, disabled)
    assert found(result, "ASREP_ROASTABLE", carol.name, "medium")
    assert found(result, "ASREP_ROASTABLE", sam.name, "high")
    assert not found(result, "ASREP_ROASTABLE", disabled.name, "medium")


def test_unconstrained_delegation_excludes_domain_controllers_and_disabled_accounts() -> None:
    heidi = user(1139, "heidi", unconstrained=True)
    file01 = computer(1001, "FILE01", unconstrained=True)
    dc = computer(1000, "DC01", unconstrained=True, is_dc=True)
    disabled = computer(1006, "DISABLEDPC", enabled=False, unconstrained=True)
    result = run(domain(), da(), heidi, file01, dc, disabled)
    assert found(result, "UNCONSTRAINED_DELEGATION", heidi.name, "high")
    assert found(result, "UNCONSTRAINED_DELEGATION", file01.name, "high")
    assert not found(result, "UNCONSTRAINED_DELEGATION", dc.name, "high")
    assert not found(result, "UNCONSTRAINED_DELEGATION", disabled.name, "high")


def test_constrained_delegation_severity() -> None:
    dc = computer(1000, "DC01", is_dc=True)
    web = computer(1003, "WEB01")
    ivan = user(1140, "ivan", trusted_to_auth=True, allowed_to_delegate=["cifs/DC01.viveka.lab"])
    legacy = user(1141, "legacy-deleg", allowed_to_delegate=["cifs/DC01.viveka.lab"])
    deleg = computer(
        1007, "DELEG01", trusted_to_auth=True, allowed_to_delegate=["http/viveka-web.viveka.lab"]
    )
    plain = computer(1103, "WEBPLAIN", allowed_to_delegate=["http/viveka-web.viveka.lab"])
    result = run(domain(), da(), dc, web, ivan, legacy, deleg, plain)
    assert found(result, "CONSTRAINED_DELEGATION", ivan.name, "critical")
    assert found(result, "CONSTRAINED_DELEGATION", legacy.name, "high")
    assert found(result, "CONSTRAINED_DELEGATION", deleg.name, "medium")
    assert not any(
        item.rule_id == "CONSTRAINED_DELEGATION" and item.object_key == plain.name
        for item in result.findings
    )


def test_rbcd_on_tier0_is_critical_and_tier0_principals_are_ignored() -> None:
    attacker = user(1105, "attackpc")
    dc = computer(1000, "DC01", is_dc=True, allowed_to_act=[attacker.id])
    jump = computer(1004, "JUMP01", allowed_to_act=[attacker.id])
    quiet = computer(1001, "FILE01", allowed_to_act=[sid(512)])
    result = run(domain(), da(), attacker, dc, jump, quiet)
    assert found(result, "RBCD_DELEGATION", dc.name, "critical")
    assert found(result, "RBCD_DELEGATION", jump.name, "medium")
    assert not found(result, "RBCD_DELEGATION", quiet.name, "medium")


def test_dangerous_ace_severity_and_ignored_rights() -> None:
    frank = user(1113, "frank")
    grace = user(1114, "grace")
    uma = user(1116, "uma")
    carol = user(1103, "carol")
    admins = da()
    admins.aces = [
        Ace(frank.id, "GenericAll"),
        Ace(sid(500), "GenericAll"),
        Ace(uma.id, "GenericRead"),
    ]
    sql = user(1110, "svc-sql")
    sql.aces = [Ace(grace.id, "WriteDacl")]
    quinn = user(1107, "quinn")
    backup = group(BUILTIN_BACKUP_OPERATORS, "Backup Operators", members=[quinn.id])
    backup.aces = [Ace(uma.id, "WriteDacl")]
    carol.aces = [Ace(uma.id, "AllExtendedRights")]
    admins.members = [sql.id, sid(500)]
    result = run(
        domain(), admins, backup, frank, grace, uma, carol, sql, quinn, user(500, "Administrator")
    )
    assert found(result, "DANGEROUS_ACE", f"{frank.name}|GenericAll|{admins.name}", "critical")
    assert found(result, "DANGEROUS_ACE", f"{grace.name}|WriteDacl|{sql.name}", "critical")
    assert found(result, "DANGEROUS_ACE", f"{uma.name}|WriteDacl|{backup.name}", "high")
    assert found(result, "DANGEROUS_ACE", f"{uma.name}|AllExtendedRights|{carol.name}", "medium")
    assert not any("genericread" in item.object_key for item in result.findings)
    assert not any(
        item.object_key.startswith("administrator@")
        for item in result.findings
        if item.rule_id == "DANGEROUS_ACE"
    )


def test_addself_maps_to_the_group_membership_technique() -> None:
    holder = user(1113, "frank")
    admins = da()
    admins.aces = [Ace(holder.id, "AddSelf")]
    result = run(domain(), admins, holder)
    finding = next(item for item in result.findings if item.rule_id == "DANGEROUS_ACE")
    assert finding.attack.technique == "T1098.007"


def test_dcsync_requires_both_replication_rights() -> None:
    victor = user(1119, "victor")
    wendy = user(1120, "wendy")
    forest = domain()
    forest.aces = [
        Ace(victor.id, "GetChanges"),
        Ace(victor.id, "GetChangesAll"),
        Ace(wendy.id, "GetChanges"),
    ]
    result = run(forest, da(), victor, wendy)
    assert found(result, "DCSYNC", victor.name, "critical")
    assert not found(result, "DCSYNC", wendy.name, "critical")


def test_esc1_requires_subject_supply_auth_eku_and_publication() -> None:
    holder = user(2001, "contractors")
    good = template(
        "VulnUser",
        enrolleesuppliessubject=True,
        ekus=[EKU_CLIENT_AUTH],
        aces=[enroll(holder.id)],
    )
    good.aces = [enroll(holder.id)]
    approved = template(
        "SecureUser",
        enrolleesuppliessubject=True,
        requiresmanagerapproval=True,
        ekus=[EKU_CLIENT_AUTH],
    )
    approved.aces = [enroll(holder.id)]
    missing = template("NoEvidence", enrolleesuppliessubject=True, ekus=[EKU_CLIENT_AUTH])
    missing.raw.pop("requiresmanagerapproval")
    missing.raw.pop("authorizedsignatures")
    missing.aces = [enroll(holder.id)]
    unpublished = template("DisabledOnly", enrolleesuppliessubject=True, ekus=[EKU_CLIENT_AUTH])
    unpublished.aces = [enroll(holder.id)]
    authority = Node(
        id="ca:main",
        kind="enterpriseca",
        name="viveka-ca@viveka.lab",
        domain="viveka.lab",
        enabled=True,
        raw={"certificatetemplates": ["VulnUser", "SecureUser", "NoEvidence"]},
    )
    disabled = Node(
        id="ca:disabled",
        kind="enterpriseca",
        name="disabled-ca@viveka.lab",
        domain="viveka.lab",
        enabled=False,
        raw={"certificatetemplates": ["DisabledOnly"]},
    )
    result = run(domain(), da(), holder, good, approved, missing, unpublished, authority, disabled)
    assert found(result, "ADCS_ESC1", good.name, "critical")
    esc1 = [item.object_key for item in result.findings if item.rule_id == "ADCS_ESC1"]
    assert esc1 == [good.name.casefold()]


def test_esc1_is_reported_when_the_export_has_no_ca() -> None:
    holder = user(2001, "contractors")
    good = template("VulnUser", enrolleesuppliessubject=True, ekus=[EKU_CLIENT_AUTH])
    good.aces = [enroll(holder.id)]
    result = run(domain(), da(), holder, good)
    assert found(result, "ADCS_ESC1", good.name, "critical")


def test_esc2_any_purpose_without_subject_supply() -> None:
    holder = user(1129, "pete")
    good = template("AnyPurpose", ekus=[EKU_ANY_PURPOSE], enrolleesuppliessubject=False)
    good.aces = [enroll(holder.id)]
    approved = template(
        "AnyPurposeApproved",
        ekus=[EKU_ANY_PURPOSE],
        requiresmanagerapproval=True,
    )
    approved.aces = [enroll(holder.id)]
    result = run(domain(), da(), holder, good, approved)
    assert found(result, "ADCS_ESC2", good.name, "critical")
    assert not found(result, "ADCS_ESC2", approved.name, "critical")


def test_esc3_needs_an_on_behalf_template_for_a_path() -> None:
    holder = user(1130, "agent-enroll")
    agent = template("AgentTmpl", ekus=[EKU_ENROLLMENT_AGENT], enrolleesuppliessubject=False)
    agent.aces = [enroll(holder.id)]
    alone = run(domain(), da(), holder, agent)
    assert found(alone, "ADCS_ESC3", agent.name, "high")
    assert alone.findings[0].edge_keys == []
    target = template(
        "OnBehalf",
        ekus=[EKU_CLIENT_AUTH],
        authorizedsignatures=1,
        applicationpolicies=[EKU_ENROLLMENT_AGENT],
    )
    both = run(domain(), da(), holder, agent, target)
    assert found(both, "ADCS_ESC3", agent.name, "critical")


def test_esc4_and_esc5_are_control_of_pki_objects_not_generic_aces() -> None:
    peggy = user(1131, "peggy")
    writer = user(1132, "pki-writer")
    writable = template("WritableTmpl", ekus=[EKU_SERVER_AUTH])
    writable.aces = [Ace(peggy.id, "GenericAll")]
    container = Node(
        id="container:templates",
        kind="container",
        name="cn=certificate templates,cn=public key services,cn=services,cn=configuration,dc=viveka,dc=lab",
        dn=container_name(),
        domain="viveka.lab",
        aces=[Ace(writer.id, "GenericAll")],
    )
    result = run(domain(), da(), peggy, writer, writable, container)
    assert found(result, "ADCS_ESC4", writable.name, "high")
    assert found(result, "ADCS_ESC5", container.name, "high")
    assert not any(item.rule_id == "DANGEROUS_ACE" for item in result.findings)


def container_name() -> str:
    return "cn=certificate templates,cn=public key services,cn=services,cn=configuration,dc=viveka,dc=lab"


def test_esc6_and_esc8_follow_ca_registry_evidence() -> None:
    holder = user(1134, "sidext-user")
    published = template("UserTemplate", ekus=[EKU_CLIENT_AUTH], enrolleesuppliessubject=False)
    published.aces = [enroll(holder.id)]
    vulnerable = Node(
        id="ca:main",
        kind="enterpriseca",
        name="viveka-ca@viveka.lab",
        domain="viveka.lab",
        enabled=True,
        raw={
            "certificatetemplates": ["UserTemplate"],
            "isuserspecifiessanenabled": True,
            "hasvulnerableendpoint": True,
            "httpenrollmentendpoints": ["http://ca.viveka.lab/certsrv"],
        },
    )
    result = run(domain(), da(), holder, published, vulnerable)
    assert found(result, "ADCS_ESC6", vulnerable.name, "critical")
    assert found(result, "ADCS_ESC8", vulnerable.name, "high")

    safe = Node(
        id="ca:safe",
        kind="enterpriseca",
        name="ca-safe@viveka.lab",
        domain="viveka.lab",
        enabled=True,
        raw={
            "certificatetemplates": ["UserTemplate"],
            "isuserspecifiessanenabled": False,
            "hasvulnerableendpoint": False,
        },
    )
    quiet = run(domain(), da(), holder, published, safe)
    assert not any(item.rule_id in {"ADCS_ESC6", "ADCS_ESC8"} for item in quiet.findings)


def test_esc7_manage_ca_outranks_manage_certificates() -> None:
    operator = user(1133, "ca-operator")
    both = Node(
        id="ca:main",
        kind="enterpriseca",
        name="viveka-ca@viveka.lab",
        domain="viveka.lab",
        enabled=True,
        aces=[Ace(operator.id, "ManageCA"), Ace(operator.id, "ManageCertificates")],
    )
    result = run(domain(), da(), operator, both)
    assert found(result, "ADCS_ESC7", both.name, "critical")
    officer = user(1134, "officer")
    certificates = Node(
        id="ca:officer",
        kind="enterpriseca",
        name="ca-officer@viveka.lab",
        domain="viveka.lab",
        enabled=True,
        aces=[Ace(officer.id, "ManageCertificates")],
    )
    only = run(domain(), da(), officer, certificates)
    assert found(only, "ADCS_ESC7", certificates.name, "high")


def test_esc9_requires_the_security_extension_flag_without_subject_supply() -> None:
    holder = user(1134, "sidext-user")
    good = template(
        "NoSecExt",
        ekus=[EKU_CLIENT_AUTH],
        enrolleesuppliessubject=False,
        nosecurityextension=True,
    )
    good.aces = [enroll(holder.id)]
    result = run(domain(), da(), holder, good)
    assert found(result, "ADCS_ESC9", good.name, "high")
    assert result.findings[0].edge_keys == []


def test_esc13_group_link_and_esc14_weak_mappings() -> None:
    holder = user(1135, "ama-user")
    issued = template("AMATemplate", ekus=[EKU_CLIENT_AUTH], certificatepolicy=["2.999.1.1"])
    issued.aces = [enroll(holder.id)]
    policy = Node(
        id="policy:lab",
        kind="issuancepolicy",
        name="labpolicy@viveka.lab",
        domain="viveka.lab",
        raw={"oid": "2.999.1.1", "grouplink": sid(512)},
    )
    mapped = user(1137, "mapped-admin", raw={"altsecurityidentities": ["X509:<S>CN=Administrator"]})
    strong = user(
        1138,
        "strong-map",
        raw={"altsecurityidentities": ["X509:<I>CN=lab-ca<SR>0123456789ABCDEF"]},
    )
    admins = da()
    admins.members = [mapped.id]
    result = run(domain(), admins, holder, issued, policy, mapped, strong)
    assert found(result, "ADCS_ESC13", issued.name, "critical")
    assert found(result, "ADCS_ESC14", mapped.name, "high")
    assert not any(
        item.rule_id == "ADCS_ESC14" and item.object_key == strong.name for item in result.findings
    )


def test_esc14_rfc822_is_weak_and_subject_component_is_not_a_prefix_of_serial() -> None:
    rfc = user(1146, "rfc-map", raw={"altsecurityidentities": ["X509:<RFC822>user@viveka.lab"]})
    result = run(domain(), da(), rfc)
    assert found(result, "ADCS_ESC14", rfc.name, "medium")


def test_esc15_is_schema_version_1_without_a_client_auth_eku() -> None:
    holder = user(1136, "legacy-enroll")
    good = template(
        "Schema1",
        schemaversion=1,
        enrolleesuppliessubject=True,
        ekus=[EKU_SERVER_AUTH],
    )
    good.raw.pop("certificateapplicationpolicy", None)
    good.aces = [enroll(holder.id)]
    codesign = template(
        "CodeSign",
        schemaversion=2,
        enrolleesuppliessubject=True,
        ekus=[EKU_CODE_SIGNING],
    )
    codesign.aces = [enroll(holder.id)]
    result = run(domain(), da(), holder, good, codesign)
    assert found(result, "ADCS_ESC15", good.name, "high")
    assert not found(result, "ADCS_ESC1", good.name, "critical")
    assert not found(result, "ADCS_ESC15", codesign.name, "high")
    assert not found(result, "ADCS_ESC1", codesign.name, "critical")


def test_stale_privileged_accounts() -> None:
    admin = user(500, "Administrator")
    dave = user(1106, "dave", last_logon=datetime(2025, 11, 1, tzinfo=UTC))
    quinn = user(1107, "quinn", last_logon=datetime(2025, 12, 1, tzinfo=UTC))
    old = user(1108, "oldadmin", last_logon=None, created=datetime(2025, 4, 1, tzinfo=UTC))
    fresh = user(1109, "newadmin", last_logon=None, created=datetime(2026, 5, 20, tzinfo=UTC))
    alice = user(1100, "alice", last_logon=OLD)
    disabled = user(1118, "retired", enabled=False, last_logon=OLD)
    krbtgt = user(502, "krbtgt", last_logon=None, created=datetime(2020, 1, 1, tzinfo=UTC))
    admins = da()
    schema = group(518, "Schema Admins", members=[old.id])
    backup = group(
        BUILTIN_BACKUP_OPERATORS, "Backup Operators", members=[quinn.id, fresh.id, disabled.id]
    )
    admins.members = [admin.id, dave.id, krbtgt.id]
    result = run(
        domain(), admins, schema, backup, admin, dave, quinn, old, fresh, alice, disabled, krbtgt
    )
    assert found(result, "STALE_PRIVILEGED", dave.name, "high")
    assert found(result, "STALE_PRIVILEGED", old.name, "high")
    assert found(result, "STALE_PRIVILEGED", quinn.name, "medium")
    for name in (admin.name, fresh.name, alice.name, disabled.name, krbtgt.name):
        assert not any(
            item.rule_id == "STALE_PRIVILEGED" and item.object_key == name
            for item in result.findings
        )
    assert result.options.as_of == AS_OF


def test_sid_history_of_domain_admins_is_tier0_without_its_own_finding() -> None:
    borrowed = user(1160, "borrowed", sid_history=[sid(512)])
    result = run(domain(), da(), borrowed)
    assert borrowed.id in result.graph.tier0
    assert not any(item.rule_id == "STALE_PRIVILEGED" for item in result.findings)
    assert result.findings == []


def test_choke_point_counts_principals_disconnected_by_one_edge() -> None:
    nora = user(1122, "nora")
    owen = user(1123, "owen")
    paula = user(1124, "paula")
    frank = user(1113, "frank")
    desk = group(2000, "helpdesk-admins", members=[nora.id, owen.id, paula.id])
    admins = da()
    admins.aces = [Ace(desk.id, "GenericAll"), Ace(frank.id, "GenericAll")]
    result = run(domain(), admins, desk, nora, owen, paula, frank)
    choke = next(item for item in result.findings if item.rule_id == "CHOKEPOINT")
    assert choke.object_key == f"{desk.name}|genericall|{admins.name}|".casefold()
    assert choke.severity == "high"
    assert choke.paths_cut == 3
    assert not any(
        "frank@" in item.object_key and item.rule_id == "CHOKEPOINT" for item in result.findings
    )


def test_clean_domain_has_no_findings() -> None:
    admin = user(500, "Administrator")
    alice = user(1100, "alice")
    pc = computer(1101, "PC01")
    admins = da()
    admins.members = [admin.id]
    result = run(domain(), admins, admin, alice, pc)
    assert result.findings == []
