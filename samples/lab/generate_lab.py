"""Write the synthetic viveka.lab BloodHound JSON and LDIF exports.

The finding labels in expected.json are maintained by hand. This script does
not run the auditor and does not write that file.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from pathlib import Path

from ad_attack_path_audit.constants import (
    CA_ACCESS_ADMIN,
    CONTROL_ACCESS,
    CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
    CT_FLAG_NO_SECURITY_EXTENSION,
    CT_FLAG_PEND_ALL_REQUESTS,
    EKU_ANY_PURPOSE,
    EKU_CLIENT_AUTH,
    EKU_CODE_SIGNING,
    EKU_ENROLLMENT_AGENT,
    EKU_SERVER_AUTH,
    GENERIC_ALL,
    GENERIC_READ,
    GENERIC_WRITE,
    GUID_ALLOWED_TO_ACT,
    GUID_ENROLL,
    GUID_FORCE_CHANGE_PASSWORD,
    GUID_GET_CHANGES,
    GUID_GET_CHANGES_ALL,
    GUID_MEMBER,
    UAC_ACCOUNTDISABLE,
    UAC_DONT_REQ_PREAUTH,
    UAC_NORMAL_ACCOUNT,
    UAC_SERVER_TRUST,
    UAC_TRUSTED_FOR_DELEGATION,
    UAC_TRUSTED_TO_AUTH_FOR_DELEGATION,
    UAC_WORKSTATION_TRUST,
    WRITE_DACL,
    WRITE_OWNER,
    WRITE_PROP,
)
from ad_attack_path_audit.descriptors import build_sd, encode_sid
from ad_attack_path_audit.util import parse_time, to_generalized

ROOT = Path(__file__).resolve().parent
DOMAIN = "viveka.lab"
DOMAIN_SID = "S-1-5-21-1000000001-1000000002-1000000003"
BASE = "DC=viveka,DC=lab"
PKI = f"CN=Public Key Services,CN=Services,CN=Configuration,{BASE}"
TEMPLATES_DN = f"CN=Certificate Templates,{PKI}"
OWNER = f"{DOMAIN_SID}-512"

_RIGHTS: dict[str, tuple[int, str | None]] = {
    "GenericAll": (GENERIC_ALL, None),
    "GenericWrite": (GENERIC_WRITE, None),
    "GenericRead": (GENERIC_READ, None),
    "WriteDacl": (WRITE_DACL, None),
    "WriteOwner": (WRITE_OWNER, None),
    "AllExtendedRights": (CONTROL_ACCESS, None),
    "ForceChangePassword": (CONTROL_ACCESS, GUID_FORCE_CHANGE_PASSWORD),
    "AddMember": (WRITE_PROP, GUID_MEMBER),
    "AddAllowedToAct": (WRITE_PROP, GUID_ALLOWED_TO_ACT),
    "Enroll": (CONTROL_ACCESS, GUID_ENROLL),
    "GetChanges": (CONTROL_ACCESS, GUID_GET_CHANGES),
    "GetChangesAll": (CONTROL_ACCESS, GUID_GET_CHANGES_ALL),
    "ManageCA": (CA_ACCESS_ADMIN, None),
}


@dataclass
class Obj:
    collection: str
    object_id: str
    dn: str
    cn: str
    name: str
    classes: list[str]
    sam: str = ""
    uac: int | None = None
    aces: list[tuple[str, str]] = field(default_factory=list)
    members: list[str] = field(default_factory=list)
    primary: str | None = None
    spns: list[str] = field(default_factory=list)
    delegate: list[str] = field(default_factory=list)
    act_on: list[str] = field(default_factory=list)
    created: str | None = "2020-01-01T00:00:00Z"
    logon: str | None = None
    gmsa: bool = False
    is_dc: bool = False
    extra: dict[str, object] = field(default_factory=dict)


def sid(rid: int) -> str:
    return f"{DOMAIN_SID}-{rid}"


def user_dn(cn: str) -> str:
    return f"CN={cn},CN=Users,{BASE}"


def computer_dn(cn: str) -> str:
    return f"CN={cn},CN=Computers,{BASE}"


def user_name(sam: str) -> str:
    return f"{sam}@{DOMAIN}".lower()


def computer_name(cn: str) -> str:
    return f"{cn}.{DOMAIN}".lower()


def typed_name(cn: str) -> str:
    return f"{cn}@{DOMAIN}".lower()


def user_uac(
    *,
    disabled: bool = False,
    no_preauth: bool = False,
    unconstrained: bool = False,
    protocol: bool = False,
) -> int:
    value = UAC_NORMAL_ACCOUNT
    if disabled:
        value |= UAC_ACCOUNTDISABLE
    if no_preauth:
        value |= UAC_DONT_REQ_PREAUTH
    if unconstrained:
        value |= UAC_TRUSTED_FOR_DELEGATION
    if protocol:
        value |= UAC_TRUSTED_TO_AUTH_FOR_DELEGATION
    return value


def computer_uac(
    *,
    dc: bool = False,
    disabled: bool = False,
    unconstrained: bool = False,
    protocol: bool = False,
) -> int:
    value = UAC_SERVER_TRUST if dc else UAC_WORKSTATION_TRUST
    if disabled:
        value |= UAC_ACCOUNTDISABLE
    if unconstrained or dc:
        value |= UAC_TRUSTED_FOR_DELEGATION
    if protocol:
        value |= UAC_TRUSTED_TO_AUTH_FOR_DELEGATION
    return value


def _user(
    rid: int,
    sam: str,
    *,
    uac: int | None = None,
    spns: list[str] | None = None,
    delegate: list[str] | None = None,
    created: str | None = "2020-01-01T00:00:00Z",
    logon: str | None = "2026-12-03T00:00:00Z",
    gmsa: bool = False,
    aces: list[tuple[str, str]] | None = None,
    extra: dict[str, object] | None = None,
) -> Obj:
    return Obj(
        collection="users",
        object_id=sid(rid),
        dn=user_dn(sam),
        cn=sam,
        name=user_name(sam),
        classes=["top", "person", "organizationalPerson", "user"]
        + (["msDS-GroupManagedServiceAccount"] if gmsa else []),
        sam=sam,
        uac=user_uac() if uac is None else uac,
        aces=aces or [],
        primary=sid(513),
        spns=spns or [],
        delegate=delegate or [],
        created=created,
        logon=logon,
        gmsa=gmsa,
        extra=extra or {},
    )


def _computer(
    rid: int,
    cn: str,
    *,
    uac: int,
    is_dc: bool = False,
    primary_rid: int = 515,
    delegate: list[str] | None = None,
    act_on: list[str] | None = None,
    aces: list[tuple[str, str]] | None = None,
) -> Obj:
    return Obj(
        collection="computers",
        object_id=sid(rid),
        dn=computer_dn(cn),
        cn=cn,
        name=computer_name(cn),
        classes=["top", "person", "organizationalPerson", "user", "computer"],
        sam=f"{cn}$",
        uac=uac,
        aces=aces or [],
        primary=sid(primary_rid),
        delegate=delegate or [],
        act_on=act_on or [],
        is_dc=is_dc,
        extra={"dnshostname": computer_name(cn)},
    )


def _group(
    object_id: str, cn: str, members: list[str], aces: list[tuple[str, str]] | None = None
) -> Obj:
    return Obj(
        collection="groups",
        object_id=object_id,
        dn=user_dn(cn),
        cn=cn,
        name=user_name(cn),
        classes=["top", "group"],
        sam=cn,
        aces=aces or [],
        members=members,
        created="2020-01-01T00:00:00Z",
    )


def _template(
    token: str,
    cn: str,
    *,
    name_flag: int,
    enroll_flag: int,
    schema: int,
    ekus: list[str],
    signatures: int = 0,
    ra_policies: list[str] | None = None,
    policies: list[str] | None = None,
    aces: list[tuple[str, str]] | None = None,
) -> Obj:
    extra: dict[str, object] = {
        "certificatenameflag": name_flag,
        "enrollmentflag": enroll_flag,
        "authorizedsignatures": signatures,
        "schemaversion": schema,
        "ekus": ekus,
        "enrolleesuppliessubject": bool(name_flag & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT),
        "requiresmanagerapproval": bool(enroll_flag & CT_FLAG_PEND_ALL_REQUESTS),
        "nosecurityextension": bool(enroll_flag & CT_FLAG_NO_SECURITY_EXTENSION),
        "templatename": cn,
    }
    if schema != 1:
        extra["certificateapplicationpolicy"] = list(ekus)
    if ra_policies:
        extra["applicationpolicies"] = ra_policies
    if policies:
        extra["certificatepolicy"] = policies
    return Obj(
        collection="certtemplates",
        object_id=f"template:{token}",
        dn=f"CN={cn},{TEMPLATES_DN}",
        cn=cn,
        name=typed_name(cn),
        classes=["top", "pKICertificateTemplate"],
        aces=aces or [],
        created=None,
        extra=extra,
    )


def objects() -> list[Obj]:
    users = {
        "administrator": _user(500, "Administrator", logon="2026-12-03T00:00:00Z"),
        "krbtgt": _user(502, "krbtgt", uac=user_uac(disabled=True), logon=None),
        "alice": _user(1100, "alice", logon="2025-07-17T00:00:00Z"),
        "bob": _user(
            1101, "bob", uac=user_uac(disabled=True), spns=["HTTP/retired.viveka.lab"], logon=None
        ),
        "svc-disabled-da": _user(
            1102,
            "svc-disabled-da",
            uac=user_uac(disabled=True),
            spns=["HTTP/old-sql.viveka.lab"],
            logon=None,
        ),
        "carol": _user(1103, "carol", uac=user_uac(no_preauth=True)),
        "sam": _user(1104, "sam", uac=user_uac(no_preauth=True)),
        "asrep-disabled": _user(
            1105, "asrep-disabled", uac=user_uac(disabled=True, no_preauth=True), logon=None
        ),
        "viveka.admin": _user(1106, "viveka.admin", logon="2026-05-17T00:00:00Z"),
        "svc-viveka-backup": _user(1107, "svc-viveka-backup", logon="2026-06-16T00:00:00Z"),
        "oldadmin": _user(1108, "oldadmin", created="2025-10-15T00:00:00Z", logon=None),
        "newadmin": _user(1109, "newadmin", created="2026-12-03T00:00:00Z", logon=None),
        "svc-sql": _user(1110, "svc-sql", spns=["MSSQLSvc/viveka-sql.viveka.lab"]),
        "svc-web": _user(1111, "svc-web", spns=["HTTP/viveka-web.viveka.lab"]),
        "gmsa-sql": _user(1112, "gmsa-sql", spns=["HTTP/gmsa.viveka.lab"], gmsa=True),
        "frank": _user(1113, "frank"),
        "grace": _user(1114, "grace"),
        "yara": _user(1115, "yara"),
        "uma": _user(1116, "uma"),
        "fiona": _user(1117, "fiona"),
        "rbcd-writer": _user(1118, "rbcd-writer"),
        "victor": _user(1119, "victor"),
        "wendy": _user(1120, "wendy"),
        "tom": _user(1121, "tom"),
        "nora": _user(1122, "nora"),
        "owen": _user(1123, "owen"),
        "paula": _user(1124, "paula"),
        "c1": _user(1125, "c1"),
        "c2": _user(1126, "c2"),
        "c3": _user(1127, "c3"),
        "c4": _user(1128, "c4"),
        "pete": _user(1129, "pete"),
        "agent-enroll": _user(1130, "agent-enroll"),
        "peggy": _user(1131, "peggy"),
        "pki-writer": _user(1132, "pki-writer"),
        "ca-operator": _user(1133, "ca-operator"),
        "sidext-user": _user(1134, "sidext-user"),
        "ama-user": _user(1135, "ama-user"),
        "legacy-enroll": _user(1136, "legacy-enroll"),
        "mapped-admin": _user(
            1137,
            "mapped-admin",
            extra={"altsecurityidentities": ["X509:<S>CN=Administrator"]},
        ),
        "strong-map": _user(
            1138,
            "strong-map",
            extra={
                "altsecurityidentities": [
                    "X509:<I>CN=VIVEKA-CA,DC=viveka,DC=lab<SR>0123456789ABCDEF"
                ]
            },
        ),
        "heidi": _user(1139, "heidi", uac=user_uac(unconstrained=True)),
        "ivan": _user(
            1140,
            "ivan",
            uac=user_uac(protocol=True),
            delegate=["cifs/VIVEKA-DC.viveka.lab"],
        ),
        "legacy-deleg": _user(1141, "legacy-deleg", delegate=["cifs/VIVEKA-DC.viveka.lab"]),
        "pat": _user(1142, "pat"),
        "disabled-enrollee": _user(1143, "disabled-enrollee"),
        "codesign-user": _user(1144, "codesign-user"),
        "secure-user": _user(1145, "secure-user"),
    }
    users["administrator"].aces.append((users["fiona"].object_id, "ForceChangePassword"))
    users["svc-sql"].aces.append((users["grace"].object_id, "WriteDacl"))
    users["carol"].aces.append((users["uma"].object_id, "AllExtendedRights"))

    computers = [
        _computer(
            1000,
            "VIVEKA-DC",
            uac=computer_uac(dc=True),
            is_dc=True,
            primary_rid=516,
            act_on=[sid(1005)],
            aces=[(users["rbcd-writer"].object_id, "AddAllowedToAct")],
        ),
        _computer(1001, "VIVEKA-FTS", uac=computer_uac(unconstrained=True)),
        _computer(
            1002,
            "VIVEKA-SQL",
            uac=computer_uac(protocol=True),
            delegate=["cifs/VIVEKA-DC.viveka.lab", "ldap/VIVEKA-DC.viveka.lab"],
        ),
        _computer(1003, "VIVEKA-WEB", uac=computer_uac(), delegate=["http/viveka-web.viveka.lab"]),
        _computer(1004, "VIVEKA-CL2", uac=computer_uac(), act_on=[sid(1005)]),
        _computer(1005, "VIVEKA-CL1", uac=computer_uac()),
        _computer(1006, "VIVEKA-OLD", uac=computer_uac(disabled=True, unconstrained=True)),
        _computer(
            1007,
            "VIVEKA-DLG",
            uac=computer_uac(protocol=True),
            delegate=["http/viveka-web.viveka.lab"],
        ),
    ]
    groups = [
        _group(
            sid(512),
            "Domain Admins",
            [
                users[name].object_id
                for name in (
                    "administrator",
                    "svc-sql",
                    "svc-disabled-da",
                    "viveka.admin",
                    "mapped-admin",
                )
            ],
            aces=[
                (users["frank"].object_id, "GenericAll"),
                (sid(2000), "GenericAll"),
            ],
        ),
        _group(
            sid(519),
            "Enterprise Admins",
            [users["administrator"].object_id],
            aces=[(users["yara"].object_id, "WriteOwner")],
        ),
        _group(
            sid(518),
            "Schema Admins",
            [users["administrator"].object_id, users["oldadmin"].object_id],
        ),
        _group("S-1-5-32-544", "Administrators", [users["administrator"].object_id]),
        _group(sid(516), "Domain Controllers", [sid(1000)]),
        _group(sid(513), "Domain Users", []),
        _group(sid(515), "Domain Computers", []),
        _group("S-1-5-32-548", "Account Operators", [users["sam"].object_id]),
        _group(
            "S-1-5-32-551",
            "Backup Operators",
            [users["svc-viveka-backup"].object_id, users["newadmin"].object_id],
        ),
        _group(
            sid(2001),
            "contractors",
            [users[name].object_id for name in ("c1", "c2", "c3", "c4")],
        ),
        _group(
            sid(2000),
            "helpdesk-admins",
            [users[name].object_id for name in ("nora", "owen", "paula")],
        ),
    ]
    # Point the Domain Admins GenericAll ACE at the helpdesk group, now that it exists.
    templates = [
        _template(
            "vulnuser",
            "VulnUser",
            name_flag=CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
            enroll_flag=0,
            schema=2,
            ekus=[EKU_CLIENT_AUTH],
            aces=[(sid(2001), "Enroll")],
        ),
        _template(
            "anypurpose",
            "AnyPurpose",
            name_flag=0,
            enroll_flag=0,
            schema=2,
            ekus=[EKU_ANY_PURPOSE],
            aces=[(users["pete"].object_id, "Enroll")],
        ),
        _template(
            "agent",
            "AgentTmpl",
            name_flag=0,
            enroll_flag=0,
            schema=2,
            ekus=[EKU_ENROLLMENT_AGENT],
            aces=[(users["agent-enroll"].object_id, "Enroll")],
        ),
        _template(
            "onbehalf",
            "OnBehalf",
            name_flag=0,
            enroll_flag=0,
            schema=2,
            ekus=[EKU_CLIENT_AUTH],
            signatures=1,
            ra_policies=[EKU_ENROLLMENT_AGENT],
        ),
        _template(
            "writable",
            "WritableTmpl",
            name_flag=0,
            enroll_flag=0,
            schema=2,
            ekus=[EKU_SERVER_AUTH],
            aces=[(users["peggy"].object_id, "GenericAll")],
        ),
        _template(
            "nosec",
            "NoSecExt",
            name_flag=0,
            enroll_flag=CT_FLAG_NO_SECURITY_EXTENSION,
            schema=2,
            ekus=[EKU_CLIENT_AUTH],
            aces=[(users["sidext-user"].object_id, "Enroll")],
        ),
        _template(
            "ama",
            "AMATemplate",
            name_flag=0,
            enroll_flag=0,
            schema=2,
            ekus=[EKU_CLIENT_AUTH],
            policies=["2.999.1.1"],
            aces=[(users["ama-user"].object_id, "Enroll")],
        ),
        _template(
            "schema1",
            "Schema1",
            name_flag=CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
            enroll_flag=0,
            schema=1,
            ekus=[EKU_SERVER_AUTH],
            aces=[(users["legacy-enroll"].object_id, "Enroll")],
        ),
        _template(
            "user",
            "UserTemplate",
            name_flag=0,
            enroll_flag=0,
            schema=2,
            ekus=[EKU_CLIENT_AUTH],
            aces=[(sid(513), "Enroll")],
        ),
        _template(
            "secure",
            "SecureUser",
            name_flag=CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
            enroll_flag=CT_FLAG_PEND_ALL_REQUESTS,
            schema=2,
            ekus=[EKU_CLIENT_AUTH],
            aces=[(users["secure-user"].object_id, "Enroll")],
        ),
        _template(
            "codesign",
            "CodeSign",
            name_flag=CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
            enroll_flag=0,
            schema=2,
            ekus=[EKU_CODE_SIGNING],
            aces=[(users["codesign-user"].object_id, "Enroll")],
        ),
        _template(
            "web",
            "WebServer",
            name_flag=0,
            enroll_flag=0,
            schema=2,
            ekus=[EKU_SERVER_AUTH],
        ),
        _template(
            "disabled",
            "DisabledOnly",
            name_flag=CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
            enroll_flag=0,
            schema=2,
            ekus=[EKU_CLIENT_AUTH],
            aces=[(users["disabled-enrollee"].object_id, "Enroll")],
        ),
        _template(
            "approved",
            "AnyPurposeApproved",
            name_flag=0,
            enroll_flag=CT_FLAG_PEND_ALL_REQUESTS,
            schema=2,
            ekus=[EKU_ANY_PURPOSE],
            aces=[(users["pat"].object_id, "Enroll")],
        ),
    ]
    published = [
        "VulnUser",
        "AnyPurpose",
        "AgentTmpl",
        "OnBehalf",
        "WritableTmpl",
        "NoSecExt",
        "AMATemplate",
        "Schema1",
        "UserTemplate",
        "SecureUser",
        "CodeSign",
        "WebServer",
        "AnyPurposeApproved",
    ]
    cas = [
        Obj(
            collection="enterprisecas",
            object_id="ca:main",
            dn=f"CN=VIVEKA-CA,CN=Enrollment Services,{PKI}",
            cn="VIVEKA-CA",
            name=typed_name("VIVEKA-CA"),
            classes=["top", "pKIEnrollmentService"],
            aces=[(users["ca-operator"].object_id, "ManageCA")],
            extra={"certificatetemplates": published, "enabled": True},
        ),
        Obj(
            collection="enterprisecas",
            object_id="ca:disabled",
            dn=f"CN=VIVEKA-CAX,CN=Enrollment Services,{PKI}",
            cn="VIVEKA-CAX",
            name=typed_name("VIVEKA-CAX"),
            classes=["top", "pKIEnrollmentService"],
            uac=UAC_ACCOUNTDISABLE,
            extra={"certificatetemplates": ["DisabledOnly"], "enabled": False},
        ),
    ]
    container = Obj(
        collection="containers",
        object_id="container:certificate-templates",
        dn=TEMPLATES_DN,
        cn="Certificate Templates",
        name=TEMPLATES_DN.lower(),
        classes=["top", "container"],
        aces=[(users["pki-writer"].object_id, "GenericAll")],
        created=None,
    )
    policy = Obj(
        collection="issuancepolicies",
        object_id="policy:labpolicy",
        dn=f"CN=LabPolicy,CN=OID,{PKI}",
        cn="LabPolicy",
        name=typed_name("LabPolicy"),
        classes=["top", "msPKI-Enterprise-OID"],
        created=None,
        extra={"oid": "2.999.1.1", "grouplink": sid(512)},
    )
    domain = Obj(
        collection="domains",
        object_id=DOMAIN_SID,
        dn=BASE,
        cn="lab",
        name=DOMAIN,
        classes=["top", "domain", "domainDNS"],
        aces=[
            (users["victor"].object_id, "GetChanges"),
            (users["victor"].object_id, "GetChangesAll"),
            (users["wendy"].object_id, "GetChanges"),
        ],
        created=None,
    )
    return [domain, *users.values(), *computers, *groups, *templates, *cas, container, policy]


def write(target: Path | None = None) -> Path:
    root = target or ROOT
    bloodhound = root / "bloodhound"
    bloodhound.mkdir(parents=True, exist_ok=True)
    grouped: dict[str, list[Obj]] = {}
    for obj in objects():
        grouped.setdefault(obj.collection, []).append(obj)
    for collection, items in grouped.items():
        payload = {
            "data": [_json_record(item) for item in items],
            "meta": {
                "count": len(items),
                "dataType": collection,
                "version": 6,
                "collectorVersion": "synthetic",
            },
        }
        (bloodhound / f"{collection}.json").write_text(
            json.dumps(payload, indent=2) + "\n", encoding="utf-8"
        )
    (root / "directory.ldif").write_text(_ldif(objects()), encoding="utf-8")
    return root


def _json_record(obj: Obj) -> dict[str, object]:
    properties: dict[str, object] = {
        "name": obj.name,
        "domain": DOMAIN,
        "distinguishedname": obj.dn,
        "ownersid": OWNER,
    }
    if obj.sam:
        properties["samaccountname"] = obj.sam
    if obj.uac is not None:
        properties["useraccountcontrol"] = obj.uac
        properties["enabled"] = (obj.uac & UAC_ACCOUNTDISABLE) == 0
        properties["dontreqpreauth"] = (obj.uac & UAC_DONT_REQ_PREAUTH) != 0
        properties["unconstraineddelegation"] = (obj.uac & UAC_TRUSTED_FOR_DELEGATION) != 0
        properties["trustedtoauth"] = (obj.uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION) != 0
    elif "enabled" in obj.extra:
        properties["enabled"] = obj.extra["enabled"]
    if obj.spns:
        properties["serviceprincipalnames"] = obj.spns
        properties["hasspn"] = True
    if obj.created:
        properties["whencreated"] = obj.created
    if obj.logon:
        properties["lastlogon"] = obj.logon
        properties["lastlogontimestamp"] = obj.logon
    if obj.gmsa:
        properties["gmsa"] = True
    for key, value in obj.extra.items():
        if key == "enabled":
            continue
        properties[key] = value
    record: dict[str, object] = {
        "ObjectIdentifier": obj.object_id,
        "Properties": properties,
        "Aces": [
            {"PrincipalSID": principal, "RightName": right, "IsInherited": False}
            for principal, right in obj.aces
        ],
        "IsDC": obj.is_dc,
        "UnconstrainedDelegation": bool(
            obj.uac is not None and (obj.uac & UAC_TRUSTED_FOR_DELEGATION)
        ),
    }
    if obj.members:
        record["Members"] = [{"ObjectIdentifier": member} for member in obj.members]
    if obj.primary:
        record["PrimaryGroupSID"] = obj.primary
    if obj.delegate:
        record["AllowedToDelegate"] = obj.delegate
    if obj.act_on:
        record["AllowedToAct"] = obj.act_on
    return record


def _ldif(items: list[Obj]) -> str:
    by_id = {item.object_id: item for item in items}
    lines = [
        "# Synthetic directory export for viveka.lab. Every account is fictional.",
        "version: 1",
        "",
    ]
    for obj in items:
        lines.extend(_ldif_entry(obj, by_id))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _ldif_entry(obj: Obj, by_id: dict[str, Obj]) -> list[str]:
    rows = [f"dn: {obj.dn}"]
    for item in obj.classes:
        rows.append(f"objectClass: {item}")
    rows.append(f"cn: {obj.cn}")
    if obj.sam:
        rows.append(f"sAMAccountName: {obj.sam}")
    if obj.object_id.upper().startswith("S-"):
        rows.append(f"objectSid:: {_b64(encode_sid(obj.object_id))}")
    else:
        rows.append(f"objectGUID: {obj.object_id}")
    if obj.uac is not None:
        rows.append(f"userAccountControl: {obj.uac}")
    if obj.primary and obj.object_id.upper().startswith("S-"):
        rows.append(f"primaryGroupID: {obj.primary.rsplit('-', 1)[-1]}")
    for spn in obj.spns:
        rows.append(f"servicePrincipalName: {spn}")
    for target in obj.delegate:
        rows.append(f"msDS-AllowedToDelegateTo: {target}")
    if obj.created:
        rows.append(f"whenCreated: {_generalized(obj.created)}")
    if obj.logon:
        rows.append(f"lastLogonTimestamp: {_generalized(obj.logon)}")
    for member in obj.members:
        rows.append(f"member: {by_id[member].dn}")
    rows.extend(_template_attrs(obj))
    link = obj.extra.get("grouplink")
    if isinstance(link, str):
        target = by_id.get(link)
        rows.append(f"msDS-OIDToGroupLink: {target.dn if target is not None else link}")
    rows.append(f"nTSecurityDescriptor:: {_b64(_descriptor(obj))}")
    if obj.act_on:
        rows.append(
            f"msDS-AllowedToActOnBehalfOfOtherIdentity:: {_b64(_act_descriptor(obj.act_on))}"
        )
    return [_fold(row) for row in rows]


def _template_attrs(obj: Obj) -> list[str]:
    rows: list[str] = []
    extra = obj.extra
    mapping = (
        ("certificatenameflag", "msPKI-Certificate-Name-Flag"),
        ("enrollmentflag", "msPKI-Enrollment-Flag"),
        ("authorizedsignatures", "msPKI-RA-Signature"),
        ("schemaversion", "msPKI-Template-Schema-Version"),
    )
    for key, attr in mapping:
        if key in extra:
            rows.append(f"{attr}: {extra[key]}")
    for key, attr in (
        ("ekus", "pKIExtendedKeyUsage"),
        ("certificateapplicationpolicy", "msPKI-Certificate-Application-Policy"),
        ("applicationpolicies", "msPKI-RA-Application-Policies"),
        ("certificatepolicy", "msPKI-Certificate-Policy"),
        ("certificatetemplates", "certificateTemplates"),
        ("altsecurityidentities", "altSecurityIdentities"),
    ):
        value = extra.get(key)
        if isinstance(value, list):
            rows.extend(f"{attr}: {item}" for item in value)
    if "oid" in extra:
        rows.append(f"msPKI-Cert-Template-OID: {extra['oid']}")
    if obj.collection == "enterprisecas" and obj.uac is None and extra.get("enabled") is True:
        pass
    return rows


def _descriptor(obj: Obj) -> bytes:
    aces: list[tuple[str, int, str | None]] = []
    for principal, right in obj.aces:
        mask, guid = _RIGHTS[right]
        aces.append((principal, mask, guid))
    return build_sd(OWNER, aces)


def _act_descriptor(principals: list[str]) -> bytes:
    return build_sd(OWNER, [(principal, GENERIC_ALL, None) for principal in principals])


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _generalized(text: str) -> str:
    parsed = parse_time(text)
    if parsed is None:
        raise ValueError(text)
    return to_generalized(parsed)


def _fold(line: str) -> str:
    if len(line) <= 76:
        return line
    chunks = [line[:76]]
    rest = line[76:]
    while rest:
        chunks.append(" " + rest[:75])
        rest = rest[75:]
    return "\n".join(chunks)


if __name__ == "__main__":
    write()
