"""BloodHound JSON and LDIF ingestion, including rejected input."""

import json
import zipfile
from pathlib import Path

import pytest

from ad_attack_path_audit.errors import InputError
from ad_attack_path_audit.ingest import load_paths

LAB = Path(__file__).resolve().parents[1] / "samples" / "lab"


def test_version_4_meta_type_is_accepted(tmp_path: Path) -> None:
    payload = {
        "data": [
            {
                "ObjectIdentifier": "S-1-5-21-1000000001-1000000002-1000000003-1100",
                "Properties": {
                    "name": "ALICE@LAB.EXAMPLE",
                    "domain": "LAB.EXAMPLE",
                    "enabled": True,
                },
            }
        ],
        "meta": {"type": "users", "count": 1, "version": 4},
    }
    path = tmp_path / "users.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    directory = load_paths([path])
    assert directory.nodes["S-1-5-21-1000000001-1000000002-1000000003-1100"].kind == "user"


def test_zip_slip_and_absolute_names_are_rejected(tmp_path: Path) -> None:
    for name in ("../evil.json", "/tmp/evil.json"):
        archive = tmp_path / f"{name.replace('/', '_')}.zip"
        with zipfile.ZipFile(archive, "w") as handle:
            handle.writestr(name, "{}")
        with pytest.raises(InputError, match="unsafe"):
            load_paths([archive])


def test_valid_zip_of_json_loads(tmp_path: Path) -> None:
    body = json.dumps(
        {
            "data": [
                {
                    "ObjectIdentifier": "S-1-5-21-1000000001-1000000002-1000000003",
                    "Properties": {"name": "viveka.lab", "domain": "viveka.lab"},
                }
            ],
            "meta": {"dataType": "domains", "version": 6, "count": 1},
        }
    )
    archive = tmp_path / "collection.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("domains.json", body)
    directory = load_paths([archive])
    assert "S-1-5-21-1000000001-1000000002-1000000003" in directory.nodes


def test_ldif_folding_multiple_entries_and_changetype(tmp_path: Path) -> None:
    folded = tmp_path / "folded.ldif"
    folded.write_text(
        "\n".join(
            [
                "version: 1",
                "dn: CN=alice,CN=Users,DC=viveka,DC=lab",
                "objectClass: user",
                "cn: ali",
                " ce",
                "sAMAccountName: alice",
                "",
                "dn: CN=bob,CN=Users,DC=viveka,DC=lab",
                "objectClass: user",
                "cn: bob",
                "sAMAccountName: bob",
                "",
            ]
        ),
        encoding="utf-8",
    )
    directory = load_paths([folded])
    names = {node.name for node in directory.nodes.values()}
    assert names == {"alice@viveka.lab", "bob@viveka.lab"}

    changes = tmp_path / "change.ldif"
    changes.write_text(
        "dn: CN=alice,CN=Users,DC=viveka,DC=lab\nchangetype: modify\nreplace: description\n",
        encoding="utf-8",
    )
    with pytest.raises(InputError, match="change"):
        load_paths([changes])


def test_checked_in_lab_matches_the_generator(tmp_path: Path) -> None:
    import importlib.util
    import sys

    spec = importlib.util.spec_from_file_location("generate_lab", LAB / "generate_lab.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["generate_lab"] = module
    spec.loader.exec_module(module)
    module.write(tmp_path)
    assert (tmp_path / "directory.ldif").read_text(encoding="utf-8") == (
        LAB / "directory.ldif"
    ).read_text(encoding="utf-8")
    generated = tmp_path / "bloodhound"
    committed = LAB / "bloodhound"
    assert sorted(path.name for path in generated.iterdir()) == sorted(
        path.name for path in committed.iterdir()
    )
    for path in generated.iterdir():
        assert path.read_text(encoding="utf-8") == (committed / path.name).read_text(
            encoding="utf-8"
        )


def test_ca_registry_json_drives_esc6_and_esc8(tmp_path: Path) -> None:
    from datetime import UTC, datetime

    from ad_attack_path_audit.audit import audit_directory
    from ad_attack_path_audit.models import AuditOptions

    domain = "S-1-5-21-1000000001-1000000002-1000000003"
    user = f"{domain}-1134"
    files = {
        "domains.json": (
            "domains",
            [
                {
                    "ObjectIdentifier": domain,
                    "Properties": {"name": "viveka.lab", "domain": "viveka.lab"},
                }
            ],
        ),
        "groups.json": (
            "groups",
            [
                {
                    "ObjectIdentifier": f"{domain}-512",
                    "Properties": {
                        "name": "domain admins@viveka.lab",
                        "domain": "viveka.lab",
                        "samaccountname": "Domain Admins",
                    },
                }
            ],
        ),
        "users.json": (
            "users",
            [
                {
                    "ObjectIdentifier": user,
                    "Properties": {
                        "name": "sidext-user@viveka.lab",
                        "domain": "viveka.lab",
                        "samaccountname": "sidext-user",
                        "enabled": True,
                    },
                }
            ],
        ),
        "certtemplates.json": (
            "certtemplates",
            [
                {
                    "ObjectIdentifier": "template:user",
                    "Properties": {
                        "name": "usertemplate@viveka.lab",
                        "domain": "viveka.lab",
                        "templatename": "UserTemplate",
                        "requiresmanagerapproval": False,
                        "authorizedsignatures": 0,
                        "schemaversion": 2,
                        "enrolleesuppliessubject": False,
                        "ekus": ["1.3.6.1.5.5.7.3.2"],
                    },
                    "Aces": [{"PrincipalSID": user, "RightName": "Enroll", "IsInherited": False}],
                }
            ],
        ),
        "enterprisecas.json": (
            "enterprisecas",
            [
                {
                    "ObjectIdentifier": "ca:main",
                    "Properties": {
                        "name": "viveka-ca@viveka.lab",
                        "domain": "viveka.lab",
                        "enabled": True,
                        "certificatetemplates": ["UserTemplate"],
                    },
                    "CARegistryData": {
                        "IsUserSpecifiesSanEnabled": {"Collected": True, "Value": True}
                    },
                    "HttpEnrollmentEndpoints": [
                        {
                            "Collected": True,
                            "ADCSWebEnrollmentHTTPS": True,
                            "ADCSWebEnrollmentEPA": False,
                            "Url": "https://ca.viveka.lab/certsrv",
                        }
                    ],
                }
            ],
        ),
    }
    for name, (kind, data) in files.items():
        payload = {"data": data, "meta": {"dataType": kind, "version": 6, "count": len(data)}}
        (tmp_path / name).write_text(json.dumps(payload), encoding="utf-8")
    result = audit_directory(
        load_paths([tmp_path]),
        AuditOptions(as_of=datetime(2026, 6, 1, tzinfo=UTC), fail_on="none"),
    )
    rules = {item.rule_id for item in result.findings}
    assert "ADCS_ESC6" in rules
    assert "ADCS_ESC8" in rules


def test_lab_json_and_ldif_describe_the_same_directory() -> None:
    bloodhound = load_paths([LAB / "bloodhound"])
    ldif = load_paths([LAB / "directory.ldif"])
    assert set(bloodhound.nodes) == set(ldif.nodes)

    def shape(directory: object) -> dict[str, tuple[object, ...]]:
        from ad_attack_path_audit.models import Directory

        assert isinstance(directory, Directory)
        return {
            node.id: (
                node.kind,
                node.name.casefold(),
                node.enabled,
                node.is_dc,
                node.unconstrained,
                node.trusted_to_auth,
                node.no_preauth,
                node.gmsa,
                tuple(node.spns),
                tuple(node.allowed_to_delegate),
                tuple(node.allowed_to_act),
                tuple(node.members),
                tuple((ace.principal, ace.right) for ace in node.aces),
                node.primary_group,
            )
            for node in directory.nodes.values()
        }

    assert shape(bloodhound) == shape(ldif)
