"""CLI exit codes, SARIF shape, and the labelled lab."""

import json
from pathlib import Path

import pytest

from ad_attack_path_audit.cli import main
from ad_attack_path_audit.rules.catalog import RULES

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "samples" / "lab"


def test_help_states_the_authorized_use_limit(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--help"])
    assert code == 0
    captured = capsys.readouterr()
    assert "authorized" in captured.out.casefold()
    assert "does not collect" in captured.out.casefold()


def test_missing_input_exits_2() -> None:
    assert main(["audit", "--input", "does-not-exist"]) == 2


def test_clean_export_exits_0_and_lab_audit_exits_1(tmp_path: Path) -> None:
    clean = tmp_path / "clean"
    clean.mkdir()
    _write(
        clean / "domains.json",
        "domains",
        [_record("S-1-5-21-1000000001-1000000002-1000000003", "viveka.lab")],
    )
    _write(
        clean / "users.json",
        "users",
        [
            _record(
                "S-1-5-21-1000000001-1000000002-1000000003-500",
                "administrator@viveka.lab",
                sam="Administrator",
                logon="2026-05-20T00:00:00Z",
            ),
            _record(
                "S-1-5-21-1000000001-1000000002-1000000003-1100",
                "alice@viveka.lab",
                sam="alice",
                logon="2026-05-20T00:00:00Z",
            ),
        ],
    )
    _write(
        clean / "groups.json",
        "groups",
        [
            _record(
                "S-1-5-21-1000000001-1000000002-1000000003-512",
                "domain admins@viveka.lab",
                sam="Domain Admins",
                members=["S-1-5-21-1000000001-1000000002-1000000003-500"],
            )
        ],
    )
    out = tmp_path / "clean-out"
    assert (
        main(["audit", "--input", str(clean), "--output", str(out), "--as-of", "2026-06-01"]) == 0
    )
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["summary"]["findings"] == 0

    lab_out = tmp_path / "lab-out"
    assert (
        main(
            [
                "audit",
                "--input",
                str(LAB / "bloodhound"),
                "--output",
                str(lab_out),
                "--as-of",
                "2026-12-15",
            ]
        )
        == 1
    )
    sarif = json.loads((lab_out / "report.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    driver = sarif["runs"][0]["tool"]["driver"]
    assert {rule["id"] for rule in driver["rules"]} == {rule.id for rule in RULES}
    result = sarif["runs"][0]["results"][0]
    assert result["ruleId"]
    assert result["level"] in {"error", "warning", "note"}
    assert result["message"]["text"]
    assert result["properties"]["security-severity"]
    assert result["partialFingerprints"]["primaryLocationLineHash"]
    assert (lab_out / "paths.mmd").read_text(encoding="utf-8").startswith("flowchart")
    assert (lab_out / "paths.dot").read_text(encoding="utf-8").startswith("digraph")


def test_measure_matches_the_labelled_lab() -> None:
    for target in (LAB / "bloodhound", LAB / "directory.ldif"):
        code = main(
            [
                "measure",
                "--input",
                str(target),
                "--labels",
                str(LAB / "expected.json"),
                "--as-of",
                "2026-12-15",
            ]
        )
        assert code == 0


def test_live_samba_export_matches_the_hand_key(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        [
            "measure",
            "--input",
            str(ROOT / "samples" / "live" / "directory.ldif"),
            "--labels",
            str(ROOT / "samples" / "live" / "expected.json"),
            "--as-of",
            "2026-12-15",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "detection_rate: 1.000" in out
    assert "false_positive_rate: 0.000" in out
    assert "true_positives: 12" in out
    assert "false_negatives: 0" in out
    assert "false_positives: 0" in out
    assert "true_negatives: 16" in out
    assert "unexpected: 0" in out
    assert "missed:" not in out


def test_include_defaults_counts_the_stock_aces(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        [
            "measure",
            "--input",
            str(ROOT / "samples" / "live" / "directory.ldif"),
            "--labels",
            str(ROOT / "samples" / "live" / "expected.json"),
            "--as-of",
            "2026-12-15",
            "--include-defaults",
        ]
    )
    assert code == 1
    out = capsys.readouterr().out
    assert "true_positives: 12" in out
    assert "false_positives: 61" in out
    assert "unexpected: 61" in out


def _record(
    identifier: str, name: str, *, sam: str = "", logon: str = "", members: list[str] | None = None
) -> dict[str, object]:
    properties: dict[str, object] = {"name": name, "domain": "viveka.lab", "enabled": True}
    if sam:
        properties["samaccountname"] = sam
    if logon:
        properties["whencreated"] = "2020-01-01T00:00:00Z"
        properties["lastlogon"] = logon
        properties["lastlogontimestamp"] = logon
    record: dict[str, object] = {
        "ObjectIdentifier": identifier,
        "Properties": properties,
        "Aces": [],
    }
    if members:
        record["Members"] = [{"ObjectIdentifier": member} for member in members]
    return record


def _write(path: Path, kind: str, data: list[dict[str, object]]) -> None:
    payload = {"data": data, "meta": {"dataType": kind, "version": 6, "count": len(data)}}
    path.write_text(json.dumps(payload), encoding="utf-8")
