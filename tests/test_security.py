"""Guards that keep the tool offline and the ATT&CK catalog explicit."""

import ast
from pathlib import Path

from ad_attack_path_audit.attack import CATALOG
from ad_attack_path_audit.rules.catalog import RULES

ROOT = Path(__file__).resolve().parents[1]
BANNED = {
    "socket",
    "requests",
    "urllib",
    "http",
    "ldap3",
    "impacket",
    "subprocess",
    "ftplib",
    "smtplib",
}
EXPECTED_TECHNIQUES = {
    "T1558.003",
    "T1558.004",
    "T1558",
    "T1649",
    "T1003.006",
    "T1098",
    "T1098.007",
    "T1078.002",
}


def test_source_does_not_import_network_or_collection_libraries() -> None:
    offenders: list[str] = []
    for path in (ROOT / "src").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            modules: list[str] = []
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules = [node.module]
            for name in modules:
                root = name.split(".", 1)[0]
                if root in BANNED:
                    offenders.append(f"{path}:{name}")
    assert offenders == []


def test_attack_ids_are_the_reviewed_set() -> None:
    assert set(CATALOG) == EXPECTED_TECHNIQUES
    for rule in RULES:
        assert rule.attack.technique in EXPECTED_TECHNIQUES
        assert rule.attack.url.startswith("https://attack.mitre.org/techniques/")


def test_readme_records_the_measurement_and_every_rule() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert (
        "ad-audit measure --input samples/lab/bloodhound --labels samples/lab/expected.json --as-of 2026-12-15"
        in readme
    )
    assert (
        "ad-audit measure --input samples/lab/directory.ldif --labels samples/lab/expected.json --as-of 2026-12-15"
        in readme
    )
    assert "detection_rate: 1.000" in readme
    assert "false_positive_rate: 0.000" in readme
    assert "true_positives: 35" in readme
    assert "true_negatives: 24" in readme
    for rule in RULES:
        assert rule.id in readme
    assert "Authorized use only" in readme
    assert "viveka.lab" in readme
    assert (
        "Built with AI assistance; designed, reviewed and validated by Vivek Asokan, "
        "security researcher and red teamer."
    ) in readme
