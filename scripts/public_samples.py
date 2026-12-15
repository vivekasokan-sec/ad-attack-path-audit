"""Download the public training exports and check a frozen aggregate.

The zips stay in .cache/ and are not committed. Counts are totals only.
"""

from __future__ import annotations

import hashlib
import json
import sys
import urllib.request
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".cache" / "public-samples"
BASE = "https://raw.githubusercontent.com/m4lwhere/Bloodhound-CE-Sample-Data/main"
AS_OF = datetime(2024, 4, 12, tzinfo=UTC)
FILES = {
    "ESSOS_20240410083816_BloodHound-2.3.3.zip": (
        "9d3efe4d60fd6392abb8ec8c85b9b09b518983ab4e769a468c6d9b82f058286c",
        {
            "objects": 331,
            "findings": 16,
            "default_review": 51,
            "rules": {
                "ADCS_ESC5": 4,
                "ADCS_ESC6": 1,
                "ADCS_ESC7": 1,
                "ASREP_ROASTABLE": 1,
                "CHOKEPOINT": 1,
                "DANGEROUS_ACE": 7,
                "KERBEROAST_PRIVILEGED": 1,
            },
        },
    ),
    "NORTH_20240410083414_BloodHound-2.3.3.zip": (
        "9f4482553b3d6b20df16e2fd615d543ac267f0e9a062ec4578d517548b4c666c",
        {
            "objects": 320,
            "findings": 11,
            "default_review": 49,
            "rules": {
                "ADCS_ESC5": 4,
                "ADCS_ESC7": 1,
                "DANGEROUS_ACE": 3,
                "KERBEROAST_SERVICE": 3,
            },
        },
    ),
    "SEVENKINGDOMS_20240410083609_BloodHound-2.3.3.zip": (
        "71c78ef79b4617a3a9938ded41010f6479d282319644bed335976fa2303f4d78",
        {
            "objects": 328,
            "findings": 42,
            "default_review": 51,
            "rules": {"ADCS_ESC5": 3, "CHOKEPOINT": 7, "DANGEROUS_ACE": 32},
        },
    ),
}
FindingRow = tuple[str, str, str]


def _download(name: str, digest: str) -> Path:
    CACHE.mkdir(parents=True, exist_ok=True)
    path = CACHE / name
    if path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == digest:
        return path
    with urllib.request.urlopen(f"{BASE}/{name}", timeout=60) as response:  # noqa: S310
        payload = response.read()
    actual = hashlib.sha256(payload).hexdigest()
    if actual != digest:
        raise SystemExit(f"hash mismatch for {name}: {actual}")
    path.write_bytes(payload)
    return path


def _rules(path: Path) -> tuple[int, int, int, dict[str, int], list[FindingRow]]:
    sys.path.insert(0, str(ROOT / "src"))
    from ad_attack_path_audit.audit import audit_directory
    from ad_attack_path_audit.ingest.load import load_paths
    from ad_attack_path_audit.models import AuditOptions

    directory = load_paths([path])
    result = audit_directory(directory, AuditOptions(as_of=AS_OF))
    scored = [finding for finding in result.findings if finding.severity != "info"]
    reviewed = [finding for finding in result.findings if finding.severity == "info"]
    counts = Counter(finding.rule_id for finding in scored)
    rows = [(finding.rule_id, finding.severity, finding.object_key) for finding in scored]
    return len(directory.nodes), len(scored), len(reviewed), dict(counts), rows


def main() -> int:
    checked: dict[str, list[FindingRow]] = {}
    for name, (digest, expected) in FILES.items():
        path = _download(name, digest)
        objects, findings, reviewed, rules, rows = _rules(path)
        if (
            objects != expected["objects"]
            or findings != expected["findings"]
            or reviewed != expected["default_review"]
            or rules != expected["rules"]
        ):
            print(
                json.dumps(
                    {
                        "file": name,
                        "objects": objects,
                        "findings": findings,
                        "default_review": reviewed,
                        "rules": rules,
                    },
                    indent=2,
                )
            )
            print("public sample counts changed", file=sys.stderr)
            return 1
        checked[name] = rows
        print(f"{name}: objects {objects}, findings {findings}, default_review {reviewed}")

    essos_rows = checked["ESSOS_20240410083816_BloodHound-2.3.3.zip"]
    wanted = {
        ("ASREP_ROASTABLE", "medium", "missandei@essos.local"),
        ("KERBEROAST_PRIVILEGED", "critical", "sql_svc@essos.local"),
        ("ADCS_ESC6", "critical", "essos-ca@essos.local"),
    }
    present = set(essos_rows)
    missing = wanted - present
    if missing:
        print(f"missing hand checks: {sorted(missing)}", file=sys.stderr)
        return 1
    if any(rule.startswith("KERBEROAST") and "krbtgt@" in key for rule, _, key in essos_rows):
        print("krbtgt was reported as kerberoastable", file=sys.stderr)
        return 1
    if any(
        rule == "UNCONSTRAINED_DELEGATION" and key.startswith("meereen.")
        for rule, _, key in essos_rows
    ):
        print("the domain controller was reported for unconstrained delegation", file=sys.stderr)
        return 1

    north = checked["NORTH_20240410083414_BloodHound-2.3.3.zip"]
    service = sorted(key for rule, _, key in north if rule == "KERBEROAST_SERVICE")
    expected_service = [
        "jon.snow@north.sevenkingdoms.local",
        "sansa.stark@north.sevenkingdoms.local",
        "sql_svc@north.sevenkingdoms.local",
    ]
    if service != expected_service:
        print(f"north service accounts changed: {service}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
