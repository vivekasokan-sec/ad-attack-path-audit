"""SARIF 2.1.0 output. The schema is not fetched at runtime."""

from __future__ import annotations

import hashlib
import json

from ad_attack_path_audit import __version__
from ad_attack_path_audit.audit import AuditResult
from ad_attack_path_audit.models import Finding
from ad_attack_path_audit.rules.catalog import RULES

_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)
_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SCORE = {"critical": "9.0", "high": "7.5", "medium": "5.0", "low": "3.0", "info": "0.0"}


def render_sarif(result: AuditResult) -> str:
    payload = {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ad-attack-path-audit",
                        "version": __version__,
                        "rules": [_rule(rule.id) for rule in RULES],
                    }
                },
                "results": [_result(finding) for finding in result.findings],
            }
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def _rule(rule_id: str) -> dict[str, object]:
    rule = next(item for item in RULES if item.id == rule_id)
    return {
        "id": rule.id,
        "name": rule.name,
        "shortDescription": {"text": rule.name},
        "fullDescription": {"text": rule.summary},
        "help": {"text": rule.remediation, "markdown": rule.remediation},
        "properties": {
            "tags": ["security", rule.attack.technique],
            "attack-technique": rule.attack.technique,
            "attack-tactic": rule.attack.tactic,
            "attack-url": rule.attack.url,
        },
    }


def _result(finding: Finding) -> dict[str, object]:
    digest = hashlib.sha256(
        f"{finding.rule_id}|{finding.object_key}|{finding.severity}".encode()
    ).hexdigest()
    uri = finding.source.replace("\\", "/") if finding.source else "ad-export"
    properties: dict[str, object] = {
        "security-severity": _SCORE[finding.severity],
        "attack-technique": finding.attack.technique,
        "attack-tactic": finding.attack.tactic,
        "paths-cut": finding.paths_cut,
    }
    review = finding.evidence.get("review")
    baseline = finding.evidence.get("baseline")
    if isinstance(review, str) and review:
        properties["review"] = review
    if isinstance(baseline, str) and baseline:
        properties["baseline"] = baseline
    return {
        "ruleId": finding.rule_id,
        "level": _LEVEL[finding.severity],
        "message": {"text": finding.summary},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": 1},
                },
                "logicalLocations": [
                    {
                        "name": finding.object_key,
                        "fullyQualifiedName": finding.object_key,
                        "kind": "object",
                    }
                ],
            }
        ],
        "partialFingerprints": {"primaryLocationLineHash": digest},
        "properties": properties,
    }
