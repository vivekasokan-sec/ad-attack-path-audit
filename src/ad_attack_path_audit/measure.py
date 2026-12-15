"""Score an audit against a hand-labelled finding list."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from ad_attack_path_audit.audit import AuditResult
from ad_attack_path_audit.errors import InputError
from ad_attack_path_audit.util import parse_time


@dataclass(frozen=True)
class Label:
    rule: str
    object_key: str
    severity: str
    expected: bool


@dataclass
class Score:
    true_positives: int
    false_negatives: int
    false_positives: int
    true_negatives: int
    unexpected: list[tuple[str, str, str]]
    missed: list[tuple[str, str, str]]
    as_of: datetime
    stale_days: int

    @property
    def detection_rate(self) -> float:
        total = self.true_positives + self.false_negatives
        if total == 0:
            return 1.0
        return self.true_positives / total

    @property
    def false_positive_rate(self) -> float:
        total = self.false_positives + self.true_negatives
        if total == 0:
            return 0.0
        return self.false_positives / total

    @property
    def passed(self) -> bool:
        return self.detection_rate == 1.0 and self.false_positives == 0 and not self.unexpected


def load_labels(path: Path) -> tuple[list[Label], datetime, int]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise InputError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise InputError(f"{path} must be a JSON object")
    as_of = parse_time(payload.get("as_of"))
    if as_of is None:
        raise InputError(f"{path} is missing as_of")
    stale = payload.get("stale_days", 90)
    if not isinstance(stale, int):
        raise InputError(f"{path} stale_days must be an integer")
    raw_findings = payload.get("findings")
    if not isinstance(raw_findings, list):
        raise InputError(f"{path} is missing findings")
    labels: list[Label] = []
    seen: dict[tuple[str, str, str], bool] = {}
    for item in raw_findings:
        if not isinstance(item, dict):
            raise InputError(f"{path} has a finding that is not an object")
        rule = item.get("rule")
        obj = item.get("object")
        severity = item.get("severity")
        expected = item.get("expected")
        if not isinstance(rule, str) or not isinstance(obj, str) or not isinstance(severity, str):
            raise InputError(f"{path} has a finding without rule, object, and severity")
        if not isinstance(expected, bool):
            raise InputError(f"{path} finding {rule} {obj} has a non-boolean expected")
        key = (rule, obj.casefold(), severity)
        previous = seen.get(key)
        if previous is not None and previous != expected:
            raise InputError(f"{path} repeats {key} with a different expected value")
        seen[key] = expected
        labels.append(Label(rule, obj.casefold(), severity, expected))
    return labels, as_of, stale


def score_audit(result: AuditResult, labels: list[Label]) -> Score:
    found = {
        (item.rule_id, item.object_key.casefold(), item.severity)
        for item in result.findings
        if item.severity != "info"
    }
    expected_true = {
        (item.rule, item.object_key, item.severity) for item in labels if item.expected
    }
    expected_false = {
        (item.rule, item.object_key, item.severity) for item in labels if not item.expected
    }
    labelled = expected_true | expected_false
    unexpected = sorted(found - labelled)
    missed = sorted(expected_true - found)
    negative_hits = expected_false & found
    return Score(
        true_positives=len(expected_true & found),
        false_negatives=len(missed),
        false_positives=len(negative_hits) + len(unexpected),
        true_negatives=len(expected_false - found),
        unexpected=unexpected,
        missed=missed,
        as_of=result.options.as_of,
        stale_days=result.options.stale_days,
    )


def format_score(score: Score) -> str:
    lines = [
        f"detection_rate: {score.detection_rate:.3f}",
        f"false_positive_rate: {score.false_positive_rate:.3f}",
        f"true_positives: {score.true_positives}",
        f"false_negatives: {score.false_negatives}",
        f"false_positives: {score.false_positives}",
        f"true_negatives: {score.true_negatives}",
        f"unexpected: {len(score.unexpected)}",
    ]
    for item in score.missed:
        lines.append(f"missed: {item[0]} {item[1]} {item[2]}")
    for item in score.unexpected:
        lines.append(f"unexpected: {item[0]} {item[1]} {item[2]}")
    return "\n".join(lines) + "\n"
