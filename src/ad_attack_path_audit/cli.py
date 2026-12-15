"""Command line for the offline directory audit."""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from ad_attack_path_audit import __version__
from ad_attack_path_audit.audit import audit_directory, failing
from ad_attack_path_audit.constants import AUTHORIZED_USE, DEFAULT_STALE_DAYS
from ad_attack_path_audit.errors import InputError
from ad_attack_path_audit.ingest import load_paths
from ad_attack_path_audit.measure import format_score, load_labels, score_audit
from ad_attack_path_audit.models import AuditOptions
from ad_attack_path_audit.report.diagram import render_dot, render_mermaid
from ad_attack_path_audit.report.json_report import render_json
from ad_attack_path_audit.report.markdown import render_markdown
from ad_attack_path_audit.report.sarif import render_sarif
from ad_attack_path_audit.util import parse_time


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 2
    print(AUTHORIZED_USE, file=sys.stderr)
    try:
        if args.command == "audit":
            return _audit(args)
        if args.command == "measure":
            return _measure(args)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print("error: unknown command", file=sys.stderr)
    return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ad-audit",
        description=AUTHORIZED_USE,
    )
    parser.add_argument(
        "--version", action="version", version=f"ad-attack-path-audit {__version__}"
    )
    commands = parser.add_subparsers(dest="command", required=True)

    audit = commands.add_parser("audit", help="Write a remediation report for an offline export")
    audit.add_argument(
        "--input", action="append", required=True, type=Path, help="JSON, LDIF, zip, or directory"
    )
    audit.add_argument(
        "--output", type=Path, default=Path("ad-audit-out"), help="Directory for the report files"
    )
    audit.add_argument(
        "--as-of", default=None, help="ISO date used for staleness, defaulting to today (UTC)"
    )
    audit.add_argument("--stale-days", type=int, default=DEFAULT_STALE_DAYS)
    audit.add_argument("--max-paths", type=int, default=25)
    audit.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical", "none"),
        default="high",
        help="Exit 1 when a finding is at or above this severity",
    )
    audit.add_argument(
        "--include-defaults",
        action="store_true",
        help="Score stock AD/Samba default ACEs as findings instead of informational review",
    )

    measure = commands.add_parser("measure", help="Score a run against a labelled finding file")
    measure.add_argument("--input", action="append", required=True, type=Path)
    measure.add_argument("--labels", required=True, type=Path)
    measure.add_argument("--as-of", default=None, help="Overrides as_of in the label file")
    measure.add_argument("--stale-days", type=int, default=None)
    measure.add_argument(
        "--include-defaults",
        action="store_true",
        help="Score stock AD/Samba default ACEs as findings instead of informational review",
    )
    return parser


def _audit(args: argparse.Namespace) -> int:
    as_of = _as_of(args.as_of, None)
    directory = load_paths(list(args.input))
    result = audit_directory(
        directory,
        AuditOptions(
            as_of=as_of,
            stale_days=args.stale_days,
            max_paths=args.max_paths,
            fail_on=args.fail_on,
            include_defaults=args.include_defaults,
        ),
    )
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    (output / "report.md").write_text(render_markdown(result), encoding="utf-8")
    (output / "report.json").write_text(render_json(result), encoding="utf-8")
    (output / "report.sarif").write_text(render_sarif(result), encoding="utf-8")
    (output / "paths.mmd").write_text(render_mermaid(result), encoding="utf-8")
    (output / "paths.dot").write_text(render_dot(result), encoding="utf-8")
    print(f"wrote {output}", file=sys.stderr)
    return 1 if failing(result) else 0


def _measure(args: argparse.Namespace) -> int:
    labels, labelled_as_of, labelled_stale = load_labels(Path(args.labels))
    as_of = _as_of(args.as_of, labelled_as_of)
    stale = labelled_stale if args.stale_days is None else args.stale_days
    directory = load_paths(list(args.input))
    result = audit_directory(
        directory,
        AuditOptions(
            as_of=as_of,
            stale_days=stale,
            fail_on="none",
            include_defaults=args.include_defaults,
        ),
    )
    score = score_audit(result, labels)
    sys.stdout.write(format_score(score))
    return 0 if score.passed else 1


def _as_of(text: str | None, fallback: datetime | None) -> datetime:
    if text is None:
        if fallback is not None:
            return fallback
        return datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    parsed = parse_time(text)
    if parsed is None:
        parsed = parse_time(text + "T00:00:00Z") if "T" not in text else None
    if parsed is None:
        raise InputError(f"could not parse --as-of {text}")
    return parsed
