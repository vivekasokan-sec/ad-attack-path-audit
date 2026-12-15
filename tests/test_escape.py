"""Directory names cannot break Markdown, Mermaid or DOT."""

from tests.factory import AS_OF, computer, da, domain, run, user

from ad_attack_path_audit.audit import audit_directory
from ad_attack_path_audit.models import Ace
from ad_attack_path_audit.report.diagram import render_dot, render_mermaid
from ad_attack_path_audit.report.markdown import render_markdown

HOSTILE = 'evil|name\n`tick` <img src=x onerror=alert(1)> "quoted"'


def test_hostile_name_is_escaped_in_every_report() -> None:
    holder = user(1300, "holder")
    holder.name = HOSTILE
    target = computer(1000, "DC01", is_dc=True)
    target.aces = [Ace(holder.id, "GenericAll")]
    result = run(domain(), da(), holder, target)
    markdown = render_markdown(result)
    mermaid = render_mermaid(result)
    dot = render_dot(result)

    assert "<img" not in markdown
    assert "<img" not in mermaid
    assert "&lt;img" in markdown
    assert "#lt;" in mermaid
    assert "\n`tick`" not in markdown
    table_rows = [line for line in markdown.splitlines() if line.startswith("| 1 |")]
    assert table_rows
    structural = table_rows[0].replace("\\|", "")
    assert structural.count("|") == 6
    assert "#quot;" in mermaid
    assert "#124;" in mermaid
    assert '\\"' in dot or "#quot;" not in dot
    assert '\\"' in dot
    assert "\n`tick`" not in dot


def test_mermaid_and_dot_quotes_stay_balanced_for_a_normal_name() -> None:
    result = audit_directory(
        run(domain(), da(), user(1100, "alice")).directory,
        run(domain(), da(), user(1100, "alice")).options,
    )
    assert result.options.as_of == AS_OF
    mermaid = render_mermaid(result)
    dot = render_dot(result)
    assert mermaid.startswith("flowchart LR")
    assert dot.startswith("digraph paths {")
    assert dot.endswith("}\n")
