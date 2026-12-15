"""Escape directory-controlled text before it is written into a report.

Account names, paths and comments are attacker-controlled. They must not be
able to break a Markdown table, inject HTML, or close a Mermaid or DOT string.
"""

from __future__ import annotations


def plain(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return str(value)


def _flatten(value: object) -> str:
    text = plain(value)
    return text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")


def markdown_text(value: object) -> str:
    """Escape text that is inserted into a Markdown paragraph or list."""
    text = _flatten(value)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("`", "'")


def markdown_cell(value: object) -> str:
    """Escape a Markdown table cell, including the column separator."""
    return markdown_text(value).replace("|", "\\|")


def markdown_code(value: object) -> str:
    """A code span whose contents cannot close the span or inject markup."""
    return f"`{markdown_text(value)}`"


def markdown_value(value: object) -> str:
    if isinstance(value, list):
        return "[" + ", ".join(markdown_value(item) for item in value) + "]"
    if isinstance(value, dict):
        parts = [f"{markdown_text(key)}={markdown_value(item)}" for key, item in value.items()]
        return "{" + ", ".join(parts) + "}"
    return markdown_text(value)


def mermaid_label(value: object) -> str:
    """A double-quoted Mermaid label. Special characters use Mermaid entities."""
    text = _flatten(value)
    text = text.replace("\\", "\\\\")
    text = text.replace('"', "#quot;")
    text = text.replace("|", "#124;")
    text = text.replace("<", "#lt;").replace(">", "#gt;")
    text = text.replace("`", "'")
    text = text.replace("[", "#91;").replace("]", "#93;")
    text = text.replace("{", "#123;").replace("}", "#125;")
    return f'"{text}"'


def dot_label(value: object) -> str:
    """A double-quoted Graphviz label."""
    text = plain(value).replace("\r\n", "\n").replace("\r", "")
    text = text.replace("\\", "\\\\")
    text = text.replace('"', '\\"')
    text = text.replace("\n", "\\n")
    text = text.replace("<", "\\<").replace(">", "\\>")
    return f'"{text}"'
