"""
Tool aliases: judge an MCP tool's payload as if it were a built-in tool.

Some agent runtimes (openclaw, for one) give the model their own shell and file
tools, for example ``mcp__openclaw__exec`` with a ``command`` argument. The tiers
only inspect ``command`` when the tool is called ``Bash``, so without an alias
such a call is never checked by Tier 1 and never approved by Tier 2.

An alias, declared only in the root-owned ``policy.json``, maps the call onto
``Bash`` (``{"command": ...}``) or ``Read`` (``{"file_path": ...}``). Because an
alias lets Tier 2 and 2.5 *approve* the tool, agent-writable config
(``safe-patterns.json``, env) cannot declare one.

Input keys outside an alias's ``allowed_extra_fields`` (``env``, ``workdir``,
``host``, ``elevated`` and so on change where or how the command runs) still get
Tier 1, but the call is reported as not clean, so it is never auto-approved.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

# Target tool -> the key its payload goes under.
TARGETS = {"Bash": "command", "Read": "file_path"}

# Only MCP tools may be aliased: re-mapping a built-in (Bash, NotebookEdit,
# ToolSearch, ...) could only confuse the tiers.
_ALIASABLE_PREFIX = "mcp__"
_ALIAS_KEYS = frozenset({"tool", "as", "field", "allowed_extra_fields"})


@dataclass(frozen=True)
class ToolAlias:
    tool: str
    as_tool: str
    field: str
    allowed_extra_fields: frozenset[str] = field(default_factory=frozenset)


def normalize(
    tool_name: str, input_data: dict[str, Any], aliases: Iterable[ToolAlias]
) -> tuple[str, dict[str, Any], bool]:
    """Map an aliased call onto its target tool.

    Returns ``(tool_name, input_data, clean)``. ``clean`` is False when the call
    must not be auto-approved: the aliased field is missing or not a string (the
    call is then returned unchanged), or the input has keys the alias does not
    allow (the call is mapped, so Tier 1 still applies).
    """
    alias = next((a for a in aliases if a.tool == tool_name), None)
    if alias is None:
        return tool_name, input_data, True

    value = input_data.get(alias.field)
    if not isinstance(value, str):
        return tool_name, input_data, False

    extra = set(input_data) - {alias.field} - alias.allowed_extra_fields
    return alias.as_tool, {TARGETS[alias.as_tool]: value}, not extra


def parse_aliases(raw: Any) -> tuple[ToolAlias, ...] | None:
    """Validate the ``tool_aliases`` policy value. None means invalid."""
    if not isinstance(raw, list):
        return None
    aliases: list[ToolAlias] = []
    seen: set[str] = set()
    for entry in raw:
        if not isinstance(entry, dict) or set(entry) - _ALIAS_KEYS:
            return None
        tool, as_tool, fld = entry.get("tool"), entry.get("as"), entry.get("field")
        extras = entry.get("allowed_extra_fields", [])
        if not isinstance(tool, str) or not tool.startswith(_ALIASABLE_PREFIX) or tool in seen:
            return None
        if tool == _ALIASABLE_PREFIX:
            return None
        # Type-check before the dict lookup: an unhashable value must not raise.
        if not isinstance(as_tool, str) or as_tool not in TARGETS:
            return None
        if not isinstance(fld, str) or not fld:
            return None
        if not isinstance(extras, list) or not all(isinstance(x, str) and x for x in extras):
            return None
        seen.add(tool)
        aliases.append(ToolAlias(tool, as_tool, fld, frozenset(extras)))
    return tuple(aliases)
