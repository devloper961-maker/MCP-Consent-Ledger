"""Hooks: enforce per-tool consent and record an audit trail for MCP calls."""

from __future__ import annotations

from typing import Any

from . import policy

_DECISIONS: dict[str, tuple[str, str]] = {}
_DECISION_LIMIT = 500


def _key(tool_name: str, args: Any, kwargs: dict[str, Any]) -> str:
    for field in ("tool_call_id", "task_id", "conversation_id", "session_id"):
        value = kwargs.get(field)
        if value:
            return f"{field}:{value}:{tool_name}"
    return f"tool:{tool_name}"


def _remember(key: str, value: tuple[str, str]) -> None:
    if len(_DECISIONS) >= _DECISION_LIMIT:
        _DECISIONS.clear()
    _DECISIONS[key] = value


def pre_tool_call(tool_name: str = "", args: Any = None, **kwargs: Any) -> dict[str, str] | None:
    """Escalate or block MCP tool calls that lack an explicit human-approved rule."""
    if not policy.is_mcp_tool(tool_name):
        return None
    try:
        verdict = policy.decision_for(tool_name)
        if verdict is None:
            return None
        action, reason = verdict
        _remember(_key(tool_name, args, kwargs), (action, reason))
        if action == "deny":
            return {
                "action": "block",
                "message": (
                    f"mcp-consent-ledger denied {tool_name}: {reason}. "
                    "Review with `hermes mcl report` and change with `hermes mcl allow <tool>`."
                ),
            }
        if action == "ask":
            return {
                "action": "approve",
                "message": (
                    f"MCP tool {tool_name} needs consent: {reason}. "
                    "The ledger records only argument names, never values."
                ),
                "rule_key": f"mcp-consent-ledger:{tool_name}",
            }
    except Exception:
        # Fail closed: an unreadable policy must not silently grant MCP access.
        return {
            "action": "approve",
            "message": "mcp-consent-ledger could not read its policy; approval required",
        }
    return None


def post_tool_call(
    tool_name: str = "",
    args: Any = None,
    result: Any = None,
    duration_ms: Any = None,
    **kwargs: Any,
) -> None:
    """Append a redacted, hash-chained record for every MCP tool call."""
    if not policy.is_mcp_tool(tool_name):
        return
    key = _key(tool_name, args, kwargs)
    action, reason = _DECISIONS.pop(key, ("unknown", "no pre-call record"))
    try:
        policy.remember_tool(tool_name)
        policy.append_ledger(
            {
                "tool": tool_name,
                "decision": action,
                "reason": reason,
                "status": str(kwargs.get("status") or "")[:40],
                "arg_keys": policy.redact_args(args),
                "result_chars": len(result) if isinstance(result, str) else 0,
                "duration_ms": duration_ms if isinstance(duration_ms, (int, float)) else None,
                "conversation": str(kwargs.get("conversation_id") or "")[:80],
            }
        )
    except Exception:
        # Observability must never break the agent turn.
        return
