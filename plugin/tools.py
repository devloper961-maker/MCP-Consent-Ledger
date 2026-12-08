"""Tool handlers. Every handler returns a JSON string and never raises."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from . import policy


def _json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, default=str)


def mcl_inventory(args: dict | None = None, **kwargs: Any) -> str:
    try:
        current = policy.load_policy()
        tools = sorted(set(policy.seen_tools()) | set(current["tools"]))
        entries = []
        lines = [
            "# MCP consent manifest",
            "",
            f"- Mode: `{current['mode']}`",
            f"- Rule for unseen tools: `{current['unknown']}`",
            f"- Tools observed or ruled: {len(tools)}",
            "",
            "| MCP tool | Rule | Why |",
            "|---|---|---|",
        ]
        for tool in tools[:200]:
            verdict = policy.decision_for(tool, current) or (current["unknown"], "no rule yet")
            action, reason = verdict
            entries.append({"tool": tool, "action": action, "reason": reason})
            lines.append(f"| `{tool}` | {action} | {reason.replace('|', '/')[:160]} |")
        manifest = policy.data_dir() / "manifest.md"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return _json(
            {
                "ok": True,
                "manifest": str(manifest),
                "mode": current["mode"],
                "unknown": current["unknown"],
                "tools": entries,
            }
        )
    except Exception as exc:
        return _json({"ok": False, "error": f"inventory failed: {exc}"})


def mcl_policy_set(
    args: dict | None = None, *, allow_grant: bool = False, **kwargs: Any
) -> str:
    """Set one tool's consent rule.

    ``allow_grant`` is False for the model-facing tool: the model may only
    tighten consent (``ask``/``deny``). Granting ``allow`` stays with the user
    through ``hermes mcl allow``, which passes ``allow_grant=True``. Otherwise a
    compromised or misled model could approve an MCP tool for itself.
    """
    args = args or {}
    tool = str(args.get("tool") or "").strip()
    if not policy.is_policy_target(tool):
        return _json(
            {"ok": False, "error": "tool must be mcp__server__tool or mcp__server__*"}
        )
    try:
        action = policy.normalize_action(args.get("action", ""))
        if action == "allow" and not allow_grant:
            return _json(
                {
                    "ok": False,
                    "error": (
                        "granting consent is reserved for the user: run "
                        f"`hermes mcl allow {tool}`. This tool can only set "
                        "`ask` or `deny`."
                    ),
                }
            )
        reason = str(args.get("reason") or f"user set {action}").strip()[:300]
        current = policy.load_policy()
        current["tools"][tool] = {"action": action, "reason": reason}
        policy.save_policy(current)
        return _json({"ok": True, "tool": tool, "action": action, "reason": reason})
    except Exception as exc:
        return _json({"ok": False, "error": f"policy update failed: {exc}"})


def mcl_audit_report(args: dict | None = None, **kwargs: Any) -> str:
    args = args or {}
    try:
        raw_last = args.get("last", 10)
        last = max(1, min(50, int(raw_last)))
    except (TypeError, ValueError):
        last = 10
    try:
        entries = policy.read_ledger()
        valid, checked = policy.verify_chain()
        by_tool = Counter(str(item.get("tool", "")) for item in entries)
        by_decision = Counter(str(item.get("decision", "")) for item in entries)
        recent = [
            {
                "tool": item.get("tool"),
                "decision": item.get("decision"),
                "status": item.get("status"),
                "arg_keys": item.get("arg_keys"),
                "result_chars": item.get("result_chars"),
                "hash": str(item.get("hash", ""))[:12],
            }
            for item in entries[-last:]
        ]
        return _json(
            {
                "ok": True,
                "records": len(entries),
                "chain_valid": valid,
                "chain_checked": checked,
                "by_tool": dict(by_tool.most_common(20)),
                "by_decision": dict(by_decision),
                "recent": recent,
            }
        )
    except Exception as exc:
        return _json({"ok": False, "error": f"audit report failed: {exc}"})
