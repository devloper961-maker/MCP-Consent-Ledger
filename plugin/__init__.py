"""MCP Consent Ledger — per-tool consent and a tamper-evident MCP audit trail."""

from __future__ import annotations

import argparse
import json
from typing import Any

from . import hooks, policy, schemas, tools


def _print(value: dict[str, Any]) -> None:
    print(json.dumps(value, indent=2, sort_keys=True, default=str))


def _setup_cli(subparser: argparse._SubParsersAction) -> None:
    subs = subparser.add_subparsers(dest="mcl_command")
    subs.add_parser("init", help="Create the default consent policy")
    report = subs.add_parser("report", help="Show the MCP audit ledger summary")
    report.add_argument("--last", type=int, default=10, help="Recent records to show (1-50)")
    for verb in ("allow", "ask", "deny"):
        item = subs.add_parser(verb, help=f"Set a tool rule to {verb}")
        item.add_argument("tool", help="mcp__server__tool or mcp__server__*")
        item.add_argument("--reason", default="", help="Human-readable reason")
    subparser.set_defaults(func=_cli_handler)


def _cli_handler(args: argparse.Namespace) -> None:
    command = getattr(args, "mcl_command", None)
    if command == "init":
        try:
            path = policy.data_dir() / policy.POLICY_FILE
            if not path.exists():
                policy.save_policy(dict(policy.DEFAULT_POLICY, tools={}))
            _print({"ok": True, "policy": str(path)})
        except Exception as exc:
            _print({"ok": False, "error": str(exc)})
        return
    if command == "report":
        _print(json.loads(tools.mcl_audit_report({"last": getattr(args, "last", 10)})))
        return
    if command in {"allow", "ask", "deny"}:
        _print(
            json.loads(
                tools.mcl_policy_set(
                    {
                        "tool": getattr(args, "tool", ""),
                        "action": command,
                        "reason": getattr(args, "reason", ""),
                    },
                    # The CLI runs as the user: this is the only path that may
                    # grant consent. The model-facing tool cannot.
                    allow_grant=True,
                )
            )
        )
        return
    print("Usage: hermes mcl <init|report|allow TOOL|ask TOOL|deny TOOL> [--reason TEXT]")


def register(ctx: Any) -> None:
    """Register tools, hooks and the `hermes mcl` CLI command with Hermes."""
    for name, schema, handler in (
        ("mcl_inventory", schemas.INVENTORY, tools.mcl_inventory),
        ("mcl_policy_set", schemas.POLICY_SET, tools.mcl_policy_set),
        ("mcl_audit_report", schemas.AUDIT_REPORT, tools.mcl_audit_report),
    ):
        ctx.register_tool(
            name=name,
            toolset="mcp-consent-ledger",
            schema=schema,
            handler=handler,
        )
    ctx.register_hook("pre_tool_call", hooks.pre_tool_call)
    ctx.register_hook("post_tool_call", hooks.post_tool_call)
    ctx.register_cli_command(
        name="mcl",
        help="Manage MCP tool consent and audit records",
        setup_fn=_setup_cli,
        handler_fn=_cli_handler,
    )
