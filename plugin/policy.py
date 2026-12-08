"""Policy and tamper-evident ledger storage for MCP tool consent.

Everything lives in Hermes's per-plugin data directory (profile-scoped and
survives plugin updates). No network, no credentials, no third-party imports.
"""

from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path
from typing import Any

PLUGIN_NAME = "mcp-consent-ledger"
POLICY_FILE = "policy.json"
LEDGER_FILE = "ledger.jsonl"
SEEN_FILE = "seen-tools.json"

_ACTIONS = {"allow", "ask", "deny"}
_LOCK = threading.Lock()

DEFAULT_POLICY: dict[str, Any] = {
    "mode": "strict",
    "unknown": "ask",
    "tools": {},
}


def data_dir() -> Path:
    """Profile-scoped plugin data directory, created on first use."""
    from plugins.plugin_storage import plugin_data_dir

    return plugin_data_dir(PLUGIN_NAME)


def _read_json(path: Path, fallback: dict[str, Any]) -> dict[str, Any]:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else dict(fallback)
    except (OSError, ValueError):
        return dict(fallback)


def load_policy() -> dict[str, Any]:
    policy = _read_json(data_dir() / POLICY_FILE, DEFAULT_POLICY)
    policy.setdefault("mode", DEFAULT_POLICY["mode"])
    policy.setdefault("unknown", DEFAULT_POLICY["unknown"])
    tools = policy.get("tools")
    policy["tools"] = tools if isinstance(tools, dict) else {}
    if policy["unknown"] not in _ACTIONS:
        policy["unknown"] = "ask"
    return policy


def save_policy(policy: dict[str, Any]) -> dict[str, Any]:
    if policy.get("unknown") not in _ACTIONS:
        raise ValueError("unknown must be allow, ask or deny")
    tools = policy.get("tools")
    if not isinstance(tools, dict):
        raise ValueError("tools must be an object")
    for tool, entry in tools.items():
        if not isinstance(entry, dict) or entry.get("action") not in _ACTIONS:
            raise ValueError(f"invalid policy entry for {tool}")
    path = data_dir() / POLICY_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return policy


def normalize_action(action: str) -> str:
    value = str(action or "").strip().lower()
    if value not in _ACTIONS:
        raise ValueError("action must be allow, ask or deny")
    return value


def is_mcp_tool(tool_name: str) -> bool:
    return isinstance(tool_name, str) and tool_name.startswith("mcp__")


def split_mcp_tool(tool_name: str) -> tuple[str, str] | None:
    """Split ``mcp__server__tool`` into ``(server, tool)``, or None if ambiguous.

    Hermes names MCP tools ``mcp__{server}__{tool}``. A server whose own name
    contains ``__`` cannot be addressed unambiguously by the ``mcp__server__*``
    wildcard form, so such names are rejected here (and when a rule is written)
    instead of silently producing a wildcard that can never match.
    """
    if not is_mcp_tool(tool_name):
        return None
    rest = tool_name[len("mcp__") :]
    server, separator, tool = rest.partition("__")
    if not separator or not server or not tool or "__" in server:
        return None
    return server, tool


def is_policy_target(tool_name: str) -> bool:
    """True for a settable rule target: an exact tool or ``mcp__server__*``."""
    if not is_mcp_tool(tool_name):
        return False
    rest = tool_name[len("mcp__") :]
    if rest.endswith("__*"):
        server = rest[: -len("__*")]
        return bool(server) and "__" not in server
    split = split_mcp_tool(tool_name)
    return split is not None and split[1] != "*"


def decision_for(tool_name: str, policy: dict[str, Any] | None = None) -> tuple[str, str] | None:
    """Return (action, human-readable reason) for an MCP tool, else None."""
    if not is_mcp_tool(tool_name):
        return None
    policy = policy or load_policy()
    tools = policy.get("tools", {})
    entry = tools.get(tool_name)
    if isinstance(entry, dict) and entry.get("action") in _ACTIONS:
        reason = str(entry.get("reason") or "explicit per-tool policy")
        return entry["action"], reason
    split = split_mcp_tool(tool_name)
    server = split[0] if split else ""
    server_entry = tools.get(f"mcp__{server}__*") if server else None
    if isinstance(server_entry, dict) and server_entry.get("action") in _ACTIONS:
        reason = str(server_entry.get("reason") or f"policy for MCP server {server}")
        return server_entry["action"], reason
    if policy.get("mode") == "strict":
        return "ask", f"no per-tool consent rule for {tool_name} (strict mode)"
    return str(policy.get("unknown", "ask")), "no per-tool consent rule"


def redact_args(args: Any) -> list[str]:
    """Keep argument *names*, never values — values may contain secrets."""
    if not isinstance(args, dict):
        return []
    return [str(key) for key in sorted(args, key=str)][:40]


def _last_hash(path: Path) -> str:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
        if lines:
            last = json.loads(lines[-1])
            if isinstance(last, dict) and isinstance(last.get("hash"), str):
                return last["hash"]
    except (OSError, ValueError):
        pass
    return "0" * 64


def append_ledger(record: dict[str, Any]) -> dict[str, Any]:
    """Append one hash-chained record; returns the stored record."""
    with _LOCK:
        path = data_dir() / LEDGER_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        previous = _last_hash(path)
        stored = {key: value for key, value in record.items() if key != "hash"}
        payload = json.dumps(stored, sort_keys=True, separators=(",", ":"))
        stored["hash"] = hashlib.sha256((previous + payload).encode("utf-8")).hexdigest()
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(stored, sort_keys=True) + "\n")
        return stored


def read_ledger() -> list[dict[str, Any]]:
    try:
        lines = (data_dir() / LEDGER_FILE).read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    entries = []
    for line in lines:
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            entries.append(item)
    return entries


def verify_chain() -> tuple[bool, int]:
    """Recompute the chain; returns (valid, number of checked records)."""
    previous = "0" * 64
    count = 0
    for item in read_ledger():
        supplied = item.get("hash")
        stored = {key: value for key, value in item.items() if key != "hash"}
        payload = json.dumps(stored, sort_keys=True, separators=(",", ":"))
        expected = hashlib.sha256((previous + payload).encode("utf-8")).hexdigest()
        if supplied != expected:
            return False, count
        previous = expected
        count += 1
    return True, count


def remember_tool(tool_name: str) -> None:
    if not is_mcp_tool(tool_name):
        return
    with _LOCK:
        seen = _read_json(data_dir() / SEEN_FILE, {"tools": []})
        tools = seen.get("tools")
        tools = set(tools) if isinstance(tools, list) else set()
        tools.add(tool_name)
        seen["tools"] = sorted(tools)
        path = data_dir() / SEEN_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(seen, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def seen_tools() -> list[str]:
    seen = _read_json(data_dir() / SEEN_FILE, {"tools": []})
    tools = seen.get("tools")
    return sorted(tools) if isinstance(tools, list) else []
