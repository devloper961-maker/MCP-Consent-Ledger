"""Tests for the MCP consent policy, hooks and ledger."""

from __future__ import annotations

import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "plugin"
PKG = "mcl_plugin_under_test"


def _load(name: str):
    full = f"{PKG}.{name}"
    module = importlib.util.module_from_spec(
        importlib.util.spec_from_file_location(full, ROOT / f"{name}.py")
    )
    sys.modules[full] = module
    module.__spec__.loader.exec_module(module)
    return module


@pytest.fixture(scope="module", autouse=True)
def _package():
    package = types.ModuleType(PKG)
    package.__path__ = [str(ROOT)]
    sys.modules[PKG] = package


@pytest.fixture()
def plugin(tmp_path, monkeypatch):
    policy = _load("policy")
    hooks = _load("hooks")
    tools = _load("tools")
    monkeypatch.setattr(policy, "data_dir", lambda: tmp_path)
    hooks._DECISIONS.clear()
    return policy, hooks, tools


def test_exact_rule_beats_server_wildcard_and_default(plugin):
    policy, _, _ = plugin
    current = policy.load_policy()
    current["tools"] = {
        "mcp__github__*": {"action": "ask", "reason": "server default"},
        "mcp__github__get_issue": {"action": "allow", "reason": "read only"},
    }
    assert policy.decision_for("mcp__github__get_issue", current) == ("allow", "read only")
    assert policy.decision_for("mcp__github__delete_repo", current) == ("ask", "server default")
    assert policy.decision_for("mcp__other__tool", current)[0] == "ask"


def test_non_mcp_tools_are_out_of_scope(plugin):
    policy, hooks, _ = plugin
    assert policy.decision_for("read_file") is None
    assert hooks.pre_tool_call(tool_name="read_file", args={}) is None


def test_denied_tool_returns_block_directive(plugin):
    policy, hooks, _ = plugin
    current = policy.load_policy()
    current["tools"]["mcp__pay__refund"] = {"action": "deny", "reason": "finance only"}
    policy.save_policy(current)
    result = hooks.pre_tool_call(
        tool_name="mcp__pay__refund", args={"amount": 1}, tool_call_id="tc-1"
    )
    assert result["action"] == "block"
    assert "finance only" in result["message"]


def test_unknown_mcp_tool_escalates_in_strict_mode(plugin):
    _, hooks, _ = plugin
    result = hooks.pre_tool_call(tool_name="mcp__newserver__do", tool_call_id="tc-2")
    assert result["action"] == "approve"


def test_redaction_keeps_argument_names_only(plugin):
    policy, _, _ = plugin
    keys = policy.redact_args({"token": "sk-secret", "path": "C:/Users/me"})
    assert "token" in keys and "path" in keys
    assert "sk-secret" not in json.dumps(keys)


def test_ledger_records_are_redacted_and_hash_chained(plugin):
    policy, hooks, _ = plugin
    hooks.pre_tool_call(tool_name="mcp__github__get_issue", args={"token": "sk-secret"}, tool_call_id="tc-3")
    hooks.post_tool_call(
        tool_name="mcp__github__get_issue",
        args={"token": "sk-secret"},
        result="secret in result",
        duration_ms=12,
        tool_call_id="tc-3",
        status="success",
    )
    records = policy.read_ledger()
    assert len(records) == 1
    assert records[0]["arg_keys"] == ["token"]
    assert "sk-secret" not in json.dumps(records)
    assert "secret in result" not in json.dumps(records)
    assert policy.verify_chain() == (True, 1)


def test_tampering_is_detected(plugin):
    policy, _, _ = plugin
    policy.append_ledger({"tool": "mcp__a__b", "decision": "allow"})
    path = policy.data_dir() / policy.LEDGER_FILE
    records = policy.read_ledger()
    records[0]["decision"] = "deny"
    path.write_text(json.dumps(records[0]) + "\n", encoding="utf-8")
    assert policy.verify_chain()[0] is False


def test_invalid_policy_entries_are_rejected(plugin):
    policy, _, _ = plugin
    with pytest.raises(ValueError):
        policy.save_policy({"tools": {"mcp__a__b": {"action": "maybe"}}})


def test_inventory_writes_a_readable_manifest(plugin):
    policy, _, tools = plugin
    current = policy.load_policy()
    current["tools"]["mcp__github__get_issue"] = {"action": "allow", "reason": "read only"}
    policy.save_policy(current)
    payload = json.loads(tools.mcl_inventory())
    assert payload["ok"] is True
    manifest = Path(payload["manifest"]).read_text(encoding="utf-8")
    assert "mcp__github__get_issue" in manifest
    assert "read only" in manifest


def test_audit_report_counts_and_chain(plugin):
    policy, _, tools = plugin
    policy.append_ledger({"tool": "mcp__a__b", "decision": "ask"})
    policy.append_ledger({"tool": "mcp__a__b", "decision": "allow"})
    payload = json.loads(tools.mcl_audit_report({"last": 2}))
    assert payload["records"] == 2
    assert payload["by_tool"]["mcp__a__b"] == 2
    assert payload["chain_valid"] is True


def test_model_tool_cannot_grant_consent_to_itself(plugin):
    """The model-facing tool may only tighten; granting stays with the user."""
    policy, _, tools = plugin
    payload = json.loads(
        tools.mcl_policy_set(
            {"tool": "mcp__github__get_issue", "action": "allow", "reason": "looks safe"}
        )
    )
    assert payload["ok"] is False
    assert "hermes mcl allow" in payload["error"]
    current = policy.load_policy()
    assert "mcp__github__get_issue" not in current["tools"]
    # Strict mode still escalates it: the grant never took effect.
    assert policy.decision_for("mcp__github__get_issue", current)[0] == "ask"


def test_cli_grant_path_can_still_allow(plugin):
    """`hermes mcl allow` is the single path that may grant consent."""
    policy, _, tools = plugin
    payload = json.loads(
        tools.mcl_policy_set(
            {"tool": "mcp__github__get_issue", "action": "allow", "reason": "read only"},
            allow_grant=True,
        )
    )
    assert payload["ok"] is True
    assert policy.load_policy()["tools"]["mcp__github__get_issue"]["action"] == "allow"


def test_model_tool_can_still_tighten(plugin):
    policy, _, tools = plugin
    payload = json.loads(tools.mcl_policy_set({"tool": "mcp__github__get_issue", "action": "deny"}))
    assert payload["ok"] is True
    assert policy.decision_for("mcp__github__get_issue", policy.load_policy())[0] == "deny"


def test_policy_schema_exposes_only_tightening_actions():
    schemas = _load("schemas")
    assert schemas.POLICY_SET["parameters"]["properties"]["action"]["enum"] == ["ask", "deny"]


def test_wildcard_for_a_server_name_with_double_underscore_is_rejected(plugin):
    """A `mcp__a__b__*` rule can never match; refuse it instead of storing it."""
    policy, _, tools = plugin
    payload = json.loads(tools.mcl_policy_set({"tool": "mcp__a__b__*", "action": "ask"}))
    assert payload["ok"] is False
    assert policy.is_policy_target("mcp__a__b__*") is False
    assert policy.is_policy_target("mcp__a__*") is True
    assert policy.is_policy_target("mcp__a__b") is True


def test_ambiguous_names_are_split_consistently(plugin):
    policy, _, _ = plugin
    assert policy.split_mcp_tool("mcp__a__b") == ("a", "b")
    assert policy.split_mcp_tool("mcp__a__b__c") == ("a", "b__c")
    assert policy.split_mcp_tool("mcp__a__") is None
    assert policy.split_mcp_tool("mcp__a") is None
    assert policy.split_mcp_tool("read_file") is None
