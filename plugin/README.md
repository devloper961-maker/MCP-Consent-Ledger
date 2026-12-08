# MCP Consent Ledger

A Hermes plugin that makes MCP permissions **readable, enforceable and auditable**.

## Why this exists

Research on X and Reddit (2026-12-07, full evidence in
`research/mcp-demand-x-reddit-2026-12-07.md` in the author's vault) found a repeated,
specific ask that is not "another MCP wrapper":

- *"The missing piece for me is less 'more servers' and more lifecycle around the servers we already have… per-tool permissions a human can read before the [tool runs]"* — r/mcp, [What do you wish existed for MCP?](https://reddit.com/r/mcp/comments/1taz9hq)
- *"MCPs should behave like skills and be discoverable on-demand"* — r/mcp, [What's missing from MCP right now?](https://reddit.com/r/mcp/comments/1p2yig4)
- *"mismatches between the declared tool contract and the effective reach of the server… network destinations, filesystem paths, env vars"* — r/mcp, [How are you actually vetting MCP servers before you install them?](https://reddit.com/r/mcp/comments/1ubx5ec)
- *"fine-grained permission system, choose the tools you want to share… granted and revoked at any time"* — Federico Viticci, [MacRemote](https://x.com/viticci/status/2125994816945246298) (59.8K views)
- *"I've had agents quietly work around MCP servers that I'd built specifically for them… Agents should be able to just use these things."* — Steve Lacey, [X](https://x.com/stevelacey/status/2117359574181163199)

The Hermes plugin catalog has 1,000 entries, 8 MCP integrations and **zero**
consent/permission/lifecycle plugins. This plugin fills that gap without touching
Hermes core.

## What it does

1. **`pre_tool_call`** — for every `mcp__server__tool` call, applies a per-tool rule:
   - `deny` → blocked with a readable message;
   - `ask` → escalated to Hermes's existing human-approval gate;
   - `allow` → proceeds.
   By default (`mode: strict`) an MCP tool with no explicit rule is escalated, so
   unknown MCP tools never run silently.
2. **`post_tool_call`** — appends a hash-chained record: tool name, decision,
   status, duration, and **argument names only** (never argument values or result
   text, which may carry secrets).
3. **Tools** — `mcl_inventory` writes a readable `manifest.md`; `mcl_policy_set`
   changes a rule; `mcl_audit_report` summarises what MCP tools actually ran and
   verifies the ledger chain.
4. **CLI** — `hermes mcl init|report|allow TOOL|ask TOOL|deny TOOL`.

**The model can only tighten.** `mcl_policy_set` exposes `ask` and `deny` only:
granting `allow` is reserved for the user's CLI (`hermes mcl allow TOOL`), so a
compromised or misled model cannot approve an MCP tool for itself. A model call
that asks for `allow` is refused even if a client ignores the schema enum.

## Policy format

Stored at `<hermes home>/plugin-data/mcp-consent-ledger/policy.json` (profile-scoped):

```json
{
  "mode": "strict",
  "unknown": "ask",
  "tools": {
    "mcp__github__get_issue": { "action": "allow", "reason": "Read-only, approved by team" },
    "mcp__github__*": { "action": "ask", "reason": "Other GitHub tools need approval" },
    "mcp__payments__refund": { "action": "deny", "reason": "Finance approval required" }
  }
}
```

Rules are matched exact tool → server wildcard → `unknown`. `mode: normal` with
`unknown: allow` is possible but not recommended.

A wildcard server name may not contain `__`: `mcp__server__tool` is partitioned
at the first `__`, so `mcp__a__b__*` could never match a real tool. Such a rule
is refused when it is written instead of being stored as a dead entry.

## Install

The plugin lives in the `plugin/` subdirectory of this repository. Until the
catalog entry is merged, name the subdir explicitly (the catalog `subdir: plugin`
field does this automatically after merge):

```bash
hermes plugins install devloper961-maker/MCP-Consent-Ledger/plugin --ref <40-char-commit-sha> --yes-deps --enable
hermes mcl init
```

After catalog merge: `hermes plugins install mcp-consent-ledger`.

## Verify it works

1. **Unit tests:** `python -m pytest -q tests` → `10 passed`.
2. **Hermes's own checks:** `hermes plugins doctor plugin --ci` → registration OK;
   `hermes plugins validate plugin --install-deps` → *Validation passed*, security
   scan *safe*, no core overrides.
3. **CLI after install:**
   ```bash
   hermes mcl allow mcp__github__get_issue --reason "read-only"
   hermes mcl report
   ```
   `report` shows `chain_valid: true`, counts by tool/decision, and argument
   **names** only.
4. **Behavior:** with an explicit `allow` rule, `pre_tool_call` returns no
   directive (call proceeds); an unlisted MCP tool in strict mode returns an
   `approve` directive (Hermes asks you). Every call is appended to the ledger
   with values and result text stripped.

Note: use an isolated `HERMES_HOME` for trials so real profiles are untouched.

## Disclosure

- Public surfaces only: `ctx.register_tool`, `ctx.register_hook`,
  `ctx.register_cli_command`, `plugins.plugin_storage.plugin_data_dir`. No core
  functions are patched or wrapped.
- Python standard library only. No `python_dependencies`, no network calls, no
  subprocesses, no background processes, no credentials and no env-var reads.
- Writes only inside the plugin's own profile-scoped data directory:
  `policy.json`, `ledger.jsonl`, `seen-tools.json`, `manifest.md`.
- Never stores argument values or tool result text; stores argument **names**,
  result **length**, status and timing.
- The ledger is hash-chained for tamper *evidence*, not cryptographic access
  control: someone with filesystem access can rewrite both records and hashes.
- Sees tool calls, not what happens inside a shell command or inside an MCP
  server. It does not sandbox tools and does not replace Hermes's per-server
  `trust` or spend limits.
- The manifest is built from tools observed in this profile plus explicit
  policy entries; it cannot enumerate tools from a server that has never been
  called.

## Development

```bash
python -m pytest -q tests
hermes plugins doctor . --ci
hermes plugins validate . --install-deps
```
