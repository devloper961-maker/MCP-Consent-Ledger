"""Tool schemas exposed to the model."""

INVENTORY = {
    "name": "mcl_inventory",
    "description": (
        "List the MCP tools this Hermes profile has actually called, together with "
        "their human-readable consent rule, and write a readable manifest to the "
        "plugin data directory. Use when asked what an MCP server can do or before "
        "enabling a new MCP tool."
    ),
    "parameters": {
        "type": "object",
        "properties": {},
        "required": [],
    },
}

POLICY_SET = {
    "name": "mcl_policy_set",
    "description": (
        "Set the consent rule for one MCP tool or a whole server (mcp__server__*). "
        "Use only when the user explicitly grants or revokes permission for that tool."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "tool": {
                "type": "string",
                "description": "Exact tool name (mcp__server__tool) or server wildcard (mcp__server__*)",
            },
            "action": {
                "type": "string",
                "enum": ["ask", "deny"],
                "description": (
                    "ask = human approval each call; deny = block. Tightening only: "
                    "granting `allow` is reserved for the user's CLI "
                    "(`hermes mcl allow TOOL`) and cannot be done from this tool."
                ),
            },
            "reason": {
                "type": "string",
                "description": "Short human-readable reason shown in the approval prompt and manifest",
            },
        },
        "required": ["tool", "action"],
    },
}

AUDIT_REPORT = {
    "name": "mcl_audit_report",
    "description": (
        "Summarise the MCP tool-call ledger: counts per tool and decision, chain "
        "integrity, and the last few redacted records. Use when asked what an MCP "
        "server actually did at runtime."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "last": {
                "type": "integer",
                "description": "How many recent records to include (1-50, default 10)",
            },
        },
        "required": [],
    },
}
