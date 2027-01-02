//! Pure Sans-IO tool & resource catalog for Haldir's defender-facing MCP server (`haldir mcp`).

use serde_json::{Value, json};

use crate::mcp_defender::McpAccessPolicy;

/// Returns the MCP `tools/list` payload filtered by `policy.allow_actions`.
///
/// Write tools are omitted completely when `policy.allow_actions` is `false`.
pub fn defender_tools_list(policy: McpAccessPolicy) -> Value {
    let mut tools = vec![
        tool(
            "haldir_status",
            "Read Haldir configuration summary, SQLite WAL row counts, active bans, and outbox health.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
        ),
        tool(
            "haldir_list_bans",
            "List active IP and CIDR containment bans currently enforced in SQLite WAL.",
            json!({
                "type": "object",
                "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 5000 } },
                "additionalProperties": false
            }),
        ),
        tool(
            "haldir_explain_ip",
            "Inspect full forensic timeline, MITRE ATT&CK/ATLAS tags, and active bans for one IP or substring.",
            json!({
                "type": "object",
                "required": ["ip"],
                "properties": {
                    "ip": { "type": "string", "description": "IPv4, IPv6, or actor filter substring" },
                    "since_hours": { "type": "integer", "minimum": 0, "maximum": 8760 }
                },
                "additionalProperties": false
            }),
        ),
        tool(
            "haldir_search_audit",
            "Search recent Haldir security audit records with optional actor, reason, or MITRE technique filter.",
            json!({
                "type": "object",
                "properties": {
                    "actor": { "type": "string" },
                    "reason_contains": { "type": "string" },
                    "mitre_id": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
                },
                "additionalProperties": false
            }),
        ),
        tool(
            "haldir_list_campaigns",
            "Correlate multi-layer and cross-IP intrusion campaigns with MITRE ATT&CK/ATLAS mappings.",
            json!({
                "type": "object",
                "properties": {
                    "since_hours": { "type": "integer", "minimum": 0, "maximum": 8760 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 10000 }
                },
                "additionalProperties": false
            }),
        ),
        tool(
            "haldir_mitre_summary",
            "Summarize all observed MITRE ATT&CK, MITRE ATLAS, and MITRE D3FEND techniques with counts.",
            json!({
                "type": "object",
                "properties": { "since_hours": { "type": "integer", "minimum": 0, "maximum": 8760 } },
                "additionalProperties": false
            }),
        ),
        tool(
            "haldir_list_canaries",
            "List active and revoked cryptographic canary tokens stored in SQLite WAL.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
        ),
        tool(
            "haldir_check_request",
            "Dry-run an HTTP request through Haldir's allowlist, canonicalizer, canary, exploit-trap, WAF, and AI-guard engines.",
            json!({
                "type": "object",
                "required": ["uri"],
                "properties": {
                    "method": { "type": "string", "default": "GET" },
                    "uri": { "type": "string" },
                    "headers": { "type": "array", "items": { "type": "string" } },
                    "body": { "type": "string" },
                    "ip": { "type": "string" }
                },
                "additionalProperties": false
            }),
        ),
        tool(
            "haldir_export_stix",
            "Export active allowlist-filtered threat indicators and MITRE attack-patterns as a STIX 2.1 Bundle.",
            json!({
                "type": "object",
                "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 5000 } },
                "additionalProperties": false
            }),
        ),
    ];

    if policy.allow_actions {
        tools.push(tool(
            "haldir_ban_cidr",
            "Enqueue a reversible, TTL-bounded DropCidr ban (strictly rejects allowlist_cidrs overlaps).",
            json!({
                "type": "object",
                "required": ["cidr", "ttl_secs"],
                "properties": {
                    "cidr": { "type": "string", "description": "IPv4 or IPv6 CIDR (e.g. 203.0.113.0/24)" },
                    "ttl_secs": { "type": "integer", "minimum": 1, "maximum": policy.max_ban_ttl_secs }
                },
                "additionalProperties": false
            }),
        ));
        tools.push(tool(
            "haldir_unban",
            "Reversibly lift active bans for an IP address or CIDR prefix from SQLite WAL.",
            json!({
                "type": "object",
                "required": ["target"],
                "properties": {
                    "target": { "type": "string", "description": "IPv4, IPv6, or CIDR prefix" }
                },
                "additionalProperties": false
            }),
        ));
        tools.push(tool(
            "haldir_canary_generate",
            "Mint and persist a new cryptographic canary token (`route`, `aws-key`, `bearer`, `api-key`, `mcp-tool`, `semantic`).",
            json!({
                "type": "object",
                "required": ["kind"],
                "properties": {
                    "kind": { "type": "string", "enum": ["route", "aws-key", "bearer", "api-key", "mcp-tool", "semantic"] }
                },
                "additionalProperties": false
            }),
        ));
    }
    json!({ "tools": tools })
}

/// Returns static read-only MCP resources exposed by Haldir.
pub fn defender_resources_list() -> Value {
    json!({
        "resources": [
            {
                "uri": "haldir://status",
                "name": "Haldir Runtime & Storage Status",
                "mimeType": "application/json"
            },
            {
                "uri": "haldir://stix-bundle",
                "name": "Haldir Live STIX 2.1 Threat-Intel Bundle",
                "mimeType": "application/stix+json;version=2.1"
            }
        ]
    })
}

fn tool(name: &str, description: &str, input_schema: Value) -> Value {
    json!({ "name": name, "description": description, "inputSchema": input_schema })
}
