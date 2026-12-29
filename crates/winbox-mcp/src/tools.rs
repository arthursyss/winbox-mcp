use crate::router::{Domain, RouterManager};
use serde_json::{json, Value as Json};
use std::sync::Arc;

fn profile_prop() -> Json {
    json!({
        "type": "string",
        "description": "Optional configured router profile name from config.toml. Omit to use default_profile (or the sole configured profile)."
    })
}

fn list_props(extra: serde_json::Map<String, Json>) -> Json {
    let mut props = serde_json::Map::new();
    props.insert("profile".into(), profile_prop());
    props.insert("limit".into(), json!({
        "type": "integer", "minimum": 1, "maximum": 1000, "default": 50,
        "description": "Maximum number of items to return after filtering (default 50)."
    }));
    props.insert("contains".into(), json!({
        "type": "string",
        "description": "Optional case-insensitive substring filter applied to the formatted JSON of each item."
    }));
    for (k, v) in extra {
        props.insert(k, v);
    }
    json!({ "type": "object", "properties": props })
}

pub fn tool_definitions() -> Vec<Json> {
    vec![
        json!({
            "name": "router_list_profiles",
            "title": "List configured router profiles",
            "description": "List configured MikroTik router profiles from config.toml (passwords are never returned). Also reports configuration file errors or missing profiles.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": { "title": "List profiles", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_list_neighbors",
            "title": "List router neighbors",
            "description": "List neighbors from the router's discovery neighbor table over WinBox M2. Set discover_l2=true to ALSO run a live active MNDP probe (UDP 5678) from this host and include l2_mndp replies.",
            "inputSchema": list_props(serde_json::Map::from_iter([("discover_l2".into(), json!({
                "type": "boolean", "default": false, "description": "Also perform live host-side MNDP discovery on UDP 5678 (takes ~4s)."
            }))])),
            "annotations": { "title": "List neighbors", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_get_interfaces",
            "title": "Get router interfaces",
            "description": "Get RouterOS interfaces (name, MTU, disabled state, MAC, comment and other schema-mapped fields) via CMD_GETALL on the Interface map handler.",
            "inputSchema": list_props(serde_json::Map::new()),
            "annotations": { "title": "Get interfaces", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_get_routes",
            "title": "Get routing table routes",
            "description": "Get routes from the router's routing table ('All Routes' handler). Supports limit and substring 'contains' filter to keep output concise.",
            "inputSchema": list_props(serde_json::Map::new()),
            "annotations": { "title": "Get routes", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_get_firewall_rules",
            "title": "Get firewall filter rules",
            "description": "Get IPv4 firewall filter rules from the router. Optional 'chain' argument filters by exact chain name (e.g. forward, input); 'contains' filters any field text.",
            "inputSchema": list_props(serde_json::Map::from_iter([("chain".into(), json!({
                "type": "string", "description": "Optional firewall chain name filter, case-insensitive (e.g. input, forward, output)."
            }))])),
            "annotations": { "title": "Get firewall rules", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_get_pppoe_active",
            "title": "Get active PPP/PPPoE sessions",
            "description": "Get active PPP/PPPoE server sessions from the router's active connections handler ('PPP Active User' map). Returns a structured empty list when no clients are connected.",
            "inputSchema": list_props(serde_json::Map::new()),
            "annotations": { "title": "Get PPPoE active", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_get_dhcp_leases",
            "title": "Get DHCP leases",
            "description": "Get DHCP server leases from the router's DHCP Lease handler. Supports limit and 'contains' filtering.",
            "inputSchema": list_props(serde_json::Map::new()),
            "annotations": { "title": "Get DHCP leases", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_run_command",
            "title": "Run RouterOS CLI command",
            "description": "Execute a RouterOS CLI command over SSH exec on the selected profile router and return structured stdout, stderr and exit_status. Read-only diagnostic commands recommended; catastrophic commands (reboot/reset) are blocked unless enabled in profile.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "command": { "type": "string", "minLength": 1, "maxLength": 1024, "description": "RouterOS CLI command to run, e.g. '/system resource print' or '/ip firewall filter print'" },
                    "timeout_secs": { "type": "integer", "minimum": 3, "maximum": 90, "description": "Overall command timeout in seconds (default from profile timeout_secs, max 90)." }
                },
                "required": ["command"]
            },
            "annotations": { "title": "Run CLI command", "readOnlyHint": false, "destructiveHint": true }
        }),
    ]
}

pub async fn dispatch(manager: &Arc<RouterManager>, name: &str, args: &Json) -> (Json, bool) {
    let args = if args.is_null() { &Json::Object(serde_json::Map::new()) } else { args };
    let result = match name {
        "router_list_profiles" => Ok(manager.profiles_overview()),
        "router_list_neighbors" => manager.query_domain(Domain::Neighbors, args).await,
        "router_get_interfaces" => manager.query_domain(Domain::Interfaces, args).await,
        "router_get_routes" => manager.query_domain(Domain::Routes, args).await,
        "router_get_firewall_rules" => manager.query_domain(Domain::FirewallRules, args).await,
        "router_get_pppoe_active" => manager.query_domain(Domain::PppoeActive, args).await,
        "router_get_dhcp_leases" => manager.query_domain(Domain::DhcpLeases, args).await,
        "router_run_command" => manager.run_command_tool(args).await,
        _ => {
            return (
                json!({
                    "error": {
                        "kind": "invalid_params",
                        "message": format!("unknown tool '{name}'"),
                        "hint": "Call tools/list to see available winbox-mcp tools."
                    }
                }),
                true,
            )
        }
    };
    match result {
        Ok(v) => (v, false),
        Err(e) => (e.to_json(), true),
    }
}
