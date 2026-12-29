use crate::router::{Domain, RouterManager};
use crate::tool_error::ToolError;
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
        json!({
            "name": "router_add_item",
            "title": "Add router configuration item",
            "description": "Create a new item in a RouterOS configuration map (e.g. Bridge) via WinBox M2 CMD_ADDOBJ. Modifies router configuration. Pass either 'path' (handler u32 array) or 'handler_title' (schema map title such as 'Bridge'), plus required 'fields' object mapping field keys (like name, comment, disabled) to values.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "path": { "type": "array", "items": { "type": "integer", "minimum": 0 }, "minItems": 1, "description": "M2 map handler path (u32 integers). Provide this or 'handler_title'." },
                    "handler_title": { "type": "string", "description": "Exact .jg map title (e.g. 'Bridge', 'Addresses'). Used when 'path' is omitted." },
                    "fields": { "type": "object", "description": "Field values keyed by snake_case row field key (e.g. {\"name\": \"br-test\", \"comment\": \"...\"})." }
                },
                "required": ["fields"]
            },
            "annotations": { "title": "Add configuration item", "readOnlyHint": false, "destructiveHint": false }
        }),
        json!({
            "name": "router_update_item",
            "title": "Update router configuration items",
            "description": "Update existing RouterOS items via WinBox M2 CMD_SETOBJ on the map handler. Pass 'path' or 'handler_title', required 'item_ids' (row 'id' values), and 'fields' changes (e.g. {\"disabled\": true} or {\"comment\": \"...\"}).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "path": { "type": "array", "items": { "type": "integer", "minimum": 0 }, "minItems": 1, "description": "M2 map handler path (u32 integers). Provide this or 'handler_title'." },
                    "handler_title": { "type": "string", "description": "Exact .jg map title (e.g. 'Bridge'). Used when 'path' is omitted." },
                    "item_ids": { "type": "array", "items": { "oneOf": [{ "type": "string" }, { "type": "number" }] }, "minItems": 1, "description": "Row 'id' values returned by query/format_row." },
                    "fields": { "type": "object", "description": "Fields to change, e.g. {\"comment\": \"updated\"} or {\"disabled\": true}." }
                },
                "required": ["item_ids", "fields"]
            },
            "annotations": { "title": "Update configuration items", "readOnlyHint": false, "destructiveHint": false }
        }),
        json!({
            "name": "router_remove_item",
            "title": "Remove router configuration items",
            "description": "Remove existing RouterOS items via WinBox M2 CMD_REMOVEOBJ. Requires explicit 'confirm': true; refuses to run without it. Pass 'path' or 'handler_title' and 'item_ids'.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "path": { "type": "array", "items": { "type": "integer", "minimum": 0 }, "minItems": 1, "description": "M2 map handler path (u32 integers). Provide this or 'handler_title'." },
                    "handler_title": { "type": "string", "description": "Exact .jg map title (e.g. 'Bridge'). Used when 'path' is omitted." },
                    "item_ids": { "type": "array", "items": { "oneOf": [{ "type": "string" }, { "type": "number" }] }, "minItems": 1, "description": "Row 'id' values to remove." },
                    "confirm": { "type": "boolean", "description": "Must be true to confirm deletion of router items." }
                },
                "required": ["item_ids", "confirm"]
            },
            "annotations": { "title": "Remove configuration items", "readOnlyHint": false, "destructiveHint": true }
        }),
    ]
}

async fn resolve_crud_path(manager: &Arc<RouterManager>, args: &Json) -> Result<(Vec<u32>, String), ToolError> {
    let profile = args.get("profile").and_then(Json::as_str);
    let title = args.get("handler_title").and_then(Json::as_str).unwrap_or("custom_map");
    if let Some(arr) = args.get("path").and_then(Json::as_array) {
        let mut path = Vec::with_capacity(arr.len());
        for v in arr {
            let n = v.as_u64().and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| ToolError::new("invalid_params", "path entries must be u32 integers", "Pass a path like [20, 0]."))?;
            path.push(n);
        }
        if path.is_empty() {
            return Err(ToolError::new("invalid_params", "path must not be empty", "Pass a non-empty path or handler_title."));
        }
        return Ok((path, title.to_string()));
    }
    if let Some(t) = args.get("handler_title").and_then(Json::as_str) {
        if let Some(p) = manager.resolve_map_path(profile, t).await? {
            return Ok((p, t.to_string()));
        }
        return Err(ToolError::new("invalid_params", format!("map handler title '{t}' was not found in the router schema"), "Use an exact .jg map title such as 'Bridge' or pass explicit 'path'."));
    }
    Err(ToolError::new("invalid_params", "either 'path' or 'handler_title' is required", "Pass 'path' (u32 array) or 'handler_title' (string)."))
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
        "router_add_item" => match resolve_crud_path(manager, args).await {
            Ok((path, label)) => {
                let profile = args.get("profile").and_then(Json::as_str);
                let empty = Json::Object(serde_json::Map::new());
                let fields = args.get("fields").unwrap_or(&empty);
                manager.add_map_item(profile, path, &label, fields).await
            }
            Err(e) => Err(e),
        },
        "router_update_item" => match resolve_crud_path(manager, args).await {
            Ok((path, label)) => {
                let profile = args.get("profile").and_then(Json::as_str);
                match args.get("item_ids").and_then(Json::as_array) {
                    Some(ids) if !ids.is_empty() => {
                        let empty = Json::Object(serde_json::Map::new());
                        let fields = args.get("fields").unwrap_or(&empty);
                        manager.update_map_items(profile, path, &label, ids, fields).await
                    }
                    _ => Err(ToolError::new("invalid_params", "non-empty 'item_ids' array is required", "Pass row 'id' values.")),
                }
            }
            Err(e) => Err(e),
        },
        "router_remove_item" => {
            if args.get("confirm").and_then(Json::as_bool) != Some(true) {
                Err(ToolError::new("invalid_params", "router_remove_item requires 'confirm': true (refusing to remove items without confirmation)", "Re-call with confirm=true only when you intend to delete these items."))
            } else {
                match resolve_crud_path(manager, args).await {
                    Ok((path, _)) => {
                        let profile = args.get("profile").and_then(Json::as_str);
                        match args.get("item_ids").and_then(Json::as_array) {
                            Some(ids) if !ids.is_empty() => manager.remove_map_items(profile, path, ids).await,
                            _ => Err(ToolError::new("invalid_params", "non-empty 'item_ids' array is required", "Pass row 'id' values.")),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
        }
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
