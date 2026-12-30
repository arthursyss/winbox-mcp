use crate::code_mode::{execute_code, search_api, CodeModeOptions};
use crate::router::{Domain, RouterManager};
use crate::tool_error::ToolError;
use crate::tools_panel::{
    build_ip_scan_cmd, build_ping_cmd, build_profile_cmd, build_torch_cmd, build_traceroute_cmd,
    build_wol_cmd, parse_duration_secs, parse_interval_ms, parse_ping_output, parse_profile_output,
};
use serde_json::{json, Value as Json};
use std::net::IpAddr;
use std::sync::Arc;
use winbox_protocol::m2::{Field, Value, STD_ID};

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum McpMode {
    #[default]
    Hybrid,
    Code,
    Full,
}

impl McpMode {
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hybrid" => Some(Self::Hybrid),
            "code" | "code-mode" => Some(Self::Code),
            "full" | "classic" => Some(Self::Full),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hybrid => "hybrid",
            Self::Code => "code",
            Self::Full => "full",
        }
    }
}

pub fn code_mode_tool_definitions() -> Vec<Json> {
    vec![
        json!({
            "name": "router_search_api",
            "title": "Search WinboxMCP Code Mode API & router schemas",
            "description": "Discover the sandboxed Rhai `wb.*` scripting API catalog (signatures, examples, categories) and optionally inspect live RouterOS .jg map/singleton schemas on the target router.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Optional case-insensitive filter across API names, signatures, descriptions, and router schema titles/fields."
                    },
                    "category": {
                        "type": "string",
                        "description": "Optional API category filter: profiles, read, diagnostics, mutations, utility."
                    },
                    "profile": profile_prop(),
                    "include_router_schemas": {
                        "type": "boolean",
                        "default": true,
                        "description": "When true (default), also inspect live RouterOS .jg map/singleton schemas (gracefully falls back if router is offline)."
                    }
                }
            },
            "annotations": { "title": "Search Code Mode API", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_execute_code",
            "title": "Execute sandboxed Rhai script against router",
            "description": "Run a sandboxed pure-Rust Rhai script with the bound `wb` API object (read, diagnostic, and write-gated router operations) in a single MCP round-trip. Read-only by default; pass allow_writes=true to mutate or dry_run=true to preview mutations safely.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "code": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Rhai script using `wb.*` methods. Call router_search_api first to inspect available methods and router schemas."
                    },
                    "profile": profile_prop(),
                    "allow_writes": {
                        "type": "boolean",
                        "default": false,
                        "description": "Must be true to execute mutating operations (add/update/remove/set_singleton/run_cli/wol/backup/doit)."
                    },
                    "dry_run": {
                        "type": "boolean",
                        "default": false,
                        "description": "When true, mutating `wb.*` calls record planned actions in `mutations` without modifying the router."
                    },
                    "safe_mode": {
                        "type": "boolean",
                        "default": false,
                        "description": "Optional safety annotation for mutating scripts (logs safe-mode guidance and rollback inspection notes)."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 3,
                        "maximum": 90,
                        "default": 30,
                        "description": "Execution timeout in seconds (clamped to 3..=90, default 30)."
                    }
                },
                "required": ["code"]
            },
            "annotations": { "title": "Execute Code Mode script", "readOnlyHint": false, "destructiveHint": true }
        }),
    ]
}

pub fn tool_definitions_for_mode(mode: McpMode) -> Vec<Json> {
    match mode {
        McpMode::Code => code_mode_tool_definitions(),
        McpMode::Hybrid | McpMode::Full => {
            let mut defs = classic_tool_definitions();
            defs.extend(code_mode_tool_definitions());
            defs
        }
    }
}

pub fn tool_definitions() -> Vec<Json> {
    tool_definitions_for_mode(McpMode::Hybrid)
}

pub fn classic_tool_definitions() -> Vec<Json> {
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
        json!({
            "name": "router_get_system_info",
            "title": "Get router system info",
            "description": "Get combined RouterOS system identity, resources (CPU/RAM/version/uptime), and clock via WinBox M2 singletons.",
            "inputSchema": {
                "type": "object",
                "properties": { "profile": profile_prop() }
            },
            "annotations": { "title": "Get system info", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_get_singleton",
            "title": "Get singleton configuration object",
            "description": "Read a RouterOS singleton settings object (e.g. IP DNS, System Identity, System Clock) via WinBox M2 CMD_GET. Pass 'path' or 'handler_title'.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "path": { "type": "array", "items": { "type": "integer", "minimum": 0 }, "minItems": 1, "description": "M2 singleton handler path (u32 integers). Provide this or 'handler_title'." },
                    "handler_title": { "type": "string", "description": "Exact .jg singleton title (e.g. 'DNS Settings', 'System Identity'). Used when 'path' is omitted." }
                }
            },
            "annotations": { "title": "Get singleton", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_set_singleton",
            "title": "Update singleton configuration object",
            "description": "Modify a RouterOS singleton settings object via WinBox M2 CMD_SET. Pass 'path' or 'handler_title', plus required 'fields' object.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "path": { "type": "array", "items": { "type": "integer", "minimum": 0 }, "minItems": 1, "description": "M2 singleton handler path (u32 integers). Provide this or 'handler_title'." },
                    "handler_title": { "type": "string", "description": "Exact .jg singleton title. Used when 'path' is omitted." },
                    "fields": { "type": "object", "description": "Fields to change, keyed by snake_case FormFieldSpec.key." }
                },
                "required": ["fields"]
            },
            "annotations": { "title": "Set singleton", "readOnlyHint": false, "destructiveHint": false }
        }),
        json!({
            "name": "router_query_map",
            "title": "Query any RouterOS map handler",
            "description": "Generic WinBox M2 CMD_GETALL query against any RouterOS configuration/status map handler. Pass 'path' or 'handler_title', with optional 'limit' and 'contains'.",
            "inputSchema": list_props(serde_json::Map::from_iter([
                ("path".into(), json!({ "type": "array", "items": { "type": "integer", "minimum": 0 }, "minItems": 1, "description": "M2 map handler path (u32 integers). Provide this or 'handler_title'." })),
                ("handler_title".into(), json!({ "type": "string", "description": "Exact .jg map title (e.g. 'Bridge', 'Addresses'). Used when 'path' is omitted." }))
            ])),
            "annotations": { "title": "Query map", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_get_arp",
            "title": "Get ARP table entries",
            "description": "Get RouterOS ARP table entries via WinBox M2 CMD_GETALL on [20, 8].",
            "inputSchema": list_props(serde_json::Map::new()),
            "annotations": { "title": "Get ARP table", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_get_users",
            "title": "Get configured RouterOS users",
            "description": "Get RouterOS user accounts via WinBox M2 CMD_GETALL on [13, 1]. Sensitive password/secret fields are always stripped.",
            "inputSchema": list_props(serde_json::Map::new()),
            "annotations": { "title": "Get users", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_get_files",
            "title": "Get router files",
            "description": "List files stored on the router via WinBox M2 CMD_GETALL on [72].",
            "inputSchema": list_props(serde_json::Map::new()),
            "annotations": { "title": "Get files", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_get_packages",
            "title": "Get installed RouterOS packages",
            "description": "List installed RouterOS packages and versions via WinBox M2 CMD_GETALL on [24, 23].",
            "inputSchema": list_props(serde_json::Map::new()),
            "annotations": { "title": "Get packages", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_ping",
            "title": "Run RouterOS ping diagnostic",
            "description": "Run /tool ping from the router to a target IP/hostname and return structured replies, RTT summary, and raw stdout.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "target": { "type": "string", "minLength": 1, "description": "Target IPv4/IPv6 address or hostname." },
                    "count": { "type": "integer", "minimum": 1, "maximum": 50, "default": 4, "description": "Number of ping packets (default 4, max 50)." },
                    "size": { "type": "integer", "minimum": 28, "maximum": 65500, "default": 56, "description": "Packet size in bytes (default 56)." },
                    "interval": { "type": "string", "default": "1s", "description": "Interval between pings (default '1s')." },
                    "interface": { "type": "string", "description": "Optional source interface name." },
                    "arp_ping": { "type": "boolean", "default": false, "description": "Enable ARP ping mode." }
                },
                "required": ["target"]
            },
            "annotations": { "title": "Run ping", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_traceroute",
            "title": "Run RouterOS traceroute diagnostic",
            "description": "Run /tool traceroute from the router to a target IP/hostname.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "target": { "type": "string", "minLength": 1, "description": "Target IPv4/IPv6 address or hostname." },
                    "count": { "type": "integer", "minimum": 1, "maximum": 30, "default": 3, "description": "Probes per hop (default 3)." },
                    "size": { "type": "integer", "minimum": 28, "maximum": 65500, "default": 56, "description": "Packet size in bytes (default 56)." },
                    "protocol": { "type": "string", "enum": ["icmp", "udp"], "default": "icmp", "description": "Probe protocol (icmp or udp)." },
                    "interface": { "type": "string", "description": "Optional outgoing interface name." }
                },
                "required": ["target"]
            },
            "annotations": { "title": "Run traceroute", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_torch",
            "title": "Run RouterOS Torch traffic monitor",
            "description": "Capture live traffic breakdown on a router interface for a bounded duration via /tool torch.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "interface": { "type": "string", "minLength": 1, "description": "Router interface name (e.g. ether1, bridge)." },
                    "duration": { "type": "string", "default": "5s", "description": "Capture duration (default '5s')." },
                    "src_address": { "type": "string", "description": "Optional source IP/CIDR filter." },
                    "dst_address": { "type": "string", "description": "Optional destination IP/CIDR filter." },
                    "protocol": { "type": "string", "description": "Optional protocol filter (e.g. tcp, udp, icmp)." },
                    "port": { "type": "string", "description": "Optional port filter." }
                },
                "required": ["interface"]
            },
            "annotations": { "title": "Run Torch", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_cpu_profile",
            "title": "Run RouterOS CPU profiler",
            "description": "Run /tool profile for a bounded duration and return parsed per-subsystem CPU usage percentages.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "duration": { "type": "string", "default": "5s", "description": "Sampling duration (default '5s')." },
                    "cpu": { "type": "string", "default": "all", "description": "CPU core index or 'all' (default 'all')." }
                }
            },
            "annotations": { "title": "Run CPU profile", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_ip_scan",
            "title": "Run RouterOS IP scan",
            "description": "Scan an interface/subnet for active hosts via WinBox M2 (with /tool ip-scan SSH fallback).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "interface": { "type": "string", "minLength": 1, "description": "Router interface name (e.g. ether1, bridge)." },
                    "address_range": { "type": "string", "description": "Optional CIDR/IP range (e.g. 192.168.88.0/24)." },
                    "duration": { "type": "string", "default": "5s", "description": "Scan duration (default '5s')." }
                },
                "required": ["interface"]
            },
            "annotations": { "title": "Run IP scan", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_get_interface_traffic",
            "title": "Get live interface traffic counters",
            "description": "Get live Tx/Rx bitrate (bps) and packet rate (pps) counters for all router interfaces over WinBox M2.",
            "inputSchema": {
                "type": "object",
                "properties": { "profile": profile_prop() }
            },
            "annotations": { "title": "Get interface traffic", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_wol",
            "title": "Send Wake-on-LAN magic packet",
            "description": "Send a Wake-on-LAN magic packet to a target MAC address via WinBox M2 (with /tool wol SSH fallback).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "mac": { "type": "string", "minLength": 1, "description": "Target MAC address (e.g. AA:BB:CC:DD:EE:FF)." },
                    "interface": { "type": "string", "description": "Optional outgoing interface name." }
                },
                "required": ["mac"]
            },
            "annotations": { "title": "Send Wake-on-LAN", "readOnlyHint": false, "destructiveHint": false }
        }),
        json!({
            "name": "router_export_config",
            "title": "Export RouterOS configuration",
            "description": "Export RouterOS configuration over SSH (requires allow_shell) for full config or a section (e.g. 'ip/firewall'). Common credential fields (password, secret, passphrase, private-key, community) are redacted from key=value tokens; review custom script lines before sharing externally.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "section": { "type": "string", "description": "Optional RouterOS section path (e.g. 'ip/firewall', 'interface', 'system/identity'). Omit for full export." },
                    "compact": { "type": "boolean", "default": true, "description": "Use compact export format (default true)." }
                }
            },
            "annotations": { "title": "Export configuration", "readOnlyHint": true, "destructiveHint": false }
        }),
        json!({
            "name": "router_create_backup",
            "title": "Create RouterOS binary backup",
            "description": "Create a binary .backup file on the router via /system/backup/save.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "name": { "type": "string", "minLength": 1, "description": "Backup filename (ASCII alphanumeric, '.', '_', '-')." },
                    "password": { "type": "string", "description": "Optional encryption password for the backup file." }
                },
                "required": ["name"]
            },
            "annotations": { "title": "Create backup", "readOnlyHint": false, "destructiveHint": false }
        }),
        json!({
            "name": "router_reset_counters",
            "title": "Reset RouterOS packet/byte counters",
            "description": "Reset counters on a RouterOS map handler (defaults to Filter Rules [20, 3] when both path and handler_title are omitted). Omit item_ids to reset all counters.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "path": { "type": "array", "items": { "type": "integer", "minimum": 0 }, "minItems": 1, "description": "Optional M2 map handler path (defaults to [20, 3])." },
                    "handler_title": { "type": "string", "description": "Optional .jg map title (e.g. 'Filter Rules', 'NAT Rules')." },
                    "item_ids": { "type": "array", "items": { "type": "integer", "minimum": 0 }, "description": "Optional u64 row IDs to reset. Omit to reset all counters." }
                }
            },
            "annotations": { "title": "Reset counters", "readOnlyHint": false, "destructiveHint": false }
        }),
        json!({
            "name": "router_doit",
            "title": "Run operational RouterOS action",
            "description": "Execute a targeted operational RouterOS action (DHCP lease make-static, DHCP client renew/release, DNS cache flush, interface counter reset, or run a named script).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": profile_prop(),
                    "action": {
                        "type": "string",
                        "enum": ["dhcp_make_static", "dhcp_renew", "dhcp_release", "dns_flush_cache", "interface_reset_counters", "script_run"],
                        "description": "Operational action to perform."
                    },
                    "item_id": { "type": "integer", "minimum": 0, "description": "Target row ID (required for dhcp_make_static, dhcp_renew, dhcp_release, interface_reset_counters)." },
                    "name": { "type": "string", "minLength": 1, "description": "Script name (required for script_run)." }
                },
                "required": ["action"]
            },
            "annotations": { "title": "Run operational action", "readOnlyHint": false, "destructiveHint": false }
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

async fn resolve_singleton_target(manager: &Arc<RouterManager>, args: &Json) -> Result<(Vec<u32>, String), ToolError> {
    let profile = args.get("profile").and_then(Json::as_str);
    let title = args.get("handler_title").and_then(Json::as_str).unwrap_or("custom_singleton");
    if let Some(arr) = args.get("path").and_then(Json::as_array) {
        let mut path = Vec::with_capacity(arr.len());
        for v in arr {
            let n = v.as_u64().and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| ToolError::new("invalid_params", "path entries must be u32 integers", "Pass a path like [24, 1]."))?;
            path.push(n);
        }
        if path.is_empty() {
            return Err(ToolError::new("invalid_params", "path must not be empty", "Pass a non-empty path or handler_title."));
        }
        return Ok((path, title.to_string()));
    }
    if let Some(t) = args.get("handler_title").and_then(Json::as_str) {
        if let Some(p) = manager.resolve_singleton_path(profile, t).await? {
            return Ok((p, t.to_string()));
        }
        return Err(ToolError::new("invalid_params", format!("singleton handler title '{t}' was not found in the router schema"), "Use a .jg singleton title such as 'System Identity' or 'DNS Settings', or pass explicit 'path'."));
    }
    Err(ToolError::new("invalid_params", "either 'path' or 'handler_title' is required", "Pass 'path' (u32 array) or 'handler_title' (string)."))
}

fn strip_sensitive_fields(val: &mut Json) {
    match val {
        Json::Object(map) => {
            map.retain(|k, _| {
                let lower = k.to_ascii_lowercase();
                !lower.contains("password")
                    && !lower.contains("secret")
                    && !lower.contains("passphrase")
                    && !lower.contains("private-key")
                    && !lower.contains("private_key")
                    && lower != "community"
            });
            for v in map.values_mut() {
                strip_sensitive_fields(v);
            }
        }
        Json::Array(arr) => {
            for v in arr {
                strip_sensitive_fields(v);
            }
        }
        _ => {}
    }
}

async fn get_system_info(manager: &Arc<RouterManager>, args: &Json) -> Result<Json, ToolError> {
    let profile = args.get("profile").and_then(Json::as_str);
    let mut resolved_profile: Option<String> = None;
    let mut ok_count = 0usize;
    let mut first_err: Option<ToolError> = None;

    let mut fetch = |res: Result<Json, ToolError>| -> Json {
        match res {
            Ok(v) => {
                ok_count += 1;
                if resolved_profile.is_none() {
                    resolved_profile = v.get("profile").and_then(Json::as_str).map(str::to_string);
                }
                v.get("item").cloned().unwrap_or(v)
            }
            Err(e) => {
                let err_json = e.to_json();
                if first_err.is_none() {
                    first_err = Some(e);
                }
                err_json
            }
        }
    };

    let identity = fetch(manager.get_singleton(profile, vec![24, 1], "System Identity").await);
    let resources = fetch(manager.get_singleton(profile, vec![24, 2], "System Resources").await);
    let clock = fetch(manager.get_singleton(profile, vec![24, 0], "System Clock").await);

    if ok_count == 0 {
        return Err(first_err.unwrap_or_else(|| ToolError::new("router", "failed to query system singletons", "")));
    }

    Ok(json!({
        "profile": resolved_profile.unwrap_or_else(|| profile.unwrap_or("default").to_string()),
        "identity": identity,
        "resources": resources,
        "clock": clock,
    }))
}

fn cmd_args(args: &Json, cmd: String) -> Json {
    let mut map = serde_json::Map::new();
    if let Some(p) = args.get("profile").and_then(Json::as_str) {
        map.insert("profile".into(), json!(p));
    }
    map.insert("command".into(), json!(cmd));
    map.insert("timeout_secs".into(), json!(60));
    Json::Object(map)
}

fn invalid_diag_param(msg: String) -> ToolError {
    ToolError::new("invalid_params", msg, "Use valid ASCII parameter characters without shell or script metacharacters.")
}

fn with_transport(mut v: Json, transport: &str) -> Json {
    if let Some(obj) = v.as_object_mut() {
        obj.insert("transport".into(), json!(transport));
    }
    v
}

async fn handle_export_config(manager: &Arc<RouterManager>, args: &Json) -> Result<Json, ToolError> {
    let profile = args.get("profile").and_then(Json::as_str);
    let section = match args.get("section") {
        None | Some(Json::Null) => None,
        Some(Json::String(s)) => Some(s.as_str()),
        Some(other) => {
            return Err(ToolError::new(
                "invalid_params",
                format!("'section' must be a string, got {other}"),
                "Pass a RouterOS section path like 'ip/firewall' or 'system/identity'.",
            ));
        }
    };
    let compact = args.get("compact").and_then(Json::as_bool).unwrap_or(true);
    manager.export_config(profile, section, compact).await
}

async fn handle_create_backup(manager: &Arc<RouterManager>, args: &Json) -> Result<Json, ToolError> {
    let profile = args.get("profile").and_then(Json::as_str);
    let name = match args.get("name") {
        None | Some(Json::Null) => "",
        Some(Json::String(s)) => s.as_str(),
        Some(other) => {
            return Err(ToolError::new(
                "invalid_params",
                format!("'name' must be a string, got {other}"),
                "Provide a valid backup filename string.",
            ));
        }
    };
    let password = match args.get("password") {
        None | Some(Json::Null) => None,
        Some(Json::String(s)) => Some(s.as_str()),
        Some(_) => {
            return Err(ToolError::new(
                "invalid_params",
                "'password' must be a string",
                "Provide a string password or omit 'password'.",
            ));
        }
    };
    manager.create_backup(profile, name, password).await
}

async fn handle_reset_counters(manager: &Arc<RouterManager>, args: &Json) -> Result<Json, ToolError> {
    let profile = args.get("profile").and_then(Json::as_str);
    let has_path = args.get("path").is_some_and(|v| !v.is_null());
    let has_title = args.get("handler_title").is_some_and(|v| !v.is_null());
    let path = if has_path || has_title {
        resolve_crud_path(manager, args).await?.0
    } else {
        vec![20, 3]
    };
    let item_ids: Option<Vec<u64>> = match args.get("item_ids") {
        None | Some(Json::Null) => None,
        Some(Json::Array(arr)) => {
            let mut ids = Vec::with_capacity(arr.len());
            for v in arr {
                let n = v.as_u64().ok_or_else(|| {
                    ToolError::new(
                        "invalid_params",
                        format!("item_ids entries must be u64 integers, got {v}"),
                        "Pass an array of unsigned integer row IDs, or omit item_ids to reset all counters.",
                    )
                })?;
                ids.push(n);
            }
            Some(ids)
        }
        Some(other) => {
            return Err(ToolError::new(
                "invalid_params",
                format!("'item_ids' must be an array of u64 integers, got {other}"),
                "Pass an array of unsigned integer row IDs, or omit item_ids.",
            ));
        }
    };
    manager.reset_counters(profile, path, item_ids.as_deref()).await
}

async fn handle_router_doit(manager: &Arc<RouterManager>, args: &Json) -> Result<Json, ToolError> {
    let profile = args.get("profile").and_then(Json::as_str);
    let action = args
        .get("action")
        .and_then(Json::as_str)
        .map(str::trim)
        .unwrap_or("");
    let require_item_id = || -> Result<u64, ToolError> {
        args.get("item_id").and_then(Json::as_u64).ok_or_else(|| {
            ToolError::new(
                "invalid_params",
                format!("'item_id' (u64) is required for action '{action}'"),
                "Pass the numeric row 'id' as 'item_id'.",
            )
        })
    };
    match action {
        "dhcp_make_static" => {
            let id = require_item_id()?;
            manager.dhcp_lease_make_static(profile, id).await
        }
        "dhcp_renew" => {
            let id = require_item_id()?;
            manager.dhcp_client_action(profile, id, true).await
        }
        "dhcp_release" => {
            let id = require_item_id()?;
            manager.dhcp_client_action(profile, id, false).await
        }
        "dns_flush_cache" => {
            manager
                .run_command_tool(&json!({
                    "profile": profile,
                    "command": "/ip/dns/cache/flush",
                }))
                .await
        }
        "interface_reset_counters" => {
            let id = require_item_id()?;
            manager
                .run_doit(
                    profile,
                    vec![20, 0],
                    10,
                    vec![Field::new(STD_ID, Value::auto_uint(id))],
                )
                .await
        }
        "script_run" => {
            let raw_name = args.get("name").and_then(Json::as_str).unwrap_or("");
            let clean = crate::tools_panel::sanitize_param("script name", raw_name, false)
                .map_err(invalid_diag_param)?;
            let (_, prof_cfg) = manager.resolve_profile(profile)?;
            if !prof_cfg.dangerous_commands_allowed() {
                return Err(ToolError::new(
                    "permission",
                    "router_doit action 'script_run' runs stored router scripts (which may reboot or reset the router) and requires 'allow_dangerous_commands = true' in the profile.",
                    "Set allow_dangerous_commands = true in this profile's config.toml only if you intentionally allow running stored router scripts.",
                ));
            }
            manager
                .run_command_tool(&json!({
                    "profile": profile,
                    "command": format!("/system/script/run [find name=\"{clean}\"]"),
                }))
                .await
        }
        "" => Err(ToolError::new(
            "invalid_params",
            "missing required 'action' argument",
            "Specify one of: dhcp_make_static, dhcp_renew, dhcp_release, dns_flush_cache, interface_reset_counters, script_run.",
        )),
        other => Err(ToolError::new(
            "invalid_params",
            format!("unknown router_doit action '{other}'"),
            "Specify one of: dhcp_make_static, dhcp_renew, dhcp_release, dns_flush_cache, interface_reset_counters, script_run.",
        )),
    }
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
        "router_get_system_info" => get_system_info(manager, args).await,
        "router_get_singleton" => match resolve_singleton_target(manager, args).await {
            Ok((path, label)) => {
                let profile = args.get("profile").and_then(Json::as_str);
                match manager.get_singleton(profile, path, &label).await {
                    Ok(mut v) => { strip_sensitive_fields(&mut v); Ok(v) }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        "router_set_singleton" => match resolve_singleton_target(manager, args).await {
            Ok((path, label)) => {
                let profile = args.get("profile").and_then(Json::as_str);
                match args.get("fields").filter(|v| v.is_object()) {
                    Some(fields) => manager.set_singleton(profile, path, &label, fields).await,
                    None => Err(ToolError::new("invalid_params", "'fields' object is required", "Pass an object mapping field keys to new values.")),
                }
            }
            Err(e) => Err(e),
        },
        "router_query_map" => match resolve_crud_path(manager, args).await {
            Ok((path, label)) => {
                let profile = args.get("profile").and_then(Json::as_str);
                match manager.query_map_path(profile, path, &label, args).await {
                    Ok(mut v) => { strip_sensitive_fields(&mut v); Ok(v) }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        "router_get_arp" => {
            let profile = args.get("profile").and_then(Json::as_str);
            manager.query_map_path(profile, vec![20, 8], "ARP", args).await
        }
        "router_get_users" => {
            let profile = args.get("profile").and_then(Json::as_str);
            match manager.query_map_path(profile, vec![13, 1], "Users", args).await {
                Ok(mut v) => {
                    strip_sensitive_fields(&mut v);
                    Ok(v)
                }
                Err(e) => Err(e),
            }
        }
        "router_get_files" => {
            let profile = args.get("profile").and_then(Json::as_str);
            manager.query_map_path(profile, vec![72], "Files", args).await
        }
        "router_get_packages" => {
            let profile = args.get("profile").and_then(Json::as_str);
            manager.query_map_path(profile, vec![24, 23], "Packages", args).await
        }
        "router_ping" => {
            let profile = args.get("profile").and_then(Json::as_str);
            let target = args.get("target").and_then(Json::as_str).unwrap_or("");
            let count = args.get("count").and_then(Json::as_u64).unwrap_or(4).clamp(1, 50) as u32;
            let size = args.get("size").and_then(Json::as_u64).unwrap_or(56).clamp(28, 65500) as u32;
            let interval = args.get("interval").and_then(Json::as_str).unwrap_or("1s");
            let interface = args.get("interface").and_then(Json::as_str).unwrap_or("");
            let arp_ping = args.get("arp_ping").and_then(Json::as_bool).unwrap_or(false);
            match build_ping_cmd(target, count, size, interval, interface, arp_ping) {
                Ok(cmd) => {
                    let target_trimmed = target.trim();
                    let interval_ms = parse_interval_ms(interval);
                    let m2_res = if target_trimmed.parse::<IpAddr>().is_ok() {
                        Some(
                            manager
                                .m2_ping(
                                    profile,
                                    target_trimmed,
                                    count,
                                    size,
                                    interval_ms,
                                    arp_ping,
                                    None,
                                    None,
                                )
                                .await,
                        )
                    } else {
                        None
                    };
                    match m2_res {
                        Some(Ok(v)) => Ok(with_transport(v, "m2")),
                        None | Some(Err(_)) => match manager.run_command_tool(&cmd_args(args, cmd)).await {
                            Ok(res) => {
                                let stdout = res.get("stdout").and_then(Json::as_str).unwrap_or("");
                                let parsed = parse_ping_output(stdout);
                                Ok(json!({
                                    "profile": res.get("profile"),
                                    "transport": "ssh",
                                    "command": res.get("command"),
                                    "target": target_trimmed,
                                    "replies": parsed["replies"],
                                    "summary": parsed["summary"],
                                    "exit_status": res.get("exit_status"),
                                    "timed_out": res.get("timed_out"),
                                    "stdout": stdout,
                                    "stderr": res.get("stderr"),
                                }))
                            }
                            Err(e) => Err(e),
                        },
                    }
                }
                Err(msg) => Err(invalid_diag_param(msg)),
            }
        }
        "router_traceroute" => {
            let profile = args.get("profile").and_then(Json::as_str);
            let target = args.get("target").and_then(Json::as_str).unwrap_or("");
            let count = args.get("count").and_then(Json::as_u64).unwrap_or(3).clamp(1, 30) as u32;
            let size = args.get("size").and_then(Json::as_u64).unwrap_or(56).clamp(28, 65500) as u32;
            let protocol = args.get("protocol").and_then(Json::as_str).unwrap_or("icmp");
            let interface = args.get("interface").and_then(Json::as_str).unwrap_or("");
            match build_traceroute_cmd(target, count, size, protocol, interface) {
                Ok(cmd) => {
                    let target_trimmed = target.trim();
                    let protocol_udp = protocol.trim().eq_ignore_ascii_case("udp");
                    let m2_res = if target_trimmed.parse::<IpAddr>().is_ok() {
                        Some(
                            manager
                                .m2_traceroute(
                                    profile,
                                    target_trimmed,
                                    count,
                                    size,
                                    1000,
                                    protocol_udp,
                                    None,
                                    None,
                                )
                                .await,
                        )
                    } else {
                        None
                    };
                    match m2_res {
                        Some(Ok(v)) => Ok(with_transport(v, "m2")),
                        None | Some(Err(_)) => manager
                            .run_command_tool(&cmd_args(args, cmd))
                            .await
                            .map(|res| with_transport(res, "ssh")),
                    }
                }
                Err(msg) => Err(invalid_diag_param(msg)),
            }
        }
        "router_torch" => {
            let profile = args.get("profile").and_then(Json::as_str);
            let interface = args.get("interface").and_then(Json::as_str).unwrap_or("");
            let duration = args.get("duration").and_then(Json::as_str).unwrap_or("5s");
            let src_address = args.get("src_address").and_then(Json::as_str).unwrap_or("");
            let dst_address = args.get("dst_address").and_then(Json::as_str).unwrap_or("");
            let protocol = args.get("protocol").and_then(Json::as_str).unwrap_or("");
            let port = args.get("port").and_then(Json::as_str).unwrap_or("");
            match build_torch_cmd(interface, duration, src_address, dst_address, protocol, port) {
                Ok(cmd) => {
                    let duration_secs = parse_duration_secs(duration, 5);
                    match manager
                        .m2_torch(profile, interface.trim(), duration_secs, None, None)
                        .await
                    {
                        Ok(v) => Ok(with_transport(v, "m2")),
                        Err(_) => manager
                            .run_command_tool(&cmd_args(args, cmd))
                            .await
                            .map(|res| with_transport(res, "ssh")),
                    }
                }
                Err(msg) => Err(invalid_diag_param(msg)),
            }
        }
        "router_cpu_profile" => {
            let profile = args.get("profile").and_then(Json::as_str);
            let duration = args.get("duration").and_then(Json::as_str).unwrap_or("5s");
            let cpu = args.get("cpu").and_then(Json::as_str).unwrap_or("all");
            match build_profile_cmd(duration, cpu) {
                Ok(cmd) => {
                    let duration_secs = parse_duration_secs(duration, 5);
                    match manager
                        .m2_cpu_profile(profile, duration_secs, None, None)
                        .await
                    {
                        Ok(v) => Ok(with_transport(v, "m2")),
                        Err(_) => match manager.run_command_tool(&cmd_args(args, cmd)).await {
                            Ok(res) => {
                                let stdout = res.get("stdout").and_then(Json::as_str).unwrap_or("");
                                let entries: Vec<Json> = parse_profile_output(stdout)
                                    .into_iter()
                                    .map(|(name, percent)| json!({ "name": name, "percent": percent }))
                                    .collect();
                                Ok(json!({
                                    "profile": res.get("profile"),
                                    "transport": "ssh",
                                    "command": res.get("command"),
                                    "entries": entries,
                                    "exit_status": res.get("exit_status"),
                                    "timed_out": res.get("timed_out"),
                                    "stdout": stdout,
                                    "stderr": res.get("stderr"),
                                }))
                            }
                            Err(e) => Err(e),
                        },
                    }
                }
                Err(msg) => Err(invalid_diag_param(msg)),
            }
        }
        "router_ip_scan" => {
            let profile = args.get("profile").and_then(Json::as_str);
            let interface = args.get("interface").and_then(Json::as_str).unwrap_or("");
            let address_range = args.get("address_range").and_then(Json::as_str).unwrap_or("");
            let duration = args.get("duration").and_then(Json::as_str).unwrap_or("5s");
            match build_ip_scan_cmd(interface, address_range, duration) {
                Ok(cmd) => {
                    let duration_secs = parse_duration_secs(duration, 5);
                    match manager
                        .m2_ip_scan(profile, interface.trim(), duration_secs, None, None)
                        .await
                    {
                        Ok(v) => Ok(with_transport(v, "m2")),
                        Err(_) => manager
                            .run_command_tool(&cmd_args(args, cmd))
                            .await
                            .map(|res| with_transport(res, "ssh")),
                    }
                }
                Err(msg) => Err(invalid_diag_param(msg)),
            }
        }
        "router_get_interface_traffic" => {
            let profile = args.get("profile").and_then(Json::as_str);
            match manager.get_interface_traffic(profile).await {
                Ok(samples) => {
                    let resolved = manager
                        .resolve_profile(profile)
                        .map(|(n, _)| n)
                        .unwrap_or_else(|_| profile.unwrap_or("default").to_string());
                    Ok(json!({
                        "profile": resolved,
                        "transport": "m2",
                        "count": samples.len(),
                        "interfaces": samples,
                    }))
                }
                Err(e) => Err(e),
            }
        }
        "router_wol" => {
            let profile = args.get("profile").and_then(Json::as_str);
            let mac = args.get("mac").and_then(Json::as_str).unwrap_or("");
            let interface = args.get("interface").and_then(Json::as_str).unwrap_or("");
            match build_wol_cmd(mac, interface) {
                Ok(cmd) => {
                    let iface_opt = if interface.trim().is_empty() {
                        None
                    } else {
                        Some(interface.trim())
                    };
                    match manager.m2_wol(profile, mac.trim(), iface_opt).await {
                        Ok(v) => Ok(with_transport(v, "m2")),
                        Err(_) => manager
                            .run_command_tool(&cmd_args(args, cmd))
                            .await
                            .map(|res| with_transport(res, "ssh")),
                    }
                }
                Err(msg) => Err(invalid_diag_param(msg)),
            }
        }
        "router_export_config" => handle_export_config(manager, args).await,
        "router_create_backup" => handle_create_backup(manager, args).await,
        "router_reset_counters" => handle_reset_counters(manager, args).await,
        "router_doit" => handle_router_doit(manager, args).await,
        "router_search_api" => {
            let query = args.get("query").and_then(Json::as_str);
            let category = args.get("category").and_then(Json::as_str);
            let profile = args.get("profile").and_then(Json::as_str);
            let include_router_schemas = args
                .get("include_router_schemas")
                .and_then(Json::as_bool)
                .unwrap_or(true);
            Ok(search_api(manager, profile, query, category, include_router_schemas).await)
        }
        "router_execute_code" => {
            let code = args.get("code").and_then(Json::as_str).unwrap_or("");
            if code.trim().is_empty() {
                Err(ToolError::new(
                    "invalid_params",
                    "'code' string is required and must not be empty",
                    "Pass a Rhai script in 'code'. Call router_search_api to inspect the wb.* API.",
                ))
            } else {
                let opts = CodeModeOptions {
                    profile: args
                        .get("profile")
                        .and_then(Json::as_str)
                        .map(str::to_string),
                    allow_writes: args
                        .get("allow_writes")
                        .and_then(Json::as_bool)
                        .unwrap_or(false),
                    dry_run: args
                        .get("dry_run")
                        .and_then(Json::as_bool)
                        .unwrap_or(false),
                    safe_mode: args
                        .get("safe_mode")
                        .and_then(Json::as_bool)
                        .unwrap_or(false),
                    timeout_secs: args
                        .get("timeout_secs")
                        .and_then(Json::as_u64)
                        .unwrap_or(30),
                    ..CodeModeOptions::default()
                };
                let res = execute_code(manager.clone(), code.to_string(), opts).await;
                let ok = res.ok;
                let val = serde_json::to_value(&res).unwrap_or_else(|e| {
                    json!({ "ok": false, "error": format!("Failed to serialize CodeModeResult: {e}") })
                });
                return (val, !ok);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::path::PathBuf;

    #[tokio::test]
    async fn script_run_requires_allow_dangerous_commands_before_ssh() {
        let dir = std::env::temp_dir().join(format!("wb-doit-sec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("config.toml");
        std::fs::write(&cfg, "default_profile = \"lab\"
[profiles.lab]
host = \"127.0.0.1\"
username = \"admin\"
password = \"x\"
allow_shell = true
").unwrap();
        let mgr = std::sync::Arc::new(crate::router::RouterManager::new(cfg.clone()));
        let (val, is_err) = dispatch(&mgr, "router_doit", &serde_json::json!({"action": "script_run", "name": "anything"})).await;
        assert!(is_err);
        assert_eq!(val.pointer("/error/kind").and_then(|v| v.as_str()), Some("permission"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tool_definitions_has_32_unique_tools() {
        assert_eq!(classic_tool_definitions().len(), 30);
        assert_eq!(code_mode_tool_definitions().len(), 2);
        assert_eq!(tool_definitions_for_mode(McpMode::Code).len(), 2);
        assert_eq!(tool_definitions_for_mode(McpMode::Full).len(), 32);
        assert_eq!(tool_definitions_for_mode(McpMode::Hybrid).len(), 32);

        let defs = tool_definitions();
        assert_eq!(defs.len(), 32);
        let mut names = HashSet::new();
        for d in &defs {
            let name = d["name"].as_str().expect("tool name");
            assert!(names.insert(name), "duplicate tool name: {name}");
        }
        assert!(names.contains("router_search_api"));
        assert!(names.contains("router_execute_code"));
        assert!(names.contains("router_get_system_info"));
        assert!(names.contains("router_get_singleton"));
        assert!(names.contains("router_set_singleton"));
        assert!(names.contains("router_query_map"));
        assert!(names.contains("router_get_arp"));
        assert!(names.contains("router_get_users"));
        assert!(names.contains("router_get_files"));
        assert!(names.contains("router_get_packages"));
        assert!(names.contains("router_ping"));
        assert!(names.contains("router_traceroute"));
        assert!(names.contains("router_torch"));
        assert!(names.contains("router_cpu_profile"));
        assert!(names.contains("router_ip_scan"));
        assert!(names.contains("router_get_interface_traffic"));
        assert!(names.contains("router_wol"));
        assert!(names.contains("router_export_config"));
        assert!(names.contains("router_create_backup"));
        assert!(names.contains("router_reset_counters"));
        assert!(names.contains("router_doit"));
        for mode in [McpMode::Hybrid, McpMode::Full, McpMode::Code] {
            let list = tool_definitions_for_mode(mode);
            let has_search = list.iter().any(|d| d["name"] == "router_search_api");
            let has_exec = list.iter().any(|d| d["name"] == "router_execute_code");
            assert!(has_search && has_exec, "Code Mode must ALWAYS be present in mode {mode:?}");
        }
        assert_eq!(tool_definitions_for_mode(McpMode::Full).len(), 32);
        assert_eq!(tool_definitions_for_mode(McpMode::Code).len(), 2);
    }

    #[test]
    fn strip_sensitive_fields_removes_passwords_and_secrets_recursively() {
        let mut data = json!({
            "items": [
                {
                    "name": "admin",
                    "group": "full",
                    "password": "secret-value",
                    "otp_secret": "TOTP123",
                    "extra_fields": {
                        "key_1": "ok",
                        "user_password_hash": "hash"
                    }
                }
            ]
        });
        strip_sensitive_fields(&mut data);
        let item = &data["items"][0];
        assert_eq!(item["name"], "admin");
        assert!(item.get("password").is_none());
        assert!(item.get("otp_secret").is_none());
        assert_eq!(item["extra_fields"]["key_1"], "ok");
        assert!(item["extra_fields"].get("user_password_hash").is_none());
    }

    #[tokio::test]
    async fn diagnostic_tools_reject_injection_before_router_call() {
        let mgr = Arc::new(RouterManager::new(PathBuf::from("nonexistent-diag-test.toml")));
        for (tool, args) in [
            ("router_ping", json!({"target": "8.8.8.8; /system reboot"})),
            ("router_traceroute", json!({"target": "1.1.1.1\n/quit"})),
            ("router_torch", json!({"interface": "ether1 | cat"})),
            ("router_ip_scan", json!({"interface": "ether1", "address_range": "$(id)"})),
            ("router_cpu_profile", json!({"duration": "5s; /quit"})),
            ("router_wol", json!({"mac": "AA:BB:CC:DD:EE:FF; /quit"})),
            ("router_wol", json!({"mac": "not-a-mac"})),
        ] {
            let (res, is_err) = dispatch(&mgr, tool, &args).await;
            assert!(is_err, "{tool} must fail on injection");
            assert_eq!(res["error"]["kind"], "invalid_params", "{tool}: {res}");
        }
    }

    #[tokio::test]
    async fn phase3_tools_reject_injection_before_router_call() {
        let mgr = Arc::new(RouterManager::new(PathBuf::from("nonexistent-phase3-test.toml")));
        for (tool, args) in [
            ("router_export_config", json!({"section": "ip/firewall; /system reboot"})),
            ("router_export_config", json!({"section": "../system"})),
            ("router_export_config", json!({"section": "ip//firewall"})),
            ("router_export_config", json!({"section": "ip/firewall [find]"})),
            ("router_export_config", json!({"section": "ip/firewall\n/quit"})),
            ("router_create_backup", json!({"name": ""})),
            ("router_create_backup", json!({"name": "../escape"})),
            ("router_create_backup", json!({"name": "bad name; /quit"})),
            ("router_create_backup", json!({"name": "ok", "password": "pw\"; /quit"})),
            ("router_create_backup", json!({"name": "ok", "password": "pw$(id)"})),
            ("router_create_backup", json!({"name": "ok", "password": "pw\n/quit"})),
            ("router_doit", json!({"action": "script_run", "name": "bad; /quit"})),
            ("router_doit", json!({"action": "script_run"})),
            ("router_doit", json!({"action": "dhcp_make_static"})),
            ("router_doit", json!({"action": "dhcp_renew"})),
            ("router_doit", json!({"action": "dhcp_release"})),
            ("router_doit", json!({"action": "interface_reset_counters"})),
            ("router_doit", json!({"action": "unknown_action"})),
        ] {
            let (res, is_err) = dispatch(&mgr, tool, &args).await;
            assert!(is_err, "{tool} must fail on invalid args: {args}");
            assert_eq!(res["error"]["kind"], "invalid_params", "{tool}: {res}");
        }
    }
}
