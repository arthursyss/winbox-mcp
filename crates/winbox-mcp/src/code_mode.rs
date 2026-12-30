use crate::router::{build_field_map, RouterManager};
use crate::tool_error::ToolError;
use rhai::serde::{from_dynamic, to_dynamic};
use rhai::{Array, Dynamic, Engine, EvalAltResult, ImmutableString, Map, Scope};
use serde::Serialize;
use serde_json::{json, Value as Json};
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};
use winbox_protocol::jg::{self, JgValue};
use winbox_protocol::m2::{Field, Value, CMD_MOVEOBJ, STD_ID};

const MAX_LOG_LINES: usize = 200;

const READ_ONLY_TOOLS: &[&str] = &[
    "router_list_profiles",
    "router_list_neighbors",
    "router_get_interfaces",
    "router_get_routes",
    "router_get_firewall_rules",
    "router_get_pppoe_active",
    "router_get_dhcp_leases",
    "router_get_system_info",
    "router_get_singleton",
    "router_query_map",
    "router_get_arp",
    "router_get_users",
    "router_get_files",
    "router_get_packages",
    "router_ping",
    "router_traceroute",
    "router_torch",
    "router_cpu_profile",
    "router_ip_scan",
    "router_get_interface_traffic",
    "router_export_config",
];

static CODE_MODE_JG_CACHE: OnceLock<tokio::sync::Mutex<HashMap<String, Arc<JgValue>>>> = OnceLock::new();

fn jg_ast_cache() -> &'static tokio::sync::Mutex<HashMap<String, Arc<JgValue>>> {
    CODE_MODE_JG_CACHE.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()))
}

#[derive(Clone, Debug)]
pub struct CodeModeOptions {
    pub profile: Option<String>,
    pub allow_writes: bool,
    pub dry_run: bool,
    pub safe_mode: bool,
    pub timeout_secs: u64,
    pub max_ops: u64,
    pub max_calls: usize,
}

impl Default for CodeModeOptions {
    fn default() -> Self {
        Self {
            profile: None,
            allow_writes: false,
            dry_run: false,
            safe_mode: false,
            timeout_secs: 30,
            max_ops: 100_000,
            max_calls: 40,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct CodeModeResult {
    pub ok: bool,
    pub result: Json,
    pub logs: Vec<String>,
    pub calls_made: usize,
    pub mutations: Vec<Json>,
    pub dry_run: bool,
    pub allow_writes: bool,
    pub duration_ms: u64,
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ApiDocEntry {
    pub name: &'static str,
    pub category: &'static str,
    pub read_only: bool,
    pub signature: &'static str,
    pub description: &'static str,
    pub example: &'static str,
}

const API_CATALOG: &[ApiDocEntry] = &[
    ApiDocEntry {
        name: "profiles",
        category: "profiles",
        read_only: true,
        signature: "wb.profiles() -> Map",
        description: "List configured MikroTik router profiles from config.toml (passwords never returned).",
        example: "let p = wb.profiles(); p.profiles",
    },
    ApiDocEntry {
        name: "interfaces",
        category: "read",
        read_only: true,
        signature: "wb.interfaces([opts]) -> Map",
        description: "Query RouterOS interfaces via M2 CMD_GETALL. Optional map: #{ limit, contains, profile }.",
        example: "wb.interfaces(#{ limit: 20, contains: \"ether\" }).items",
    },
    ApiDocEntry {
        name: "routes",
        category: "read",
        read_only: true,
        signature: "wb.routes([opts]) -> Map",
        description: "Query routing table routes. Optional map: #{ limit, contains, profile }.",
        example: "wb.routes(#{ limit: 30 }).items",
    },
    ApiDocEntry {
        name: "firewall",
        category: "read",
        read_only: true,
        signature: "wb.firewall([chain_or_opts]) -> Map",
        description: "Query IPv4 firewall filter rules. Pass chain string (e.g. \"forward\") or options map.",
        example: "wb.firewall(\"forward\").items",
    },
    ApiDocEntry {
        name: "dhcp_leases",
        category: "read",
        read_only: true,
        signature: "wb.dhcp_leases([opts]) -> Map",
        description: "Query DHCP server leases. Optional map: #{ limit, contains, profile }.",
        example: "wb.dhcp_leases(#{ limit: 50 }).items",
    },
    ApiDocEntry {
        name: "pppoe_active",
        category: "read",
        read_only: true,
        signature: "wb.pppoe_active([opts]) -> Map",
        description: "Query active PPP/PPPoE server sessions.",
        example: "wb.pppoe_active().items",
    },
    ApiDocEntry {
        name: "neighbors",
        category: "read",
        read_only: true,
        signature: "wb.neighbors([opts]) -> Map",
        description: "Query router neighbor discovery table. Set #{ discover_l2: true } to run active MNDP probe.",
        example: "wb.neighbors().items",
    },
    ApiDocEntry {
        name: "system_info",
        category: "read",
        read_only: true,
        signature: "wb.system_info([opts]) -> Map",
        description: "Get combined RouterOS system identity, resources, and clock via WinBox M2 singletons.",
        example: "wb.system_info()",
    },
    ApiDocEntry {
        name: "identity",
        category: "read",
        read_only: true,
        signature: "wb.identity([opts]) -> Map",
        description: "Read the RouterOS System Identity singleton.",
        example: "wb.identity().item",
    },
    ApiDocEntry {
        name: "resources",
        category: "read",
        read_only: true,
        signature: "wb.resources([opts]) -> Map",
        description: "Read the RouterOS System Resources singleton (CPU, RAM, version, uptime, board).",
        example: "wb.resources().item",
    },
    ApiDocEntry {
        name: "arp",
        category: "read",
        read_only: true,
        signature: "wb.arp([opts]) -> Map",
        description: "Query RouterOS ARP table entries. Optional map: #{ limit, contains, profile }.",
        example: "wb.arp(#{ limit: 50 }).items",
    },
    ApiDocEntry {
        name: "users",
        category: "read",
        read_only: true,
        signature: "wb.users([opts]) -> Map",
        description: "Query configured RouterOS user accounts (passwords stripped). Optional map: #{ limit, contains, profile }.",
        example: "wb.users().items",
    },
    ApiDocEntry {
        name: "files",
        category: "read",
        read_only: true,
        signature: "wb.files([opts]) -> Map",
        description: "List files stored on the router. Optional map: #{ limit, contains, profile }.",
        example: "wb.files(#{ limit: 50 }).items",
    },
    ApiDocEntry {
        name: "packages",
        category: "read",
        read_only: true,
        signature: "wb.packages([opts]) -> Map",
        description: "List installed RouterOS packages and versions. Optional map: #{ limit, contains, profile }.",
        example: "wb.packages().items",
    },
    ApiDocEntry {
        name: "addresses",
        category: "read",
        read_only: true,
        signature: "wb.addresses([opts]) -> Map",
        description: "Query IP addresses via M2 map \"Addresses\". Optional map: #{ limit, contains, profile }.",
        example: "wb.addresses(#{ limit: 50 }).items",
    },
    ApiDocEntry {
        name: "bridges",
        category: "read",
        read_only: true,
        signature: "wb.bridges([opts]) -> Map",
        description: "Query configured bridges via M2 map \"Bridge\". Optional map: #{ limit, contains, profile }.",
        example: "wb.bridges(#{ limit: 50 }).items",
    },
    ApiDocEntry {
        name: "get_map",
        category: "read",
        read_only: true,
        signature: "wb.get_map(title_or_path, [opts]) -> Map",
        description: "Query any RouterOS M2 map handler by .jg title (e.g. \"Addresses\", \"Bridge\", \"NAT\") or path array.",
        example: "wb.get_map(\"Addresses\", #{ limit: 50 }).items",
    },
    ApiDocEntry {
        name: "get_singleton",
        category: "read",
        read_only: true,
        signature: "wb.get_singleton(title_or_path, [opts]) -> Map",
        description: "Read a RouterOS singleton settings object (e.g. \"System Identity\", \"System Resources\", \"DNS Settings\").",
        example: "wb.get_singleton(\"System Identity\").item",
    },
    ApiDocEntry {
        name: "traffic",
        category: "read",
        read_only: true,
        signature: "wb.traffic([iface], [samples]) -> Map",
        description: "Read live Tx/Rx bps and pps counters for router interfaces over WinBox M2.",
        example: "wb.traffic(\"ether1\")",
    },
    ApiDocEntry {
        name: "export",
        category: "read",
        read_only: true,
        signature: "wb.export([section_or_opts]) -> Map",
        description: "Export RouterOS configuration (full or specific section like \"ip/firewall\") without credentials.",
        example: "wb.export(\"ip/firewall\").text",
    },
    ApiDocEntry {
        name: "schemas",
        category: "read",
        read_only: true,
        signature: "wb.schemas([filter]) -> Map",
        description: "Search live router .jg map/singleton schemas and built-in API catalog.",
        example: "wb.schemas(\"bridge\").router_schemas",
    },
    ApiDocEntry {
        name: "call",
        category: "read",
        read_only: false,
        signature: "wb.call(tool_name, args_map) -> Map",
        description: "Delegate to any classic router_* MCP tool (subject to write gating; recursive code_mode calls blocked).",
        example: "wb.call(\"router_get_arp\", #{ limit: 20 })",
    },
    ApiDocEntry {
        name: "ping",
        category: "diagnostics",
        read_only: true,
        signature: "wb.ping(addr, [opts]) -> Map",
        description: "Run ping diagnostic from the router (M2 with SSH fallback). Optional map: #{ count, size, interval, interface, arp_ping }.",
        example: "wb.ping(\"1.1.1.1\", #{ count: 3 }).summary",
    },
    ApiDocEntry {
        name: "traceroute",
        category: "diagnostics",
        read_only: true,
        signature: "wb.traceroute(addr, [opts]) -> Map",
        description: "Run traceroute from the router. Optional map: #{ count, size, protocol, interface }.",
        example: "wb.traceroute(\"8.8.8.8\", #{ count: 2 }).hops",
    },
    ApiDocEntry {
        name: "torch",
        category: "diagnostics",
        read_only: true,
        signature: "wb.torch(iface, [opts]) -> Map",
        description: "Capture live traffic breakdown on an interface. Optional map: #{ duration, src_address, dst_address, protocol, port }.",
        example: "wb.torch(\"ether1\", #{ duration: \"3s\" }).flows",
    },
    ApiDocEntry {
        name: "profile_cpu",
        category: "diagnostics",
        read_only: true,
        signature: "wb.profile_cpu([secs_or_opts]) -> Map",
        description: "Run RouterOS CPU profiler for a bounded duration (e.g. 5 or \"5s\").",
        example: "wb.profile_cpu(3).entries",
    },
    ApiDocEntry {
        name: "ip_scan",
        category: "diagnostics",
        read_only: true,
        signature: "wb.ip_scan(iface, [opts]) -> Map",
        description: "Scan an interface/subnet for active hosts. Optional map: #{ address_range, duration }.",
        example: "wb.ip_scan(\"bridge\", #{ duration: \"4s\" }).hosts",
    },
    ApiDocEntry {
        name: "wol",
        category: "diagnostics",
        read_only: false,
        signature: "wb.wol(mac, [iface]) -> Map",
        description: "Send a Wake-on-LAN magic packet to a MAC address (write-gated / side-effecting).",
        example: "wb.wol(\"AA:BB:CC:DD:EE:FF\", \"bridge\")",
    },
    ApiDocEntry {
        name: "set_singleton",
        category: "mutations",
        read_only: false,
        signature: "wb.set_singleton(title_or_path, fields) -> Map",
        description: "Update fields on a singleton object via M2 CMD_SET (requires allow_writes=true or dry_run=true).",
        example: "wb.set_singleton(\"System Identity\", #{ name: \"rb-lab\" })",
    },
    ApiDocEntry {
        name: "add_item",
        category: "mutations",
        read_only: false,
        signature: "wb.add_item(title_or_path, fields) -> Map",
        description: "Create a new item in a RouterOS map via M2 CMD_ADDOBJ (requires allow_writes=true or dry_run=true).",
        example: "wb.add_item(\"Bridge\", #{ name: \"br-teste\", comment: \"dry-run\" })",
    },
    ApiDocEntry {
        name: "update_item",
        category: "mutations",
        read_only: false,
        signature: "wb.update_item(title_or_path, id, fields) -> Map",
        description: "Update one or more items by row id(s) via M2 CMD_SETOBJ (requires allow_writes=true or dry_run=true).",
        example: "wb.update_item(\"Bridge\", 1, #{ comment: \"updated\" })",
    },
    ApiDocEntry {
        name: "remove_item",
        category: "mutations",
        read_only: false,
        signature: "wb.remove_item(title_or_path, id) -> Map",
        description: "Remove one or more items by row id(s) via M2 CMD_REMOVEOBJ (requires allow_writes=true or dry_run=true).",
        example: "wb.remove_item(\"Bridge\", 99)",
    },
    ApiDocEntry {
        name: "move_item",
        category: "mutations",
        read_only: false,
        signature: "wb.move_item(title_or_path, id, before_id) -> Map",
        description: "Reorder an item before another row id via M2 CMD_MOVEOBJ (requires allow_writes=true or dry_run=true).",
        example: "wb.move_item(\"Filter Rules\", 5, 1)",
    },
    ApiDocEntry {
        name: "toggle_item",
        category: "mutations",
        read_only: false,
        signature: "wb.toggle_item(title_or_path, id, disabled) -> Map",
        description: "Enable (disabled=false) or disable (disabled=true) a RouterOS item.",
        example: "wb.toggle_item(\"Filter Rules\", 3, true)",
    },
    ApiDocEntry {
        name: "make_static",
        category: "mutations",
        read_only: false,
        signature: "wb.make_static(id) -> Map",
        description: "Convert a dynamic DHCP lease to static by row id.",
        example: "wb.make_static(4)",
    },
    ApiDocEntry {
        name: "dhcp_client_action",
        category: "mutations",
        read_only: false,
        signature: "wb.dhcp_client_action(id, action) -> Map",
        description: "Run \"renew\" or \"release\" on a DHCP client entry by row id.",
        example: "wb.dhcp_client_action(1, \"renew\")",
    },
    ApiDocEntry {
        name: "reset_counters",
        category: "mutations",
        read_only: false,
        signature: "wb.reset_counters(title_or_path, [id]) -> Map",
        description: "Reset packet/byte counters on a map handler (pass () as id to reset all).",
        example: "wb.reset_counters(\"Filter Rules\", ())",
    },
    ApiDocEntry {
        name: "create_backup",
        category: "mutations",
        read_only: false,
        signature: "wb.create_backup(name) -> Map",
        description: "Create a binary .backup file on the router via /system/backup/save.",
        example: "wb.create_backup(\"pre-change\")",
    },
    ApiDocEntry {
        name: "run_cli",
        category: "mutations",
        read_only: false,
        signature: "wb.run_cli(command) -> Map",
        description: "Execute a RouterOS CLI command over SSH (write-gated; respects profile allow_shell).",
        example: "wb.run_cli(\"/system resource print\")",
    },
    ApiDocEntry {
        name: "log",
        category: "utility",
        read_only: true,
        signature: "wb.log(msg)",
        description: "Append a message to CodeModeResult.logs (up to 200 lines). Also available via print(...).",
        example: "wb.log(\"Audit started\")",
    },
];

const SAMPLE_SNIPPETS: &[(&str, &str)] = &[
    (
        "Auditoria rapida da RB",
        r#"let id = wb.get_singleton("System Identity").item;
let res = wb.get_singleton("System Resources").item;
let ifaces = wb.interfaces(#{ limit: 100 }).items;
let routes = wb.routes(#{ limit: 100 }).items;
let leases = wb.dhcp_leases(#{ limit: 100 }).items;

let active_ifaces = 0;
for i in ifaces {
    if i.running == true { active_ifaces += 1; }
}
wb.log(`RB ${id.name}: ${active_ifaces}/${ifaces.len()} interfaces ativas, ${routes.len()} rotas, ${leases.len()} leases`);

#{
    identity: id.name,
    version: res.version,
    board: res.board_name,
    uptime: res.uptime,
    cpu_load: res.cpu_load,
    interfaces_total: ifaces.len(),
    interfaces_running: active_ifaces,
    routes_count: routes.len(),
    dhcp_leases_count: leases.len()
}"#,
    ),
    (
        "Interfaces + IP + Trafego",
        r#"let ifaces = wb.interfaces(#{ limit: 100 }).items;
let addrs = wb.get_map("Addresses", #{ limit: 200 }).items;
let traffic = wb.traffic("").interfaces;

let summary = [];
for iface in ifaces {
    let name = iface.name;
    let ips = [];
    for a in addrs {
        if a.interface == name { ips.push(a.address); }
    }
    let tx_bps = 0;
    let rx_bps = 0;
    for t in traffic {
        if t.name == name {
            tx_bps = t.tx_bps;
            rx_bps = t.rx_bps;
        }
    }
    summary.push(#{
        name: name,
        running: iface.running,
        disabled: iface.disabled,
        ips: ips,
        tx_bps: tx_bps,
        rx_bps: rx_bps
    });
}
wb.log(`Coletadas ${summary.len()} interfaces com IPs e trafego`);
summary"#,
    ),
    (
        "Check Firewall + Rotas",
        r#"let filter = wb.firewall(#{ limit: 200 }).items;
let nat = wb.get_map("NAT", #{ limit: 100 }).items;
let routes = wb.routes(#{ limit: 100 }).items;

let disabled_rules = 0;
for r in filter {
    if r.disabled == true { disabled_rules += 1; }
}
wb.log(`Filter: ${filter.len()} (${disabled_rules} desabilitadas), NAT: ${nat.len()}, Rotas: ${routes.len()}`);

#{
    filter_total: filter.len(),
    filter_disabled: disabled_rules,
    nat_total: nat.len(),
    routes_total: routes.len(),
    sample_filter: filter.extract(0, 5),
    sample_routes: routes.extract(0, 5)
}"#,
    ),
    (
        "Dry-run: criar bridge teste",
        r#"// Execute com dry_run = true para planejar sem aplicar na RB
let existing = wb.get_map("Bridge", #{ limit: 50 }).items;
wb.log(`Bridges atuais: ${existing.len()}`);

let plan = wb.add_item("Bridge", #{
    name: "br-teste",
    comment: "criado via Code Mode dry-run"
});

#{
    existing_count: existing.len(),
    planned_action: plan
}"#,
    ),
];

pub fn api_catalog() -> &'static [ApiDocEntry] {
    API_CATALOG
}

pub fn sample_snippets() -> &'static [(&'static str, &'static str)] {
    SAMPLE_SNIPPETS
}

async fn fetch_or_cached_jg_ast(mgr: &Arc<RouterManager>, profile: Option<&str>) -> Result<Arc<JgValue>, ToolError> {
    let (pname, p) = mgr.resolve_profile(profile)?;
    let cache_key = format!("{pname}|{}:{}", p.host, p.winbox_port());
    if let Some(ast) = jg_ast_cache().lock().await.get(&cache_key).cloned() {
        return Ok(ast);
    }

    let (_, ast) = mgr
        .with_client(profile, true, move |client| {
            Box::pin(async move {
                const DEFAULT_JG_MODULES: &[&str] = &[
                    "roteros.jg.gz",
                    "dhcp.jg.gz",
                    "ipv6.jg.gz",
                    "ppp.jg.gz",
                    "secure.jg.gz",
                    "advtool.jg.gz",
                ];
                let mut modules = match client.list_jg_modules().await {
                    Ok(list) if !list.is_empty() => list,
                    _ => DEFAULT_JG_MODULES.iter().map(|s| (*s).to_string()).collect(),
                };
                if !modules.iter().any(|m| m == "roteros.jg.gz") {
                    modules.insert(0, "roteros.jg.gz".to_string());
                }
                let mut merged: Vec<JgValue> = Vec::new();
                let mut roteros_ok = false;
                for module_name in modules {
                    let Ok(gz) = client.download_file(&module_name).await else {
                        continue;
                    };
                    let Ok(raw) = winbox_protocol::decompress_gzip(&gz) else {
                        continue;
                    };
                    let Ok(text) = String::from_utf8(raw) else {
                        continue;
                    };
                    let Ok(parsed) = jg::parse(&text) else {
                        continue;
                    };
                    if module_name == "roteros.jg.gz" {
                        roteros_ok = true;
                    }
                    match parsed {
                        JgValue::Array(items) => merged.extend(items),
                        other => merged.push(other),
                    }
                }
                if !roteros_ok {
                    return Err(ToolError::new(
                        "schema",
                        "failed to download/parse roteros.jg.gz from router",
                        "Verify router WinBox connectivity and permissions.",
                    ));
                }
                Ok(Arc::new(JgValue::Array(merged)))
            })
        })
        .await?;

    jg_ast_cache().lock().await.insert(cache_key, ast.clone());
    Ok(ast)
}

fn collect_router_schemas(ast: &JgValue, query: Option<&str>, limit: usize) -> Vec<Json> {
    let q = query.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let mut seen: BTreeSet<(String, String, Vec<u32>)> = BTreeSet::new();
    let mut out = Vec::new();

    ast.walk(&mut |node| {
        if out.len() >= limit {
            return;
        }
        let Some(kind) = node.get("type").and_then(JgValue::as_str) else {
            return;
        };
        if kind != "map" && kind != "item" {
            return;
        }
        let title = node
            .get("title")
            .and_then(JgValue::as_str)
            .or_else(|| node.get("name").and_then(JgValue::as_str))
            .unwrap_or("")
            .trim();
        let Some(path) = node.get("path").and_then(JgValue::path_u32) else {
            return;
        };
        if title.is_empty() || path.is_empty() {
            return;
        }

        let field_map = build_field_map(node);
        let mut fields: Vec<String> = Vec::new();
        for info in field_map.values() {
            if info.label == "id"
                || info.label == "extra_fields"
                || info.label.starts_with("key_")
                || info.kind == "id"
                || info.kind == "opt"
            {
                continue;
            }
            if !fields.contains(&info.label) {
                fields.push(info.label.clone());
                if fields.len() >= 14 {
                    break;
                }
            }
        }

        if let Some(needle) = &q {
            let title_hit = title.to_ascii_lowercase().contains(needle);
            let kind_hit = kind.to_ascii_lowercase().contains(needle);
            let field_hit = fields.iter().any(|f| f.to_ascii_lowercase().contains(needle));
            if !title_hit && !kind_hit && !field_hit {
                return;
            }
        }

        let schema_kind = if kind == "map" { "map" } else { "singleton" };
        let key = (schema_kind.to_string(), title.to_ascii_lowercase(), path.clone());
        if !seen.insert(key) {
            return;
        }

        out.push(json!({
            "title": title,
            "kind": schema_kind,
            "is_map": kind == "map",
            "is_singleton": kind == "item",
            "path": path,
            "fields": fields,
        }));
    });

    out
}

pub async fn search_api(
    mgr: &Arc<RouterManager>,
    profile: Option<&str>,
    query: Option<&str>,
    category: Option<&str>,
    include_router_schemas: bool,
) -> Json {
    let q = query.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let cat = category.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());

    let matched_api: Vec<&ApiDocEntry> = API_CATALOG
        .iter()
        .filter(|entry| {
            if let Some(c) = &cat {
                if !entry.category.to_ascii_lowercase().contains(c) {
                    return false;
                }
            }
            if let Some(needle) = &q {
                let in_name = entry.name.to_ascii_lowercase().contains(needle);
                let in_sig = entry.signature.to_ascii_lowercase().contains(needle);
                let in_desc = entry.description.to_ascii_lowercase().contains(needle);
                let in_cat = entry.category.to_ascii_lowercase().contains(needle);
                return in_name || in_sig || in_desc || in_cat;
            }
            true
        })
        .collect();

    let mut schema_source = "disabled";
    let mut schema_note: Option<String> = None;
    let mut router_schemas: Vec<Json> = Vec::new();

    if include_router_schemas {
        match fetch_or_cached_jg_ast(mgr, profile).await {
            Ok(ast) => {
                schema_source = "live";
                router_schemas = collect_router_schemas(&ast, query, 25);
            }
            Err(err) => {
                schema_source = "offline";
                schema_note = Some(format!(
                    "Router schemas unavailable ({}); returning built-in wb.* API catalog only.",
                    err.message
                ));
            }
        }
    }

    let quick_start = r#"// Rhai Code Mode quick start (uses bound `wb` API object)
let sys = wb.get_singleton("System Identity").item;
let ifaces = wb.interfaces(#{ limit: 50 }).items;
let up = 0;
for i in ifaces {
    if i.running == true { up += 1; }
}
wb.log(`Router ${sys.name}: ${up}/${ifaces.len()} running`);
#{ identity: sys.name, total_interfaces: ifaces.len(), running: up }"#;

    let mut out = json!({
        "language": "rhai",
        "quick_start": quick_start,
        "categories": ["profiles", "read", "diagnostics", "mutations", "utility"],
        "total_catalog": API_CATALOG.len(),
        "matched_count": matched_api.len(),
        "api": matched_api,
        "schema_source": schema_source,
        "router_schemas_count": router_schemas.len(),
        "router_schemas": router_schemas,
    });
    if let Some(note) = schema_note {
        out["schema_note"] = Json::String(note);
    }
    out
}

fn push_log(logs: &Arc<StdMutex<Vec<String>>>, line: String) {
    if let Ok(mut guard) = logs.lock() {
        if guard.len() < MAX_LOG_LINES {
            guard.push(line);
        }
    }
}

fn dynamic_to_json_fallback(val: Dynamic) -> Json {
    if val.is_unit() {
        return Json::Null;
    }
    from_dynamic::<Json>(&val).unwrap_or_else(|_| Json::String(val.to_string()))
}

fn json_to_dynamic(val: &Json) -> Result<Dynamic, Box<EvalAltResult>> {
    to_dynamic(val).map_err(|e| format!("Failed to convert JSON to Rhai value: {e}").into())
}

fn map_to_json_map(map: &Map) -> Result<serde_json::Map<String, Json>, Box<EvalAltResult>> {
    let val = Dynamic::from(map.clone());
    match from_dynamic::<Json>(&val) {
        Ok(Json::Object(obj)) => Ok(obj),
        Ok(other) => Err(format!("Expected object map, got {other}").into()),
        Err(e) => Err(format!("Invalid map value: {e}").into()),
    }
}

fn merge_opts_into(args: &mut serde_json::Map<String, Json>, opts: &Map) -> Result<(), Box<EvalAltResult>> {
    for (k, v) in map_to_json_map(opts)? {
        args.insert(k, v);
    }
    Ok(())
}

fn normalize_handler_alias(raw: &str) -> &str {
    let trimmed = raw.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "identity" | "system identity" | "system/identity" => "Identity",
        "resources" | "resource" | "system resources" | "system/resource" => "Resources",
        "clock" | "system clock" | "system/clock" => "Clock",
        "dns" | "ip dns" | "dns settings" => "DNS Settings",
        "interfaces" | "interface" => "Interface",
        "routes" | "route" | "ip routes" => "All Routes",
        "addresses" | "ip addresses" | "ip address" => "Addresses",
        "firewall" | "firewall filter" | "filter rules" => "Filter Rules",
        "nat" | "nat rules" => "NAT Rules",
        "bridges" | "bridge" => "Bridge",
        "dhcp leases" | "leases" => "DHCP Lease",
        _ => trimmed,
    }
}

fn apply_target(args: &mut serde_json::Map<String, Json>, target: Dynamic) -> Result<(), Box<EvalAltResult>> {
    if target.is_string() {
        let s = target.into_string().map_err(|e| e.to_string())?;
        let normalized = normalize_handler_alias(&s);
        if normalized.is_empty() {
            return Err("handler_title must not be empty".into());
        }
        args.insert("handler_title".into(), Json::String(normalized.to_string()));
        return Ok(());
    }
    if target.is_array() {
        let arr: Array = target.cast();
        let mut path = Vec::with_capacity(arr.len());
        for item in arr {
            let n = dynamic_to_u64(item)?;
            let u = u32::try_from(n).map_err(|_| format!("path entry {n} exceeds u32"))?;
            path.push(Json::from(u));
        }
        if path.is_empty() {
            return Err("path array must not be empty".into());
        }
        args.insert("path".into(), Json::Array(path));
        return Ok(());
    }
    Err("Target must be a handler_title string or a path u32 array".into())
}

fn dynamic_to_u64(val: Dynamic) -> Result<u64, Box<EvalAltResult>> {
    if let Ok(n) = val.as_int() {
        if n < 0 {
            return Err(format!("Expected non-negative integer id, got {n}").into());
        }
        return Ok(n as u64);
    }
    if let Some(u) = val.clone().try_cast::<u64>() {
        return Ok(u);
    }
    if let Some(u) = val.clone().try_cast::<u32>() {
        return Ok(u as u64);
    }
    if val.is_string() {
        let s = val.into_string().map_err(|e| e.to_string())?;
        return s
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("Invalid unsigned integer id '{s}'").into());
    }
    Err(format!("Expected integer id, got {}", val.type_name()).into())
}

fn dynamic_to_item_ids(val: Dynamic) -> Result<Vec<Json>, Box<EvalAltResult>> {
    if val.is_array() {
        let arr: Array = val.cast();
        if arr.is_empty() {
            return Err("item_ids array must not be empty".into());
        }
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(Json::from(dynamic_to_u64(item)?));
        }
        return Ok(out);
    }
    Ok(vec![Json::from(dynamic_to_u64(val)?)] )
}

fn call_async<F, T>(
    handle: &tokio::runtime::Handle,
    deadline: Instant,
    fut: F,
) -> Result<T, Box<EvalAltResult>>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let now = Instant::now();
    if now >= deadline {
        return Err("Execution timeout exceeded".into());
    }
    let remaining = deadline.saturating_duration_since(now);
    let (tx, rx) = std::sync::mpsc::channel();
    handle.spawn(async move {
        let _ = tx.send(fut.await);
    });
    rx.recv_timeout(remaining).map_err(|e| match e {
        std::sync::mpsc::RecvTimeoutError::Timeout => "Execution timeout exceeded".into(),
        std::sync::mpsc::RecvTimeoutError::Disconnected => "Async router call aborted".into(),
    })
}

#[derive(Clone)]
struct WbApi {
    mgr: Arc<RouterManager>,
    handle: tokio::runtime::Handle,
    deadline: Instant,
    default_profile: Option<String>,
    allow_writes: bool,
    dry_run: bool,
    max_calls: usize,
    calls_made: Arc<AtomicUsize>,
    logs: Arc<StdMutex<Vec<String>>>,
    mutations: Arc<StdMutex<Vec<Json>>>,
}

impl WbApi {
    fn bump_calls(&self) -> Result<(), Box<EvalAltResult>> {
        let prev = self.calls_made.fetch_add(1, Ordering::SeqCst);
        if prev >= self.max_calls {
            self.calls_made.store(self.max_calls, Ordering::SeqCst);
            return Err(format!("Call limit exceeded (max_calls = {})", self.max_calls).into());
        }
        Ok(())
    }

    fn inject_profile(&self, args: &mut serde_json::Map<String, Json>) {
        if !args.contains_key("profile") {
            if let Some(p) = &self.default_profile {
                args.insert("profile".into(), Json::String(p.clone()));
            }
        }
    }

    fn record_mutation(&self, entry: Json) {
        if let Ok(mut guard) = self.mutations.lock() {
            guard.push(entry);
        }
    }

    fn invoke_tool(
        &self,
        tool_name: &str,
        mut args_map: serde_json::Map<String, Json>,
    ) -> Result<Dynamic, Box<EvalAltResult>> {
        if matches!(tool_name, "router_execute_code" | "router_search_api") {
            return Err(format!("Recursive invocation of '{tool_name}' is forbidden inside Code Mode").into());
        }

        self.bump_calls()?;
        self.inject_profile(&mut args_map);
        let args_json = Json::Object(args_map);
        let is_read_only = READ_ONLY_TOOLS.contains(&tool_name);

        if !is_read_only {
            if !self.allow_writes && !self.dry_run {
                return Err(
                    "Write blocked: pass allow_writes=true (or dry_run=true to preview) to execute mutating operations"
                        .into(),
                );
            }
            if self.dry_run {
                self.record_mutation(json!({
                    "action": tool_name,
                    "arguments": args_json,
                    "status": "dry_run_planned",
                }));
                let planned = json!({
                    "dry_run": true,
                    "planned": true,
                    "action": tool_name,
                    "arguments": args_json,
                });
                return json_to_dynamic(&planned);
            }
        }

        let mgr = self.mgr.clone();
        let name_owned = tool_name.to_string();
        let args_for_call = args_json.clone();
        let (res_json, is_err) = call_async(&self.handle, self.deadline, async move {
            crate::tools::dispatch(&mgr, &name_owned, &args_for_call).await
        })?;

        if !is_read_only {
            self.record_mutation(json!({
                "action": tool_name,
                "arguments": args_json,
                "ok": !is_err,
            }));
        }

        if is_err {
            let msg = res_json
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(Json::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| res_json.to_string());
            return Err(format!("{tool_name} failed: {msg}").into());
        }

        json_to_dynamic(&res_json)
    }

    fn invoke_move_item(
        &self,
        target: Dynamic,
        id_dyn: Dynamic,
        before_dyn: Dynamic,
    ) -> Result<Dynamic, Box<EvalAltResult>> {
        self.bump_calls()?;
        let id = dynamic_to_u64(id_dyn)?;
        let before_id = dynamic_to_u64(before_dyn)?;
        let mut target_args = serde_json::Map::new();
        apply_target(&mut target_args, target)?;
        self.inject_profile(&mut target_args);
        target_args.insert("id".into(), Json::from(id));
        target_args.insert("before_id".into(), Json::from(before_id));
        let args_json = Json::Object(target_args.clone());

        if !self.allow_writes && !self.dry_run {
            return Err(
                "Write blocked: pass allow_writes=true (or dry_run=true to preview) to execute mutating operations"
                    .into(),
            );
        }
        if self.dry_run {
            self.record_mutation(json!({
                "action": "move_item",
                "arguments": args_json,
                "status": "dry_run_planned",
            }));
            return json_to_dynamic(&json!({
                "dry_run": true,
                "planned": true,
                "action": "move_item",
                "arguments": args_json,
            }));
        }

        let mgr = self.mgr.clone();
        let profile = target_args.get("profile").and_then(Json::as_str).map(str::to_string);
        let explicit_path = target_args.get("path").and_then(Json::as_array).map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
                .collect::<Vec<u32>>()
        });
        let title = target_args
            .get("handler_title")
            .and_then(Json::as_str)
            .map(str::to_string);

        let res = call_async(&self.handle, self.deadline, async move {
            let path = if let Some(p) = explicit_path {
                p
            } else if let Some(t) = title {
                match mgr.resolve_map_path(profile.as_deref(), &t).await? {
                    Some(p) => p,
                    None => {
                        return Err(ToolError::new(
                            "invalid_params",
                            format!("map handler title '{t}' was not found"),
                            "Pass a valid .jg map title or explicit path.",
                        ))
                    }
                }
            } else {
                return Err(ToolError::new(
                    "invalid_params",
                    "missing path or handler_title",
                    "Pass handler_title or path.",
                ));
            };
            mgr.run_doit(
                profile.as_deref(),
                path,
                CMD_MOVEOBJ,
                vec![
                    Field::new(STD_ID, Value::auto_uint(id)),
                    Field::new(0xFE0008, Value::auto_uint(before_id)),
                ],
            )
            .await
        })?;

        match res {
            Ok(val) => {
                self.record_mutation(json!({
                    "action": "move_item",
                    "arguments": args_json,
                    "ok": true,
                }));
                json_to_dynamic(&val)
            }
            Err(err) => {
                self.record_mutation(json!({
                    "action": "move_item",
                    "arguments": args_json,
                    "ok": false,
                }));
                Err(format!("move_item failed: {}", err.message).into())
            }
        }
    }

    fn invoke_schemas(&self, filter: Option<String>) -> Result<Dynamic, Box<EvalAltResult>> {
        self.bump_calls()?;
        let mgr = self.mgr.clone();
        let profile = self.default_profile.clone();
        let out = call_async(&self.handle, self.deadline, async move {
            search_api(&mgr, profile.as_deref(), filter.as_deref(), None, true).await
        })?;
        json_to_dynamic(&out)
    }

    fn invoke_traffic(&self, iface: Dynamic, samples: i64) -> Result<Dynamic, Box<EvalAltResult>> {
        let count = samples.clamp(1, 10) as usize;
        let mut filter_iface: Option<String> = None;
        let mut base_args = serde_json::Map::new();
        if iface.is_map() {
            let m: Map = iface.cast();
            merge_opts_into(&mut base_args, &m)?;
            if let Some(s) = base_args.remove("interface").and_then(|v| v.as_str().map(str::to_string)) {
                let t = s.trim().to_string();
                if !t.is_empty() {
                    filter_iface = Some(t);
                }
            }
        } else if iface.is_string() {
            let s = iface.into_string().map_err(|e| e.to_string())?;
            let t = s.trim().to_string();
            if !t.is_empty() {
                filter_iface = Some(t);
            }
        } else if !iface.is_unit() {
            return Err("traffic interface argument must be a string, map, or ()".into());
        }

        let mut collected = Vec::with_capacity(count);
        for idx in 0..count {
            if idx > 0 {
                let remaining = self.deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err("Execution timeout exceeded".into());
                }
                std::thread::sleep(remaining.min(Duration::from_millis(500)));
            }
            let dyn_val = self.invoke_tool("router_get_interface_traffic", base_args.clone())?;
            let mut val = dynamic_to_json_fallback(dyn_val);
            if let Some(ref wanted) = filter_iface {
                if let Some(arr) = val.get("interfaces").and_then(Json::as_array).cloned() {
                    let filtered: Vec<Json> = arr
                        .into_iter()
                        .filter(|item| {
                            item.get("name")
                                .and_then(Json::as_str)
                                .map(|n| n.eq_ignore_ascii_case(wanted))
                                .unwrap_or(false)
                        })
                        .collect();
                    val["count"] = Json::from(filtered.len());
                    val["interfaces"] = Json::Array(filtered);
                }
            }
            collected.push(val);
        }

        if count == 1 {
            return json_to_dynamic(&collected[0]);
        }
        json_to_dynamic(&json!({
            "interface": filter_iface,
            "sample_count": collected.len(),
            "samples": collected,
        }))
    }
}

fn register_wb_api(engine: &mut Engine) {
    engine.register_type_with_name::<WbApi>("WbApi");

    engine.register_fn("log", |api: &mut WbApi, msg: Dynamic| {
        let line = if msg.is_string() {
            msg.into_string().unwrap_or_default()
        } else {
            msg.to_string()
        };
        push_log(&api.logs, line);
    });

    engine.register_fn("profiles", |api: &mut WbApi| {
        api.invoke_tool("router_list_profiles", serde_json::Map::new())
    });

    for (method, tool) in [
        ("interfaces", "router_get_interfaces"),
        ("routes", "router_get_routes"),
        ("dhcp_leases", "router_get_dhcp_leases"),
        ("pppoe_active", "router_get_pppoe_active"),
        ("neighbors", "router_list_neighbors"),
        ("system_info", "router_get_system_info"),
        ("arp", "router_get_arp"),
        ("users", "router_get_users"),
        ("files", "router_get_files"),
        ("packages", "router_get_packages"),
    ] {
        engine.register_fn(method, move |api: &mut WbApi| {
            api.invoke_tool(tool, serde_json::Map::new())
        });
        engine.register_fn(method, move |api: &mut WbApi, opts: Map| {
            let mut args = serde_json::Map::new();
            merge_opts_into(&mut args, &opts)?;
            api.invoke_tool(tool, args)
        });
    }

    for (method, tool, title) in [
        ("identity", "router_get_singleton", "Identity"),
        ("resources", "router_get_singleton", "Resources"),
        ("addresses", "router_query_map", "Addresses"),
        ("bridges", "router_query_map", "Bridge"),
    ] {
        engine.register_fn(method, move |api: &mut WbApi| {
            let mut args = serde_json::Map::new();
            args.insert("handler_title".into(), Json::String(title.to_string()));
            api.invoke_tool(tool, args)
        });
        engine.register_fn(method, move |api: &mut WbApi, opts: Map| {
            let mut args = serde_json::Map::new();
            merge_opts_into(&mut args, &opts)?;
            args.insert("handler_title".into(), Json::String(title.to_string()));
            api.invoke_tool(tool, args)
        });
    }

    engine.register_fn("firewall", |api: &mut WbApi| {
        api.invoke_tool("router_get_firewall_rules", serde_json::Map::new())
    });
    engine.register_fn("firewall", |api: &mut WbApi, chain_or_opts: Dynamic| {
        let mut args = serde_json::Map::new();
        if chain_or_opts.is_string() {
            let chain = chain_or_opts.into_string().map_err(|e| e.to_string())?;
            if !chain.trim().is_empty() {
                args.insert("chain".into(), Json::String(chain));
            }
        } else if chain_or_opts.is_map() {
            let opts: Map = chain_or_opts.cast();
            merge_opts_into(&mut args, &opts)?;
        } else if !chain_or_opts.is_unit() {
            return Err("firewall argument must be a chain string or options map".into());
        }
        api.invoke_tool("router_get_firewall_rules", args)
    });

    engine.register_fn("get_map", |api: &mut WbApi, target: Dynamic| {
        let mut args = serde_json::Map::new();
        apply_target(&mut args, target)?;
        api.invoke_tool("router_query_map", args)
    });
    engine.register_fn("get_map", |api: &mut WbApi, target: Dynamic, opts: Map| {
        let mut args = serde_json::Map::new();
        apply_target(&mut args, target)?;
        merge_opts_into(&mut args, &opts)?;
        api.invoke_tool("router_query_map", args)
    });

    engine.register_fn("get_singleton", |api: &mut WbApi, target: Dynamic| {
        let mut args = serde_json::Map::new();
        apply_target(&mut args, target)?;
        api.invoke_tool("router_get_singleton", args)
    });
    engine.register_fn("get_singleton", |api: &mut WbApi, target: Dynamic, opts: Map| {
        let mut args = serde_json::Map::new();
        apply_target(&mut args, target)?;
        merge_opts_into(&mut args, &opts)?;
        api.invoke_tool("router_get_singleton", args)
    });

    engine.register_fn("traffic", |api: &mut WbApi| {
        api.invoke_traffic(Dynamic::UNIT, 1)
    });
    engine.register_fn("traffic", |api: &mut WbApi, iface: Dynamic| {
        api.invoke_traffic(iface, 1)
    });
    engine.register_fn("traffic", |api: &mut WbApi, iface: Dynamic, samples: i64| {
        api.invoke_traffic(iface, samples)
    });

    engine.register_fn("export", |api: &mut WbApi| {
        api.invoke_tool("router_export_config", serde_json::Map::new())
    });
    engine.register_fn("export", |api: &mut WbApi, section: Dynamic| {
        let mut args = serde_json::Map::new();
        if section.is_string() {
            let s = section.into_string().map_err(|e| e.to_string())?;
            if !s.trim().is_empty() {
                args.insert("section".into(), Json::String(s));
            }
        } else if section.is_map() {
            let m: Map = section.cast();
            merge_opts_into(&mut args, &m)?;
        } else if !section.is_unit() {
            return Err("export argument must be a section string or options map".into());
        }
        api.invoke_tool("router_export_config", args)
    });

    engine.register_fn("schemas", |api: &mut WbApi| api.invoke_schemas(None));
    engine.register_fn("schemas", |api: &mut WbApi, filter: Dynamic| {
        let f = if filter.is_unit() {
            None
        } else if filter.is_string() {
            Some(filter.into_string().map_err(|e| e.to_string())?)
        } else {
            return Err("schemas filter must be a string".into());
        };
        api.invoke_schemas(f)
    });

    engine.register_fn("call", |api: &mut WbApi, tool_name: ImmutableString| {
        api.invoke_tool(tool_name.as_str(), serde_json::Map::new())
    });
    engine.register_fn("call", |api: &mut WbApi, tool_name: ImmutableString, args_map: Map| {
        let args = map_to_json_map(&args_map)?;
        api.invoke_tool(tool_name.as_str(), args)
    });

    // Diagnostics (M2 8291 + SSH fallback)
    engine.register_fn("ping", |api: &mut WbApi, addr: ImmutableString| {
        let mut args = serde_json::Map::new();
        args.insert("target".into(), Json::String(addr.to_string()));
        api.invoke_tool("router_ping", args)
    });
    engine.register_fn("ping", |api: &mut WbApi, addr: ImmutableString, opts: Map| {
        let mut args = serde_json::Map::new();
        merge_opts_into(&mut args, &opts)?;
        args.insert("target".into(), Json::String(addr.to_string()));
        api.invoke_tool("router_ping", args)
    });

    engine.register_fn("traceroute", |api: &mut WbApi, addr: ImmutableString| {
        let mut args = serde_json::Map::new();
        args.insert("target".into(), Json::String(addr.to_string()));
        api.invoke_tool("router_traceroute", args)
    });
    engine.register_fn("traceroute", |api: &mut WbApi, addr: ImmutableString, opts: Map| {
        let mut args = serde_json::Map::new();
        merge_opts_into(&mut args, &opts)?;
        args.insert("target".into(), Json::String(addr.to_string()));
        api.invoke_tool("router_traceroute", args)
    });

    engine.register_fn("torch", |api: &mut WbApi, iface: ImmutableString| {
        let mut args = serde_json::Map::new();
        args.insert("interface".into(), Json::String(iface.to_string()));
        api.invoke_tool("router_torch", args)
    });
    engine.register_fn("torch", |api: &mut WbApi, iface: ImmutableString, opts: Map| {
        let mut args = serde_json::Map::new();
        merge_opts_into(&mut args, &opts)?;
        args.insert("interface".into(), Json::String(iface.to_string()));
        api.invoke_tool("router_torch", args)
    });

    engine.register_fn("profile_cpu", |api: &mut WbApi| {
        api.invoke_tool("router_cpu_profile", serde_json::Map::new())
    });
    engine.register_fn("profile_cpu", |api: &mut WbApi, secs: Dynamic| {
        let mut args = serde_json::Map::new();
        if let Ok(n) = secs.as_int() {
            let clamped = n.clamp(1, 60);
            args.insert("duration".into(), Json::String(format!("{clamped}s")));
        } else if secs.is_string() {
            args.insert("duration".into(), Json::String(secs.into_string().map_err(|e| e.to_string())?));
        } else if secs.is_map() {
            let m: Map = secs.cast();
            merge_opts_into(&mut args, &m)?;
        } else if !secs.is_unit() {
            return Err("profile_cpu argument must be seconds integer, duration string, or options map".into());
        }
        api.invoke_tool("router_cpu_profile", args)
    });

    engine.register_fn("ip_scan", |api: &mut WbApi, iface: ImmutableString| {
        let mut args = serde_json::Map::new();
        args.insert("interface".into(), Json::String(iface.to_string()));
        api.invoke_tool("router_ip_scan", args)
    });
    engine.register_fn("ip_scan", |api: &mut WbApi, iface: ImmutableString, opts: Map| {
        let mut args = serde_json::Map::new();
        merge_opts_into(&mut args, &opts)?;
        args.insert("interface".into(), Json::String(iface.to_string()));
        api.invoke_tool("router_ip_scan", args)
    });

    engine.register_fn("wol", |api: &mut WbApi, mac: ImmutableString| {
        let mut args = serde_json::Map::new();
        args.insert("mac".into(), Json::String(mac.to_string()));
        api.invoke_tool("router_wol", args)
    });
    engine.register_fn("wol", |api: &mut WbApi, mac: ImmutableString, iface: Dynamic| {
        let mut args = serde_json::Map::new();
        args.insert("mac".into(), Json::String(mac.to_string()));
        if iface.is_string() {
            let s = iface.into_string().map_err(|e| e.to_string())?;
            if !s.trim().is_empty() {
                args.insert("interface".into(), Json::String(s));
            }
        } else if !iface.is_unit() {
            return Err("wol interface argument must be a string or ()".into());
        }
        api.invoke_tool("router_wol", args)
    });

    // Mutating methods
    engine.register_fn("set_singleton", |api: &mut WbApi, target: Dynamic, fields: Map| {
        let mut args = serde_json::Map::new();
        apply_target(&mut args, target)?;
        args.insert("fields".into(), Json::Object(map_to_json_map(&fields)?));
        api.invoke_tool("router_set_singleton", args)
    });

    engine.register_fn("add_item", |api: &mut WbApi, target: Dynamic, fields: Map| {
        let mut args = serde_json::Map::new();
        apply_target(&mut args, target)?;
        args.insert("fields".into(), Json::Object(map_to_json_map(&fields)?));
        api.invoke_tool("router_add_item", args)
    });

    engine.register_fn("update_item", |api: &mut WbApi, target: Dynamic, id: Dynamic, fields: Map| {
        let mut args = serde_json::Map::new();
        apply_target(&mut args, target)?;
        args.insert("item_ids".into(), Json::Array(dynamic_to_item_ids(id)?));
        args.insert("fields".into(), Json::Object(map_to_json_map(&fields)?));
        api.invoke_tool("router_update_item", args)
    });

    engine.register_fn("remove_item", |api: &mut WbApi, target: Dynamic, id: Dynamic| {
        let mut args = serde_json::Map::new();
        apply_target(&mut args, target)?;
        args.insert("item_ids".into(), Json::Array(dynamic_to_item_ids(id)?));
        args.insert("confirm".into(), Json::Bool(true));
        api.invoke_tool("router_remove_item", args)
    });

    engine.register_fn(
        "move_item",
        |api: &mut WbApi, target: Dynamic, id: Dynamic, before_id: Dynamic| {
            api.invoke_move_item(target, id, before_id)
        },
    );

    engine.register_fn("toggle_item", |api: &mut WbApi, target: Dynamic, id: Dynamic, disabled: bool| {
        let mut args = serde_json::Map::new();
        apply_target(&mut args, target)?;
        args.insert("item_ids".into(), Json::Array(dynamic_to_item_ids(id)?));
        args.insert("fields".into(), json!({ "disabled": disabled }));
        api.invoke_tool("router_update_item", args)
    });

    engine.register_fn("make_static", |api: &mut WbApi, id: Dynamic| {
        let item_id = dynamic_to_u64(id)?;
        let mut args = serde_json::Map::new();
        args.insert("action".into(), Json::String("dhcp_make_static".into()));
        args.insert("item_id".into(), Json::from(item_id));
        api.invoke_tool("router_doit", args)
    });

    engine.register_fn("dhcp_client_action", |api: &mut WbApi, id: Dynamic, action: ImmutableString| {
        let item_id = dynamic_to_u64(id)?;
        let mapped = match action.as_str().trim().to_ascii_lowercase().as_str() {
            "renew" => "dhcp_renew",
            "release" => "dhcp_release",
            other => {
                return Err(format!(
                    "Invalid dhcp_client_action '{other}': expected 'renew' or 'release'"
                )
                .into())
            }
        };
        let mut args = serde_json::Map::new();
        args.insert("action".into(), Json::String(mapped.into()));
        args.insert("item_id".into(), Json::from(item_id));
        api.invoke_tool("router_doit", args)
    });

    engine.register_fn("reset_counters", |api: &mut WbApi, target: Dynamic| {
        let mut args = serde_json::Map::new();
        if !target.is_unit() && !(target.is_string() && target.clone().into_string().unwrap_or_default().trim().is_empty()) {
            apply_target(&mut args, target)?;
        }
        api.invoke_tool("router_reset_counters", args)
    });
    engine.register_fn("reset_counters", |api: &mut WbApi, target: Dynamic, id: Dynamic| {
        let mut args = serde_json::Map::new();
        if !target.is_unit() && !(target.is_string() && target.clone().into_string().unwrap_or_default().trim().is_empty()) {
            apply_target(&mut args, target)?;
        }
        if !id.is_unit() {
            args.insert("item_ids".into(), Json::Array(dynamic_to_item_ids(id)?));
        }
        api.invoke_tool("router_reset_counters", args)
    });

    engine.register_fn("create_backup", |api: &mut WbApi, name: ImmutableString| {
        let mut args = serde_json::Map::new();
        args.insert("name".into(), Json::String(name.to_string()));
        api.invoke_tool("router_create_backup", args)
    });

    engine.register_fn("run_cli", |api: &mut WbApi, command: ImmutableString| {
        let mut args = serde_json::Map::new();
        args.insert("command".into(), Json::String(command.to_string()));
        api.invoke_tool("router_run_command", args)
    });
}

pub async fn execute_code(
    mgr: Arc<RouterManager>,
    code: String,
    opts: CodeModeOptions,
) -> CodeModeResult {
    let started = Instant::now();
    let timeout_secs = opts.timeout_secs.clamp(3, 90);
    let max_ops = opts.max_ops.clamp(1_000, 500_000);
    let max_calls = opts.max_calls.clamp(1, 100);
    let deadline = started + Duration::from_secs(timeout_secs);

    let logs = Arc::new(StdMutex::new(Vec::<String>::new()));
    let mutations = Arc::new(StdMutex::new(Vec::<Json>::new()));
    let calls_made = Arc::new(AtomicUsize::new(0));

    let safe_mode_active = opts.safe_mode && opts.allow_writes && !opts.dry_run;
    if safe_mode_active {
        push_log(
            &logs,
            "[safe_mode] Note: RouterManager does not expose a native M2/stateless-SSH Safe Mode transaction; use dry_run=true first or wb.create_backup(...) before risky changes.".to_string(),
        );
    }

    let handle = tokio::runtime::Handle::current();
    let logs_task = logs.clone();
    let mutations_task = mutations.clone();
    let calls_task = calls_made.clone();
    let allow_writes = opts.allow_writes;
    let dry_run = opts.dry_run;
    let default_profile = opts.profile.clone();

    let eval_outcome = tokio::task::spawn_blocking(move || -> Result<Json, String> {
        let mut engine = Engine::new();
        engine.set_max_operations(max_ops);
        engine.set_max_call_levels(32);
        engine.set_max_expr_depths(64, 32);
        engine.set_max_string_size(65_536);
        engine.set_max_array_size(4_096);
        engine.set_max_map_size(1_024);
        engine.disable_symbol("eval");

        let logs_print = logs_task.clone();
        engine.on_print(move |s| {
            push_log(&logs_print, s.to_string());
        });

        let logs_debug = logs_task.clone();
        engine.on_debug(move |s, src, pos| {
            let loc = match src {
                Some(name) if !name.is_empty() => format!("{name} {pos}"),
                _ => format!("{pos}"),
            };
            push_log(&logs_debug, format!("[debug {loc}] {s}"));
        });

        engine.on_progress(move |_ops| {
            if Instant::now() >= deadline {
                Some(Dynamic::from("Execution timeout exceeded"))
            } else {
                None
            }
        });

        register_wb_api(&mut engine);

        let api = WbApi {
            mgr,
            handle,
            deadline,
            default_profile,
            allow_writes,
            dry_run,
            max_calls,
            calls_made: calls_task,
            logs: logs_task,
            mutations: mutations_task,
        };

        let mut scope = Scope::new();
        scope.push("wb", api);

        let value = engine
            .eval_with_scope::<Dynamic>(&mut scope, &code)
            .map_err(|e| e.to_string())?;
        Ok(dynamic_to_json_fallback(value))
    })
    .await;

    let duration_ms = started.elapsed().as_millis() as u64;
    let total_calls = calls_made.load(Ordering::SeqCst);
    let collected_mutations = mutations.lock().map(|g| g.clone()).unwrap_or_default();

    let (ok, result, error) = match eval_outcome {
        Ok(Ok(val)) => (true, val, None),
        Ok(Err(err)) => {
            if safe_mode_active {
                push_log(
                    &logs,
                    "[safe_mode] Script failed; inspect CodeModeResult.mutations to review any applied changes for rollback.".to_string(),
                );
            }
            (false, Json::Null, Some(err))
        }
        Err(join_err) => {
            if safe_mode_active {
                push_log(
                    &logs,
                    "[safe_mode] Script task terminated abnormally; inspect CodeModeResult.mutations for rollback.".to_string(),
                );
            }
            (false, Json::Null, Some(format!("Execution task failed: {join_err}")))
        }
    };

    let collected_logs = logs.lock().map(|g| g.clone()).unwrap_or_default();
    let hint = if ok {
        None
    } else {
        Some("Call router_search_api(query=...) to inspect valid wb.* method names/signatures and live RouterOS .jg handler titles, then retry router_execute_code so you always deliver a clear answer.".to_string())
    };

    CodeModeResult {
        ok,
        result,
        logs: collected_logs,
        calls_made: total_calls,
        mutations: collected_mutations,
        dry_run: opts.dry_run,
        allow_writes: opts.allow_writes,
        duration_ms,
        error,
        hint,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_mgr() -> Arc<RouterManager> {
        Arc::new(RouterManager::new(PathBuf::from("nonexistent-code-mode-test.toml")))
    }

    #[tokio::test]
    async fn pure_computation_logs_and_json_return_work() {
        let mgr = test_mgr();
        let code = r#"
            wb.log("hello from code mode");
            print("second line");
            let items = [10, 20, 30];
            let sum = 0;
            for x in items { sum += x; }
            #{ total: sum, count: items.len(), ok: true }
        "#;
        let res = execute_code(mgr, code.to_string(), CodeModeOptions::default()).await;
        assert!(res.ok, "unexpected error: {:?}", res.error);
        assert_eq!(res.result["total"], 60);
        assert_eq!(res.result["count"], 3);
        assert_eq!(res.result["ok"], true);
        assert_eq!(res.logs, vec!["hello from code mode", "second line"]);
        assert_eq!(res.calls_made, 0);
        assert!(res.mutations.is_empty());
        assert!(!res.allow_writes);
        assert!(!res.dry_run);
    }

    #[tokio::test]
    async fn infinite_loop_is_stopped_by_max_ops() {
        let mgr = test_mgr();
        let opts = CodeModeOptions {
            max_ops: 1_000,
            ..CodeModeOptions::default()
        };
        let res = execute_code(mgr, "loop {}".to_string(), opts).await;
        assert!(!res.ok);
        let err = res.error.unwrap_or_default().to_ascii_lowercase();
        assert!(
            err.contains("operation") || err.contains("max"),
            "expected max_ops error, got: {err}"
        );
    }

    #[tokio::test]
    async fn write_is_blocked_when_allow_writes_and_dry_run_are_false() {
        let mgr = test_mgr();
        let code = r#"wb.add_item("Bridge", #{ name: "br-test" })"#;
        let res = execute_code(mgr, code.to_string(), CodeModeOptions::default()).await;
        assert!(!res.ok);
        let err = res.error.unwrap_or_default();
        assert!(
            err.contains("Write blocked"),
            "expected write blocked error, got: {err}"
        );
        assert_eq!(res.calls_made, 1);
        assert!(res.mutations.is_empty());
    }

    #[tokio::test]
    async fn dry_run_records_planned_mutation_without_connecting() {
        let mgr = test_mgr();
        let opts = CodeModeOptions {
            dry_run: true,
            allow_writes: false,
            ..CodeModeOptions::default()
        };
        let code = r#"
            let plan = wb.add_item("Bridge", #{ name: "br-teste", comment: "preview" });
            let rm = wb.remove_item("Bridge", 42);
            #{ add: plan, remove: rm }
        "#;
        let res = execute_code(mgr, code.to_string(), opts).await;
        assert!(res.ok, "dry_run should succeed offline: {:?}", res.error);
        assert!(res.dry_run);
        assert_eq!(res.calls_made, 2);
        assert_eq!(res.mutations.len(), 2);
        assert_eq!(res.mutations[0]["action"], "router_add_item");
        assert_eq!(res.mutations[0]["status"], "dry_run_planned");
        assert_eq!(res.mutations[0]["arguments"]["handler_title"], "Bridge");
        assert_eq!(res.mutations[0]["arguments"]["fields"]["name"], "br-teste");
        assert_eq!(res.mutations[1]["action"], "router_remove_item");
        assert_eq!(res.mutations[1]["arguments"]["confirm"], true);
        assert_eq!(res.mutations[1]["arguments"]["item_ids"], json!([42]));
        assert_eq!(res.result["add"]["dry_run"], true);
        assert_eq!(res.result["add"]["planned"], true);
    }

    #[tokio::test]
    async fn search_api_finds_ping_and_interface_when_router_offline() {
        let mgr = test_mgr();
        let ping_res = search_api(&mgr, None, Some("ping"), None, true).await;
        assert_eq!(ping_res["schema_source"], "offline");
        assert!(ping_res["schema_note"].as_str().is_some());
        let ping_names: Vec<&str> = ping_res["api"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert!(ping_names.contains(&"ping"), "expected ping in {ping_names:?}");

        let iface_res = search_api(&mgr, None, Some("interface"), None, true).await;
        assert_eq!(iface_res["schema_source"], "offline");
        let iface_names: Vec<&str> = iface_res["api"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["name"].as_str())
            .collect();
        assert!(
            iface_names.contains(&"interfaces"),
            "expected interfaces in {iface_names:?}"
        );
    }

    #[tokio::test]
    async fn code_mode_result_sets_hint_only_on_error() {
        let mgr = test_mgr();

        let ok_res = execute_code(mgr.clone(), "1 + 2".to_string(), CodeModeOptions::default()).await;
        assert!(ok_res.ok);
        assert!(ok_res.hint.is_none());
        let ok_json = serde_json::to_value(&ok_res).unwrap();
        assert!(ok_json.get("hint").is_none());

        let err_res = execute_code(mgr, "wb.nonexistent_method()".to_string(), CodeModeOptions::default()).await;
        assert!(!err_res.ok);
        assert!(err_res.hint.is_some());
        let hint_text = err_res.hint.as_deref().unwrap();
        assert!(hint_text.contains("router_search_api"));
        assert!(hint_text.contains("router_execute_code"));
        let err_json = serde_json::to_value(&err_res).unwrap();
        assert!(err_json.get("hint").and_then(Json::as_str).is_some());
    }

    #[test]
    fn normalize_handler_alias_maps_common_aliases_and_preserves_unknown() {
        assert_eq!(normalize_handler_alias("system identity"), "Identity");
        assert_eq!(normalize_handler_alias("  System/Identity "), "Identity");
        assert_eq!(normalize_handler_alias("IP Routes"), "All Routes");
        assert_eq!(normalize_handler_alias("firewall"), "Filter Rules");
        assert_eq!(normalize_handler_alias("leases"), "DHCP Lease");
        assert_eq!(normalize_handler_alias("  Custom Handler  "), "Custom Handler");
    }

    #[test]
    fn api_catalog_contains_new_convenience_methods() {
        let names: BTreeSet<&str> = api_catalog().iter().map(|e| e.name).collect();
        for expected in [
            "system_info",
            "identity",
            "resources",
            "arp",
            "users",
            "files",
            "packages",
            "addresses",
            "bridges",
        ] {
            assert!(names.contains(expected), "missing {expected} in api_catalog");
        }
    }
}
