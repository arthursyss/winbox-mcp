use crate::config::{summarize_profiles, ConfigFile, ProfileConfig};
use crate::ssh_exec;
use crate::tool_error::ToolError;
use serde_json::{json, Value as Json};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::timeout;
use winbox_protocol::hexutil;
use winbox_protocol::jg::{self, JgValue};
use winbox_protocol::m2::*;
use winbox_protocol::{decompress_gzip, mndp, Client};

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = Result<T, ToolError>> + Send + 'a>>;

#[derive(Debug, Clone, Copy)]
pub enum Domain {
    Neighbors,
    Interfaces,
    Routes,
    FirewallRules,
    PppoeActive,
    DhcpLeases,
}

impl Domain {
    pub fn path(&self) -> Vec<u32> {
        match self {
            Domain::Interfaces => vec![20, 0],
            Domain::Neighbors => vec![10, 1],
            Domain::Routes => vec![44, 21],
            Domain::FirewallRules => vec![20, 3],
            Domain::PppoeActive => vec![27, 103],
            Domain::DhcpLeases => vec![23, 1],
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Domain::Neighbors => "neighbors",
            Domain::Interfaces => "interfaces",
            Domain::Routes => "routes",
            Domain::FirewallRules => "firewall_rules",
            Domain::PppoeActive => "pppoe_active",
            Domain::DhcpLeases => "dhcp_leases",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FieldInfo {
    pub label: String,
    pub kind: String,
}

#[derive(Clone, Debug)]
pub struct FormFieldSpec {
    pub key: String,
    pub label: String,
    pub kind: String,
    pub numeric_id: u32,
    pub default_value: Option<Json>,
}

const CMD_ADDOBJ: u32 = 0xFE0005;
const CMD_REMOVEOBJ: u32 = 0xFE0006;

pub struct RouterManager {
    pub config_path: PathBuf,
    clients: Mutex<HashMap<String, Arc<Mutex<Client>>>>,
    field_maps: Mutex<HashMap<String, Arc<BTreeMap<u32, FieldInfo>>>>,
    jg_cache: Mutex<HashMap<String, Arc<JgValue>>>,
    runtime_profiles: std::sync::Mutex<HashMap<String, ProfileConfig>>,
}

impl RouterManager {
    pub fn new(config_path: PathBuf) -> Self {
        Self {
            config_path,
            clients: Mutex::new(HashMap::new()),
            field_maps: Mutex::new(HashMap::new()),
            jg_cache: Mutex::new(HashMap::new()),
            runtime_profiles: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn register_runtime_profile(&self, name: &str, profile: ProfileConfig) {
        if let Ok(mut map) = self.runtime_profiles.lock() {
            map.insert(name.to_string(), profile);
        }
    }

    pub fn load_config(&self) -> Result<ConfigFile, ToolError> {
        ConfigFile::load_from_path(&self.config_path).map_err(|msg| {
            ToolError::new(
                "config",
                msg,
                "Create ~/.winbox-mcp/config.toml with [profiles.<name>] sections (or pass --config / set WINBOX_MCP_CONFIG). See README for a template.",
            )
        })
    }

    pub fn resolve_profile(&self, requested: Option<&str>) -> Result<(String, ProfileConfig), ToolError> {
        if let Some(name) = requested {
            if let Ok(map) = self.runtime_profiles.lock() {
                if let Some(p) = map.get(name) {
                    return Ok((name.to_string(), p.clone()));
                }
            }
        }
        let cfg = self.load_config()?;
        let name = cfg.select_name(requested).map_err(|msg| {
            ToolError::new("profile", msg, "Use router_list_profiles to list valid profile names, or pass 'profile' in the tool arguments.")
        })?;
        let p = cfg.profiles.get(&name).unwrap().clone();
        Ok((name, p))
    }

    pub fn profiles_overview(&self) -> Json {
        match ConfigFile::load_from_path(&self.config_path) {
            Ok(cfg) => {
                let selected = cfg.default_profile.clone();
                json!({
                    "configured": true,
                    "config_path": self.config_path.display().to_string(),
                    "default_profile": selected,
                    "profiles": summarize_profiles(&cfg),
                    "hint": "Pass optional 'profile' argument to any router_* tool to choose which profile to query."
                })
            }
            Err(msg) => json!({
                "configured": false,
                "config_path": self.config_path.display().to_string(),
                "error": msg,
                "hint": "Create the TOML file with [profiles.<name>] sections (see README). Profiles can use password or password_env."
            }),
        }
    }

    async fn get_connected_client(&self, cache_key: &str, profile_name: &str, p: &ProfileConfig) -> Result<Arc<Mutex<Client>>, ToolError> {
        if let Some(existing) = self.clients.lock().await.get(cache_key).cloned() {
            return Ok(existing);
        }
        let password = p.resolve_password().map_err(|m| ToolError::new("config", m, "Fix profile credentials in config.toml"))?;
        let connect_fut = async {
            let mut c = Client::connect(&p.host, p.winbox_port(), p.request_timeout()).await.map_err(ToolError::from_wb)?;
            c.set_request_timeout(p.request_timeout());
            c.authenticate(&p.username, &password).await.map_err(ToolError::from_wb)?;
            Ok::<Client, ToolError>(c)
        };
        let c = timeout(p.request_timeout() + Duration::from_secs(12), connect_fut)
            .await
            .map_err(|_| ToolError::new("timeout", format!("Connection and SRP5 login to {profile_name} timed out"), "Check router reachability and credentials"))??;
        let arc = Arc::new(Mutex::new(c));
        let mut map = self.clients.lock().await;
        let entry = map.entry(cache_key.to_string()).or_insert_with(|| arc.clone());
        Ok(entry.clone())
    }

    async fn invalidate_client(&self, cache_key: &str) {
        self.clients.lock().await.remove(cache_key);
    }

    pub async fn with_client<T, F>(&self, requested_profile: Option<&str>, retry_once: bool, f: F) -> Result<(String, T), ToolError>
    where
        T: Send + 'static,
        F: for<'a> Fn(&'a mut Client) -> BoxFut<'a, T> + Send + Sync,
    {
        let (pname, p) = self.resolve_profile(requested_profile)?;
        let cache_key = format!("{pname}|{}:{}|{}|{}", p.host, p.winbox_port(), p.username, p.resolve_password().unwrap_or_default().len());
        let timeout_dur = p.request_timeout() + Duration::from_secs(15);
        let attempts = if retry_once { 2 } else { 1 };

        for attempt in 0..attempts {
            let client = self.get_connected_client(&cache_key, &pname, &p).await?;
            let res: Result<T, ToolError> = {
                let mut guard = client.lock().await;
                match timeout(timeout_dur, f(&mut guard)).await {
                    Ok(r) => r,
                    Err(_) => Err(ToolError::new(
                        "timeout",
                        format!("Tool call on profile '{pname}' exceeded {}s deadline", timeout_dur.as_secs()),
                        "Narrow the query (limit/contains) or retry with a fresh session",
                    )),
                }
            };
            match res {
                Ok(v) => return Ok((pname, v)),
                Err(err) => {
                    self.invalidate_client(&cache_key).await;
                    if attempt + 1 < attempts && matches!(err.kind, "connection" | "timeout" | "protocol") {
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Err(ToolError::new("internal", "unreachable retry state", ""))
    }

    async fn load_field_map(&self, client: &mut Client, profile_name: &str, domain: Domain) -> (Arc<BTreeMap<u32, FieldInfo>>, bool) {
        let cache_key = format!("{profile_name}|{}", domain.name());
        if let Some(found) = self.field_maps.lock().await.get(&cache_key) {
            return (found.clone(), true);
        }
        let loaded = async {
            let gz = client.download_file("roteros.jg.gz").await.ok()?;
            let raw = decompress_gzip(&gz).ok()?;
            let text = String::from_utf8(raw).ok()?;
            let ast = jg::parse(&text).ok()?;
            let target_path = domain.path();
            let mut found_node: Option<JgValue> = None;
            ast.walk(&mut |v| {
                if found_node.is_some() {
                    return;
                }
                if v.get("type").and_then(JgValue::as_str) == Some("map")
                    && v.get("path").and_then(JgValue::path_u32) == Some(target_path.clone())
                {
                    found_node = Some(v.clone());
                }
            });
            found_node.map(|n| Arc::new(build_field_map(&n)))
        }
        .await;

        match loaded {
            Some(map) => {
                self.field_maps.lock().await.insert(cache_key, map.clone());
                (map, true)
            }
            None => (Arc::new(implicit_field_map()), false),
        }
    }

    pub async fn query_domain(self: &Arc<Self>, domain: Domain, args: &Json) -> Result<Json, ToolError> {
        let mgr = self.clone();
        let profile_arg = args.get("profile").and_then(Json::as_str).map(str::to_string);
        let limit = args.get("limit").and_then(Json::as_u64).unwrap_or(50).min(1000) as usize;
        let contains = args.get("contains").and_then(Json::as_str).map(|s| s.to_lowercase());
        let chain_filter = if matches!(domain, Domain::FirewallRules) {
            args.get("chain").and_then(Json::as_str).map(str::to_string)
        } else {
            None
        };
        let discover_l2 = matches!(domain, Domain::Neighbors) && args.get("discover_l2").and_then(Json::as_bool).unwrap_or(false);

        let (pname_resolved, _) = self.resolve_profile(profile_arg.as_deref())?;
        let pname_for_map = pname_resolved.clone();
        let (pname, (items, labels_ok)) = self.with_client(profile_arg.as_deref(), true, move |client| {
            let mgr = mgr.clone();
            let pname_owned = pname_for_map.clone();
            let path = domain.path();
            Box::pin(async move {
                let (map, labels_ok) = mgr.load_field_map(client, &pname_owned, domain).await;
                let rows = client.get_all(path).await.map_err(ToolError::from_wb)?;
                let formatted: Vec<Json> = rows.iter().map(|r| format_row(r, &map)).collect();
                Ok((formatted, labels_ok))
            })
        }).await?;

        let mut filtered: Vec<Json> = Vec::new();
        for item in items {
            if let Some(cf) = &chain_filter {
                let matches_chain = item.get("chain").and_then(Json::as_str).map(|c| c.eq_ignore_ascii_case(cf)).unwrap_or(false);
                if !matches_chain {
                    continue;
                }
            }
            if let Some(needle) = &contains {
                let hay = serde_json::to_string(&item).unwrap_or_default().to_lowercase();
                if !hay.contains(needle) {
                    continue;
                }
            }
            filtered.push(item);
        }

        let total_matched = filtered.len();
        let truncated = filtered.len() > limit;
        filtered.truncate(limit);

        let mut out = json!({
            "profile": pname,
            "domain": domain.name(),
            "handler_path": domain.path(),
            "count": filtered.len(),
            "total_matched": total_matched,
            "limit": limit,
            "truncated": truncated,
            "field_names_from_schema": labels_ok,
            "items": filtered,
        });

        if discover_l2 {
            let (pname2, p) = self.resolve_profile(profile_arg.as_deref())?;
            let bind_ip: Ipv4Addr = p.mndp_bind_ip.as_deref().unwrap_or("0.0.0.0").parse().map_err(|_| {
                ToolError::new("config", "invalid mndp_bind_ip in profile", "Use an IPv4 address of a local interface, or omit for 0.0.0.0")
            })?;
            let target: Ipv4Addr = p.mndp_broadcast.as_deref().unwrap_or("255.255.255.255").parse().map_err(|_| {
                ToolError::new("config", "invalid mndp_broadcast in profile", "Use a broadcast IPv4 address")
            })?;
            let _ = pname2;
            let found = mndp::discover(bind_ip, target, Duration::from_secs(4)).await.map_err(ToolError::from_wb)?;
            let l2: Vec<Json> = found.into_iter().map(|(info, from)| json!({
                "source": from.to_string(),
                "mac": info.mac.map(|m| format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])),
                "identity": info.identity,
                "version": info.version,
                "platform": info.platform,
                "hardware": info.hardware,
                "uptime_secs": info.uptime_secs,
                "ipv4": info.ipv4.map(|a| a.to_string()),
                "ipv6_link_local": info.ipv6.map(|a| a.to_string()),
                "interface": info.interface_name,
            })).collect();
            out["l2_mndp_count"] = json!(l2.len());
            out["l2_mndp"] = json!(l2);
        }

        Ok(out)
    }

    fn map_profile_cache_key(&self, profile: Option<&str>) -> Result<String, ToolError> {
        let (pname, p) = self.resolve_profile(profile)?;
        Ok(format!("{pname}|{}:{}", p.host, p.winbox_port()))
    }

    async fn ensure_jg_ast(&self, client: &mut Client, profile_cache_key: &str) -> Option<Arc<JgValue>> {
        if let Some(ast) = self.jg_cache.lock().await.get(profile_cache_key).cloned() {
            return Some(ast);
        }
        let gz = client.download_file("roteros.jg.gz").await.ok()?;
        let raw = decompress_gzip(&gz).ok()?;
        let text = String::from_utf8(raw).ok()?;
        let ast = Arc::new(jg::parse(&text).ok()?);
        self.jg_cache.lock().await.insert(profile_cache_key.to_string(), ast.clone());
        Some(ast)
    }

    async fn load_map_field_map(&self, client: &mut Client, profile_cache_key: &str, path: &[u32], cache_label: &str) -> (Arc<BTreeMap<u32, FieldInfo>>, bool) {
        let key = format!("{profile_cache_key}|map:{cache_label}|{path:?}");
        if let Some(found) = self.field_maps.lock().await.get(&key) {
            return (found.clone(), true);
        }
        let found_node = match self.ensure_jg_ast(client, profile_cache_key).await {
            Some(ast) => {
                let base = find_map_node_by_path(&ast, path);
                let subtype = find_map_node_by_label(&ast, cache_label);
                match (base, subtype) {
                    (Some(b), Some(s)) if b != s => {
                        let mut merged = build_field_map(&b);
                        for (k, v) in build_field_map(&s) {
                            if k != STD_DESCR && k != STD_DISABLED && k != STD_ID {
                                merged.entry(k).or_insert(v);
                            }
                        }
                        Some((merged, true))
                    }
                    (Some(b), _) => Some((build_field_map(&b), true)),
                    (None, Some(s)) => Some((build_field_map(&s), true)),
                    (None, None) => None,
                }
            }
            None => None,
        };
        match found_node {
            Some((map, ok)) => {
                let map = Arc::new(map);
                self.field_maps.lock().await.insert(key, map.clone());
                (map, ok)
            }
            None => (Arc::new(implicit_field_map()), false),
        }
    }

    pub async fn resolve_map_path(self: &Arc<Self>, profile: Option<&str>, title: &str) -> Result<Option<Vec<u32>>, ToolError> {
        let pck = self.map_profile_cache_key(profile)?;
        let wanted = title.trim().to_lowercase();
        let cached_ast = self.jg_cache.lock().await.get(&pck).cloned();
        if let Some(ast) = cached_ast {
            if let Some(p) = find_map_paths_by_title(&ast, &wanted).into_iter().next() {
                return Ok(Some(p));
            }
        }
        let mgr = self.clone();
        let pck_in = pck.clone();
        let found: Option<Vec<u32>> = self.with_client(profile, true, move |client| {
            let mgr = mgr.clone();
            let pck_in = pck_in.clone();
            let wanted = wanted.clone();
            Box::pin(async move {
                let ast = mgr.ensure_jg_ast(client, &pck_in).await;
                Ok(ast.and_then(|a| find_map_paths_by_title(&a, &wanted).into_iter().next()))
            })
        }).await?.1;
        if found.is_some() {
            return Ok(found);
        }
        if let Some(ast) = self.jg_cache.lock().await.get(&pck).cloned() {
            if let Some(p) = inherited_iface_path(&ast, &title.trim().to_lowercase()) {
                return Ok(Some(p));
            }
        }
        Ok(fallback_map_path(title))
    }

    pub async fn query_map_path(self: &Arc<Self>, profile: Option<&str>, path: Vec<u32>, cache_label: &str, args: &Json) -> Result<Json, ToolError> {
        let pck = self.map_profile_cache_key(profile)?;
        let limit = args.get("limit").and_then(Json::as_u64).unwrap_or(200).clamp(1, 2000) as usize;
        let contains = args.get("contains").and_then(Json::as_str).map(|s| s.to_lowercase());
        let mgr = self.clone();
        let cache_label_owned = cache_label.to_string();
        let path_in = path.clone();
        let (pname, (items, labels_ok)) = self.with_client(profile, true, move |client| {
            let mgr = mgr.clone();
            let pck = pck.clone();
            let path_in = path_in.clone();
            let cache_label_in = cache_label_owned.clone();
            Box::pin(async move {
                let (map, labels_ok) = mgr.load_map_field_map(client, &pck, &path_in, &cache_label_in).await;
                let type_filter = mgr.ensure_jg_ast(client, &pck).await.and_then(|a| typevalue_for_label(&a, &cache_label_in));
                let type_key = map.iter().find(|(_, v)| v.label == "type").map(|(k, _)| *k).unwrap_or(0x10001);
                let rows = client.get_all(path_in.clone()).await.map_err(ToolError::from_wb)?;
                let formatted: Vec<Json> = rows.iter()
                    .filter(|r| type_filter.map(|tv| r.get_u64(type_key) == Some(tv)).unwrap_or(true))
                    .map(|r| format_row(r, &map))
                    .collect();
                Ok((formatted, labels_ok))
            })
        }).await?;

        let mut filtered = Vec::new();
        for item in items {
            if let Some(needle) = &contains {
                let hay = serde_json::to_string(&item).unwrap_or_default().to_lowercase();
                if !hay.contains(needle) {
                    continue;
                }
            }
            filtered.push(item);
        }
        let total_matched = filtered.len();
        let truncated = filtered.len() > limit;
        filtered.truncate(limit);
        Ok(json!({
            "profile": pname,
            "domain": cache_label,
            "cache_label": cache_label,
            "handler_path": path,
            "count": filtered.len(),
            "total_matched": total_matched,
            "limit": limit,
            "truncated": truncated,
            "field_names_from_schema": labels_ok,
            "items": filtered,
        }))
    }

    pub async fn schema_fields_for_map(self: &Arc<Self>, profile: Option<&str>, path: Vec<u32>, cache_label: &str) -> Result<Vec<FormFieldSpec>, ToolError> {
        let pck = self.map_profile_cache_key(profile)?;
        let mgr = self.clone();
        let cache_label_owned = cache_label.to_string();
        self.with_client(profile, true, move |client| {
            let mgr = mgr.clone();
            let pck = pck.clone();
            let path = path.clone();
            let cache_label_in = cache_label_owned.clone();
            Box::pin(async move {
                let (map, _) = mgr.load_map_field_map(client, &pck, &path, &cache_label_in).await;
                let ast = mgr.ensure_jg_ast(client, &pck).await;
                let node = ast.as_ref().and_then(|a| find_map_node_by_path(a, &path));
                Ok(specs_from_field_map(&map, node.as_ref()))
            })
        }).await.map(|(_, specs)| specs)
    }

    pub async fn add_map_item(self: &Arc<Self>, profile: Option<&str>, path: Vec<u32>, cache_label: &str, fields: &Json) -> Result<Json, ToolError> {
        let pck = self.map_profile_cache_key(profile)?;
        let mgr = self.clone();
        let cache_label_owned = cache_label.to_string();
        let fields_in = fields.clone();
        let path_in = path.clone();
        let (pname, added_id) = self.with_client(profile, true, move |client| {
            let mgr = mgr.clone();
            let pck = pck.clone();
            let path_in = path_in.clone();
            let cache_label_in = cache_label_owned.clone();
            let fields_in = fields_in.clone();
            Box::pin(async move {
                let (map, _) = mgr.load_map_field_map(client, &pck, &path_in, &cache_label_in).await;
                let ast = mgr.ensure_jg_ast(client, &pck).await;
                let node = ast.as_ref().and_then(|a| find_map_node_by_path(a, &path_in));
                let type_filter = ast.as_ref().and_then(|a| typevalue_for_label(a, &cache_label_in));
                let type_key = map.iter().find(|(_, v)| v.label == "type").map(|(k, _)| *k).unwrap_or(0x10001);
                let mut m2_fields = json_fields_to_m2(&fields_in, &map, node.as_ref(), true)?;
                if let Some(tv) = type_filter {
                    if !m2_fields.iter().any(|f| f.key == type_key) {
                        m2_fields.push(Field::new(type_key, Value::auto_uint(tv)));
                    }
                }
                if m2_fields.is_empty() {
                    return Err(ToolError::new("invalid_params", "no valid non-empty fields to add", "Pass field names matching FormFieldSpec.key (e.g. 'name', 'comment')."));
                }
                let reply = client.call(path_in.clone(), CMD_ADDOBJ, m2_fields).await.map_err(ToolError::from_wb)?;
                if let Some(err) = reply.server_error() {
                    return Err(ToolError::from_wb(err));
                }
                Ok(reply.get_u64(STD_ID))
            })
        }).await?;
        Ok(json!({
            "ok": true,
            "count": 1,
            "profile": pname,
            "handler_path": path,
            "id": added_id,
        }))
    }

    pub async fn update_map_items(self: &Arc<Self>, profile: Option<&str>, path: Vec<u32>, cache_label: &str, item_ids: &[Json], fields: &Json) -> Result<Json, ToolError> {
        let ids = parse_item_ids(item_ids)?;
        let pck = self.map_profile_cache_key(profile)?;
        let mgr = self.clone();
        let cache_label_owned = cache_label.to_string();
        let fields_in = fields.clone();
        let path_in = path.clone();
        let (pname, count) = self.with_client(profile, true, move |client| {
            let mgr = mgr.clone();
            let pck = pck.clone();
            let path_in = path_in.clone();
            let cache_label_in = cache_label_owned.clone();
            let fields_in = fields_in.clone();
            let ids = ids.clone();
            Box::pin(async move {
                let (map, _) = mgr.load_map_field_map(client, &pck, &path_in, &cache_label_in).await;
                let node = mgr.ensure_jg_ast(client, &pck).await.and_then(|a| find_map_node_by_path(&a, &path_in));
                let m2_fields = json_fields_to_m2(&fields_in, &map, node.as_ref(), false)?;
                if m2_fields.is_empty() {
                    return Err(ToolError::new("invalid_params", "no valid fields to update", "Pass field names matching FormFieldSpec.key."));
                }
                for id in &ids {
                    client.set_object(path_in.clone(), *id, m2_fields.clone()).await.map_err(ToolError::from_wb)?;
                }
                Ok(ids.len())
            })
        }).await?;
        Ok(json!({
            "ok": true,
            "count": count,
            "profile": pname,
            "handler_path": path,
            "updated_ids": item_ids,
        }))
    }

    pub async fn remove_map_items(self: &Arc<Self>, profile: Option<&str>, path: Vec<u32>, item_ids: &[Json]) -> Result<Json, ToolError> {
        let ids = parse_item_ids(item_ids)?;
        let path_in = path.clone();
        let (pname, count) = self.with_client(profile, true, move |client| {
            let path_in = path_in.clone();
            let ids = ids.clone();
            Box::pin(async move {
                for id in &ids {
                    let reply = client.call(path_in.clone(), CMD_REMOVEOBJ, vec![Field::new(STD_ID, Value::auto_uint(*id))]).await.map_err(ToolError::from_wb)?;
                    if let Some(err) = reply.server_error() {
                        return Err(ToolError::from_wb(err));
                    }
                }
                Ok(ids.len())
            })
        }).await?;
        Ok(json!({
            "ok": true,
            "count": count,
            "profile": pname,
            "handler_path": path,
            "removed_ids": item_ids,
        }))
    }

    pub async fn run_command_tool(&self, args: &Json) -> Result<Json, ToolError> {
        let command = args.get("command").and_then(Json::as_str).unwrap_or("").trim().to_string();
        if command.is_empty() {
            return Err(ToolError::new("config", "missing required non-empty 'command' argument", "Pass a RouterOS CLI command such as '/system resource print'"));
        }
        if command.len() > 1024 {
            return Err(ToolError::new("config", "command too long (max 1024 chars)", "Run a shorter command or script"));
        }
        let (pname, p) = self.resolve_profile(args.get("profile").and_then(Json::as_str))?;
        if !p.shell_allowed() {
            return Err(ToolError::new(
                "permission",
                format!("Shell execution is disabled for profile '{pname}' (allow_shell = false)"),
                "Set allow_shell = true in this profile's TOML section if CLI execution is desired.",
            ));
        }
        let lower = command.to_lowercase();
        const DANGEROUS: &[&str] = &["reset-configuration", "reboot", "shutdown", "halt", "system package uninstall"];
        if !p.dangerous_commands_allowed() && DANGEROUS.iter().any(|pat| lower.contains(pat)) {
            return Err(ToolError::new(
                "permission",
                format!("Command blocked by safety guard (contains destructive keyword): {command}"),
                "Only safe diagnostic commands are allowed by default; allow_dangerous_commands = true overrides (lab use only).",
            ));
        }

        let password = p.resolve_password().map_err(|m| ToolError::new("config", m, "Set profile password or password_env"))?;
        let timeout_secs = args.get("timeout_secs").and_then(Json::as_u64).unwrap_or(p.timeout_secs.unwrap_or(12)).clamp(3, 90);
        let ssh_host = p.effective_ssh_host();
        let ssh_port = p.effective_ssh_port();
        let ssh_user = p.effective_ssh_username();

        let res = ssh_exec::run_command(&ssh_host, ssh_port, &ssh_user, &password, &command, Duration::from_secs(timeout_secs))
            .await
            .map_err(ToolError::from_ssh)?;

        Ok(json!({
            "profile": pname,
            "transport": "ssh",
            "host": format!("{ssh_host}:{ssh_port}"),
            "command": command,
            "exit_status": res.exit_status,
            "timed_out": res.timed_out,
            "truncated": res.truncated,
            "stdout": res.stdout,
            "stderr": res.stderr,
        }))
    }
}

fn find_map_node_by_path(ast: &JgValue, path: &[u32]) -> Option<JgValue> {
    let mut found: Option<JgValue> = None;
    ast.walk(&mut |v| {
        if found.is_some() {
            return;
        }
        if v.get("type").and_then(JgValue::as_str) == Some("map")
            && v.get("path").and_then(JgValue::path_u32).as_deref() == Some(path)
        {
            found = Some(v.clone());
        }
    });
    found
}

fn title_matches_node(v: &JgValue, wanted_lowercase: &str) -> bool {
    let alt = if wanted_lowercase == "addresses" {
        "address".to_string()
    } else {
        wanted_lowercase.strip_suffix('s').unwrap_or(wanted_lowercase).to_string()
    };
    let matches = |s: &str| { let l = s.to_lowercase(); l == wanted_lowercase || l == alt };
    v.get("name").and_then(JgValue::as_str).map(matches).unwrap_or(false)
        || v.get("title").and_then(JgValue::as_str).map(matches).unwrap_or(false)
}

fn find_map_node_by_label(ast: &JgValue, label: &str) -> Option<JgValue> {
    let wanted = label.trim().to_lowercase();
    let mut exact: Option<JgValue> = None;
    let mut fallback: Option<JgValue> = None;
    ast.walk(&mut |v| {
        if v.get("type").and_then(JgValue::as_str) != Some("map") || !title_matches_node(v, &wanted) {
            return;
        }
        let title_exact = v.get("title").and_then(JgValue::as_str).map(|s| s.eq_ignore_ascii_case(label.trim())).unwrap_or(false);
        if title_exact && exact.is_none() {
            exact = Some(v.clone());
        } else if fallback.is_none() {
            fallback = Some(v.clone());
        }
    });
    exact.or(fallback)
}

fn typevalue_for_label(ast: &JgValue, label: &str) -> Option<u64> {
    find_map_node_by_label(ast, label).and_then(|n| n.get("typevalue").and_then(JgValue::as_i64)).map(|n| n as u64)
}

fn inherited_iface_path(ast: &JgValue, wanted_lowercase: &str) -> Option<Vec<u32>> {
    let mut is_inherit = false;
    ast.walk(&mut |v| {
        if v.get("type").and_then(JgValue::as_str) == Some("map") && title_matches_node(v, wanted_lowercase)
            && (v.get("typevalue").is_some() || v.get("inherit").and_then(JgValue::as_str) == Some("iface"))
        {
            is_inherit = true;
        }
    });
    if !is_inherit {
        return None;
    }
    find_map_node_by_path(ast, &[20, 0]).map(|_| vec![20, 0])
}

fn find_map_paths_by_title(ast: &JgValue, wanted_lowercase: &str) -> Vec<Vec<u32>> {
    let mut out: Vec<Vec<u32>> = Vec::new();
    ast.walk(&mut |v| {
        if v.get("type").and_then(JgValue::as_str) != Some("map") || !title_matches_node(v, wanted_lowercase) {
            return;
        }
        if let Some(p) = v.get("path").and_then(JgValue::path_u32) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    });
    out.sort();
    out
}

fn fallback_map_path(title: &str) -> Option<Vec<u32>> {
    match title.trim().to_lowercase().as_str() {
        "bridge" | "bridges" => Some(vec![20, 0]),
        "interface" | "interfaces" => Some(vec![20, 0]),
        "addresses" | "address" | "ip addresses" => Some(vec![20, 1]),
        "firewall rules" | "filter rules" => Some(vec![20, 3]),
        "dhcp server lease" | "dhcp leases" => Some(vec![23, 1]),
        _ => None,
    }
}

fn find_field_node_by_key(map_node: &JgValue, numeric_id: u32) -> Option<JgValue> {
    let mut found: Option<JgValue> = None;
    map_node.walk(&mut |v| {
        if found.is_some() {
            return;
        }
        let Some(id_val) = v.get("id").and_then(JgValue::as_str) else { return };
        if id_val.len() < 2 {
            return;
        }
        if u32::from_str_radix(&id_val[1..], 16).ok().map(|k| k & 0x00FF_FFFF) == Some(numeric_id) {
            found = Some(v.clone());
        }
    });
    found
}

fn specs_from_field_map(map: &BTreeMap<u32, FieldInfo>, node: Option<&JgValue>) -> Vec<FormFieldSpec> {
    let mut specs = Vec::new();
    for (num_id, info) in map {
        if *num_id == STD_ID || info.label == "id" || info.label == "extra_fields" || info.label.starts_with("key_") || info.kind == "id" || info.kind == "opt" {
            continue;
        }
        let field_node = node.and_then(|n| find_field_node_by_key(n, *num_id));
        if let Some(fn_node) = &field_node {
            if fn_node.get("ro").and_then(JgValue::as_i64).unwrap_or(0) != 0 {
                continue;
            }
            let ftype = fn_node.get("type").and_then(JgValue::as_str).unwrap_or("");
            if matches!(ftype, "comment" | "group" | "opt" | "tab" | "separator") {
                continue;
            }
        }
        let label = field_node
            .as_ref()
            .and_then(|n| n.get("name").or_else(|| n.get("title")).and_then(JgValue::as_str))
            .map(str::to_string)
            .unwrap_or_else(|| match *num_id {
                STD_DESCR => "Comment".to_string(),
                STD_DISABLED => "Disabled".to_string(),
                _ => info.label.clone(),
            });
        let default_value = field_node.as_ref().and_then(|n| n.get("default")).and_then(|d| match d {
            JgValue::Str(s) => Some(Json::String(s.clone())),
            JgValue::Number(n) => Some(json!(n)),
            _ => None,
        });
        specs.push(FormFieldSpec {
            key: info.label.clone(),
            label,
            kind: info.kind.clone(),
            numeric_id: *num_id,
            default_value,
        });
    }
    specs
}

fn parse_item_ids(item_ids: &[Json]) -> Result<Vec<u64>, ToolError> {
    let mut out = Vec::with_capacity(item_ids.len());
    for v in item_ids {
        let id = v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()));
        match id {
            Some(n) => out.push(n),
            None => return Err(ToolError::new("invalid_params", format!("item id '{v}' is not a valid unsigned integer or numeric string"), "Pass row 'id' values returned by query_map_path.")),
        }
    }
    if out.is_empty() {
        return Err(ToolError::new("invalid_params", "item_ids must not be empty", "Pass at least one row 'id' value."));
    }
    Ok(out)
}

fn json_to_m2_value(j: &Json, kind: &str) -> Result<Value, ToolError> {
    let err = |msg: String| ToolError::new("invalid_params", msg, "Check field value types against FormFieldSpec.kind.");
    match kind {
        "bool" | "flag" => {
            if let Some(b) = j.as_bool() {
                return Ok(Value::Bool(b));
            }
            if let Some(s) = j.as_str() {
                return match s.trim().to_lowercase().as_str() {
                    "true" | "yes" | "1" | "on" => Ok(Value::Bool(true)),
                    "false" | "no" | "0" | "off" => Ok(Value::Bool(false)),
                    _ => Err(err(format!("cannot parse '{s}' as bool"))),
                };
            }
            if let Some(n) = j.as_u64() {
                return Ok(Value::Bool(n != 0));
            }
            Err(err(format!("value '{j}' is not a boolean")))
        }
        "ipaddr" | "network" => {
            let s = j.as_str().ok_or_else(|| err(format!("IPv4 field expects dotted string, got {j}")))?;
            let base_ip = s.trim().split('/').next().unwrap_or("").trim();
            let ip: Ipv4Addr = base_ip.parse().map_err(|_| err(format!("invalid IPv4 address '{s}'")))?;
            Ok(Value::U32(u32::from_le_bytes(ip.octets())))
        }
        "number" | "interval" | "fixedpoint" | "id" => {
            if let Some(n) = j.as_u64() {
                return Ok(Value::auto_uint(n));
            }
            if let Some(s) = j.as_str() {
                let n = s.trim().parse::<u64>().map_err(|_| err(format!("cannot parse '{s}' as unsigned integer")))?;
                return Ok(Value::auto_uint(n));
            }
            Err(err(format!("expected integer, got {j}")))
        }
        "macaddr" => {
            let s = j.as_str().ok_or_else(|| err(format!("macaddr expects string, got {j}")))?;
            let parts: Vec<&str> = s.trim().split([':', '-']).collect();
            if parts.len() != 6 {
                return Err(err(format!("invalid MAC address '{s}'")));
            }
            let mut bytes = Vec::with_capacity(6);
            for p in parts {
                bytes.push(u8::from_str_radix(p, 16).map_err(|_| err(format!("invalid MAC address '{s}'")))?);
            }
            Ok(Value::Bytes(bytes))
        }
        _ => {
            if let Some(s) = j.as_str() {
                if kind == "enm" {
                    if let Ok(n) = s.trim().parse::<u64>() {
                        return Ok(Value::auto_uint(n));
                    }
                }
                Ok(Value::Str(s.to_string()))
            } else if j.is_number() || j.is_boolean() {
                Ok(Value::Str(j.to_string()))
            } else {
                Err(err(format!("unsupported value for kind '{kind}': {j}")))
            }
        }
    }
}

fn json_fields_to_m2(fields: &Json, map: &BTreeMap<u32, FieldInfo>, node: Option<&JgValue>, strip_empty: bool) -> Result<Vec<Field>, ToolError> {
    let obj = fields.as_object().ok_or_else(|| ToolError::new("invalid_params", "'fields' must be a JSON object", "Pass an object like {\"name\": \"...\"}."))?;
    let mut candidates: Vec<(u32, &str, String, &str)> = Vec::new();
    for (num_id, info) in map {
        if *num_id == STD_ID || info.label == "id" {
            continue;
        }
        let human = node
            .and_then(|n| find_field_node_by_key(n, *num_id))
            .and_then(|n| n.get("name").or_else(|| n.get("title")).and_then(JgValue::as_str).map(str::to_string))
            .unwrap_or_default();
        candidates.push((*num_id, info.label.as_str(), human, info.kind.as_str()));
    }
    let mut out = Vec::new();
    for (k, v) in obj {
        if k == "id" || (strip_empty && v.as_str() == Some("")) {
            continue;
        }
        let found = candidates.iter().find(|(_, key, human, _)| {
            *key == k.as_str() || (!human.is_empty() && human.eq_ignore_ascii_case(k))
        });
        let Some((num_id, _, _, kind)) = found else {
            return Err(ToolError::new("invalid_params", format!("unknown field '{k}' for this map handler"), "Use schema_fields_for_map keys (e.g. 'name', 'comment', 'disabled')."));
        };
        out.push(Field::new(*num_id, json_to_m2_value(v, kind)?));
    }
    Ok(out)
}

fn snake_label(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() { "field".into() } else { out }
}

fn implicit_field_map() -> BTreeMap<u32, FieldInfo> {
    let mut m = BTreeMap::new();
    m.insert(STD_ID, FieldInfo { label: "id".into(), kind: "id".into() });
    m.insert(STD_DESCR, FieldInfo { label: "comment".into(), kind: "string".into() });
    m.insert(STD_DISABLED, FieldInfo { label: "disabled".into(), kind: "bool".into() });
    m
}

pub fn build_field_map(map_node: &JgValue) -> BTreeMap<u32, FieldInfo> {
    let mut map = BTreeMap::new();
    let mut used_labels: HashMap<String, u32> = HashMap::new();
    map_node.walk(&mut |v| {
        let Some(id_val) = v.get("id").and_then(JgValue::as_str) else { return };
        if id_val.len() < 2 {
            return;
        }
        let Ok(key) = u32::from_str_radix(&id_val[1..], 16) else { return };
        let key = key & 0x00FF_FFFF;
        if map.contains_key(&key) {
            return;
        }
        let base_name = v.get("name").and_then(JgValue::as_str).or_else(|| v.get("title").and_then(JgValue::as_str));
        let mut label = base_name.map(snake_label).unwrap_or_else(|| format!("field_{key:x}"));
        if let Some(owner) = used_labels.get(&label) {
            if *owner != key {
                label = format!("{label}_{:x}", key & 0xFFFF);
            }
        }
        let kind = v.get("type").and_then(JgValue::as_str).unwrap_or("").to_string();
        used_labels.insert(label.clone(), key);
        map.insert(key, FieldInfo { label, kind });
    });
    for (k, info) in implicit_field_map() {
        map.entry(k).or_insert(info);
    }
    map
}

fn format_ipv4(v: u64) -> String {
    Ipv4Addr::from((v as u32).to_le_bytes()).to_string()
}

pub fn value_to_json(v: &Value, kind: &str, map: &BTreeMap<u32, FieldInfo>) -> Json {
    if matches!(kind, "ipaddr" | "network") {
        if let Some(n) = v.as_u64() {
            return Json::String(format_ipv4(n));
        }
    }
    match v {
        Value::Bool(b) => json!(b),
        Value::U8(n) => json!(n),
        Value::U32(n) => json!(n),
        Value::U64(n) => json!(n),
        Value::Raw16(b) => json!(Ipv6Addr::from(*b).to_string()),
        Value::Str(s) => json!(s),
        Value::Bytes(b) => {
            if b.len() == 6 {
                return json!(format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", b[0], b[1], b[2], b[3], b[4], b[5]));
            }
            if b.len() > 128 {
                json!(format!("{}…(truncated, {} bytes total)", hexutil::encode(&b[..128]), b.len()))
            } else {
                json!(hexutil::encode(b))
            }
        }
        Value::Msg(m) => format_row(m, map),
        Value::U32Array(a) => json!(a),
        Value::U64Array(a) => json!(a),
        Value::StrArray(a) => json!(a),
        Value::MsgArray(arr) => json!(arr.iter().map(|m| format_row(m, map)).collect::<Vec<_>>()),
    }
}

pub fn format_row(row: &Message, map: &BTreeMap<u32, FieldInfo>) -> Json {
    let mut obj = serde_json::Map::new();
    let mut extra = serde_json::Map::new();
    for f in &row.fields {
        if matches!(f.key, SYS_TO | SYS_FROM | SYS_TYPE | SYS_REPLYEXP | SYS_REQID | SYS_PROXY_VERSION) {
            continue;
        }
        let (base_label, kind, resolved) = match map.get(&f.key) {
            Some(info) => (info.label.clone(), info.kind.as_str(), true),
            None => (format!("key_{:x}", f.key), "", false),
        };
        let val = value_to_json(&f.value, kind, map);
        if !resolved {
            extra.insert(base_label, val);
            continue;
        }
        let mut label = base_label.clone();
        if obj.contains_key(&label) {
            label = format!("{base_label}_{:x}", f.key);
        }
        obj.insert(label, val);
    }
    if !extra.is_empty() {
        obj.insert("extra_fields".to_string(), Json::Object(extra));
    }
    Json::Object(obj)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_profile_resolves_without_config_file() {
        let mgr = RouterManager::new(PathBuf::from("nonexistent-winbox-test-config.toml"));
        let p = ProfileConfig {
            host: "127.0.0.1".into(), port: Some(8291), username: "admin".into(), password: Some("x".into()), password_env: None,
            timeout_secs: None, ssh_port: None, ssh_host: None, ssh_username: None, mndp_bind_ip: None, mndp_broadcast: None,
            allow_shell: Some(true), allow_dangerous_commands: Some(false),
        };
        mgr.register_runtime_profile("gui_test", p);
        let (name, resolved) = mgr.resolve_profile(Some("gui_test")).unwrap();
        assert_eq!(name, "gui_test");
        assert_eq!(resolved.host, "127.0.0.1");
    }

    #[test]
    fn field_map_formats_mtu_ip_and_mac_cleanly() {
        let src = "[{type:'map', path:[20,0], c:[{name:'MTU', type:'number', id:'u10064'}, {name:'Address', type:'ipaddr', id:'u1'}, {name:'MAC Address', type:'macaddr', id:'r3e9'}, {name:'Name', type:'string', id:'s10031'}]}]";
        let ast = jg::parse(src).unwrap();
        let map = build_field_map(&ast.as_array().unwrap()[0]);
        let mut row = Message::new();
        row.push(0x010064, Value::U32(1500));
        row.push(1, Value::U32(2165811392));
        row.push(0x0003E9, Value::Bytes(vec![0x00, 0x50, 0x56, 0x24, 0x00, 0x42]));
        row.push(0x010031, Value::Str("ether1".into()));
        row.push(STD_DESCR, Value::Str("uplink".into()));
        row.push(STD_ID, Value::U8(2));
        let j = format_row(&row, &map);
        assert_eq!(j.get("mtu").and_then(Json::as_u64), Some(1500));
        assert_eq!(j.get("address").and_then(Json::as_str), Some("192.168.23.129"));
        assert_eq!(j.get("mac_address").and_then(Json::as_str), Some("00:50:56:24:00:42"));
        assert_eq!(j.get("name").and_then(Json::as_str), Some("ether1"));
        assert_eq!(j.get("comment").and_then(Json::as_str), Some("uplink"));
        assert_eq!(j.get("id").and_then(Json::as_u64), Some(2));
    }
}


#[cfg(test)]
mod crud_tests {
    use super::*;

    #[test]
    fn json_value_conversion_roundtrips_ip_bool_int_string() {
        let src = "[{type:'map', path:[1,2], c:[{name:'Address', type:'ipaddr', id:'u1'}, {name:'Disabled', type:'bool', id:'b2'}, {name:'MTU', type:'number', id:'u64'}, {name:'Name', type:'string', id:'s100'}]}]";
        let ast = jg::parse(src).unwrap();
        let map = build_field_map(&ast.as_array().unwrap()[0]);
        let input = json!({"address": "192.168.23.129", "disabled": "true", "mtu": 1400, "name": "br-test"});
        let fields = json_fields_to_m2(&input, &map, None, false).unwrap();
        assert_eq!(fields.len(), 4);
        let row = Message { fields };
        let formatted = format_row(&row, &map);
        assert_eq!(formatted.get("address").and_then(Json::as_str), Some("192.168.23.129"));
        assert_eq!(formatted.get("disabled").and_then(Json::as_bool), Some(true));
        assert_eq!(formatted.get("mtu").and_then(Json::as_u64), Some(1400));
        assert_eq!(formatted.get("name").and_then(Json::as_str), Some("br-test"));

        let add_with_blank = json!({"name": "ok-br", "comment": "", "address": ""});
        let fields = json_fields_to_m2(&add_with_blank, &map, None, true).unwrap();
        assert_eq!(fields.len(), 1, "blank optional values must be stripped on ADD");
    }

    #[tokio::test]
    async fn remove_item_without_confirm_is_rejected_before_touching_router() {
        let mgr = Arc::new(RouterManager::new(PathBuf::from("nonexistent-confirm-guard.toml")));
        for args in [
            json!({"profile": "missing", "path": [20, 0], "item_ids": [1], "confirm": false}),
            json!({"profile": "missing", "path": [20, 0], "item_ids": [1]}),
        ] {
            let (res, is_err) = crate::tools::dispatch(&mgr, "router_remove_item", &args).await;
            assert!(is_err);
            assert_eq!(res["error"]["kind"], "invalid_params");
            assert!(res["error"]["message"].as_str().unwrap().contains("confirm"));
        }
    }

    #[tokio::test]
    #[ignore = "requires live lab CHR profile lab_chr in ~/.winbox-mcp/config.toml"]
    async fn live_map_crud_bridge_lab() {
        let mgr = Arc::new(RouterManager::new(crate::config::default_config_path()));
        let profile = Some("lab_chr");

        let bridge_path = mgr.resolve_map_path(profile, "Bridge").await.expect("resolve Bridge").expect("Bridge map exists");
        println!("Bridge path: {bridge_path:?}");
        for title in ["Addresses", "Filter Rules", "NAT", "DHCP Server Lease", "Interface", "Bridge"] {
            let p = mgr.resolve_map_path(profile, title).await.unwrap_or(None);
            println!("map title '{title}' -> {p:?}");
        }

        let addr_path = mgr.resolve_map_path(profile, "Addresses").await.unwrap();
        if let Some(ap) = addr_path {
            let aq = mgr.query_map_path(profile, ap.clone(), "Addresses", &json!({})).await.expect("query Addresses");
            println!("Addresses path {ap:?} first row: {}", aq["items"].as_array().and_then(|a| a.first()).cloned().unwrap_or(Json::Null));
            if let Some(row) = aq["items"].as_array().and_then(|a| a.first()) {
                let keys: Vec<&str> = row.as_object().map(|m| m.keys().map(String::as_str).collect()).unwrap_or_default();
                println!("Addresses row keys: {keys:?}");
            }
        }

        let specs = mgr.schema_fields_for_map(profile, bridge_path.clone(), "Bridge").await.expect("Bridge schema fields");
        let keys: Vec<String> = specs.iter().map(|s| format!("{}({})", s.key, s.kind)).collect();
        println!("Bridge schema fields: {keys:?}");
        assert!(specs.iter().any(|s| s.key == "name"), "Bridge specs must include name");

        let cleanup = {
            let bp = bridge_path.clone();
            move |mgr: &Arc<RouterManager>| {
                let mgr = mgr.clone();
                let bp = bp.clone();
                async move {
                    if let Ok(res) = mgr.query_map_path(profile, bp.clone(), "Bridge", &json!({"contains": "wb-mcp-crud-test", "limit": 200})).await {
                        let ids: Vec<Json> = res["items"].as_array().into_iter().flatten()
                            .filter(|r| r.get("name").and_then(Json::as_str) == Some("wb-mcp-crud-test"))
                            .filter_map(|r| r.get("id").cloned())
                            .collect();
                        if !ids.is_empty() {
                            let _ = mgr.remove_map_items(profile, bp, &ids).await;
                        }
                    }
                }
            }
        };
        cleanup(&mgr).await;

        let body: Result<(), ToolError> = async {
            mgr.add_map_item(profile, bridge_path.clone(), "Bridge", &json!({"name": "wb-mcp-crud-test", "comment": "initial-crud"})).await?;
            let find_row = |res: &Json| -> Option<Json> {
                res["items"].as_array()?.iter().find(|r| r.get("name").and_then(Json::as_str) == Some("wb-mcp-crud-test")).cloned()
            };
            let q = mgr.query_map_path(profile, bridge_path.clone(), "Bridge", &json!({"contains": "wb-mcp-crud-test"})).await?;
            let row = find_row(&q).expect("created bridge visible in query_map_path");
            let id = row.get("id").cloned().expect("row has id");
            println!("Created bridge row: {row}");

            let (del_res, del_err) = crate::tools::dispatch(&mgr, "router_remove_item", &json!({
                "profile": "lab_chr", "path": &bridge_path, "item_ids": [id.clone()], "confirm": false
            })).await;
            assert!(del_err && del_res["error"]["kind"] == "invalid_params", "confirm=false must be rejected: {del_res}");
            let q_after_refuse = mgr.query_map_path(profile, bridge_path.clone(), "Bridge", &json!({"contains": "wb-mcp-crud-test"})).await?;
            assert!(find_row(&q_after_refuse).is_some(), "item must still exist after refused delete");

            mgr.update_map_items(profile, bridge_path.clone(), "Bridge", std::slice::from_ref(&id), &json!({"comment": "crud-test-comment", "disabled": true})).await?;
            let q1 = mgr.query_map_path(profile, bridge_path.clone(), "Bridge", &json!({"contains": "wb-mcp-crud-test"})).await?;
            let r1 = find_row(&q1).expect("bridge present after set 1");
            assert_eq!(r1.get("comment").and_then(Json::as_str), Some("crud-test-comment"), "comment updated: {r1}");
            assert_eq!(r1.get("disabled").and_then(Json::as_bool), Some(true), "disabled=true applied: {r1}");

            mgr.update_map_items(profile, bridge_path.clone(), "Bridge", &[id.clone()], &json!({"disabled": false})).await?;
            let q2 = mgr.query_map_path(profile, bridge_path.clone(), "Bridge", &json!({"contains": "wb-mcp-crud-test"})).await?;
            let r2 = find_row(&q2).expect("bridge present after set 2");
            assert_eq!(r2.get("disabled").and_then(Json::as_bool), Some(false), "disabled=false applied: {r2}");
            Ok(())
        }.await;

        cleanup(&mgr).await;
        body.expect("bridge CRUD body must succeed");
        let final_q = mgr.query_map_path(profile, bridge_path.clone(), "Bridge", &json!({"contains": "wb-mcp-crud-test"})).await.expect("final verify query");
        let remaining = final_q["items"].as_array().into_iter().flatten().filter(|r| r.get("name").and_then(Json::as_str) == Some("wb-mcp-crud-test")).count();
        assert_eq!(remaining, 0, "no test bridges must remain on router");
        println!("Cleanup verified: 0 bridges named wb-mcp-crud-test remain");
    }
}
