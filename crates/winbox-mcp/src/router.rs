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

#[derive(Clone, Debug, serde::Serialize)]
pub struct FormFieldSpec {
    pub key: String,
    pub label: String,
    pub kind: String,
    pub numeric_id: u32,
    pub default_value: Option<Json>,
    pub read_only: bool,
    pub enum_options: Vec<String>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct InterfaceTrafficSample {
    pub id: u64,
    pub name: String,
    pub running: bool,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub tx_pps: u64,
    pub rx_pps: u64,
    pub fp_tx_bps: u64,
    pub fp_rx_bps: u64,
}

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

    pub fn snapshot_runtime_profiles(&self) -> BTreeMap<String, ProfileConfig> {
        let mut out = BTreeMap::new();
        if let Ok(map) = self.runtime_profiles.lock() {
            for (k, v) in map.iter() {
                out.insert(k.clone(), v.clone());
            }
        }
        out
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
            if let Some(active) = crate::config::load_active_session(&self.config_path) {
                if let Some(p) = active.profiles.get(name) {
                    return Ok((name.to_string(), p.clone()));
                }
            }
        } else if let Some(active) = crate::config::load_active_session(&self.config_path) {
            if let Some(p) = active.profiles.get(&active.active_profile) {
                return Ok((active.active_profile, p.clone()));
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
        let active_session = crate::config::load_active_session(&self.config_path);
        let active_gui_profile = active_session
            .as_ref()
            .filter(|a| a.profiles.contains_key(&a.active_profile))
            .map(|a| a.active_profile.clone());
        match ConfigFile::load_from_path(&self.config_path) {
            Ok(mut cfg) => {
                let selected = active_gui_profile.clone().or_else(|| cfg.default_profile.clone());
                if let Some(active) = active_session {
                    for (k, v) in active.profiles {
                        cfg.profiles.entry(k).or_insert(v);
                    }
                }
                let mut obj = json!({
                    "configured": true,
                    "config_path": self.config_path.display().to_string(),
                    "default_profile": selected,
                    "profiles": summarize_profiles(&cfg),
                    "hint": "Omit 'profile' to target the currently active GUI router (or default_profile from config.toml when the GUI is closed), or pass an explicit profile name."
                });
                if let Some(agp) = active_gui_profile {
                    obj["active_gui_profile"] = json!(agp);
                }
                obj
            }
            Err(msg) => {
                if let Some(active) = active_session.filter(|a| !a.profiles.is_empty()) {
                    let cfg = ConfigFile {
                        default_profile: active_gui_profile.clone(),
                        profiles: active.profiles,
                    };
                    let mut obj = json!({
                        "configured": true,
                        "config_path": self.config_path.display().to_string(),
                        "default_profile": active_gui_profile,
                        "profiles": summarize_profiles(&cfg),
                        "hint": "Using active GUI router session (config.toml not configured yet)."
                    });
                    if let Some(agp) = active_gui_profile {
                        obj["active_gui_profile"] = json!(agp);
                    }
                    obj
                } else {
                    json!({
                        "configured": false,
                        "config_path": self.config_path.display().to_string(),
                        "error": msg,
                        "hint": "Create the TOML file with [profiles.<name>] sections (see README). Profiles can use password or password_env."
                    })
                }
            }
        }
    }

    async fn get_connected_client(&self, cache_key: &str, profile_name: &str, p: &ProfileConfig) -> Result<Arc<Mutex<Client>>, ToolError> {
        if let Some(existing) = self.clients.lock().await.get(cache_key).cloned() {
            return Ok(existing);
        }
        let c = connect_and_auth(profile_name, p).await?;
        let arc = Arc::new(Mutex::new(c));
        let mut map = self.clients.lock().await;
        let entry = map.entry(cache_key.to_string()).or_insert_with(|| arc.clone());
        Ok(entry.clone())
    }

    async fn connect_dedicated_client(&self, requested_profile: Option<&str>) -> Result<(String, Client), ToolError> {
        let (pname, p) = self.resolve_profile(requested_profile)?;
        let client = connect_and_auth(&pname, &p).await?;
        Ok((pname, client))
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

    async fn load_field_map(&self, client: &mut Client, profile_cache_key: &str, domain: Domain) -> (Arc<BTreeMap<u32, FieldInfo>>, bool) {
        let cache_key = format!("{profile_cache_key}|{}", domain.name());
        if let Some(found) = self.field_maps.lock().await.get(&cache_key) {
            return (found.clone(), true);
        }
        let target_path = domain.path();
        let found_node = self
            .ensure_jg_ast(client, profile_cache_key)
            .await
            .and_then(|ast| find_map_node_by_path(&ast, &target_path));
        match found_node {
            Some(n) => {
                let map = Arc::new(build_field_map(&n));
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

        let pck = self.map_profile_cache_key(profile_arg.as_deref())?;
        let (pname, (items, labels_ok)) = self.with_client(profile_arg.as_deref(), true, move |client| {
            let mgr = mgr.clone();
            let pck_owned = pck.clone();
            let path = domain.path();
            Box::pin(async move {
                let (map, labels_ok) = mgr.load_field_map(client, &pck_owned, domain).await;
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
            let Ok(raw) = decompress_gzip(&gz) else {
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
            return None;
        }
        let ast = Arc::new(JgValue::Array(merged));
        self.jg_cache.lock().await.insert(profile_cache_key.to_string(), ast.clone());
        Some(ast)
    }

    async fn load_item_field_map(&self, client: &mut Client, profile_cache_key: &str, path: &[u32], cache_label: &str) -> (Arc<BTreeMap<u32, FieldInfo>>, bool) {
        let key = format!("{profile_cache_key}|item:{cache_label}|{path:?}");
        if let Some(found) = self.field_maps.lock().await.get(&key) {
            return (found.clone(), true);
        }
        let found_node = self
            .ensure_jg_ast(client, profile_cache_key)
            .await
            .and_then(|ast| find_item_node_by_path_and_label(&ast, path, cache_label));
        match found_node {
            Some(node) => {
                let map = Arc::new(build_field_map(&node));
                self.field_maps.lock().await.insert(key, map.clone());
                (map, true)
            }
            None => (Arc::new(implicit_field_map()), false),
        }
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
                let node = ast.as_ref().and_then(|a| {
                    find_map_node_by_label(a, &cache_label_in).or_else(|| find_map_node_by_path(a, &path))
                });
                Ok(specs_from_field_map(&map, node.as_ref(), false))
            })
        }).await.map(|(_, specs)| specs)
    }

    pub async fn resolve_singleton_path(self: &Arc<Self>, profile: Option<&str>, title: &str) -> Result<Option<Vec<u32>>, ToolError> {
        if let Some(p) = fallback_singleton_path(title) {
            return Ok(Some(p));
        }
        let pck = self.map_profile_cache_key(profile)?;
        if let Some(ast) = self.jg_cache.lock().await.get(&pck).cloned() {
            if let Some(p) = find_item_path_by_title(&ast, title) {
                return Ok(Some(p));
            }
        }
        let mgr = self.clone();
        let pck_in = pck.clone();
        let title_owned = title.to_string();
        let found = self.with_client(profile, true, move |client| {
            let mgr = mgr.clone();
            let pck_in = pck_in.clone();
            let title_in = title_owned.clone();
            Box::pin(async move {
                let ast = mgr.ensure_jg_ast(client, &pck_in).await;
                Ok(ast.and_then(|a| find_item_path_by_title(&a, &title_in)))
            })
        }).await?.1;
        Ok(found)
    }

    pub async fn schema_fields_for_item(self: &Arc<Self>, profile: Option<&str>, path: Vec<u32>, cache_label: &str) -> Result<Vec<FormFieldSpec>, ToolError> {
        let pck = self.map_profile_cache_key(profile)?;
        let mgr = self.clone();
        let cache_label_owned = cache_label.to_string();
        self.with_client(profile, true, move |client| {
            let mgr = mgr.clone();
            let pck = pck.clone();
            let path = path.clone();
            let cache_label_in = cache_label_owned.clone();
            Box::pin(async move {
                let (map, _) = mgr.load_item_field_map(client, &pck, &path, &cache_label_in).await;
                let ast = mgr.ensure_jg_ast(client, &pck).await;
                let node = ast.as_ref().and_then(|a| find_item_node_by_path_and_label(a, &path, &cache_label_in));
                Ok(specs_from_field_map(&map, node.as_ref(), true))
            })
        }).await.map(|(_, specs)| specs)
    }

    pub async fn get_singleton(self: &Arc<Self>, profile: Option<&str>, path: Vec<u32>, cache_label: &str) -> Result<Json, ToolError> {
        let pck = self.map_profile_cache_key(profile)?;
        let mgr = self.clone();
        let cache_label_owned = cache_label.to_string();
        let path_in = path.clone();
        let (pname, (formatted, specs)) = self.with_client(profile, true, move |client| {
            let mgr = mgr.clone();
            let pck = pck.clone();
            let path_in = path_in.clone();
            let cache_label_in = cache_label_owned.clone();
            Box::pin(async move {
                let (map, _) = mgr.load_item_field_map(client, &pck, &path_in, &cache_label_in).await;
                let ast = mgr.ensure_jg_ast(client, &pck).await;
                let node = ast.as_ref().and_then(|a| find_item_node_by_path_and_label(a, &path_in, &cache_label_in));
                let reply = client.get_singleton(path_in).await.map_err(ToolError::from_wb)?;
                let formatted = format_row(&reply, &map);
                let specs = specs_from_field_map(&map, node.as_ref(), true);
                Ok((formatted, specs))
            })
        }).await?;
        Ok(json!({
            "profile": pname,
            "handler_path": path,
            "cache_label": cache_label,
            "item": formatted,
            "fields": specs,
        }))
    }

    pub async fn set_singleton(self: &Arc<Self>, profile: Option<&str>, path: Vec<u32>, cache_label: &str, fields: &Json) -> Result<Json, ToolError> {
        let pck = self.map_profile_cache_key(profile)?;
        let mgr = self.clone();
        let cache_label_owned = cache_label.to_string();
        let fields_in = fields.clone();
        let path_in = path.clone();
        let (pname, _) = self.with_client(profile, true, move |client| {
            let mgr = mgr.clone();
            let pck = pck.clone();
            let path_in = path_in.clone();
            let cache_label_in = cache_label_owned.clone();
            let fields_in = fields_in.clone();
            Box::pin(async move {
                let (map, _) = mgr.load_item_field_map(client, &pck, &path_in, &cache_label_in).await;
                let node = mgr.ensure_jg_ast(client, &pck).await.and_then(|a| find_item_node_by_path_and_label(&a, &path_in, &cache_label_in));
                let m2_fields = json_fields_to_m2(&fields_in, &map, node.as_ref(), false)?;
                if m2_fields.is_empty() {
                    return Err(ToolError::new("invalid_params", "no valid fields to set", "Pass field names matching FormFieldSpec.key."));
                }
                client.set_singleton(path_in, m2_fields).await.map_err(ToolError::from_wb)?;
                Ok(())
            })
        }).await?;
        Ok(json!({
            "ok": true,
            "profile": pname,
            "handler_path": path,
        }))
    }

    pub async fn run_doit(self: &Arc<Self>, profile: Option<&str>, path: Vec<u32>, cmd: u32, fields: Vec<Field>) -> Result<Json, ToolError> {
        let path_in = path.clone();
        let (pname, reply) = self.with_client(profile, true, move |client| {
            let path_in = path_in.clone();
            let fields = fields.clone();
            Box::pin(async move {
                client.doit(path_in, cmd, fields).await.map_err(ToolError::from_wb)
            })
        }).await?;
        Ok(json!({
            "ok": true,
            "profile": pname,
            "handler_path": path,
            "cmd": cmd,
            "reply": format_row(&reply, &implicit_field_map()),
        }))
    }

    pub async fn change_password(
        self: &Arc<Self>,
        profile: Option<&str>,
        old_password: &str,
        new_password: &str,
    ) -> Result<Json, ToolError> {
        let reply = self
            .run_doit(
                profile,
                vec![13, 1],
                3,
                vec![
                    Field::new(0x1b, Value::Str(old_password.to_string())),
                    Field::new(0x03, Value::Str(new_password.to_string())),
                    Field::new(0x16, Value::Str(new_password.to_string())),
                ],
            )
            .await?;
        Ok(json!({
            "ok": true,
            "profile": reply["profile"],
        }))
    }

    pub async fn reset_counters(
        self: &Arc<Self>,
        profile: Option<&str>,
        path: Vec<u32>,
        item_ids: Option<&[u64]>,
    ) -> Result<Json, ToolError> {
        if let Some(ids) = item_ids.filter(|ids| !ids.is_empty()) {
            for id in ids {
                self.run_doit(
                    profile,
                    path.clone(),
                    2,
                    vec![Field::new(STD_ID, Value::auto_uint(*id))],
                )
                .await?;
            }
            Ok(json!({
                "ok": true,
                "handler_path": path,
                "mode": "selected",
                "count": ids.len(),
            }))
        } else {
            self.run_doit(profile, path.clone(), 1, vec![]).await?;
            Ok(json!({
                "ok": true,
                "handler_path": path,
                "mode": "all",
            }))
        }
    }

    pub async fn dhcp_lease_make_static(
        self: &Arc<Self>,
        profile: Option<&str>,
        item_id: u64,
    ) -> Result<Json, ToolError> {
        self.run_doit(
            profile,
            vec![23, 1],
            3,
            vec![Field::new(STD_ID, Value::auto_uint(item_id))],
        )
        .await
    }

    pub async fn dhcp_client_action(
        self: &Arc<Self>,
        profile: Option<&str>,
        item_id: u64,
        renew: bool,
    ) -> Result<Json, ToolError> {
        self.run_doit(
            profile,
            vec![43, 1],
            if renew { 4 } else { 5 },
            vec![Field::new(STD_ID, Value::auto_uint(item_id))],
        )
        .await
    }

}

pub fn redact_export_secrets(text: &str) -> String {
    fn is_secret_key(k: &str) -> bool {
        let l = k.to_ascii_lowercase();
        l.contains("password") || l.contains("secret") || l.contains("passphrase")
            || l.contains("private-key") || l.contains("privatekey")
            || l == "community" || l == "authentication-key" || l == "wpa-pre-shared-key" || l == "pre-shared-key"
    }
    let mut out_lines = Vec::new();
    for line in text.lines() {
        let mut tokens: Vec<String> = Vec::new();
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0usize;
        while i < chars.len() {
            while i < chars.len() && chars[i].is_whitespace() { i += 1; }
            if i >= chars.len() { break; }
            let start = i;
            let mut in_q = false;
            while i < chars.len() {
                let c = chars[i];
                if c == '"' && (i == 0 || chars[i - 1] != '\\') { in_q = !in_q; }
                if c.is_whitespace() && !in_q { break; }
                i += 1;
            }
            let tok: String = chars[start..i].iter().collect();
            if let Some((k, _)) = tok.split_once('=') {
                if is_secret_key(k) {
                    tokens.push(format!("{k}=***"));
                    continue;
                }
            }
            tokens.push(tok);
        }
        out_lines.push(tokens.join(" "));
    }
    let mut res = out_lines.join("\n");
    if text.ends_with('\n') { res.push('\n'); }
    res
}

impl RouterManager {
    pub async fn export_config(
        self: &Arc<Self>,
        profile: Option<&str>,
        section: Option<&str>,
        compact: bool,
    ) -> Result<Json, ToolError> {
        let sec = sanitize_export_section(section.unwrap_or(""))?;
        let mut cmd = if sec.is_empty() {
            "/export".to_string()
        } else {
            format!("/{sec}/export")
        };
        if compact {
            cmd.push_str(" compact");
        }
        let res = self
            .run_command_tool(&json!({
                "profile": profile,
                "command": cmd,
                "timeout_secs": 30,
            }))
            .await?;
        let exit_status = res["exit_status"].as_u64().unwrap_or(1);
        if exit_status != 0 {
            let stderr = res["stderr"].as_str().unwrap_or("").trim();
            let stdout = res["stdout"].as_str().unwrap_or("").trim();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            return Err(ToolError::new(
                "router",
                format!("RouterOS export failed (exit_status={exit_status}): {detail}"),
                "Verify the export section path exists on this RouterOS version (e.g. 'ip/firewall', 'interface', 'system/identity').",
            ));
        }
        let raw_text = res["stdout"].as_str().unwrap_or("");
        let text = redact_export_secrets(raw_text);
        Ok(json!({
            "profile": res["profile"],
            "section": sec,
            "command": cmd,
            "secrets_redacted": true,
            "lines": text.lines().count(),
            "text": text,
        }))
    }

    pub async fn create_backup(
        self: &Arc<Self>,
        profile: Option<&str>,
        name: &str,
        password: Option<&str>,
    ) -> Result<Json, ToolError> {
        let cmd = sanitize_backup_params(name, password)?;
        let res = self
            .run_command_tool(&json!({
                "profile": profile,
                "command": cmd,
                "timeout_secs": 30,
            }))
            .await?;
        let exit_status = res["exit_status"].as_u64().unwrap_or(1);
        if exit_status != 0 {
            let stderr = res["stderr"].as_str().unwrap_or("").trim();
            let stdout = res["stdout"].as_str().unwrap_or("").trim();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            return Err(ToolError::new(
                "router",
                format!("RouterOS backup save failed (exit_status={exit_status}): {detail}"),
                "Check disk space, permissions, and backup filename on the router.",
            ));
        }
        Ok(json!({
            "ok": true,
            "profile": res["profile"],
            "name": name.trim(),
            "stdout": res["stdout"],
        }))
    }

    pub async fn download_router_file(self: &Arc<Self>, profile: Option<&str>, filename: &str) -> Result<Vec<u8>, ToolError> {
        let fname = filename.to_string();
        let (_, bytes) = self.with_client(profile, true, move |client| {
            let fname = fname.clone();
            Box::pin(async move {
                client.download_file(&fname).await.map_err(ToolError::from_wb)
            })
        }).await?;
        Ok(bytes)
    }

    pub async fn get_interface_traffic(self: &Arc<Self>, profile: Option<&str>) -> Result<Vec<InterfaceTrafficSample>, ToolError> {
        let (_, mut samples) = self
            .with_client(profile, true, move |client| {
                Box::pin(async move {
                    let rows = client
                        .get_all_with_filter(vec![20, 0], 0xFFFF_FFFF)
                        .await
                        .map_err(ToolError::from_wb)?;
                    let samples: Vec<InterfaceTrafficSample> = rows
                        .iter()
                        .map(decode_interface_traffic_row)
                        .filter(|s| !s.name.is_empty())
                        .collect();
                    Ok(samples)
                })
            })
            .await?;
        samples.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(samples)
    }

    pub async fn resolve_interface_id(self: &Arc<Self>, profile: Option<&str>, name_or_id: &str) -> Result<u64, ToolError> {
        let trimmed = name_or_id.trim();
        if trimmed.is_empty() {
            return Err(ToolError::new(
                "invalid_params",
                "interface name or id must not be empty",
                "Pass an interface name (e.g. 'ether1') or numeric interface id.",
            ));
        }
        if let Ok(id) = trimmed.parse::<u64>() {
            return Ok(id);
        }
        let needle = trimmed.to_string();
        let (_, found) = self
            .with_client(profile, true, move |client| {
                let needle = needle.clone();
                Box::pin(async move {
                    let rows = client.get_all(vec![20, 0]).await.map_err(ToolError::from_wb)?;
                    for row in &rows {
                        let matches = row
                            .get_str(0x010006)
                            .map(|s| s.eq_ignore_ascii_case(&needle))
                            .unwrap_or(false)
                            || row
                                .get_str(0x010031)
                                .map(|s| s.eq_ignore_ascii_case(&needle))
                                .unwrap_or(false);
                        if matches {
                            if let Some(id) = row.get_u64(STD_ID) {
                                return Ok(Some(id));
                            }
                        }
                    }
                    Ok(None)
                })
            })
            .await?;
        found.ok_or_else(|| {
            ToolError::new(
                "invalid_params",
                format!("interface '{trimmed}' not found"),
                "Check available interfaces via router_interfaces or pass a numeric interface id.",
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn m2_ping(
        self: &Arc<Self>,
        profile: Option<&str>,
        target_ip: &str,
        count: u32,
        size: u32,
        interval_ms: u32,
        arp_ping: bool,
        on_update: Option<tokio::sync::mpsc::UnboundedSender<Json>>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Result<Json, ToolError> {
        let addr_msg = encode_m2_addr_param(target_ip)?;
        let (pname, mut client) = self.connect_dedicated_client(profile).await?;
        let mut fields = vec![
            Field::new(0x16, Value::Msg(Box::new(addr_msg))),
            Field::new(0x11, Value::auto_uint(count as u64)),
            Field::new(0x02, Value::auto_uint(interval_ms.max(100) as u64)),
            Field::new(0x03, Value::auto_uint(size.clamp(28, 65535) as u64)),
        ];
        if arp_ping {
            fields.push(Field::new(0x0B, Value::Bool(true)));
        }
        let max_ms = if count == 0 && cancel.is_some() {
            120_000
        } else {
            (count as u64)
                .saturating_mul(interval_ms.max(100) as u64)
                .saturating_add(3000)
                .min(35_000)
        };
        let target_owned = target_ip.to_string();
        run_streaming_query(
            &mut client,
            vec![22],
            CMD_START,
            CMD_CANCEL,
            fields,
            Duration::from_millis(max_ms),
            on_update.as_ref(),
            cancel.as_ref(),
            move |rows| {
                let decoded: Vec<Json> = rows.iter().map(decode_ping_row).collect();
                let replies: Vec<Json> = decoded
                    .iter()
                    .filter(|r| {
                        r.get("seq").is_some_and(|v| !v.is_null())
                            || r.get("host").is_some_and(|v| !v.is_null())
                            || r.get("time_ms").is_some_and(|v| !v.is_null())
                            || r.get("status").is_some_and(|v| !v.is_null())
                    })
                    .cloned()
                    .collect();
                let summary_row = decoded
                    .iter()
                    .rev()
                    .find(|r| {
                        r.get("sent").is_some_and(|v| !v.is_null())
                            || r.get("summary_text").is_some_and(|v| !v.is_null())
                            || r.get("loss_pct").is_some_and(|v| !v.is_null())
                    })
                    .or_else(|| decoded.last());
                let sent = summary_row.and_then(|r| r.get("sent")).and_then(Json::as_u64);
                let received = summary_row.and_then(|r| r.get("received")).and_then(Json::as_u64);
                let completed_replies = replies
                    .iter()
                    .filter(|r| {
                        r.get("time_ms").and_then(Json::as_f64).is_some()
                            || r.get("status").and_then(Json::as_str).is_some()
                    })
                    .count();
                let done = count > 0
                    && sent.unwrap_or(0) >= count as u64
                    && (replies.len() >= count as usize
                        || received.unwrap_or(0) >= count as u64
                        || completed_replies >= count as usize);
                let snap = json!({
                    "profile": pname,
                    "transport": "m2",
                    "target": target_owned,
                    "replies": replies,
                    "summary": {
                        "sent": summary_row.and_then(|r| r.get("sent")).cloned().unwrap_or(Json::Null),
                        "received": summary_row.and_then(|r| r.get("received")).cloned().unwrap_or(Json::Null),
                        "packet_loss": summary_row.and_then(|r| r.get("loss_pct")).cloned().unwrap_or(Json::Null),
                        "min_ms": summary_row.and_then(|r| r.get("min_ms")).cloned().unwrap_or(Json::Null),
                        "avg_ms": summary_row.and_then(|r| r.get("avg_ms")).cloned().unwrap_or(Json::Null),
                        "max_ms": summary_row.and_then(|r| r.get("max_ms")).cloned().unwrap_or(Json::Null),
                        "text": summary_row.and_then(|r| r.get("summary_text")).cloned().unwrap_or(Json::Null),
                    }
                });
                (snap, done)
            },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn m2_traceroute(
        self: &Arc<Self>,
        profile: Option<&str>,
        target_ip: &str,
        count: u32,
        size: u32,
        timeout_ms: u32,
        protocol_udp: bool,
        on_update: Option<tokio::sync::mpsc::UnboundedSender<Json>>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Result<Json, ToolError> {
        let addr_msg = encode_m2_addr_param(target_ip)?;
        let (pname, mut client) = self.connect_dedicated_client(profile).await?;
        let eff_count = count.max(1) as u64;
        let fields = vec![
            Field::new(0x13, Value::Msg(Box::new(addr_msg))),
            Field::new(0x0f, Value::auto_uint(eff_count)),
            Field::new(0x05, Value::auto_uint(size.clamp(28, 1500) as u64)),
            Field::new(0x03, Value::auto_uint(timeout_ms.clamp(20, 3000) as u64)),
            Field::new(0x07, Value::auto_uint(if protocol_udp { 1 } else { 0 })),
        ];
        let target_owned = target_ip.to_string();
        run_streaming_query(
            &mut client,
            vec![26],
            CMD_START,
            CMD_CANCEL,
            fields,
            Duration::from_secs(12),
            on_update.as_ref(),
            cancel.as_ref(),
            move |rows| {
                let hops: Vec<Json> = rows.iter().map(decode_traceroute_row).collect();
                let done = traceroute_target_reached(&hops, &target_owned, eff_count);
                let snap = json!({
                    "profile": pname,
                    "transport": "m2",
                    "target": target_owned,
                    "hops": hops,
                });
                (snap, done)
            },
        )
        .await
    }

    pub async fn m2_torch(
        self: &Arc<Self>,
        profile: Option<&str>,
        interface_name_or_id: &str,
        duration_secs: u64,
        on_update: Option<tokio::sync::mpsc::UnboundedSender<Json>>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Result<Json, ToolError> {
        let iface_id = self.resolve_interface_id(profile, interface_name_or_id).await?;
        let (pname, mut client) = self.connect_dedicated_client(profile).await?;
        let fields = vec![
            Field::new(1, Value::auto_uint(iface_id)),
            Field::new(0xFE0011, Value::U32(3000)),
        ];
        let dur = effective_stream_duration(duration_secs, cancel.is_some());
        let iface_label = interface_name_or_id.to_string();
        run_streaming_query(
            &mut client,
            vec![45, 5],
            1,
            2,
            fields,
            dur,
            on_update.as_ref(),
            cancel.as_ref(),
            move |rows| {
                let flows: Vec<Json> = rows.iter().map(decode_torch_row).collect();
                let snap = json!({
                    "profile": pname,
                    "transport": "m2",
                    "interface": iface_label,
                    "interface_id": iface_id,
                    "flows": flows,
                });
                (snap, false)
            },
        )
        .await
    }

    pub async fn m2_cpu_profile(
        self: &Arc<Self>,
        profile: Option<&str>,
        duration_secs: u64,
        on_update: Option<tokio::sync::mpsc::UnboundedSender<Json>>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Result<Json, ToolError> {
        let (pname, mut client) = self.connect_dedicated_client(profile).await?;
        let fields = vec![Field::new(1, Value::U32(4294967293))];
        let dur = effective_stream_duration(duration_secs, cancel.is_some());
        run_streaming_query(
            &mut client,
            vec![49],
            CMD_START,
            CMD_CANCEL,
            fields,
            dur,
            on_update.as_ref(),
            cancel.as_ref(),
            move |rows| {
                let mut entries: Vec<Json> = rows.iter().map(decode_profile_row).collect();
                entries.sort_by(|a, b| {
                    let ua = a.get("usage_pct").and_then(Json::as_f64).unwrap_or(0.0);
                    let ub = b.get("usage_pct").and_then(Json::as_f64).unwrap_or(0.0);
                    ub.partial_cmp(&ua).unwrap_or(std::cmp::Ordering::Equal)
                });
                let snap = json!({
                    "profile": pname,
                    "transport": "m2",
                    "entries": entries,
                });
                (snap, false)
            },
        )
        .await
    }

    pub async fn m2_ip_scan(
        self: &Arc<Self>,
        profile: Option<&str>,
        interface_name_or_id: &str,
        duration_secs: u64,
        on_update: Option<tokio::sync::mpsc::UnboundedSender<Json>>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Result<Json, ToolError> {
        let iface_id = self.resolve_interface_id(profile, interface_name_or_id).await?;
        let (pname, mut client) = self.connect_dedicated_client(profile).await?;
        let fields = vec![
            Field::new(1, Value::auto_uint(iface_id)),
            Field::new(0x00FF_FFFF, Value::U32(1)),
        ];
        let dur = effective_stream_duration(duration_secs, cancel.is_some());
        let iface_label = interface_name_or_id.to_string();
        run_streaming_query(
            &mut client,
            vec![101, 1],
            1,
            2,
            fields,
            dur,
            on_update.as_ref(),
            cancel.as_ref(),
            move |rows| {
                let hosts: Vec<Json> = rows.iter().map(decode_ip_scan_row).collect();
                let snap = json!({
                    "profile": pname,
                    "transport": "m2",
                    "interface": iface_label,
                    "interface_id": iface_id,
                    "hosts": hosts,
                });
                (snap, false)
            },
        )
        .await
    }

    pub async fn m2_wol(
        self: &Arc<Self>,
        profile: Option<&str>,
        mac: &str,
        interface_name: Option<&str>,
    ) -> Result<Json, ToolError> {
        let mac_bytes = parse_mac_bytes(mac)?;
        let mut fields = vec![Field::new(1, Value::Bytes(mac_bytes))];
        let iface_clean = interface_name.map(str::trim).filter(|s| !s.is_empty());
        if let Some(iface) = iface_clean {
            let iface_id = self.resolve_interface_id(profile, iface).await?;
            fields.push(Field::new(2, Value::auto_uint(iface_id)));
        }
        let reply = self.run_doit(profile, vec![82], 1, fields).await?;
        Ok(json!({
            "ok": true,
            "profile": reply["profile"],
            "transport": "m2",
            "mac": mac,
            "interface": iface_clean,
        }))
    }

    pub async fn dynamic_options_for_map(self: &Arc<Self>, profile: Option<&str>, path: Vec<u32>, cache_label: &str) -> Result<HashMap<String, Vec<String>>, ToolError> {
        const SAFE_DYNAMIC_PATHS: &[&[u32]] = &[
            &[20, 0],
            &[84, 2],
            &[13, 2],
            &[27, 102],
            &[44, 20],
            &[20, 90],
            &[23, 0],
        ];
        let pck = self.map_profile_cache_key(profile)?;
        let mgr = self.clone();
        let cache_label_owned = cache_label.to_string();
        let path_in = path.clone();
        let (_, opts) = self.with_client(profile, true, move |client| {
            let mgr = mgr.clone();
            let pck = pck.clone();
            let path_in = path_in.clone();
            let cache_label_in = cache_label_owned.clone();
            Box::pin(async move {
                let (map, _) = mgr.load_map_field_map(client, &pck, &path_in, &cache_label_in).await;
                let ast = mgr.ensure_jg_ast(client, &pck).await;
                let base_node = ast.as_ref().and_then(|a| find_map_node_by_path(a, &path_in));
                let sub_node = ast.as_ref().and_then(|a| find_map_node_by_label(a, &cache_label_in));
                let item_node = if base_node.is_none() && sub_node.is_none() {
                    ast.as_ref().and_then(|a| find_item_node_by_path_and_label(a, &path_in, &cache_label_in))
                } else {
                    None
                };

                let mut out: HashMap<String, Vec<String>> = HashMap::new();
                let mut dyn_cache: HashMap<Vec<u32>, Vec<String>> = HashMap::new();

                for (num_id, info) in map.iter() {
                    if *num_id == STD_ID || info.label == "id" || info.label == "extra_fields" || info.label.starts_with("key_") || info.kind == "id" || info.kind == "opt" {
                        continue;
                    }
                    let field_node = sub_node
                        .as_ref()
                        .and_then(|n| find_field_node_by_key(n, *num_id))
                        .or_else(|| base_node.as_ref().and_then(|n| find_field_node_by_key(n, *num_id)))
                        .or_else(|| item_node.as_ref().and_then(|n| find_field_node_by_key(n, *num_id)));
                    let Some(field_node) = field_node else { continue };
                    let Some(values) = field_node.get("values") else { continue };
                    match values.get("type").and_then(JgValue::as_str) {
                        Some("static") => {
                            let static_opts: Vec<String> = extract_static_enum_map(&field_node)
                                .into_iter()
                                .map(|(_, s)| s)
                                .filter(|s| !s.is_empty())
                                .collect();
                            if !static_opts.is_empty() {
                                out.insert(info.label.clone(), dedup_preserve(static_opts, 200));
                            }
                        }
                        Some("dynamic") => {
                            let Some(dyn_path) = values.get("path").and_then(JgValue::path_u32) else {
                                continue;
                            };
                            if !SAFE_DYNAMIC_PATHS.iter().any(|p| *p == dyn_path.as_slice()) {
                                continue;
                            }
                            if !dyn_cache.contains_key(&dyn_path) {
                                let (dyn_map, _) = mgr.load_map_field_map(client, &pck, &dyn_path, "").await;
                                let mut names = Vec::new();
                                if let Ok(rows) = client.get_all(dyn_path.clone()).await {
                                    for r in &rows {
                                        let row_json = format_row(r, &dyn_map);
                                        if let Some(name) = row_json.get("name").and_then(Json::as_str) {
                                            let trimmed = name.trim();
                                            if !trimmed.is_empty() {
                                                names.push(trimmed.to_string());
                                            }
                                        }
                                    }
                                }
                                dyn_cache.insert(dyn_path.clone(), dedup_preserve(names, 200));
                            }
                            if let Some(names) = dyn_cache.get(&dyn_path) {
                                if !names.is_empty() {
                                    out.insert(info.label.clone(), names.clone());
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Ok(out)
            })
        }).await?;
        Ok(opts)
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

fn fallback_singleton_path(title: &str) -> Option<Vec<u32>> {
    match title.trim().to_lowercase().as_str() {
        "identity" => Some(vec![24, 1]),
        "clock" => Some(vec![24, 0]),
        "dns" | "dns settings" => Some(vec![14, 2]),
        "resources" | "system resources" => Some(vec![24, 2]),
        "note" | "system note" => Some(vec![24, 33]),
        "watchdog" => Some(vec![129, 1]),
        "ip settings" => Some(vec![20, 17]),
        "bridge settings" => Some(vec![20, 17]),
        "ipv6 settings" => Some(vec![20, 17]),
        "discovery settings" => Some(vec![20, 17]),
        "license" => Some(vec![65]),
        "ntp" | "ntp client" => Some(vec![47, 1]),
        "cloud" => Some(vec![123, 1]),
        "email" | "email settings" => Some(vec![40]),
        "romon" | "romon settings" => Some(vec![127, 2]),
        "mac winbox server" | "mac winbox" => Some(vec![2, 1]),
        "mac telnet server" | "mac telnet" => Some(vec![15, 1]),
        "mac ping server" | "mac ping" => Some(vec![18]),
        "packet sniffer settings" => Some(vec![45, 1]),
        "check for updates" | "updates" => Some(vec![24, 24]),
        _ => None,
    }
}

pub fn sanitize_export_section(raw: &str) -> Result<String, ToolError> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.contains("..") {
        return Err(ToolError::new(
            "invalid_params",
            "export section must not contain '..'",
            "Pass a RouterOS section path like 'ip/firewall' or 'system/identity'.",
        ));
    }
    for ch in trimmed.chars() {
        if !(ch.is_ascii_alphanumeric() || matches!(ch, '/' | '-' | '_')) {
            return Err(ToolError::new(
                "invalid_params",
                format!("export section contains disallowed character '{}'", ch.escape_default()),
                "Use only ASCII alphanumeric characters, '/', '-', and '_'.",
            ));
        }
    }
    if trimmed.split('/').any(|seg| seg.is_empty()) {
        return Err(ToolError::new(
            "invalid_params",
            "export section must not contain empty path segments ('//')",
            "Pass a RouterOS section path like 'ip/firewall' without empty segments.",
        ));
    }
    Ok(trimmed.to_string())
}

pub fn sanitize_backup_params(name: &str, password: Option<&str>) -> Result<String, ToolError> {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() {
        return Err(ToolError::new(
            "invalid_params",
            "backup name must not be empty",
            "Provide a backup filename such as 'pre-upgrade'.",
        ));
    }
    if trimmed_name == "." || trimmed_name.contains("..") {
        return Err(ToolError::new(
            "invalid_params",
            "backup name must not contain '..'",
            "Use a simple filename without path traversal segments.",
        ));
    }
    for ch in trimmed_name.chars() {
        if !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-')) {
            return Err(ToolError::new(
                "invalid_params",
                format!("backup name contains disallowed character '{}'", ch.escape_default()),
                "Use only ASCII alphanumeric characters, '.', '_', and '-'.",
            ));
        }
    }
    if let Some(pw) = password {
        if !pw.is_empty() {
            for ch in pw.chars() {
                if matches!(ch, '"' | '\'' | '\\' | '$' | '`' | ';') || ch.is_control() {
                    return Err(ToolError::new(
                        "invalid_params",
                        format!("backup password contains disallowed character '{}'", ch.escape_default()),
                        "Avoid quotes, backslashes, '$', '`', ';', and control characters in backup password.",
                    ));
                }
            }
            return Ok(format!("/system/backup/save name={trimmed_name} password=\"{pw}\""));
        }
    }
    Ok(format!("/system/backup/save name={trimmed_name}"))
}

fn normalize_item_label(s: &str) -> String {
    let low = s.trim().to_lowercase();
    low.strip_suffix(" settings")
        .or_else(|| low.strip_suffix(" server"))
        .unwrap_or(&low)
        .trim()
        .to_string()
}

fn find_item_node_by_path_and_label(ast: &JgValue, path: &[u32], label: &str) -> Option<JgValue> {
    let wanted = label.trim().to_lowercase();
    let wanted_norm = normalize_item_label(label);
    let mut exact: Option<JgValue> = None;
    let mut norm_exact: Option<JgValue> = None;
    let mut substr: Option<JgValue> = None;
    let mut first_path_match: Option<JgValue> = None;

    ast.walk(&mut |v| {
        if v.get("type").and_then(JgValue::as_str) != Some("item") {
            return;
        }
        if v.get("path").and_then(JgValue::path_u32).as_deref() != Some(path) {
            return;
        }
        if first_path_match.is_none() {
            first_path_match = Some(v.clone());
        }
        if wanted.is_empty() {
            return;
        }
        for key in ["title", "name"] {
            let Some(cand) = v.get(key).and_then(JgValue::as_str) else { continue };
            let cand_low = cand.trim().to_lowercase();
            let cand_norm = normalize_item_label(cand);
            if cand_low == wanted {
                if exact.is_none() {
                    exact = Some(v.clone());
                }
            } else if !wanted_norm.is_empty() && (cand_low == wanted_norm || cand_norm == wanted_norm) {
                if norm_exact.is_none() {
                    norm_exact = Some(v.clone());
                }
            } else if cand_low != "settings"
                && (cand_low.contains(&wanted)
                    || wanted.contains(&cand_low)
                    || (!wanted_norm.is_empty()
                        && !cand_norm.is_empty()
                        && (cand_norm.contains(&wanted_norm) || wanted_norm.contains(&cand_norm))))
            {
                if substr.is_none() {
                    substr = Some(v.clone());
                }
            }
        }
    });

    exact.or(norm_exact).or(substr).or(first_path_match)
}

fn find_item_path_by_title(ast: &JgValue, title: &str) -> Option<Vec<u32>> {
    let wanted = title.trim().to_lowercase();
    let wanted_norm = normalize_item_label(title);
    let mut exact: Option<Vec<u32>> = None;
    let mut norm_exact: Option<Vec<u32>> = None;
    let mut substr: Option<Vec<u32>> = None;

    ast.walk(&mut |v| {
        if v.get("type").and_then(JgValue::as_str) != Some("item") {
            return;
        }
        let Some(p) = v.get("path").and_then(JgValue::path_u32) else { return };
        for key in ["title", "name"] {
            let Some(cand) = v.get(key).and_then(JgValue::as_str) else { continue };
            let cand_low = cand.trim().to_lowercase();
            let cand_norm = normalize_item_label(cand);
            if cand_low == wanted {
                if exact.is_none() {
                    exact = Some(p.clone());
                }
            } else if !wanted_norm.is_empty() && (cand_low == wanted_norm || cand_norm == wanted_norm) {
                if norm_exact.is_none() {
                    norm_exact = Some(p.clone());
                }
            } else if cand_low != "settings"
                && !wanted.is_empty()
                && (cand_low.contains(&wanted) || wanted.contains(&cand_low))
            {
                if substr.is_none() {
                    substr = Some(p.clone());
                }
            }
        }
    });

    exact.or(norm_exact).or(substr)
}

fn fallback_map_path(title: &str) -> Option<Vec<u32>> {
    match title.trim().to_lowercase().as_str() {
        "bridge" | "bridges" => Some(vec![20, 0]),
        "interface" | "interfaces" => Some(vec![20, 0]),
        "addresses" | "address" | "ip addresses" => Some(vec![20, 1]),
        "firewall rules" | "filter rules" => Some(vec![20, 3]),
        "dhcp server lease" | "dhcp leases" => Some(vec![23, 1]),
        "arp" => Some(vec![20, 8]),
        "dhcp client" => Some(vec![43, 1]),
        "dhcp server" => Some(vec![23, 0]),
        "dhcp network" => Some(vec![23, 2]),
        "dhcp option" => Some(vec![23, 6]),
        "dns static" => Some(vec![14, 3]),
        "dns cache" => Some(vec![14, 1]),
        "nat" => Some(vec![20, 5]),
        "mangle" => Some(vec![20, 7]),
        "raw" => Some(vec![20, 87]),
        "address list" | "address lists" => Some(vec![20, 35]),
        "connections" => Some(vec![20, 32]),
        "service ports" => Some(vec![20, 33]),
        "pool" | "pools" => Some(vec![84, 2]),
        "used addresses" => Some(vec![84, 1]),
        "ip services" | "services" => Some(vec![68, 1]),
        "bridge ports" => Some(vec![16, 2]),
        "bridge vlans" => Some(vec![16, 13]),
        "bridge hosts" => Some(vec![16, 3]),
        "bridge filter" => Some(vec![20, 31]),
        "bridge nat" => Some(vec![20, 29]),
        "users" => Some(vec![13, 1]),
        "user groups" | "groups" => Some(vec![13, 2]),
        "active users" => Some(vec![13, 4]),
        "packages" => Some(vec![24, 23]),
        "files" | "file" => Some(vec![72]),
        "scripts" | "script" => Some(vec![48, 101]),
        "jobs" => Some(vec![48, 102]),
        "scheduler" | "schedule" => Some(vec![48, 3]),
        "logging" | "log rules" => Some(vec![3, 2]),
        "log actions" => Some(vec![3, 1]),
        "history" => Some(vec![17]),
        "log" | "log entry" => Some(vec![3, 4]),
        "simple queues" => Some(vec![20, 9]),
        "queue tree" => Some(vec![20, 12]),
        "queue types" => Some(vec![20, 10]),
        "netwatch" => Some(vec![51, 1]),
        "traffic monitor" => Some(vec![20, 49]),
        "ppp secrets" => Some(vec![27, 101]),
        "ppp profiles" => Some(vec![27, 102]),
        "pppoe servers" | "pppoe service" => Some(vec![27, 12]),
        "ipv6 addresses" => Some(vec![20, 37]),
        "ipv6 firewall" => Some(vec![20, 42]),
        "ipv6 nat" => Some(vec![20, 111]),
        "ipv6 mangle" => Some(vec![20, 44]),
        "ipv6 raw" => Some(vec![20, 89]),
        "ipv6 address lists" => Some(vec![20, 48]),
        "ipv6 neighbors" => Some(vec![20, 38]),
        "ipv6 nd" | "nd" => Some(vec![31, 1]),
        "ipv6 pool" => Some(vec![30, 1]),
        "interface list" => Some(vec![20, 90]),
        "interface list member" => Some(vec![20, 91]),
        "wireguard" => Some(vec![20, 110]),
        "routing rules" => Some(vec![44, 18]),
        "routing tables" => Some(vec![44, 20]),
        "mac active sessions" => Some(vec![15, 2]),
        "romon ports" => Some(vec![127, 1]),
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

fn dedup_preserve(items: Vec<String>, cap: usize) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        if !item.is_empty() && !out.contains(&item) {
            out.push(item);
            if out.len() >= cap {
                break;
            }
        }
    }
    out
}

fn parse_enum_key(raw: &str) -> Option<u64> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn extract_static_enum_map(field_node: &JgValue) -> Vec<(u64, String)> {
    let Some(values) = field_node.get("values") else {
        return Vec::new();
    };
    if values.get("type").and_then(JgValue::as_str) != Some("static") {
        return Vec::new();
    }
    let Some(map_val) = values.get("map") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match map_val {
        JgValue::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(s) = item.as_str() {
                    out.push((idx as u64, s.to_string()));
                }
            }
        }
        JgValue::Object(pairs) => {
            for (k, v) in pairs {
                if let (Some(id), Some(s)) = (parse_enum_key(k), v.as_str()) {
                    out.push((id, s.to_string()));
                }
            }
        }
        _ => {}
    }
    out
}

fn specs_from_field_map(map: &BTreeMap<u32, FieldInfo>, node: Option<&JgValue>, include_ro: bool) -> Vec<FormFieldSpec> {
    let mut specs = Vec::new();
    for (num_id, info) in map {
        if *num_id == STD_ID || info.label == "id" || info.label == "extra_fields" || info.label.starts_with("key_") || info.kind == "id" || info.kind == "opt" {
            continue;
        }
        let field_node = node.and_then(|n| find_field_node_by_key(n, *num_id));
        let mut read_only = false;
        if let Some(fn_node) = &field_node {
            read_only = fn_node.get("ro").and_then(JgValue::as_i64).unwrap_or(0) != 0;
            if !include_ro && read_only {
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
        let enum_options = field_node
            .as_ref()
            .map(|fn_node| {
                let raw: Vec<String> = extract_static_enum_map(fn_node)
                    .into_iter()
                    .map(|(_, s)| s)
                    .filter(|s| !s.is_empty())
                    .collect();
                dedup_preserve(raw, 256)
            })
            .unwrap_or_default();
        specs.push(FormFieldSpec {
            key: info.label.clone(),
            label,
            kind: info.kind.clone(),
            numeric_id: *num_id,
            default_value,
            read_only,
            enum_options,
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

fn json_to_m2_value(j: &Json, kind: &str, enum_map: Option<&[(u64, String)]>) -> Result<Value, ToolError> {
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
        "ip6addr" | "network6" => {
            let s = j.as_str().ok_or_else(|| err(format!("IPv6 field expects string, got {j}")))?;
            let base_ip = s.trim().split('/').next().unwrap_or("").trim();
            let ip: Ipv6Addr = base_ip.parse().map_err(|_| err(format!("invalid IPv6 address '{s}'")))?;
            Ok(Value::Raw16(ip.octets()))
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
            Ok(Value::Bytes(parse_mac_bytes(s)?))
        }
        "password" | "secret" | "script" | "multilinestring" => {
            if let Some(s) = j.as_str() {
                Ok(Value::Str(s.to_string()))
            } else if j.is_number() || j.is_boolean() {
                Ok(Value::Str(j.to_string()))
            } else {
                Err(err(format!("unsupported value for kind '{kind}': {j}")))
            }
        }
        "multistring" | "stringarray" => {
            if let Some(arr) = j.as_array() {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    if let Some(s) = item.as_str() {
                        out.push(s.to_string());
                    } else if item.is_number() || item.is_boolean() {
                        out.push(item.to_string());
                    } else {
                        return Err(err(format!("unsupported array element for kind '{kind}': {item}")));
                    }
                }
                Ok(Value::StrArray(out))
            } else if let Some(s) = j.as_str() {
                let out = if s.trim().is_empty() {
                    Vec::new()
                } else {
                    s.split(',')
                        .map(|p| p.trim().to_string())
                        .filter(|p| !p.is_empty())
                        .collect()
                };
                Ok(Value::StrArray(out))
            } else {
                Err(err(format!("expected string array or comma-separated string for '{kind}', got {j}")))
            }
        }
        "enm" => {
            if let Some(n) = j.as_u64() {
                return Ok(Value::auto_uint(n));
            }
            if let Some(s) = j.as_str() {
                let trimmed = s.trim();
                if let Ok(n) = trimmed.parse::<u64>() {
                    return Ok(Value::auto_uint(n));
                }
                if let Some(emap) = enum_map {
                    if let Some((id, _)) = emap.iter().find(|(_, label)| label.eq_ignore_ascii_case(trimmed)) {
                        return Ok(Value::auto_uint(*id));
                    }
                }
                return Ok(Value::Str(s.to_string()));
            }
            if j.is_boolean() {
                return Ok(Value::Str(j.to_string()));
            }
            Err(err(format!("unsupported value for kind '{kind}': {j}")))
        }
        _ => {
            if let Some(s) = j.as_str() {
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
    let mut candidates: Vec<(u32, &str, String, &str, Vec<(u64, String)>)> = Vec::new();
    for (num_id, info) in map {
        if *num_id == STD_ID || info.label == "id" {
            continue;
        }
        let field_node = node.and_then(|n| find_field_node_by_key(n, *num_id));
        let human = field_node
            .as_ref()
            .and_then(|n| n.get("name").or_else(|| n.get("title")).and_then(JgValue::as_str).map(str::to_string))
            .unwrap_or_default();
        let enum_map = field_node
            .as_ref()
            .map(extract_static_enum_map)
            .unwrap_or_default();
        candidates.push((*num_id, info.label.as_str(), human, info.kind.as_str(), enum_map));
    }
    let mut out = Vec::new();
    for (k, v) in obj {
        if k == "id" || (strip_empty && v.as_str() == Some("")) {
            continue;
        }
        let found = candidates.iter().find(|(_, key, human, _, _)| {
            *key == k.as_str() || (!human.is_empty() && human.eq_ignore_ascii_case(k))
        });
        let Some((num_id, _, _, kind, enum_map)) = found else {
            return Err(ToolError::new("invalid_params", format!("unknown field '{k}' for this map handler"), "Use schema_fields_for_map keys (e.g. 'name', 'comment', 'disabled')."));
        };
        let emap = if enum_map.is_empty() { None } else { Some(enum_map.as_slice()) };
        out.push(Field::new(*num_id, json_to_m2_value(v, kind, emap)?));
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

fn format_raw16_or_v4_mapped(bytes: &[u8; 16]) -> String {
    if bytes[..10] == [0u8; 10] && bytes[10] == 0xff && bytes[11] == 0xff {
        Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]).to_string()
    } else {
        Ipv6Addr::from(*bytes).to_string()
    }
}

fn decode_m2_ip(row: &Message, key: u32) -> Option<String> {
    match row.get(key) {
        Some(Value::Raw16(b)) => Some(format_raw16_or_v4_mapped(b)),
        Some(v) => v.as_u64().map(format_ipv4),
        None => None,
    }
}

fn parse_mac_bytes(s: &str) -> Result<Vec<u8>, ToolError> {
    let parts: Vec<&str> = s.trim().split([':', '-']).collect();
    if parts.len() != 6 || parts.iter().any(|p| p.is_empty() || p.len() > 2) {
        return Err(ToolError::new(
            "invalid_params",
            format!("invalid MAC address '{s}'"),
            "Pass a 6-byte MAC address formatted as aa:bb:cc:dd:ee:ff or aa-bb-cc-dd-ee-ff.",
        ));
    }
    let mut bytes = Vec::with_capacity(6);
    for p in parts {
        bytes.push(u8::from_str_radix(p, 16).map_err(|_| {
            ToolError::new(
                "invalid_params",
                format!("invalid MAC address '{s}'"),
                "Pass a 6-byte MAC address formatted as aa:bb:cc:dd:ee:ff or aa-bb-cc-dd-ee-ff.",
            )
        })?);
    }
    Ok(bytes)
}

fn encode_m2_addr_param(target: &str) -> Result<Message, ToolError> {
    winbox_protocol::client::encode_m2_addr(target).map_err(|e| {
        ToolError::new(
            "invalid_params",
            format!("invalid target IP address '{target}': {e}"),
            "Pass an IPv4 or IPv6 literal address (M2 ping/traceroute do not resolve hostnames).",
        )
    })
}

async fn connect_and_auth(profile_name: &str, p: &ProfileConfig) -> Result<Client, ToolError> {
    let password = p.resolve_password().map_err(|m| ToolError::new("config", m, "Fix profile credentials in config.toml"))?;
    let connect_fut = async {
        let mut c = Client::connect(&p.host, p.winbox_port(), p.request_timeout()).await.map_err(ToolError::from_wb)?;
        c.set_request_timeout(p.request_timeout());
        c.authenticate(&p.username, &password).await.map_err(ToolError::from_wb)?;
        Ok::<Client, ToolError>(c)
    };
    timeout(p.request_timeout() + Duration::from_secs(12), connect_fut)
        .await
        .map_err(|_| ToolError::new("timeout", format!("Connection and SRP5 login to {profile_name} timed out"), "Check router reachability and credentials"))?
}

fn effective_stream_duration(duration_secs: u64, has_cancel: bool) -> Duration {
    if duration_secs == 0 && has_cancel {
        Duration::from_secs(120)
    } else {
        Duration::from_secs(duration_secs.clamp(1, 60))
    }
}

fn traceroute_target_reached(hops: &[Json], target_ip: &str, min_sent: u64) -> bool {
    let Some(last) = hops.last() else {
        return false;
    };
    let sent = last.get("sent").and_then(Json::as_u64).unwrap_or(0);
    if sent < min_sent {
        return false;
    }
    let target_trimmed = target_ip.trim();
    let target_parsed = target_trimmed.parse::<std::net::IpAddr>().ok();
    let Some(hosts) = last.get("hosts").and_then(Json::as_array) else {
        return false;
    };
    hosts.iter().filter_map(Json::as_str).any(|h| {
        if h.eq_ignore_ascii_case(target_trimmed) {
            return true;
        }
        if let (Some(tp), Ok(hp)) = (target_parsed, h.parse::<std::net::IpAddr>()) {
            return tp == hp;
        }
        false
    })
}

async fn run_streaming_query<F>(
    client: &mut Client,
    path: Vec<u32>,
    start_cmd: u32,
    cancel_cmd: u32,
    request_fields: Vec<Field>,
    max_duration: Duration,
    on_update: Option<&tokio::sync::mpsc::UnboundedSender<Json>>,
    cancel: Option<&Arc<std::sync::atomic::AtomicBool>>,
    mut build_snapshot: F,
) -> Result<Json, ToolError>
where
    F: FnMut(&[Message]) -> (Json, bool),
{
    let is_canceled = || {
        cancel
            .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
            .unwrap_or(false)
    };
    let qid = client
        .query_start(path.clone(), start_cmd, request_fields)
        .await
        .map_err(ToolError::from_wb)?;
    let deadline = tokio::time::Instant::now() + max_duration;
    let mut latest_snapshot = build_snapshot(&[]).0;
    let mut has_snapshot = false;

    let poll_res: Result<(), ToolError> = async {
        let mut initial_remaining = Duration::from_millis(250);
        while !initial_remaining.is_zero() {
            if is_canceled() || tokio::time::Instant::now() >= deadline {
                break;
            }
            let step = initial_remaining.min(Duration::from_millis(200));
            tokio::time::sleep(step).await;
            initial_remaining = initial_remaining.saturating_sub(step);
        }

        loop {
            if is_canceled() {
                break;
            }
            let rows = match client.query_poll(path.clone(), qid).await {
                Ok(r) => r,
                Err(winbox_protocol::Error::ServerError { errno: Some(0xFE0004), .. }) if has_snapshot => {
                    break;
                }
                Err(e) => return Err(ToolError::from_wb(e)),
            };
            has_snapshot = true;
            let (snap, done) = build_snapshot(&rows);
            latest_snapshot = snap.clone();
            if let Some(tx) = on_update {
                let _ = tx.send(snap);
            }
            if done || is_canceled() || tokio::time::Instant::now() >= deadline {
                break;
            }
            for _ in 0..2 {
                let now = tokio::time::Instant::now();
                if now >= deadline || is_canceled() {
                    break;
                }
                let step = (deadline - now).min(Duration::from_millis(200));
                tokio::time::sleep(step).await;
            }
            if tokio::time::Instant::now() >= deadline && !is_canceled() {
                match client.query_poll(path.clone(), qid).await {
                    Ok(rows) => {
                        let (snap, _) = build_snapshot(&rows);
                        latest_snapshot = snap.clone();
                        if let Some(tx) = on_update {
                            let _ = tx.send(snap);
                        }
                    }
                    Err(winbox_protocol::Error::ServerError { errno: Some(0xFE0004), .. }) if has_snapshot => {}
                    Err(e) => return Err(ToolError::from_wb(e)),
                }
                break;
            }
        }
        Ok(())
    }
    .await;

    let _ = client.query_cancel(path, cancel_cmd, qid).await;
    poll_res?;
    Ok(latest_snapshot)
}

pub fn decode_interface_traffic_row(row: &Message) -> InterfaceTrafficSample {
    InterfaceTrafficSample {
        id: row.get_u64(STD_ID).unwrap_or(0),
        name: row.get_str(0x010006).or_else(|| row.get_str(0x010031)).unwrap_or("").to_string(),
        running: row.get_bool(0x01000E).unwrap_or(false),
        tx_bps: row.get_u64(0x0100D4).unwrap_or(0),
        rx_bps: row.get_u64(0x0100D3).unwrap_or(0),
        tx_pps: row.get_u64(0x0100CD).unwrap_or(0),
        rx_pps: row.get_u64(0x0100CB).unwrap_or(0),
        fp_tx_bps: row.get_u64(0x0100D6).unwrap_or(0),
        fp_rx_bps: row.get_u64(0x0100D5).unwrap_or(0),
    }
}

pub fn decode_ping_row(row: &Message) -> Json {
    json!({
        "seq": row.get_u64(0x0f),
        "host": decode_m2_ip(row, 0x01),
        "size": row.get_u64(0x03),
        "ttl": row.get_u64(0x05),
        "time_ms": row.get_u64(0x07).map(|v| v as f64 / 1000.0),
        "status": row.get_str(0x0e),
        "min_ms": row.get_u64(0x64).map(|v| v as f64 / 1000.0),
        "avg_ms": row.get_u64(0x65).map(|v| v as f64 / 1000.0),
        "max_ms": row.get_u64(0x66).map(|v| v as f64 / 1000.0),
        "loss_pct": row.get_u64(0x67),
        "summary_text": row.get_str(0x68),
        "sent": row.get_u64(0x69),
        "received": row.get_u64(0x6a),
    })
}

pub fn decode_traceroute_row(row: &Message) -> Json {
    let hosts: Vec<String> = match row.get(0x01) {
        Some(Value::MsgArray(arr)) => arr
            .iter()
            .filter_map(|m| match m.get(1) {
                Some(Value::Raw16(bytes)) => Some(format_raw16_or_v4_mapped(bytes)),
                Some(v) => v.as_u64().map(format_ipv4),
                None => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    json!({
        "hop": row.get_u64(STD_ID),
        "hosts": hosts,
        "loss": row.get_u64(0x0e),
        "sent": row.get_u64(0x0f),
        "last_ms": row.get_u64(0x03).map(|v| v as f64 / 1000.0),
        "status": row.get_str(0x0d),
    })
}

pub fn decode_torch_row(row: &Message) -> Json {
    let ip_proto = row.get_u64(0x09).map(|p| match p {
        6 => "tcp".to_string(),
        17 => "udp".to_string(),
        1 => "icmp".to_string(),
        other => other.to_string(),
    });
    json!({
        "src": decode_m2_ip(row, 0x02),
        "dst": decode_m2_ip(row, 0x05),
        "eth_proto": row.get_u64(0x08),
        "ip_proto": ip_proto,
        "src_port": row.get_u64(0x0a),
        "dst_port": row.get_u64(0x0b),
        "tx_bps": row.get_u64(0x0e).unwrap_or(0),
        "rx_bps": row.get_u64(0x0f).unwrap_or(0),
        "tx_pps": row.get_u64(0x10).unwrap_or(0),
        "rx_pps": row.get_u64(0x11).unwrap_or(0),
    })
}

pub fn decode_profile_row(row: &Message) -> Json {
    json!({
        "name": row.get_str(1).unwrap_or(""),
        "usage_pct": row.get_u64(2).unwrap_or(0) as f64 / 10.0,
    })
}

pub fn decode_ip_scan_row(row: &Message) -> Json {
    let mac = row.get(2).and_then(Value::as_bytes).map(|b| {
        if b.len() == 6 {
            format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", b[0], b[1], b[2], b[3], b[4], b[5])
        } else {
            hexutil::encode(b)
        }
    });
    json!({
        "address": decode_m2_ip(row, 1),
        "mac": mac,
        "time_ms": row.get_u64(7),
        "dns": row.get_str(4),
        "snmp": row.get_str(5),
        "netbios": row.get_str(6),
    })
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
    fn export_secret_redaction_strips_quoted_and_unquoted_values() {
        let sample = "add ssid=Home password=abc123 passphrase=\"two words here\" wpa-pre-shared-key=wifikey community=\"pub lic\" secret=topsecret security-profile=default
";
        let red = redact_export_secrets(sample);
        for leaked in ["abc123", "two words here", "wifikey", "pub lic", "topsecret"] {
            assert!(!red.contains(leaked), "secret '{leaked}' leaked in: {red}");
        }
        assert!(red.contains("ssid=Home"));
        assert!(red.contains("password=***"));
        assert!(red.contains("community=***"));
    }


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
    fn active_session_overrides_default_profile_and_falls_back_when_removed() {
        let dir = std::env::temp_dir().join(format!("wb-router-active-sess-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        std::fs::write(
            &cfg_path,
            "default_profile = \"static_rb\"\n[profiles.static_rb]\nhost = \"192.168.88.1\"\nusername = \"admin\"\npassword = \"pw1\"\n",
        ).unwrap();
        let mgr = RouterManager::new(cfg_path.clone());

        let mut live = BTreeMap::new();
        live.insert(
            "gui_admin_10_0_0_1".to_string(),
            ProfileConfig {
                host: "10.0.0.1".into(),
                port: Some(8291),
                username: "admin".into(),
                password: Some("pw2".into()),
                password_env: None,
                timeout_secs: None,
                ssh_port: None,
                ssh_host: None,
                ssh_username: None,
                mndp_bind_ip: None,
                mndp_broadcast: None,
                allow_shell: Some(true),
                allow_dangerous_commands: Some(false),
            },
        );
        crate::config::save_active_session(&cfg_path, "gui_admin_10_0_0_1", &live).unwrap();

        let (def_name, def_prof) = mgr.resolve_profile(None).unwrap();
        assert_eq!(def_name, "gui_admin_10_0_0_1");
        assert_eq!(def_prof.host, "10.0.0.1");

        let (exp_name, exp_prof) = mgr.resolve_profile(Some("gui_admin_10_0_0_1")).unwrap();
        assert_eq!(exp_name, "gui_admin_10_0_0_1");
        assert_eq!(exp_prof.host, "10.0.0.1");

        let ov = mgr.profiles_overview();
        assert_eq!(ov["active_gui_profile"], "gui_admin_10_0_0_1");
        assert_eq!(ov["default_profile"], "gui_admin_10_0_0_1");
        assert!(!ov.to_string().contains("pw2"), "password must never leak in overview");

        crate::config::remove_active_session(&cfg_path);
        let (fb_name, fb_prof) = mgr.resolve_profile(None).unwrap();
        assert_eq!(fb_name, "static_rb");
        assert_eq!(fb_prof.host, "192.168.88.1");
        let _ = std::fs::remove_dir_all(&dir);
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

    #[test]
    fn singleton_disambiguates_20_17_and_preserves_read_only_and_enum_options() {
        let src = "[
            {type:'item', name:'IP Settings', path:[20,17], c:[
                {name:'IP Forward', type:'bool', id:'b1', ro:0},
                {name:'Max Neighbor Entries', type:'number', id:'u2', ro:1},
                {name:'RP Filter', type:'enm', id:'u3', values:{type:'static', map:['', 'no', 'strict', 'loose']}}
            ]},
            {type:'item', name:'Bridge Settings', path:[20,17], c:[
                {name:'Use IP Firewall', type:'bool', id:'b4'}
            ]},
            {type:'item', name:'IPv6 Settings', path:[20,17], c:[
                {name:'Forward', type:'bool', id:'b5'},
                {name:'Accept Redirects', type:'enm', id:'u6', values:{type:'static', map:{0:'no', 1:'yes-if-forwarding-disabled', 2:''}}}
            ]},
            {type:'item', name:'Discovery Settings', path:[20,17], c:[
                {name:'Discover Interface List', type:'string', id:'s7'}
            ]},
            {type:'item', name:'Identity', path:[24,1], c:[
                {name:'Identity', type:'string', id:'sc', ro:0},
                {name:'Version', type:'string', id:'sd', ro:1}
            ]}
        ]";
        let ast = jg::parse(src).unwrap();

        let ip_node = find_item_node_by_path_and_label(&ast, &[20, 17], "IP Settings").unwrap();
        assert_eq!(ip_node.get("name").and_then(JgValue::as_str), Some("IP Settings"));

        let br_node = find_item_node_by_path_and_label(&ast, &[20, 17], "Bridge Settings").unwrap();
        assert_eq!(br_node.get("name").and_then(JgValue::as_str), Some("Bridge Settings"));

        let v6_node = find_item_node_by_path_and_label(&ast, &[20, 17], "IPv6 Settings").unwrap();
        assert_eq!(v6_node.get("name").and_then(JgValue::as_str), Some("IPv6 Settings"));

        let disc_node = find_item_node_by_path_and_label(&ast, &[20, 17], "Discovery Settings").unwrap();
        assert_eq!(disc_node.get("name").and_then(JgValue::as_str), Some("Discovery Settings"));

        let fallback_node = find_item_node_by_path_and_label(&ast, &[20, 17], "Unmatched").unwrap();
        assert_eq!(fallback_node.get("name").and_then(JgValue::as_str), Some("IP Settings"));

        // include_ro = false excludes ro=1 fields (backward compatible with map CRUD)
        let ip_map = build_field_map(&ip_node);
        let specs_rw = specs_from_field_map(&ip_map, Some(&ip_node), false);
        assert!(!specs_rw.iter().any(|s| s.key == "max_neighbor_entries"));

        // include_ro = true includes ro=1 fields with read_only = true and extracts array enum_options
        let specs_all = specs_from_field_map(&ip_map, Some(&ip_node), true);
        let ro_spec = specs_all.iter().find(|s| s.key == "max_neighbor_entries").unwrap();
        assert!(ro_spec.read_only);
        let enm_spec = specs_all.iter().find(|s| s.key == "rp_filter").unwrap();
        assert!(!enm_spec.read_only);
        assert_eq!(enm_spec.enum_options, vec!["no", "strict", "loose"]);

        // Object-form static enum map
        let v6_map = build_field_map(&v6_node);
        let v6_specs = specs_from_field_map(&v6_map, Some(&v6_node), true);
        let acc = v6_specs.iter().find(|s| s.key == "accept_redirects").unwrap();
        assert_eq!(acc.enum_options, vec!["no", "yes-if-forwarding-disabled"]);

        // Static enum conversion in json_fields_to_m2
        let m2_ip = json_fields_to_m2(&json!({"rp_filter": "Strict"}), &ip_map, Some(&ip_node), false).unwrap();
        assert_eq!(m2_ip, vec![Field::new(3, Value::U8(2))]);
        let m2_v6 = json_fields_to_m2(&json!({"accept_redirects": "yes-if-forwarding-disabled"}), &v6_map, Some(&v6_node), false).unwrap();
        assert_eq!(m2_v6, vec![Field::new(6, Value::U8(1))]);

        // Identity [24,1] resolves 0xc -> identity (ro=0) and 0xd -> version (ro=1)
        let id_node = find_item_node_by_path_and_label(&ast, &[24, 1], "Identity").unwrap();
        let id_map = build_field_map(&id_node);
        let id_specs = specs_from_field_map(&id_map, Some(&id_node), true);
        assert_eq!(id_specs.iter().find(|s| s.numeric_id == 0xc).map(|s| (s.key.as_str(), s.read_only)), Some(("identity", false)));
        assert_eq!(id_specs.iter().find(|s| s.numeric_id == 0xd).map(|s| (s.key.as_str(), s.read_only)), Some(("version", true)));

        let mut msg = Message::new();
        msg.push(0xc, Value::Str("chr-1".into()));
        msg.push(0xd, Value::Str("7.24.8".into()));
        let formatted = format_row(&msg, &id_map);
        assert_eq!(formatted.get("identity").and_then(Json::as_str), Some("chr-1"));
        assert_eq!(formatted.get("version").and_then(Json::as_str), Some("7.24.8"));
    }

    #[test]
    fn json_to_m2_supports_ipv6_multistring_and_secret_kinds() {
        let src = "[{type:'map', path:[20,37], c:[
            {name:'Address', type:'ip6addr', id:'r1'},
            {name:'Interfaces', type:'multistring', id:'s2'},
            {name:'Password', type:'password', id:'s3'}
        ]}]";
        let ast = jg::parse(src).unwrap();
        let node = &ast.as_array().unwrap()[0];
        let map = build_field_map(node);
        let fields = json_fields_to_m2(
            &json!({
                "address": "2001:db8::1/64",
                "interfaces": "ether1, ether2",
                "password": "s3cr3t"
            }),
            &map,
            Some(node),
            false,
        )
        .unwrap();
        let expected_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(fields[0], Field::new(1, Value::Raw16(expected_v6.octets())));
        assert_eq!(fields[1], Field::new(2, Value::StrArray(vec!["ether1".into(), "ether2".into()])));
        assert_eq!(fields[2], Field::new(3, Value::Str("s3cr3t".into())));

        let fields_arr = json_fields_to_m2(
            &json!({"interfaces": ["br0", "vlan10"]}),
            &map,
            Some(node),
            false,
        )
        .unwrap();
        assert_eq!(fields_arr[0], Field::new(2, Value::StrArray(vec!["br0".into(), "vlan10".into()])));
    }

    #[test]
    fn fallback_paths_cover_well_known_singletons_and_maps() {
        assert_eq!(fallback_singleton_path("Identity"), Some(vec![24, 1]));
        assert_eq!(fallback_singleton_path("IP Settings"), Some(vec![20, 17]));
        assert_eq!(fallback_singleton_path("Bridge Settings"), Some(vec![20, 17]));
        assert_eq!(fallback_singleton_path("IPv6 Settings"), Some(vec![20, 17]));
        assert_eq!(fallback_singleton_path("Discovery Settings"), Some(vec![20, 17]));
        assert_eq!(fallback_singleton_path("License"), Some(vec![65]));
        assert_eq!(fallback_map_path("ARP"), Some(vec![20, 8]));
        assert_eq!(fallback_map_path("Files"), Some(vec![72]));
        assert_eq!(fallback_map_path("History"), Some(vec![17]));
        assert_eq!(fallback_map_path("IPv6 Addresses"), Some(vec![20, 37]));
    }

    #[tokio::test]
    #[ignore = "requires live lab CHR profile lab_chr in ~/.winbox-mcp/config.toml"]
    async fn live_singleton_identity_and_multi_jg() {
        let mgr = Arc::new(RouterManager::new(crate::config::default_config_path()));
        let profile = Some("lab_chr");

        // 1. Verify multi-.jg.gz loading includes entries from dhcp, ipv6, ppp, advtool
        let pck = mgr.map_profile_cache_key(profile).unwrap();
        let mgr_c = mgr.clone();
        let pck_c = pck.clone();
        let ast = mgr
            .with_client(profile, true, move |client| {
                let mgr_c = mgr_c.clone();
                let pck_c = pck_c.clone();
                Box::pin(async move { Ok(mgr_c.ensure_jg_ast(client, &pck_c).await) })
            })
            .await
            .expect("connect lab_chr")
            .1
            .expect("merged jg AST");
        assert!(find_map_node_by_path(&ast, &[23, 0]).is_some(), "dhcp.jg.gz [23,0] must be present");
        assert!(find_map_node_by_path(&ast, &[20, 37]).is_some(), "ipv6.jg.gz [20,37] must be present");
        assert!(find_map_node_by_path(&ast, &[27, 101]).is_some(), "ppp.jg.gz [27,101] must be present");
        assert!(find_map_node_by_path(&ast, &[51, 1]).is_some(), "advtool.jg.gz [51,1] must be present");

        // 2. Read Identity [24,1] and record original identity
        let id_before = mgr
            .get_singleton(profile, vec![24, 1], "Identity")
            .await
            .expect("get Identity [24,1]");
        let orig_identity = id_before["item"]["identity"]
            .as_str()
            .expect("identity field present")
            .to_string();
        assert!(!orig_identity.is_empty());

        // 3. Mutate identity inside spawned task so cleanup runs even if an assertion panics
        let mgr_mut = mgr.clone();
        let body_handle = tokio::spawn(async move {
            mgr_mut
                .set_singleton(profile, vec![24, 1], "Identity", &json!({"identity": "chr-wb-test"}))
                .await
                .expect("set_singleton Identity");
            let id_mid = mgr_mut
                .get_singleton(profile, vec![24, 1], "Identity")
                .await
                .expect("re-read Identity [24,1]");
            assert_eq!(id_mid["item"]["identity"].as_str(), Some("chr-wb-test"));
        });
        let body_res = body_handle.await;

        // 4. Always restore original identity and verify restoration
        mgr.set_singleton(profile, vec![24, 1], "Identity", &json!({"identity": orig_identity}))
            .await
            .expect("restore original Identity");
        let id_after = mgr
            .get_singleton(profile, vec![24, 1], "Identity")
            .await
            .expect("verify restored Identity");
        assert_eq!(id_after["item"]["identity"].as_str(), Some(orig_identity.as_str()));
        body_res.expect("identity mutation assertions must pass");

        // 5. Read singletons
        for (path, label) in [
            (vec![24, 0], "Clock"),
            (vec![14, 2], "DNS Settings"),
            (vec![24, 2], "Resources"),
            (vec![24, 33], "System Note"),
            (vec![129, 1], "Watchdog"),
            (vec![20, 17], "IP Settings"),
            (vec![65], "License"),
        ] {
            let res = mgr.get_singleton(profile, path.clone(), label).await.expect("get_singleton");
            assert!(res["item"].is_object(), "singleton {label} {path:?} item must be an object");
        }

        // 6. Query maps
        for (path, label) in [
            (vec![20, 8], "ARP"),
            (vec![13, 1], "Users"),
            (vec![72], "Files"),
            (vec![24, 23], "Packages"),
            (vec![17], "History"),
        ] {
            let res = mgr.query_map_path(profile, path.clone(), label, &json!({})).await.expect("query_map_path");
            assert!(res["items"].is_array(), "map {label} {path:?} items must be an array");
        }
    }

    #[test]
    fn decode_interface_traffic_row_extracts_all_counters() {
        let row = Message::new()
            .with(STD_ID, Value::U8(1))
            .with(0x010006, Value::Str("ether1".into()))
            .with(0x01000E, Value::Bool(true))
            .with(0x0100D4, Value::U32(12_345))
            .with(0x0100D3, Value::U32(67_890))
            .with(0x0100CD, Value::U32(120))
            .with(0x0100CB, Value::U32(340))
            .with(0x0100D6, Value::U32(10_000))
            .with(0x0100D5, Value::U32(50_000));
        let s = decode_interface_traffic_row(&row);
        assert_eq!(s.id, 1);
        assert_eq!(s.name, "ether1");
        assert!(s.running);
        assert_eq!(s.tx_bps, 12_345);
        assert_eq!(s.rx_bps, 67_890);
        assert_eq!(s.tx_pps, 120);
        assert_eq!(s.rx_pps, 340);
        assert_eq!(s.fp_tx_bps, 10_000);
        assert_eq!(s.fp_rx_bps, 50_000);

        let fallback = Message::new()
            .with(STD_ID, Value::U8(2))
            .with(0x010031, Value::Str("bridge1".into()));
        let sf = decode_interface_traffic_row(&fallback);
        assert_eq!(sf.name, "bridge1");
        assert!(!sf.running);
    }

    #[test]
    fn decode_ping_row_extracts_reply_and_summary_fields() {
        let ip_le = u32::from_le_bytes([127, 0, 0, 1]);
        let row = Message::new()
            .with(0x0f, Value::U8(0))
            .with(0x01, Value::U32(ip_le))
            .with(0x03, Value::U8(56))
            .with(0x05, Value::U8(64))
            .with(0x07, Value::U32(450))
            .with(0x0e, Value::Str("ok".into()))
            .with(0x64, Value::U32(300))
            .with(0x65, Value::U32(450))
            .with(0x66, Value::U32(600))
            .with(0x67, Value::U8(0))
            .with(0x68, Value::Str("sent=1 received=1".into()))
            .with(0x69, Value::U8(1))
            .with(0x6a, Value::U8(1));
        let j = decode_ping_row(&row);
        assert_eq!(j["seq"], 0);
        assert_eq!(j["host"], "127.0.0.1");
        assert_eq!(j["size"], 56);
        assert_eq!(j["ttl"], 64);
        assert_eq!(j["time_ms"], 0.45);
        assert_eq!(j["status"], "ok");
        assert_eq!(j["min_ms"], 0.3);
        assert_eq!(j["avg_ms"], 0.45);
        assert_eq!(j["max_ms"], 0.6);
        assert_eq!(j["loss_pct"], 0);
        assert_eq!(j["summary_text"], "sent=1 received=1");
        assert_eq!(j["sent"], 1);
        assert_eq!(j["received"], 1);
    }

    #[test]
    fn decode_traceroute_row_handles_v4_mapped_and_v6_hosts() {
        let mut mapped = [0u8; 16];
        mapped[10] = 0xff;
        mapped[11] = 0xff;
        mapped[12..16].copy_from_slice(&[192, 168, 23, 1]);
        let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let row = Message::new()
            .with(STD_ID, Value::U8(1))
            .with(
                0x01,
                Value::MsgArray(vec![
                    Message::new().with(1, Value::Raw16(mapped)),
                    Message::new().with(1, Value::Raw16(v6.octets())),
                ]),
            )
            .with(0x0e, Value::U8(0))
            .with(0x0f, Value::U8(3))
            .with(0x03, Value::U32(1250))
            .with(0x0d, Value::Str("".into()));
        let j = decode_traceroute_row(&row);
        assert_eq!(j["hop"], 1);
        assert_eq!(j["hosts"], json!(["192.168.23.1", "2001:db8::1"]));
        assert_eq!(j["loss"], 0);
        assert_eq!(j["sent"], 3);
        assert_eq!(j["last_ms"], 1.25);
        assert_eq!(j["status"], "");
    }

    #[test]
    fn decode_torch_row_maps_protocols_and_traffic() {
        let row = Message::new()
            .with(0x02, Value::U32(u32::from_le_bytes([192, 168, 23, 1])))
            .with(0x05, Value::U32(u32::from_le_bytes([192, 168, 23, 129])))
            .with(0x08, Value::U32(0x0800))
            .with(0x09, Value::U8(6))
            .with(0x0a, Value::U32(54321))
            .with(0x0b, Value::U32(8291))
            .with(0x0e, Value::U32(4096))
            .with(0x0f, Value::U32(8192))
            .with(0x10, Value::U8(10))
            .with(0x11, Value::U8(12));
        let j = decode_torch_row(&row);
        assert_eq!(j["src"], "192.168.23.1");
        assert_eq!(j["dst"], "192.168.23.129");
        assert_eq!(j["eth_proto"], 0x0800);
        assert_eq!(j["ip_proto"], "tcp");
        assert_eq!(j["src_port"], 54321);
        assert_eq!(j["dst_port"], 8291);
        assert_eq!(j["tx_bps"], 4096);
        assert_eq!(j["rx_bps"], 8192);
        assert_eq!(j["tx_pps"], 10);
        assert_eq!(j["rx_pps"], 12);

        let udp = decode_torch_row(&Message::new().with(0x09, Value::U8(17)));
        assert_eq!(udp["ip_proto"], "udp");
        let icmp = decode_torch_row(&Message::new().with(0x09, Value::U8(1)));
        assert_eq!(icmp["ip_proto"], "icmp");
        let gre = decode_torch_row(&Message::new().with(0x09, Value::U8(47)));
        assert_eq!(gre["ip_proto"], "47");
    }

    #[test]
    fn decode_profile_row_scales_tenths_percent() {
        let row = Message::new()
            .with(1, Value::Str("ethernet".into()))
            .with(2, Value::U32(235));
        let j = decode_profile_row(&row);
        assert_eq!(j["name"], "ethernet");
        assert_eq!(j["usage_pct"], 23.5);
    }

    #[test]
    fn decode_ip_scan_row_formats_ip_mac_and_names() {
        let row = Message::new()
            .with(1, Value::U32(u32::from_le_bytes([192, 168, 23, 1])))
            .with(2, Value::Bytes(vec![0x00, 0x50, 0x56, 0xc0, 0x00, 0x08]))
            .with(7, Value::U8(2))
            .with(4, Value::Str("gw.lab".into()))
            .with(5, Value::Str("router".into()))
            .with(6, Value::Str("WORKGROUP".into()));
        let j = decode_ip_scan_row(&row);
        assert_eq!(j["address"], "192.168.23.1");
        assert_eq!(j["mac"], "00:50:56:c0:00:08");
        assert_eq!(j["time_ms"], 2);
        assert_eq!(j["dns"], "gw.lab");
        assert_eq!(j["snmp"], "router");
        assert_eq!(j["netbios"], "WORKGROUP");
    }

    #[tokio::test]
    #[ignore = "requires live lab CHR profile lab_chr in ~/.winbox-mcp/config.toml"]
    async fn live_m2_native_tools_and_traffic() {
        let mgr = Arc::new(RouterManager::new(crate::config::default_config_path()));
        let profile = Some("lab_chr");

        let traffic = mgr.get_interface_traffic(profile).await.expect("get_interface_traffic");
        assert!(!traffic.is_empty(), "traffic list must be non-empty");
        assert!(traffic.iter().any(|t| t.name == "ether1"), "ether1 must be present");

        let ping = mgr
            .m2_ping(profile, "127.0.0.1", 3, 56, 200, false, None, None)
            .await
            .expect("m2_ping");
        assert_eq!(ping["transport"], "m2");
        assert!(!ping["replies"].as_array().unwrap().is_empty());

        let tr = mgr
            .m2_traceroute(profile, "127.0.0.1", 2, 56, 500, false, None, None)
            .await
            .expect("m2_traceroute");
        assert_eq!(tr["transport"], "m2");
        assert!(!tr["hops"].as_array().unwrap().is_empty());

        let torch = mgr
            .m2_torch(profile, "ether1", 2, None, None)
            .await
            .expect("m2_torch");
        assert_eq!(torch["transport"], "m2");
        assert!(torch["flows"].is_array());

        let cpu = mgr.m2_cpu_profile(profile, 2, None, None).await.expect("m2_cpu_profile");
        assert_eq!(cpu["transport"], "m2");
        assert!(cpu["entries"].is_array());

        let scan = mgr
            .m2_ip_scan(profile, "ether1", 2, None, None)
            .await
            .expect("m2_ip_scan");
        assert_eq!(scan["transport"], "m2");
        assert!(scan["hosts"].is_array());
    }

    #[test]
    fn sanitize_export_section_allows_paths_and_rejects_injection() {
        assert_eq!(sanitize_export_section("").unwrap(), "");
        assert_eq!(sanitize_export_section("  /  ").unwrap(), "");
        assert_eq!(sanitize_export_section("/ip/firewall/").unwrap(), "ip/firewall");
        assert_eq!(sanitize_export_section("  system/identity  ").unwrap(), "system/identity");
        assert_eq!(sanitize_export_section("ip/dhcp-server_v1").unwrap(), "ip/dhcp-server_v1");

        for bad in [
            "ip//firewall",
            "../system",
            "ip/..",
            "ip firewall",
            "ip/firewall; /system reboot",
            "ip/firewall\"bad",
            "ip/firewall'bad",
            "ip/firewall\n/quit",
            "ip/firewall\r/quit",
            "ip/$(id)",
            "ip/[find]",
            "ip/a|b",
            "ip/a&b",
        ] {
            let err = sanitize_export_section(bad).unwrap_err();
            assert_eq!(err.kind, "invalid_params", "expected invalid_params for {bad:?}");
        }
    }

    #[test]
    fn sanitize_backup_params_builds_safe_cmd_and_rejects_bad_chars() {
        assert_eq!(
            sanitize_backup_params("  pre-upgrade_01.backup  ", None).unwrap(),
            "/system/backup/save name=pre-upgrade_01.backup"
        );
        assert_eq!(
            sanitize_backup_params("lab", Some("")).unwrap(),
            "/system/backup/save name=lab"
        );
        assert_eq!(
            sanitize_backup_params("lab", Some("s3cr3t pass!")).unwrap(),
            "/system/backup/save name=lab password=\"s3cr3t pass!\""
        );

        for (name, pw) in [
            ("", None),
            ("   ", None),
            ("..", None),
            ("foo..bar", None),
            ("a/b", None),
            ("a b", None),
            ("a;reboot", None),
            ("ok", Some("bad\"pw")),
            ("ok", Some("bad'pw")),
            ("ok", Some("bad\\pw")),
            ("ok", Some("bad$pw")),
            ("ok", Some("bad`pw")),
            ("ok", Some("bad;pw")),
            ("ok", Some("bad\npw")),
            ("ok", Some("bad\rpw")),
            ("ok", Some("bad\0pw")),
        ] {
            let err = sanitize_backup_params(name, pw).unwrap_err();
            assert_eq!(err.kind, "invalid_params", "expected invalid_params for ({name:?}, {pw:?})");
        }
    }

    #[tokio::test]
    #[ignore = "requires live lab CHR profile lab_chr in ~/.winbox-mcp/config.toml"]
    async fn live_phase3_actions_and_export() {
        let mgr = Arc::new(RouterManager::new(crate::config::default_config_path()));
        let profile = Some("lab_chr");

        let rc = mgr
            .reset_counters(profile, vec![20, 3], None)
            .await
            .expect("reset_counters [20,3]");
        assert_eq!(rc["ok"], true);

        let updates = mgr
            .get_singleton(profile, vec![24, 24], "Check For Updates")
            .await
            .expect("get_singleton Check For Updates [24,24]");
        assert!(updates["item"].is_object());

        let exported = mgr
            .export_config(profile, Some("system/identity"), true)
            .await
            .expect("export_config system/identity");
        let text = exported["text"].as_str().expect("export text");
        assert!(text.contains("chr-1"), "expected chr-1 in export text: {text}");

        for (path, label) in [
            (vec![123, 1], "Cloud"),
            (vec![47, 1], "NTP Client"),
            (vec![40], "Email Settings"),
            (vec![127, 2], "RoMON Settings"),
            (vec![2, 1], "MAC WinBox Server"),
        ] {
            let res = mgr
                .get_singleton(profile, path.clone(), label)
                .await
                .unwrap_or_else(|e| panic!("get_singleton {label} {path:?}: {}", e.message));
            assert!(res["item"].is_object(), "singleton {label} {path:?} item must be an object");
        }

        for (path, label) in [
            (vec![20, 90], "Interface List"),
            (vec![44, 20], "Routing Tables"),
            (vec![20, 33], "Firewall Service Ports"),
            (vec![20, 10], "Queue Types"),
            (vec![3, 2], "Log Rules"),
            (vec![3, 1], "Log Actions"),
        ] {
            let res = mgr
                .query_map_path(profile, path.clone(), label, &json!({}))
                .await
                .unwrap_or_else(|e| panic!("query_map_path {label} {path:?}: {}", e.message));
            assert!(res["items"].is_array(), "map {label} {path:?} items must be an array");
        }
    }
}
