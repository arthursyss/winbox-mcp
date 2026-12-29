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

pub struct RouterManager {
    pub config_path: PathBuf,
    clients: Mutex<HashMap<String, Arc<Mutex<Client>>>>,
    field_maps: Mutex<HashMap<String, Arc<BTreeMap<u32, FieldInfo>>>>,
    runtime_profiles: std::sync::Mutex<HashMap<String, ProfileConfig>>,
}

impl RouterManager {
    pub fn new(config_path: PathBuf) -> Self {
        Self {
            config_path,
            clients: Mutex::new(HashMap::new()),
            field_maps: Mutex::new(HashMap::new()),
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
