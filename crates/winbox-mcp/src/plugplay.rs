use crate::config::{default_config_path, home_dir};
use serde::Serialize;
use serde_json::Value as Json;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use toml_edit::{value, Array, DocumentMut, Item, Table, Value};

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AgentInfo {
    pub id: String,
    pub label: String,
    pub detected: bool,
    pub config_path: PathBuf,
    pub config_exists: bool,
    pub already_registered: bool,
}

#[derive(Debug, Serialize)]
pub struct RegistrationOutcome {
    pub agent_id: String,
    pub label: String,
    pub config_path: PathBuf,
    pub backup_path: Option<PathBuf>,
}

pub const EXAMPLE_CONFIG_TOML: &str = r#"# WinboxMCP configuration (auto-created on first run).
# Edit 'example' with your router address and password, or duplicate the section.
# Prefer password_env = "WINBOX_PASSWORD" if you do not want a plain-text password on disk.

default_profile = "example"

[profiles.example]
host = "192.168.88.1"
port = 8291
username = "admin"
password = "CHANGE_ME"
timeout_secs = 12
allow_shell = true
"#;

pub fn ensure_config(path: &Path) -> Result<bool, String> {
    if path.exists() {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    fs::write(path, EXAMPLE_CONFIG_TOML).map_err(|e| format!("cannot write example config {}: {e}", path.display()))?;
    Ok(true)
}

pub fn ensure_default_config() -> (PathBuf, bool) {
    let path = default_config_path();
    match ensure_config(&path) {
        Ok(created) => (path, created),
        Err(_) => (path, false),
    }
}

fn normalize_id(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().replace(['_', ' '], "-").as_str() {
        "kimi" | "kimi-code" | "kimicode" => Some("kimi-code"),
        "claude" | "claude-code" | "claudecode" => Some("claude-code"),
        "codex" | "codex-cli" => Some("codex"),
        "cursor" => Some("cursor"),
        _ => None,
    }
}

fn config_path_for(id: &str, home: &Path) -> PathBuf {
    match id {
        "kimi-code" => {
            if let Ok(h) = std::env::var("KIMI_CODE_HOME") {
                if !h.trim().is_empty() {
                    return PathBuf::from(h).join("mcp.json");
                }
            }
            home.join(".kimi-code").join("mcp.json")
        }
        "claude-code" => home.join(".claude.json"),
        "codex" => home.join(".codex").join("config.toml"),
        "cursor" => home.join(".cursor").join("mcp.json"),
        _ => home.join("unknown"),
    }
}

fn label_for(id: &str) -> &'static str {
    match id {
        "kimi-code" => "Kimi Code",
        "claude-code" => "Claude Code",
        "codex" => "Codex CLI",
        "cursor" => "Cursor",
        _ => "Unknown",
    }
}

fn has_path_command(exe_names: &[&str]) -> bool {
    let Some(paths) = std::env::var_os("PATH") else { return false };
    let exts: &[&str] = if cfg!(windows) { &["", ".exe", ".cmd", ".bat"] } else { &[""] };
    for dir in std::env::split_paths(&paths) {
        for name in exe_names {
            for ext in exts {
                if dir.join(format!("{name}{ext}")).is_file() {
                    return true;
                }
            }
        }
    }
    false
}

fn build_agent_info(id: &str, home: &Path, detected: bool) -> AgentInfo {
    let config_path = config_path_for(id, home);
    let config_exists = config_path.exists();
    let already_registered = is_registered(&config_path, id == "codex");
    AgentInfo {
        id: id.to_string(),
        label: label_for(id).to_string(),
        detected,
        config_path,
        config_exists,
        already_registered,
    }
}

pub fn detect_agents_in(home: &Path) -> Vec<AgentInfo> {
    let candidates = [
        ("kimi-code", home.join(".kimi-code").is_dir() || home.join(".kimi-code/mcp.json").is_file()),
        ("claude-code", home.join(".claude.json").is_file() || home.join(".claude").is_dir()),
        ("codex", home.join(".codex").is_dir()),
        ("cursor", home.join(".cursor").is_dir()),
    ];
    candidates.iter().map(|(id, found)| build_agent_info(id, home, *found)).collect()
}

pub fn detect_agents() -> Vec<AgentInfo> {
    let home = home_dir().unwrap_or_else(|| PathBuf::from("."));
    let mut list = detect_agents_in(&home);
    let path_hits = [
        ("kimi-code", has_path_command(&["kimi"])),
        ("claude-code", has_path_command(&["claude"])),
        ("codex", has_path_command(&["codex"])),
        ("cursor", has_path_command(&["cursor", "Cursor"])),
    ];
    for (agent, (_, path_hit)) in list.iter_mut().zip(path_hits) {
        if path_hit { agent.detected = true; }
    }
    list
}

pub fn agent_by_id_in(id: &str, home: &Path) -> Option<AgentInfo> {
    let canonical = normalize_id(id)?;
    detect_agents_in(home).into_iter().find(|a| a.id == canonical)
}

pub fn agent_by_id(id: &str) -> Option<AgentInfo> {
    let canonical = normalize_id(id)?;
    detect_agents().into_iter().find(|a| a.id == canonical)
}

fn is_registered(path: &Path, toml_format: bool) -> bool {
    let Ok(raw) = fs::read_to_string(path) else { return false };
    if toml_format {
        if let Ok(val) = raw.parse::<toml::Value>() {
            return val.get("mcp_servers").and_then(|m| m.get("winbox")).and_then(|w| w.get("command")).is_some();
        }
        return false;
    }
    let Ok(val) = serde_json::from_str::<Json>(&raw) else { return false };
    val.get("mcpServers").and_then(|m| m.get("winbox").or_else(|| m.get("winbox-mcp"))).and_then(|w| w.get("command")).is_some()
}

fn backup_file(path: &Path) -> Result<Option<PathBuf>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut candidate = PathBuf::from(format!("{}.winbox-mcp.bak-{}", path.display(), stamp));
    let mut counter = 1u32;
    while candidate.exists() {
        candidate = PathBuf::from(format!("{}.winbox-mcp.bak-{}-{}", path.display(), stamp, counter));
        counter += 1;
    }
    fs::copy(path, &candidate).map_err(|e| format!("failed to back up {} to {}: {e}", path.display(), candidate.display()))?;
    Ok(Some(candidate))
}

fn atomic_write(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("winbox-mcp-tmp-{}", std::process::id()));
    fs::write(&tmp, content).map_err(|e| format!("cannot write temporary config {}: {e}", tmp.display()))?;
    if let Ok(meta) = fs::metadata(path) {
        let _ = fs::set_permissions(&tmp, meta.permissions());
    }
    if let Err(first_err) = fs::rename(&tmp, path) {
        if let Err(copy_err) = fs::copy(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("cannot replace {} (rename: {first_err}; copy: {copy_err})", path.display()));
        }
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

pub fn register_agent(info: &AgentInfo, exe_path: &Path, config_path: &Path) -> Result<RegistrationOutcome, String> {
    let exe_str = exe_path.to_string_lossy().replace('\\', "/");
    let cfg_str = config_path.to_string_lossy().replace('\\', "/");
    if let Some(parent) = info.config_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let backup = backup_file(&info.config_path)?;
    let updated = if info.id == "codex" {
        let raw = if info.config_path.exists() {
            fs::read_to_string(&info.config_path).map_err(|e| format!("cannot read {}: {e}", info.config_path.display()))?
        } else {
            String::new()
        };
        let mut doc: DocumentMut = raw.parse().map_err(|e| format!("invalid TOML in {} (backup saved): {e}", info.config_path.display()))?;
        if !doc["mcp_servers"].is_table() {
            doc["mcp_servers"] = Item::Table(Table::new());
        }
        let mut tbl = Table::new();
        tbl.insert("command", value(exe_str.as_str()));
        let mut arr = Array::new();
        arr.push("--stdio");
        arr.push(cfg_str.as_str());
        tbl.insert("args", Item::Value(Value::Array(arr)));
        let mut env_tbl = Table::new();
        env_tbl.insert("WINBOX_MCP_CONFIG", value(cfg_str.as_str()));
        tbl.insert("env", Item::Table(env_tbl));
        doc["mcp_servers"]["winbox"] = Item::Table(tbl);
        doc.to_string()
    } else {
        let mut root: Json = if info.config_path.exists() {
            let raw = fs::read_to_string(&info.config_path).map_err(|e| format!("cannot read {}: {e}", info.config_path.display()))?;
            if raw.trim().is_empty() { Json::Object(serde_json::Map::new()) } else {
                serde_json::from_str(&raw).map_err(|e| format!("invalid JSON in {} (backup saved): {e}", info.config_path.display()))?
            }
        } else {
            Json::Object(serde_json::Map::new())
        };
        if !root.is_object() {
            return Err(format!("config root in {} is not a JSON object (backup preserved)", info.config_path.display()));
        }
        let map = root.as_object_mut().unwrap();
        if !map.get("mcpServers").map(|v| v.is_object()).unwrap_or(false) {
            map.insert("mcpServers".into(), Json::Object(serde_json::Map::new()));
        }
        let servers = map.get_mut("mcpServers").and_then(Json::as_object_mut).unwrap();
        servers.insert("winbox".into(), serde_json::json!({
            "command": exe_str,
            "args": ["--stdio", "--config", cfg_str],
            "env": { "WINBOX_MCP_CONFIG": cfg_str },
        }));
        format!("{}\n", serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?)
    };
    atomic_write(&info.config_path, &updated)?;
    Ok(RegistrationOutcome {
        agent_id: info.id.clone(),
        label: info.label.clone(),
        config_path: info.config_path.clone(),
        backup_path: backup,
    })
}

pub fn register_agent_for(id: &str) -> Result<RegistrationOutcome, String> {
    let info = agent_by_id(id).ok_or_else(|| format!("unknown agent '{id}' (expected kimi-code, claude-code, codex or cursor)"))?;
    let exe = std::env::current_exe().map_err(|e| format!("cannot resolve current executable path: {e}"))?;
    let cfg = default_config_path();
    register_agent(&info, &exe, &cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn temp_dir() -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("wb-plugplay-test-{}-{}", std::process::id(), n));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn ensure_config_creates_example_once_and_never_overwrites() {
        let dir = temp_dir();
        let cfg = dir.join(".winbox-mcp/config.toml");
        assert!(ensure_config(&cfg).unwrap());
        let custom = "# user custom config\ndefault_profile = 'mine'\n";
        fs::write(&cfg, custom).unwrap();
        assert!(!ensure_config(&cfg).unwrap());
        assert_eq!(fs::read_to_string(&cfg).unwrap(), custom);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn registration_preserves_other_servers_comments_and_writes_backups() {
        let home = temp_dir();
        fs::create_dir_all(home.join(".kimi-code")).unwrap();
        fs::create_dir_all(home.join(".cursor")).unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::write(home.join(".claude.json"), r#"{"mcpServers":{"rea":{"command":"rea"}}}"#).unwrap();
        fs::write(home.join(".codex/config.toml"), "# keep this comment\n[mcp_servers.node_repl]\ncommand = \"node\"\n").unwrap();
        let agents = detect_agents_in(&home);
        assert_eq!(agents.iter().filter(|a| a.detected).count(), 4);
        let exe = PathBuf::from("C:/Tools/winbox-mcp.exe");
        let cfg = home.join(".winbox-mcp/config.toml");
        ensure_config(&cfg).unwrap();
        for agent in agents.iter().filter(|a| a.detected) {
            let outcome = register_agent(agent, &exe, &cfg).unwrap();
            if agent.id == "claude-code" || agent.id == "codex" {
                assert!(outcome.backup_path.as_ref().map(|p| p.exists()).unwrap_or(false));
            }
        }
        let claude_raw = fs::read_to_string(home.join(".claude.json")).unwrap();
        let claude_json: Json = serde_json::from_str(&claude_raw).unwrap();
        assert_eq!(claude_json["mcpServers"]["rea"]["command"], "rea");
        assert_eq!(claude_json["mcpServers"]["winbox"]["args"][0], "--stdio");
        let codex_raw = fs::read_to_string(home.join(".codex/config.toml")).unwrap();
        assert!(codex_raw.contains("# keep this comment"));
        assert!(codex_raw.contains("[mcp_servers.winbox]"));
        assert!(codex_raw.contains("[mcp_servers.node_repl]"));
        let cursor: Json = serde_json::from_str(&fs::read_to_string(home.join(".cursor/mcp.json")).unwrap()).unwrap();
        assert_eq!(cursor["mcpServers"]["winbox"]["command"], "C:/Tools/winbox-mcp.exe");
        assert_eq!(agent_by_id_in("cursor", &home).unwrap().already_registered, true);
        let _ = fs::remove_dir_all(home);
    }
}
