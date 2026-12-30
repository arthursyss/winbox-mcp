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
    pub registered_command: Option<String>,
    pub matches_current_exe: bool,
}

#[derive(Debug, Serialize)]
pub struct RegistrationOutcome {
    pub agent_id: String,
    pub label: String,
    pub config_path: PathBuf,
    pub backup_path: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegisterOptions {
    pub code_mode: bool,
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
        "agy" | "antigravity" | "antigravity-cli" | "antigravity-ide" => Some("antigravity"),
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
        "antigravity" => home.join(".gemini").join("config").join("mcp_config.json"),
        _ => home.join("unknown"),
    }
}

fn label_for(id: &str) -> &'static str {
    match id {
        "kimi-code" => "Kimi Code",
        "claude-code" => "Claude Code",
        "codex" => "Codex CLI",
        "cursor" => "Cursor",
        "antigravity" => "Antigravity (agy)",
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

fn normalize_exe_cmp(raw: &str) -> String {
    let trimmed = raw.trim().replace('\\', "/");
    let stripped = trimmed.strip_prefix("//?/").unwrap_or(&trimmed);
    if cfg!(windows) {
        stripped.to_ascii_lowercase()
    } else {
        stripped.to_string()
    }
}

fn paths_match(registered: &str, current_exe: &Path) -> bool {
    let a = normalize_exe_cmp(registered);
    let b = normalize_exe_cmp(&current_exe.to_string_lossy());
    !a.is_empty() && a == b
}

fn registered_command_from(path: &Path, toml_format: bool) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    if toml_format {
        let val = raw.parse::<toml::Value>().ok()?;
        return val
            .get("mcp_servers")
            .and_then(|m| m.get("winbox").or_else(|| m.get("winbox-mcp")))
            .and_then(|w| w.get("command"))
            .and_then(toml::Value::as_str)
            .map(str::to_string);
    }
    let val = serde_json::from_str::<Json>(&raw).ok()?;
    val.get("mcpServers")
        .and_then(|m| m.get("winbox").or_else(|| m.get("winbox-mcp")))
        .and_then(|w| w.get("command"))
        .and_then(Json::as_str)
        .map(str::to_string)
}

fn build_agent_info(id: &str, home: &Path, detected: bool) -> AgentInfo {
    let config_path = config_path_for(id, home);
    let config_exists = config_path.exists();
    let registered_command = registered_command_from(&config_path, id == "codex");
    let already_registered = registered_command.is_some();
    let matches_current_exe = match (&registered_command, std::env::current_exe().ok()) {
        (Some(cmd), Some(exe)) => paths_match(cmd, &exe),
        _ => false,
    };
    AgentInfo {
        id: id.to_string(),
        label: label_for(id).to_string(),
        detected,
        config_path,
        config_exists,
        already_registered,
        registered_command,
        matches_current_exe,
    }
}

pub fn detect_agents_in(home: &Path) -> Vec<AgentInfo> {
    let candidates = [
        ("kimi-code", home.join(".kimi-code").is_dir() || home.join(".kimi-code/mcp.json").is_file()),
        ("claude-code", home.join(".claude.json").is_file() || home.join(".claude").is_dir()),
        ("codex", home.join(".codex").is_dir()),
        ("cursor", home.join(".cursor").is_dir()),
        ("antigravity", home.join(".gemini").join("config").is_dir() || home.join(".gemini").join("antigravity").is_dir() || home.join(".gemini").join("antigravity-cli").is_dir()),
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
        ("antigravity", has_path_command(&["agy"])),
    ];
    for (id, path_hit) in path_hits {
        if path_hit {
            if let Some(agent) = list.iter_mut().find(|a| a.id == id) {
                agent.detected = true;
            }
        }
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
    register_agent_with_options(info, exe_path, config_path, RegisterOptions::default())
}

pub fn register_agent_with_options(
    info: &AgentInfo,
    exe_path: &Path,
    config_path: &Path,
    opts: RegisterOptions,
) -> Result<RegistrationOutcome, String> {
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
        if opts.code_mode {
            arr.push("--code-mode");
        }
        arr.push("--config");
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
        let mut args = vec!["--stdio".to_string()];
        if opts.code_mode {
            args.push("--code-mode".to_string());
        }
        args.push("--config".to_string());
        args.push(cfg_str.clone());
        let servers = map.get_mut("mcpServers").and_then(Json::as_object_mut).unwrap();
        servers.insert("winbox".into(), serde_json::json!({
            "command": exe_str,
            "args": args,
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
    let info = agent_by_id(id).ok_or_else(|| format!("unknown agent '{id}' (expected kimi-code, claude-code, codex, cursor or antigravity)"))?;
    let exe = std::env::current_exe().map_err(|e| format!("cannot resolve current executable path: {e}"))?;
    let cfg = default_config_path();
    register_agent_with_options(&info, &exe, &cfg, RegisterOptions::default())
}

pub fn restart_agy_server() -> Result<String, String> {
    let agy_exe = crate::agent_chat::locate_agy_cli()?;
    let out = std::process::Command::new(&agy_exe)
        .args(["server", "restart", "--wait"])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("Falha ao executar '{} server restart --wait': {e}", agy_exe.display()))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if out.status.success() {
        let detail = if !stdout.is_empty() {
            stdout
        } else if !stderr.is_empty() {
            stderr
        } else {
            "ok".to_string()
        };
        Ok(format!("Servidor agy reiniciado com sucesso ({detail})."))
    } else {
        let code = out
            .status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "desconhecido".to_string());
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            "sem detalhes".to_string()
        };
        Err(format!("'agy server restart --wait' falhou (codigo {code}): {detail}"))
    }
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
        assert_eq!(codex_raw.contains("[mcp_servers.node_repl]"), true);
        let codex_val: toml::Value = codex_raw.parse().unwrap();
        assert_eq!(
            codex_val["mcp_servers"]["winbox"]["args"].as_array().unwrap(),
            &vec![
                toml::Value::String("--stdio".into()),
                toml::Value::String("--config".into()),
                toml::Value::String(cfg.to_string_lossy().replace('\\', "/")),
            ]
        );
        let cursor_info = agent_by_id_in("cursor", &home).unwrap();
        assert!(cursor_info.already_registered);
        assert_eq!(cursor_info.registered_command.as_deref(), Some("C:/Tools/winbox-mcp.exe"));
        assert!(!cursor_info.matches_current_exe);
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn antigravity_detection_registration_backup_and_preserves_servers() {
        let home = temp_dir();
        let mcp_dir = home.join(".gemini").join("config");
        fs::create_dir_all(&mcp_dir).unwrap();
        let mcp_cfg = mcp_dir.join("mcp_config.json");
        fs::write(
            &mcp_cfg,
            r#"{
  "mcpServers": {
    "rea": { "command": "rea-mcp" },
    "chrome-devtools-mcp": { "command": "npx", "args": ["chrome-devtools-mcp"] },
    "blender-mcp": { "command": "uvx", "args": ["blender-mcp"] }
  }
}"#,
        ).unwrap();

        for alias in ["agy", "antigravity", "antigravity-cli", "antigravity-ide"] {
            let info = agent_by_id_in(alias, &home).expect("alias should resolve to antigravity");
            assert_eq!(info.id, "antigravity");
            assert_eq!(info.label, "Antigravity (agy)");
            assert!(info.detected);
            assert!(info.config_exists);
            assert!(!info.already_registered);
            assert_eq!(info.config_path, mcp_cfg);
        }

        let agent = agent_by_id_in("agy", &home).unwrap();
        let exe = PathBuf::from("C:/Tools/winbox-mcp.exe");
        let cfg = home.join(".winbox-mcp/config.toml");
        ensure_config(&cfg).unwrap();

        let outcome = register_agent(&agent, &exe, &cfg).unwrap();
        assert_eq!(outcome.agent_id, "antigravity");
        assert!(outcome.backup_path.as_ref().map(|p| p.exists()).unwrap_or(false));

        let parsed: Json = serde_json::from_str(&fs::read_to_string(&mcp_cfg).unwrap()).unwrap();
        assert_eq!(parsed["mcpServers"]["rea"]["command"], "rea-mcp");
        assert_eq!(parsed["mcpServers"]["chrome-devtools-mcp"]["command"], "npx");
        assert_eq!(parsed["mcpServers"]["blender-mcp"]["command"], "uvx");
        assert_eq!(parsed["mcpServers"]["winbox"]["command"], "C:/Tools/winbox-mcp.exe");
        assert_eq!(parsed["mcpServers"]["winbox"]["args"][0], "--stdio");
        assert!(agent_by_id_in("antigravity", &home).unwrap().already_registered);

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn register_with_options_toggles_code_mode_flag() {
        let home = temp_dir();
        fs::create_dir_all(home.join(".kimi-code")).unwrap();
        fs::create_dir_all(home.join(".gemini").join("config")).unwrap();
        let exe = PathBuf::from("C:/Tools/winbox-mcp.exe");
        let cfg = home.join(".winbox-mcp/config.toml");
        ensure_config(&cfg).unwrap();
        let cfg_str = cfg.to_string_lossy().replace('\\', "/");

        for agent_id in ["antigravity", "kimi-code"] {
            let info = agent_by_id_in(agent_id, &home).unwrap();
            register_agent_with_options(&info, &exe, &cfg, RegisterOptions { code_mode: false }).unwrap();
            let parsed_hybrid: Json = serde_json::from_str(&fs::read_to_string(&info.config_path).unwrap()).unwrap();
            assert_eq!(
                parsed_hybrid["mcpServers"]["winbox"]["args"],
                serde_json::json!(["--stdio", "--config", cfg_str])
            );

            register_agent_with_options(&info, &exe, &cfg, RegisterOptions { code_mode: true }).unwrap();
            let parsed_code: Json = serde_json::from_str(&fs::read_to_string(&info.config_path).unwrap()).unwrap();
            assert_eq!(
                parsed_code["mcpServers"]["winbox"]["args"],
                serde_json::json!(["--stdio", "--code-mode", "--config", cfg_str])
            );
        }

        let _ = fs::remove_dir_all(home);
    }
}
