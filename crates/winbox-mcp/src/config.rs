use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProfileConfig {
    pub host: String,
    #[serde(default)]
    pub port: Option<u16>,
    pub username: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub password_env: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub ssh_port: Option<u16>,
    #[serde(default)]
    pub ssh_host: Option<String>,
    #[serde(default)]
    pub ssh_username: Option<String>,
    #[serde(default)]
    pub mndp_bind_ip: Option<String>,
    #[serde(default)]
    pub mndp_broadcast: Option<String>,
    #[serde(default)]
    pub allow_shell: Option<bool>,
    #[serde(default)]
    pub allow_dangerous_commands: Option<bool>,
}

impl ProfileConfig {
    pub fn winbox_port(&self) -> u16 {
        self.port.unwrap_or(8291)
    }

    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_secs.unwrap_or(12))
    }

    pub fn effective_ssh_port(&self) -> u16 {
        self.ssh_port.unwrap_or(22)
    }

    pub fn effective_ssh_host(&self) -> String {
        self.ssh_host.clone().unwrap_or_else(|| self.host.clone())
    }

    pub fn effective_ssh_username(&self) -> String {
        self.ssh_username.clone().unwrap_or_else(|| self.username.clone())
    }

    pub fn shell_allowed(&self) -> bool {
        self.allow_shell.unwrap_or(true)
    }

    pub fn dangerous_commands_allowed(&self) -> bool {
        self.allow_dangerous_commands.unwrap_or(false)
    }

    pub fn resolve_password(&self) -> Result<String, String> {
        if let Some(p) = &self.password {
            return Ok(p.clone());
        }
        if let Some(var) = &self.password_env {
            return std::env::var(var).map_err(|_| {
                format!("profile password_env refers to environment variable '{var}', which is not set in the server environment")
            });
        }
        if let Ok(p) = std::env::var("WINBOX_PASSWORD") {
            return Ok(p);
        }
        Err("no password configured: set password = \"...\" or password_env = \"ENV_VAR\" in the profile, or set WINBOX_PASSWORD env var".into())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ConfigFile {
    #[serde(default)]
    pub default_profile: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
}

impl ConfigFile {
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read config file {}: {e}", path.display()))?;
        let cfg: ConfigFile = toml::from_str(&raw)
            .map_err(|e| format!("invalid TOML in config file {}: {e}", path.display()))?;
        if cfg.profiles.is_empty() {
            return Err(format!(
                "config file {} defines no [profiles.<name>] sections",
                path.display()
            ));
        }
        Ok(cfg)
    }

    pub fn select_name(&self, requested: Option<&str>) -> Result<String, String> {
        if let Some(r) = requested {
            if self.profiles.contains_key(r) {
                return Ok(r.to_string());
            }
            return Err(format!(
                "profile '{r}' not found in config; available profiles: {}",
                self.available_names().join(", ")
            ));
        }
        if let Some(def) = &self.default_profile {
            if self.profiles.contains_key(def) {
                return Ok(def.clone());
            }
            return Err(format!(
                "default_profile '{def}' does not exist in [profiles]; available: {}",
                self.available_names().join(", ")
            ));
        }
        if self.profiles.len() == 1 {
            return Ok(self.profiles.keys().next().unwrap().clone());
        }
        if self.profiles.contains_key("default") {
            return Ok("default".to_string());
        }
        Err(format!(
            "multiple profiles configured and no default_profile set; pass 'profile' explicitly. Available: {}",
            self.available_names().join(", ")
        ))
    }

    pub fn available_names(&self) -> Vec<String> {
        self.profiles.keys().cloned().collect()
    }
}

pub fn home_dir() -> Option<PathBuf> {
    if let Some(h) = std::env::var_os("HOME") {
        if !h.is_empty() {
            return Some(PathBuf::from(h));
        }
    }
    std::env::var_os("USERPROFILE").map(PathBuf::from)
}

pub fn default_config_path() -> PathBuf {
    if let Some(p) = std::env::var_os("WINBOX_MCP_CONFIG") {
        return PathBuf::from(p);
    }
    home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".winbox-mcp")
        .join("config.toml")
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ActiveSessionFile {
    pub pid: u32,
    pub updated_at_unix: u64,
    pub active_profile: String,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
}

pub fn active_session_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("active-session.toml")
}

pub fn save_active_session(
    config_path: &Path,
    active_profile: &str,
    profiles: &BTreeMap<String, ProfileConfig>,
) -> Result<(), String> {
    let path = active_session_path(config_path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let updated_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let on_disk = ConfigFile::load_from_path(config_path).ok();
    let mut clean_profiles = profiles.clone();
    for (name, p) in clean_profiles.iter_mut() {
        let same_in_config = on_disk.as_ref().and_then(|c| c.profiles.get(name))
            .map(|disk_p| disk_p.host == p.host && disk_p.username == p.username)
            .unwrap_or(false);
        if same_in_config || p.password_env.is_some() {
            p.password = None;
        }
    }
    let payload = ActiveSessionFile {
        pid: std::process::id(),
        updated_at_unix,
        active_profile: active_profile.to_string(),
        profiles: clean_profiles,
    };
    let body = toml::to_string_pretty(&payload).map_err(|e| e.to_string())?;
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|e| format!("cannot create {}: {e}", tmp.display()))?;
        std::io::Write::write_all(&mut f, body.as_bytes()).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    }
    if let Err(first_err) = std::fs::rename(&tmp, &path) {
        if let Err(copy_err) = std::fs::copy(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("cannot replace {} (rename: {first_err}; copy: {copy_err})", path.display()));
        }
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(())
}

fn pid_is_alive_uncached(pid: u32) -> bool {
    #[cfg(windows)]
    {
        let out = std::process::Command::new("tasklist")
            .args(["/FO", "CSV", "/NH", "/FI", &format!("PID eq {pid}")])
            .output();
        if let Ok(out) = out {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                let fields: Vec<&str> = line.split("\",\"").collect();
                if fields.len() >= 2 {
                    let p_field = fields[1].trim_matches('"').trim();
                    if p_field == pid.to_string() { return true; }
                }
            }
            return false;
        }
        true
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from(format!("/proc/{pid}")).exists()
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        let _ = pid;
        true
    }
}

fn pid_is_alive(pid: u32) -> bool {
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;
    static CACHE: OnceLock<Mutex<(u32, Instant, bool)>> = OnceLock::new();
    if let Some(lock) = CACHE.get() {
        if let Ok(g) = lock.lock() {
            if g.0 == pid && g.1.elapsed() < Duration::from_secs(5) { return g.2; }
        }
    }
    let alive = pid_is_alive_uncached(pid);
    let now = Instant::now();
    if let Some(lock) = CACHE.get() {
        if let Ok(mut g) = lock.lock() { *g = (pid, now, alive); }
    } else {
        let _ = CACHE.set(Mutex::new((pid, now, alive)));
    }
    alive
}

pub fn load_active_session(config_path: &Path) -> Option<ActiveSessionFile> {
    let path = active_session_path(config_path);
    let raw = std::fs::read_to_string(&path).ok()?;
    let parsed = toml::from_str::<ActiveSessionFile>(&raw).ok()?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let fresh = parsed.updated_at_unix > 0 && now.saturating_sub(parsed.updated_at_unix) <= 86_400;
    if !fresh || !pid_is_alive(parsed.pid) {
        let _ = std::fs::remove_file(&path);
        return None;
    }
    Some(parsed)
}

pub fn remove_active_session(config_path: &Path) {
    let _ = std::fs::remove_file(active_session_path(config_path));
}

#[derive(Debug, Serialize)]
pub struct ProfileSummary {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub ssh_port: u16,
    pub timeout_secs: u64,
    pub password_configured: bool,
    pub shell_allowed: bool,
}

pub fn summarize_profiles(cfg: &ConfigFile) -> Vec<ProfileSummary> {
    cfg.profiles
        .iter()
        .map(|(name, p)| ProfileSummary {
            name: name.clone(),
            host: p.host.clone(),
            port: p.winbox_port(),
            username: p.username.clone(),
            ssh_port: p.effective_ssh_port(),
            timeout_secs: p.request_timeout().as_secs(),
            password_configured: p.password.is_some()
                || p.password_env.as_ref().map(|v| std::env::var(v).is_ok()).unwrap_or(false)
                || std::env::var("WINBOX_PASSWORD").is_ok(),
            shell_allowed: p.shell_allowed(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
default_profile = "isp_a"

[profiles.isp_a]
host = "10.0.0.1"
username = "admin"
password = "secret-one"
mndp_bind_ip = "10.0.0.254"

[profiles.isp_b]
host = "10.0.1.1"
port = 8292
username = "admin"
password_env = "TEST_ONLY_WINBOX_MCP_PW_B"
allow_shell = false
"#;

    #[test]
    fn active_session_ignores_dead_pid_or_expired_and_strips_disk_password() {
        let dir = std::env::temp_dir().join(format!("wb-active-sec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        let mut cfg: ConfigFile = toml::from_str(SAMPLE).unwrap();
        std::fs::write(&cfg_path, toml::to_string_pretty(&cfg).unwrap()).unwrap();
        let mut live = BTreeMap::new();
        live.insert("isp_a".to_string(), cfg.profiles["isp_a"].clone());
        save_active_session(&cfg_path, "isp_a", &live).unwrap();
        let raw_saved = std::fs::read_to_string(active_session_path(&cfg_path)).unwrap();
        assert!(!raw_saved.contains("password = "), "config-known password was duplicated into active-session.toml: {raw_saved}");
        assert!(load_active_session(&cfg_path).is_some());

        let dead = raw_saved.replace(&format!("pid = {}", std::process::id()), "pid = 4294967292");
        std::fs::write(active_session_path(&cfg_path), &dead).unwrap();
        assert!(load_active_session(&cfg_path).is_none());
        assert!(!active_session_path(&cfg_path).exists(), "stale file from dead pid should be cleaned up");

        save_active_session(&cfg_path, "isp_a", &live).unwrap();
        let mut parsed: ActiveSessionFile = toml::from_str(&std::fs::read_to_string(active_session_path(&cfg_path)).unwrap()).unwrap();
        parsed.updated_at_unix = 1;
        std::fs::write(active_session_path(&cfg_path), toml::to_string_pretty(&parsed).unwrap()).unwrap();
        assert!(load_active_session(&cfg_path).is_none());
        let _ = cfg.profiles.remove("nonexistent");
        let _ = std::fs::remove_dir_all(dir);
    }
    #[test]
    fn parses_multiple_profiles_and_selects_default_or_named() {
        let cfg: ConfigFile = toml::from_str(SAMPLE).unwrap();
        assert_eq!(cfg.select_name(None).unwrap(), "isp_a");
        assert_eq!(cfg.select_name(Some("isp_b")).unwrap(), "isp_b");
        assert_eq!(cfg.profiles["isp_b"].winbox_port(), 8292);
        assert!(!cfg.profiles["isp_b"].shell_allowed());
        let err = cfg.select_name(Some("missing")).unwrap_err();
        assert!(err.contains("isp_a") && err.contains("isp_b"));
        let summary = serde_json::to_string(&summarize_profiles(&cfg)).unwrap();
        assert!(!summary.contains("secret-one"), "password must never be serialized in summaries");
    }

    #[test]
    fn password_env_resolution_and_missing_error_are_clear() {
        let cfg: ConfigFile = toml::from_str(SAMPLE).unwrap();
        std::env::set_var("TEST_ONLY_WINBOX_MCP_PW_B", "env-pass-123");
        assert_eq!(cfg.profiles["isp_b"].resolve_password().unwrap(), "env-pass-123");
        std::env::remove_var("TEST_ONLY_WINBOX_MCP_PW_B");
        assert!(cfg.profiles["isp_b"].resolve_password().unwrap_err().contains("TEST_ONLY_WINBOX_MCP_PW_B"));
    }

    #[test]
    fn active_session_file_roundtrip_and_cleanup() {
        let dir = std::env::temp_dir().join(format!("wb-active-sess-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        let cfg: ConfigFile = toml::from_str(SAMPLE).unwrap();
        let mut live = BTreeMap::new();
        live.insert("gui_admin_10_0_0_99".to_string(), cfg.profiles["isp_a"].clone());
        save_active_session(&cfg_path, "gui_admin_10_0_0_99", &live).unwrap();
        let loaded = load_active_session(&cfg_path).expect("active session must load");
        assert_eq!(loaded.active_profile, "gui_admin_10_0_0_99");
        assert!(loaded.profiles.contains_key("gui_admin_10_0_0_99"));
        remove_active_session(&cfg_path);
        assert!(load_active_session(&cfg_path).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}
