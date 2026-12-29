use crate::router::RouterManager;
use crate::tools;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiStyle {
    OpenAI,
    Anthropic,
    #[serde(rename = "kimi-cli")]
    KimiCli,
}

#[derive(Clone, Copy)]
pub struct ChatPreset {
    pub key: &'static str,
    pub label: &'static str,
    pub style: ApiStyle,
    pub base_url: &'static str,
    pub default_model: &'static str,
    pub env_key: &'static str,
}

pub fn chat_presets() -> &'static [ChatPreset] {
    &[
        ChatPreset { key: "kimi-cli", label: "Kimi CLI (login do PC)", style: ApiStyle::KimiCli, base_url: "", default_model: "", env_key: "" },
        ChatPreset { key: "kimi", label: "Kimi (Moonshot API)", style: ApiStyle::OpenAI, base_url: "https://api.moonshot.ai/v1", default_model: "kimi-k3.1-pro", env_key: "MOONSHOT_API_KEY" },
        ChatPreset { key: "ollama", label: "Ollama local (sem chave)", style: ApiStyle::OpenAI, base_url: "http://127.0.0.1:11434/v1", default_model: "qwen2.5:7b", env_key: "" },
        ChatPreset { key: "openai", label: "OpenAI", style: ApiStyle::OpenAI, base_url: "https://api.openai.com/v1", default_model: "gpt-4o-mini", env_key: "OPENAI_API_KEY" },
        ChatPreset { key: "openrouter", label: "OpenRouter", style: ApiStyle::OpenAI, base_url: "https://openrouter.ai/api/v1", default_model: "openai/gpt-4o-mini", env_key: "OPENROUTER_API_KEY" },
        ChatPreset { key: "anthropic", label: "Anthropic Claude", style: ApiStyle::Anthropic, base_url: "https://api.anthropic.com", default_model: "claude-sonnet-4-5", env_key: "ANTHROPIC_API_KEY" },
        ChatPreset { key: "custom", label: "Custom (OpenAI-compatible)", style: ApiStyle::OpenAI, base_url: "http://127.0.0.1:11434/v1", default_model: "local-model", env_key: "OPENAI_API_KEY" },
    ]
}

pub fn preset_by_key(key: &str) -> ChatPreset {
    let presets = chat_presets();
    presets.iter().copied().find(|p| p.key == key).unwrap_or(presets[0])
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ChatSettings {
    pub preset: String,
    pub style: ApiStyle,
    pub base_url: String,
    pub model: String,
    pub api_key_env: String,
    pub max_tool_rounds: usize,
}

impl Default for ChatSettings {
    fn default() -> Self {
        Self::for_preset("kimi-cli")
    }
}

impl ChatSettings {
    pub fn for_preset(key: &str) -> Self {
        let p = preset_by_key(key);
        Self {
            preset: p.key.to_string(),
            style: p.style,
            base_url: p.base_url.to_string(),
            model: p.default_model.to_string(),
            api_key_env: p.env_key.to_string(),
            max_tool_rounds: 8,
        }
    }

    pub fn apply_preset(&mut self, key: &str) {
        let rounds = self.max_tool_rounds.max(1);
        *self = Self::for_preset(key);
        self.max_tool_rounds = rounds;
    }
}

pub fn chat_settings_path(config_file: &Path) -> PathBuf {
    config_file.parent().unwrap_or(Path::new(".")).join("chat-settings.toml")
}

pub fn load_chat_settings(config_file: &Path) -> ChatSettings {
    std::fs::read_to_string(chat_settings_path(config_file))
        .ok()
        .and_then(|raw| toml::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn save_chat_settings(config_file: &Path, settings: &ChatSettings) -> Result<PathBuf, String> {
    let path = chat_settings_path(config_file);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let body = toml::to_string_pretty(settings).map_err(|e| e.to_string())?;
    std::fs::write(&path, body).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(path)
}

#[derive(Clone, Debug)]
pub enum ChatItem {
    User(String),
    Assistant(String),
    Tool { summary: String, is_error: bool },
    Info(String),
}

#[derive(Debug)]
pub enum ChatUpdate {
    Item { epoch: u64, item: ChatItem },
    Done { epoch: u64, context: Vec<Json>, error: Option<String> },
}

fn env_api_key(candidates: &[&str]) -> String {
    for name in candidates {
        if name.is_empty() { continue; }
        if let Ok(v) = std::env::var(name) {
            if !v.trim().is_empty() { return v.trim().to_string(); }
        }
    }
    String::new()
}

pub fn resolve_api_key(typed: &str, settings: &ChatSettings) -> String {
    if !typed.trim().is_empty() { return typed.trim().to_string(); }
    if !settings.api_key_env.trim().is_empty() {
        let primary = env_api_key(&[settings.api_key_env.trim()]);
        if !primary.is_empty() { return primary; }
    }
    match settings.preset.as_str() {
        "kimi" => env_api_key(&["MOONSHOT_API_KEY", "KIMI_API_KEY"]),
        "openai" | "custom" => env_api_key(&["OPENAI_API_KEY"]),
        "openrouter" => env_api_key(&["OPENROUTER_API_KEY", "OPENAI_API_KEY"]),
        "anthropic" => env_api_key(&["ANTHROPIC_API_KEY"]),
        _ => String::new(),
    }
}

pub fn endpoint_url(base: &str, style: ApiStyle) -> String {
    let b = base.trim().trim_end_matches('/');
    match style {
        ApiStyle::OpenAI => {
            if b.ends_with("/chat/completions") { b.to_string() }
            else if b.ends_with("/v1") { format!("{b}/chat/completions") }
            else { format!("{b}/v1/chat/completions") }
        }
        ApiStyle::Anthropic => {
            if b.ends_with("/v1/messages") { b.to_string() }
            else if b.ends_with("/v1") { format!("{b}/messages") }
            else { format!("{b}/v1/messages") }
        }
        ApiStyle::KimiCli => b.to_string(),
    }
}

pub fn openai_tools() -> Vec<Json> {
    tools::tool_definitions().into_iter().map(|t| {
        json!({
            "type": "function",
            "function": {
                "name": t.get("name").cloned().unwrap_or(Json::Null),
                "description": t.get("description").cloned().unwrap_or(Json::Null),
                "parameters": t.get("inputSchema").cloned().unwrap_or_else(|| json!({"type":"object","properties":{}})),
            }
        })
    }).collect()
}

pub fn anthropic_tools() -> Vec<Json> {
    tools::tool_definitions().into_iter().map(|t| json!({
        "name": t.get("name").cloned().unwrap_or(Json::Null),
        "description": t.get("description").cloned().unwrap_or(Json::Null),
        "input_schema": t.get("inputSchema").cloned().unwrap_or_else(|| json!({"type":"object","properties":{}})),
    })).collect()
}

fn system_prompt(profile: &str) -> String {
    format!(
        "Você é o assistente de rede integrado ao WinboxMCP. O profile padrão do roteador ativo nesta conversa é '{}'. \
         Use SEMPRE as tools router_* disponíveis para obter dados reais do roteador em vez de adivinhar; chame várias tools se precisar correlacionar informações. \
         Quando o usuário não mencionar outro profile, chame as tools com profile='{}'. Para diagnóstico prefira consultas de leitura. \
         Nunca tente reboot/reset nem comandos destrutivos sem pedido explícito e confirmação. \
         Responda em português do Brasil, direto e didático (use listas curtas quando ajudar), resumindo os dados importantes em vez de despejar JSON bruto.",
        profile, profile
    )
}

fn redact(s: &str, secrets: &[&str]) -> String {
    let mut out = s.to_string();
    for sec in secrets {
        if sec.trim().len() >= 4 {
            out = out.replace(sec.trim(), "***");
        }
    }
    out
}

fn parse_error_message(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Json>(body) {
        if let Some(msg) = v.pointer("/error/message").and_then(Json::as_str) {
            return msg.to_string();
        }
        if let Some(msg) = v.get("error").and_then(Json::as_str) {
            return msg.to_string();
        }
    }
    body.chars().take(400).collect()
}

fn http_post_json(url: &str, headers: &[(String, String)], body: &Json) -> Result<Json, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout(Duration::from_secs(120))
        .build();
    let payload = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    let mut req = agent.post(url).set("Content-Type", "application/json").set("Accept", "application/json");
    for (k, v) in headers {
        req = req.set(k, v);
    }
    let response = match req.send_bytes(&payload) {
        Ok(resp) => resp,
        Err(ureq::Error::Status(code, resp)) => {
            let mut txt = String::new();
            let _ = resp.into_reader().take(65536).read_to_string(&mut txt);
            return Err(format!("HTTP {code}: {}", parse_error_message(&txt)));
        }
        Err(ureq::Error::Transport(t)) => return Err(format!("network error calling API endpoint: {t}")),
    };
    let mut buf = Vec::new();
    response.into_reader().take(32 * 1024 * 1024).read_to_end(&mut buf).map_err(|e| format!("cannot read API response body: {e}"))?;
    serde_json::from_slice(&buf).map_err(|e| format!("API returned invalid JSON ({e}): {}", String::from_utf8_lossy(&buf[..buf.len().min(200)])))
}

fn openai_content_text(content: &Json) -> String {
    if let Some(s) = content.as_str() { return s.to_string(); }
    if let Some(parts) = content.as_array() {
        let texts: Vec<&str> = parts.iter().filter_map(|p| {
            if p.get("type").and_then(Json::as_str).map(|t| t == "text").unwrap_or(true) { p.get("text").and_then(Json::as_str) } else { None }
        }).collect();
        return texts.join("\n");
    }
    String::new()
}

fn compact_preview(text: &str, max_chars: usize) -> String {
    let one_line: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut s: String = one_line.chars().take(max_chars).collect();
    if one_line.chars().count() > max_chars { s.push_str("..."); }
    s
}

fn cap_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars { return text.to_string(); }
    let mut s: String = text.chars().take(max_chars).collect();
    s.push_str("\n...[truncated]");
    s
}

fn openai_tool_args(raw: &Json) -> Json {
    if let Some(s) = raw.as_str() {
        serde_json::from_str::<Json>(s).unwrap_or_else(|_| json!({}))
    } else if raw.is_object() {
        raw.clone()
    } else {
        json!({})
    }
}

async fn call_router_tool(manager: &Arc<RouterManager>, profile: &str, name: &str, mut args: Json) -> (Json, bool) {
    if !args.is_object() { args = json!({}); }
    if let Some(map) = args.as_object_mut() {
        if !map.get("profile").and_then(Json::as_str).map(|s| !s.is_empty()).unwrap_or(false) {
            map.insert("profile".into(), Json::String(profile.to_string()));
        }
    }
    tools::dispatch(manager, name, &args).await
}

fn emit_item(tx: &mpsc::UnboundedSender<ChatUpdate>, epoch: u64, item: ChatItem) {
    let _ = tx.send(ChatUpdate::Item { epoch, item });
}

async fn run_openai_loop(settings: &ChatSettings, key: &str, profile: &str, user_text: &str, base_context: Vec<Json>, manager: &Arc<RouterManager>, epoch: u64, tx: &mpsc::UnboundedSender<ChatUpdate>) -> Result<Vec<Json>, String> {
    let url = endpoint_url(&settings.base_url, ApiStyle::OpenAI);
    let mut headers = Vec::new();
    if !key.is_empty() { headers.push(("Authorization".to_string(), format!("Bearer {key}"))); }
    let mut convo_for_start = base_context;
    convo_for_start.push(json!({"role":"user","content":user_text}));
    let mut api_messages = vec![json!({"role":"system","content":system_prompt(profile)})];
    api_messages.extend(convo_for_start.iter().cloned());
    let tools = openai_tools();
    let rounds = settings.max_tool_rounds.max(1);

    for _ in 0..rounds {
        let body = json!({"model": settings.model, "messages": api_messages, "tools": tools, "tool_choice": "auto"});
        let u = url.clone();
        let h = headers.clone();
        let resp = tokio::task::spawn_blocking(move || http_post_json(&u, &h, &body)).await.map_err(|e| format!("HTTP worker task failed: {e}"))??;
        let msg = resp.pointer("/choices/0/message").cloned().ok_or_else(|| format!("API response has no choices[0].message: {}", compact_preview(&resp.to_string(), 300)))?;
        let text = openai_content_text(msg.get("content").unwrap_or(&Json::Null));
        api_messages.push(msg.clone());
        if !text.trim().is_empty() { emit_item(tx, epoch, ChatItem::Assistant(text)); }
        let tool_calls = msg.get("tool_calls").and_then(Json::as_array).cloned().unwrap_or_default();
        if tool_calls.is_empty() {
            let clean_convo: Vec<Json> = api_messages[1..].to_vec();
            return Ok(clean_convo);
        }
        for call in tool_calls {
            let name = call.pointer("/function/name").and_then(Json::as_str).unwrap_or("").to_string();
            let call_id = call.get("id").and_then(Json::as_str).unwrap_or("call_unknown").to_string();
            let args = openai_tool_args(call.pointer("/function/arguments").unwrap_or(&Json::Null));
            let (res, is_err) = call_router_tool(manager, profile, &name, args).await;
            let res_str = serde_json::to_string(&res).unwrap_or_else(|_| "{}".into());
            let summary = format!("{} -> {} ({})", name, if is_err { "ERRO" } else { "ok" }, compact_preview(&res_str, 170));
            emit_item(tx, epoch, ChatItem::Tool { summary, is_error: is_err });
            let tool_msg = json!({"role":"tool","tool_call_id":call_id,"content":cap_chars(&res_str, 16000)});
            api_messages.push(tool_msg.clone());
        }
        if api_messages.len() > 70 {
            let target = api_messages.len().saturating_sub(50);
            let cut = (target..api_messages.len()).find(|i| api_messages[*i].get("role").and_then(Json::as_str) == Some("user")).unwrap_or(target);
            if cut > 1 { api_messages.drain(1..cut); }
        }
    }
    Err("Atingiu o limite de rodadas seguidas de ferramentas; peça um resumo ou continue em outra mensagem.".into())
}

async fn run_anthropic_loop(settings: &ChatSettings, key: &str, profile: &str, user_text: &str, base_context: Vec<Json>, manager: &Arc<RouterManager>, epoch: u64, tx: &mpsc::UnboundedSender<ChatUpdate>) -> Result<Vec<Json>, String> {
    let url = endpoint_url(&settings.base_url, ApiStyle::Anthropic);
    let headers = vec![
        ("x-api-key".to_string(), key.to_string()),
        ("anthropic-version".to_string(), "2023-06-01".to_string()),
    ];
    let mut convo = base_context;
    convo.push(json!({"role":"user","content":[{"type":"text","text":user_text}]}));
    let tools = anthropic_tools();
    let rounds = settings.max_tool_rounds.max(1);

    for _ in 0..rounds {
        let body = json!({"model": settings.model, "max_tokens": 4096, "system": system_prompt(profile), "messages": convo, "tools": tools});
        let u = url.clone();
        let h = headers.clone();
        let resp = tokio::task::spawn_blocking(move || http_post_json(&u, &h, &body)).await.map_err(|e| format!("HTTP worker task failed: {e}"))??;
        let blocks = resp.get("content").and_then(Json::as_array).cloned().ok_or_else(|| format!("Anthropic response without content blocks: {}", compact_preview(&resp.to_string(), 300)))?;
        let mut texts = Vec::new();
        let mut tool_uses = Vec::new();
        for b in &blocks {
            match b.get("type").and_then(Json::as_str) {
                Some("text") => if let Some(t) = b.get("text").and_then(Json::as_str) { texts.push(t.to_string()); },
                Some("tool_use") => tool_uses.push(b.clone()),
                _ => {}
            }
        }
        let joined = texts.join("\n");
        if !joined.trim().is_empty() { emit_item(tx, epoch, ChatItem::Assistant(joined)); }
        convo.push(json!({"role":"assistant","content":blocks}));
        if tool_uses.is_empty() {
            return Ok(convo);
        }
        let mut results = Vec::new();
        for tu in tool_uses {
            let name = tu.get("name").and_then(Json::as_str).unwrap_or("").to_string();
            let id = tu.get("id").and_then(Json::as_str).unwrap_or("toolu_unknown").to_string();
            let input = tu.get("input").cloned().unwrap_or_else(|| json!({}));
            let (res, is_err) = call_router_tool(manager, profile, &name, input).await;
            let res_str = serde_json::to_string(&res).unwrap_or_else(|_| "{}".into());
            let summary = format!("{} -> {} ({})", name, if is_err { "ERRO" } else { "ok" }, compact_preview(&res_str, 170));
            emit_item(tx, epoch, ChatItem::Tool { summary, is_error: is_err });
            results.push(json!({"type":"tool_result","tool_use_id":id,"content":cap_chars(&res_str, 16000),"is_error":is_err}));
        }
        convo.push(json!({"role":"user","content":results}));
    }
    Err("Atingiu o limite de rodadas seguidas de ferramentas; peça um resumo ou continue em outra mensagem.".into())
}

#[derive(Debug, PartialEq)]
pub enum KimiStreamEvent {
    Session(String),
    Assistant(String),
    ToolCall { id: String, name: String },
    ToolResult { call_id: String, text: String },
}

pub fn parse_kimi_stream_line(line: &str) -> Vec<KimiStreamEvent> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') { return Vec::new(); }
    let Ok(v) = serde_json::from_str::<Json>(trimmed) else { return Vec::new(); };
    let mut out = Vec::new();
    if let Some(sid) = v.get("session_id").and_then(Json::as_str) {
        if !sid.trim().is_empty() { out.push(KimiStreamEvent::Session(sid.to_string())); }
    }
    match v.get("role").and_then(Json::as_str) {
        Some("assistant") => {
            if let Some(content) = v.get("content").and_then(Json::as_str) {
                if !content.trim().is_empty() { out.push(KimiStreamEvent::Assistant(content.to_string())); }
            }
            if let Some(calls) = v.get("tool_calls").and_then(Json::as_array) {
                for call in calls {
                    let name = call.pointer("/function/name").and_then(Json::as_str).unwrap_or("").to_string();
                    let id = call.get("id").and_then(Json::as_str).unwrap_or("").to_string();
                    if !name.is_empty() { out.push(KimiStreamEvent::ToolCall { id, name }); }
                }
            }
        }
        Some("tool") => {
            let call_id = v.get("tool_call_id").and_then(Json::as_str).unwrap_or("").to_string();
            let text = match v.get("content") {
                Some(Json::String(s)) => s.clone(),
                Some(other) => other.to_string(),
                None => String::new(),
            };
            out.push(KimiStreamEvent::ToolResult { call_id, text });
        }
        _ => {}
    }
    out
}

static KIMI_CLI_CACHE: std::sync::OnceLock<(PathBuf, PathBuf)> = std::sync::OnceLock::new();

pub fn locate_kimi_cli() -> Result<(PathBuf, PathBuf), String> {
    if let Some(cached) = KIMI_CLI_CACHE.get() { return Ok(cached.clone()); }
    let home = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")).unwrap_or_default();
    let mut main_candidates: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("WINBOX_MCP_KIMI_MAIN") { main_candidates.push(PathBuf::from(p)); }
    if let Ok(appdata) = std::env::var("APPDATA") {
        main_candidates.push(PathBuf::from(&appdata).join("npm").join("node_modules").join("@moonshot-ai").join("kimi-code").join("dist").join("main.mjs"));
    }
    if !home.is_empty() {
        main_candidates.push(PathBuf::from(&home).join(".npm-global").join("lib").join("node_modules").join("@moonshot-ai").join("kimi-code").join("dist").join("main.mjs"));
        main_candidates.push(PathBuf::from(&home).join(".local").join("lib").join("node_modules").join("@moonshot-ai").join("kimi-code").join("dist").join("main.mjs"));
        main_candidates.push(PathBuf::from(&home).join("Library").join("Application Support").join("npm").join("lib").join("node_modules").join("@moonshot-ai").join("kimi-code").join("dist").join("main.mjs"));
    }
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let path_dirs: Vec<PathBuf> = std::env::split_paths(&path_var).collect();
    for dir in &path_dirs {
        main_candidates.push(dir.join("node_modules").join("@moonshot-ai").join("kimi-code").join("dist").join("main.mjs"));
        main_candidates.push(dir.join("..").join("lib").join("node_modules").join("@moonshot-ai").join("kimi-code").join("dist").join("main.mjs"));
        main_candidates.push(dir.join("..").join("node_modules").join("@moonshot-ai").join("kimi-code").join("dist").join("main.mjs"));
    }
    let main_mjs = main_candidates.into_iter().find(|p| p.is_file())
        .ok_or_else(|| "Kimi Code CLI nao encontrado. Instale com: npm install -g @moonshot-ai/kimi-code (precisa Node >= 22.19) e rode 'kimi' uma vez para fazer login.".to_string())?;

    let node_name = if cfg!(windows) { "node.exe" } else { "node" };
    let mut node_candidates: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("WINBOX_MCP_NODE") { node_candidates.push(PathBuf::from(p)); }
    for dir in &path_dirs { node_candidates.push(dir.join(node_name)); }
    if cfg!(windows) { node_candidates.push(PathBuf::from("C:\\Program Files\\nodejs\\node.exe")); }
    let node_exe = node_candidates.into_iter().find(|p| p.is_file()).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(node_name));
    let pair = (node_exe, main_mjs);
    let _ = KIMI_CLI_CACHE.set(pair.clone());
    Ok(pair)
}

struct KimiRunStats {
    session_id: Option<String>,
    assistant_count: usize,
    exit_code: i32,
    stderr_tail: String,
}

pub fn load_kimi_cli_models() -> (Option<String>, Vec<String>) {
    let home = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")).unwrap_or_default();
    let path = PathBuf::from(home).join(".kimi-code").join("config.toml");
    let Ok(raw) = std::fs::read_to_string(path) else { return (None, Vec::new()); };
    let Ok(doc) = raw.parse::<toml::Value>() else { return (None, Vec::new()); };
    let default_model = doc.get("default_model").and_then(|v| v.as_str()).map(str::to_string);
    let mut models: Vec<String> = doc.get("models").and_then(|m| m.as_table())
        .map(|t| t.keys().cloned().collect()).unwrap_or_default();
    models.sort();
    (default_model, models)
}

async fn run_kimi_cli_once(node_exe: &Path, main_mjs: &Path, workdir: &Path, sid: Option<&str>, model: &str, prompt: &str, profile: &str, epoch: u64, tx: &mpsc::UnboundedSender<ChatUpdate>) -> Result<KimiRunStats, String> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let mut args: Vec<String> = vec![main_mjs.to_string_lossy().to_string(), "-p".into(), "--stdin".into(), "--output-format".into(), "stream-json".into()];
    if !model.trim().is_empty() { args.push("-m".into()); args.push(model.trim().to_string()); }
    if let Some(s) = sid { args.push("-S".into()); args.push(s.to_string()); }
    let mut cmd = tokio::process::Command::new(node_exe);
    cmd.args(&args)
        .current_dir(workdir)
        .env("KIMI_CODE_TRUST_WORKSPACE", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| format!("Nao consegui iniciar o Kimi CLI ({}): {e}", node_exe.display()))?;
    let mut stdin = child.stdin.take().ok_or("sem stdin do Kimi CLI")?;
    let stdout = child.stdout.take().ok_or("sem stdout do Kimi CLI")?;
    let mut stderr = child.stderr.take().ok_or("sem stderr do Kimi CLI")?;

    let full_prompt = format!(
        "[Contexto WinboxMCP] Profile padrao do roteador: '{profile}'. Para consultar o roteador use as tools MCP mcp__winbox__router_* (passe profile='{profile}') em vez de adivinhar. Responda em portugues do Brasil, direto.\n\nPedido do usuario: {prompt}"
    );
    stdin.write_all(full_prompt.as_bytes()).await.map_err(|e| format!("erro escrevendo no Kimi CLI: {e}"))?;
    stdin.shutdown().await.map_err(|e| format!("erro fechando stdin do Kimi CLI: {e}"))?;
    drop(stdin);

    let stderr_task = tokio::spawn(async move {
        let mut buf = String::new();
        let _ = stderr.read_to_string(&mut buf).await;
        buf
    });

    let mut reader = BufReader::new(stdout).lines();
    let mut session_id = sid.map(str::to_string);
    let mut assistant_count = 0usize;
    let mut calls: std::collections::HashMap<String, (String, bool)> = std::collections::HashMap::new();

    let read_result = tokio::time::timeout(Duration::from_secs(300), async {
        while let Some(line) = reader.next_line().await.map_err(|e| format!("erro lendo stream-json do Kimi CLI: {e}"))? {
            for ev in parse_kimi_stream_line(&line) {
                match ev {
                    KimiStreamEvent::Session(s) => session_id = Some(s),
                    KimiStreamEvent::Assistant(text) => {
                        assistant_count += 1;
                        emit_item(tx, epoch, ChatItem::Assistant(text));
                    }
                    KimiStreamEvent::ToolCall { id, name } => {
                        let skip = name == "select_tools";
                        let clean = name.strip_prefix("mcp__winbox__").unwrap_or(&name).to_string();
                        calls.insert(id, (clean, skip));
                    }
                    KimiStreamEvent::ToolResult { call_id, text } => {
                        if let Some((label, skip)) = calls.remove(&call_id) {
                            if !skip {
                                let lower = text.to_ascii_lowercase();
                                let is_err = lower.contains("\"iserror\":true") || lower.starts_with("error:") || lower.contains("\"error\":");
                                emit_item(tx, epoch, ChatItem::Tool { summary: format!("{label} -> {}", compact_preview(&text, 160)), is_error: is_err });
                            }
                        }
                    }
                }
            }
        }
        child.wait().await.map_err(|e| format!("erro esperando Kimi CLI terminar: {e}"))
    }).await;

    let status = match read_result {
        Ok(r) => r?,
        Err(_) => return Err("Kimi CLI excedeu 300s sem terminar (processo encerrado).".into()),
    };
    let stderr_text = stderr_task.await.unwrap_or_default();
    let stderr_tail: String = stderr_text.lines().filter(|l| !l.trim().is_empty()).last().unwrap_or("").chars().take(500).collect();
    Ok(KimiRunStats { session_id, assistant_count, exit_code: status.code().unwrap_or(-1), stderr_tail })
}

async fn run_kimi_cli_loop(settings: &ChatSettings, profile: &str, user_text: &str, base_context: Vec<Json>, epoch: u64, tx: &mpsc::UnboundedSender<ChatUpdate>) -> Result<Vec<Json>, String> {
    let _ = settings;
    let (node_exe, main_mjs) = locate_kimi_cli()?;
    let home = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")).unwrap_or_else(|_| ".".into());
    let workdir = PathBuf::from(home).join(".winbox-mcp").join("kimi-chat-workspace");
    std::fs::create_dir_all(&workdir).map_err(|e| format!("cannot create {}: {e}", workdir.display()))?;
    let sid: Option<String> = base_context.first().and_then(|v| v.get("cli_session_id")).and_then(Json::as_str).map(str::to_string);

    let first = run_kimi_cli_once(&node_exe, &main_mjs, &workdir, sid.as_deref(), &settings.model, user_text, profile, epoch, tx).await?;
    let stats = if first.exit_code != 0 && first.assistant_count == 0 && sid.is_some() {
        emit_item(tx, epoch, ChatItem::Info("Sessao anterior do Kimi CLI ocupada ou expirada; iniciando sessao nova.".into()));
        run_kimi_cli_once(&node_exe, &main_mjs, &workdir, None, &settings.model, user_text, profile, epoch, tx).await?
    } else {
        first
    };

    if stats.exit_code != 0 && stats.assistant_count == 0 {
        let hint = if stats.exit_code == 4 { " (codigo 4: sessao ocupada ou login necessario; rode 'kimi' no terminal para conferir login)" } else { "" };
        return Err(format!("Kimi CLI terminou com codigo {}{}: {}", stats.exit_code, hint, if stats.stderr_tail.is_empty() { "sem mensagem em stderr" } else { &stats.stderr_tail }));
    }
    Ok(match stats.session_id {
        Some(s) => vec![json!({"cli_session_id": s})],
        None => base_context,
    })
}

pub async fn run_turn(settings: ChatSettings, typed_api_key: String, profile: String, user_text: String, base_context: Vec<Json>, epoch: u64, manager: Arc<RouterManager>, tx: mpsc::UnboundedSender<ChatUpdate>) {
    if settings.style == ApiStyle::KimiCli || settings.preset == "kimi-cli" {
        let result = run_kimi_cli_loop(&settings, &profile, &user_text, base_context.clone(), epoch, &tx).await;
        match result {
            Ok(ctx) => { let _ = tx.send(ChatUpdate::Done { epoch, context: ctx, error: None }); }
            Err(e) => { let _ = tx.send(ChatUpdate::Done { epoch, context: base_context, error: Some(e) }); }
        }
        return;
    }
    let key = resolve_api_key(&typed_api_key, &settings);
    let local_url = settings.base_url.contains("127.0.0.1") || settings.base_url.contains("localhost");
    if key.is_empty() && settings.preset != "ollama" && settings.preset != "custom" && !local_url {
        let env_hint = if settings.api_key_env.is_empty() { "a variável de ambiente do provedor".into() } else { format!("a variável {}", settings.api_key_env) };
        let msg = format!("Falta a API key: clique em Config para colar a chave (fica só em memória) ou defina {env_hint} antes de abrir o app. Para testar sem chave, escolha Ollama local (com Ollama rodando e modelo baixado).");
        let _ = tx.send(ChatUpdate::Done { epoch, context: base_context, error: Some(msg) });
        return;
    }
    let result = match settings.style {
        ApiStyle::OpenAI => run_openai_loop(&settings, &key, &profile, &user_text, base_context.clone(), &manager, epoch, &tx).await,
        ApiStyle::Anthropic => run_anthropic_loop(&settings, &key, &profile, &user_text, base_context.clone(), &manager, epoch, &tx).await,
        ApiStyle::KimiCli => unreachable!(),
    };
    match result {
        Ok(ctx) => { let _ = tx.send(ChatUpdate::Done { epoch, context: ctx, error: None }); }
        Err(e) => {
            let clean = redact(&e, &[&key]);
            let _ = tx.send(ChatUpdate::Done { epoch, context: base_context, error: Some(clean) });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
        use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[test]
    fn endpoints_and_tools_shapes_are_valid() {
        assert_eq!(endpoint_url("https://api.moonshot.ai/v1/", ApiStyle::OpenAI), "https://api.moonshot.ai/v1/chat/completions");
        assert_eq!(endpoint_url("https://api.anthropic.com", ApiStyle::Anthropic), "https://api.anthropic.com/v1/messages");
        let tool_count = tools::tool_definitions().len();
        assert!(tool_count >= 8);
        assert_eq!(openai_tools().len(), tool_count);
        assert_eq!(anthropic_tools().len(), tool_count);
        assert_eq!(openai_tools()[0]["type"], "function");
        assert!(anthropic_tools()[0].get("input_schema").is_some());
    }

    #[test]
    fn settings_persist_never_serializes_api_key() {
        let s = ChatSettings::default();
        let raw = toml::to_string_pretty(&s).unwrap();
        assert!(!raw.contains("api_key ="));
        assert!(!raw.contains("password"));
        let s2: ChatSettings = toml::from_str(&raw).unwrap();
        assert_eq!(s2.preset, s.preset);
        assert_eq!(s2.model, s.model);
    }

    #[test]
    fn full_tool_loop_over_local_http_calls_real_dispatch() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let cap_clone = captured.clone();
        let server = std::thread::spawn(move || {
            for i in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                let mut header_buf = Vec::new();
                let mut tmp = [0u8; 512];
                let header_end;
                loop {
                    let n = stream.read(&mut tmp).unwrap();
                    assert!(n > 0);
                    header_buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let headers_txt = String::from_utf8_lossy(&header_buf[..header_end]).to_string();
                let mut content_len = 0usize;
                for line in headers_txt.lines() {
                    if line.to_ascii_lowercase().starts_with("content-length:") {
                        content_len = line.split(':').nth(1).unwrap().trim().parse().unwrap();
                    }
                }
                while header_buf.len() < header_end + content_len {
                    let n = stream.read(&mut tmp).unwrap();
                    if n == 0 { break; }
                    header_buf.extend_from_slice(&tmp[..n]);
                }
                let body = String::from_utf8_lossy(&header_buf[header_end..header_end + content_len]).to_string();
                cap_clone.lock().unwrap().push(body);
                let payload = if i == 0 {
                    json!({"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"router_list_profiles","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}).to_string()
                } else {
                    json!({"choices":[{"message":{"role":"assistant","content":"O profile de teste esta configurado corretamente."},"finish_reason":"stop"}]}).to_string()
                };
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", payload.len(), payload);
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        });

        let dir = std::env::temp_dir().join(format!("wb-agent-chat-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        crate::plugplay::ensure_config(&cfg_path).unwrap();
        let mgr = Arc::new(RouterManager::new(cfg_path));
        let mut settings = ChatSettings::for_preset("custom");
        settings.base_url = format!("http://{addr}/v1");
        settings.model = "mock-model".into();
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        rt.block_on(run_turn(settings, String::new(), "example".into(), "Liste os profiles".into(), Vec::new(), 7, mgr, tx));

        let mut items = Vec::new();
        let mut done_ctx = None;
        while let Ok(u) = rx.try_recv() {
            match u {
                ChatUpdate::Item { item, .. } => items.push(item),
                ChatUpdate::Done { context, error, .. } => { assert!(error.is_none(), "unexpected error: {error:?}"); done_ctx = Some(context); }
            }
        }
        server.join().unwrap();
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[1].contains("\"role\":\"tool\"") && reqs[1].contains("call_1"));
        assert!(items.iter().any(|i| matches!(i, ChatItem::Tool { is_error: false, .. })));
        assert!(items.iter().any(|i| matches!(i, ChatItem::Assistant(t) if t.contains("configurado"))));
        assert_eq!(done_ctx.unwrap().len(), 4);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn kimi_cli_stream_json_parser_handles_real_event_shapes() {
        let lines = [
            r#"{"role":"meta","type":"system.version","version":"2.11.1"}"#,
            r#"{"role":"assistant","tool_calls":[{"type":"function","id":"tc1","function":{"name":"select_tools","arguments":"{\"names\":[\"mcp__winbox__router_list_profiles\"]}"}}]}"#,
            r#"{"role":"tool","tool_call_id":"tc1","content":"Loaded: mcp__winbox__router_list_profiles"}"#,
            r#"{"role":"assistant","tool_calls":[{"type":"function","id":"tc2","function":{"name":"mcp__winbox__router_list_profiles","arguments":"{}"}}]}"#,
            r#"{"role":"tool","tool_call_id":"tc2","content":"[\"lab_chr\"]"}"#,
            r#"{"role":"assistant","content":"lab_chr"}"#,
            r#"{"role":"meta","type":"session.resume_hint","session_id":"session_abc-123","command":"kimi -r session_abc-123","content":"To resume"}"#,
        ];
        let mut events = Vec::new();
        for l in lines { events.extend(parse_kimi_stream_line(l)); }
        assert_eq!(events, vec![
            KimiStreamEvent::ToolCall { id: "tc1".into(), name: "select_tools".into() },
            KimiStreamEvent::ToolResult { call_id: "tc1".into(), text: "Loaded: mcp__winbox__router_list_profiles".into() },
            KimiStreamEvent::ToolCall { id: "tc2".into(), name: "mcp__winbox__router_list_profiles".into() },
            KimiStreamEvent::ToolResult { call_id: "tc2".into(), text: "[\"lab_chr\"]".into() },
            KimiStreamEvent::Assistant("lab_chr".into()),
            KimiStreamEvent::Session("session_abc-123".into()),
        ]);
        assert!(parse_kimi_stream_line("plain banner line").is_empty());
        let raw = toml::to_string_pretty(&ChatSettings::default()).unwrap();
        assert!(raw.contains("kimi-cli"));
        assert_eq!(ChatSettings::default().preset, "kimi-cli");
        let rt: ChatSettings = toml::from_str(&raw).unwrap();
        assert_eq!(rt.style, ApiStyle::KimiCli);
    }
}
