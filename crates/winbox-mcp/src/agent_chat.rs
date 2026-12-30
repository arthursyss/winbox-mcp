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
    #[serde(rename = "agy-cli")]
    AgyCli,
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
        ChatPreset { key: "agy-cli", label: "Antigravity CLI (agy)", style: ApiStyle::AgyCli, base_url: "", default_model: "", env_key: "" },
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
    #[serde(default)]
    pub prefer_code_mode: bool,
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
            max_tool_rounds: 12,
            prefer_code_mode: false,
        }
    }

    pub fn apply_preset(&mut self, key: &str) {
        let rounds = self.max_tool_rounds.max(1);
        let prefer_code_mode = self.prefer_code_mode;
        *self = Self::for_preset(key);
        self.max_tool_rounds = rounds;
        self.prefer_code_mode = prefer_code_mode;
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
        ApiStyle::KimiCli | ApiStyle::AgyCli => b.to_string(),
    }
}

pub fn openai_tools_for_mode(mode: tools::McpMode) -> Vec<Json> {
    tools::tool_definitions_for_mode(mode).into_iter().map(|t| {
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

pub fn openai_tools() -> Vec<Json> {
    openai_tools_for_mode(tools::McpMode::Hybrid)
}

pub fn anthropic_tools_for_mode(mode: tools::McpMode) -> Vec<Json> {
    tools::tool_definitions_for_mode(mode).into_iter().map(|t| json!({
        "name": t.get("name").cloned().unwrap_or(Json::Null),
        "description": t.get("description").cloned().unwrap_or(Json::Null),
        "input_schema": t.get("inputSchema").cloned().unwrap_or_else(|| json!({"type":"object","properties":{}})),
    })).collect()
}

pub fn anthropic_tools() -> Vec<Json> {
    anthropic_tools_for_mode(tools::McpMode::Hybrid)
}

const RECOVERY_RULE: &str = "REGRA DE RECUPERACAO (Code Mode sempre disponivel): se qualquer tool retornar erro, NAO desista nem encerre sem resposta. Chame router_search_api para descobrir as funcoes wb.* e schemas .jg reais do roteador, tente alternativa via router_execute_code e SEMPRE entregue uma resposta final clara em portugues do Brasil.";
const TOOL_ERROR_REMINDER: &str = "\n[Code Mode recovery] Se esta tool falhou, chame router_search_api para descobrir metodos wb.* / schemas .jg e use router_execute_code como alternativa antes de responder.";
const MAX_ROUNDS_SUMMARY_PROMPT: &str = "Voce atingiu o limite de chamadas de ferramentas neste turno. Com base apenas nas informacoes e resultados de tools ja obtidos acima, redija agora uma resposta final clara e resumida em portugues do Brasil para o usuario.";

fn format_tool_result_for_model(res_str: &str, is_err: bool) -> String {
    let mut content = cap_chars(res_str, 16000);
    if is_err && !content.contains("router_search_api") {
        content.push_str(TOOL_ERROR_REMINDER);
    }
    content
}

fn system_prompt(profile: &str) -> String {
    format!(
        "Você é o assistente de rede integrado ao WinboxMCP. O profile do roteador ATIVO agora na tela é '{}' (o usuário pode trocar de roteador/aba a qualquer momento — nunca reutilize dados de outro roteador). \
         Use SEMPRE as tools router_* clássicas disponíveis para obter dados reais do roteador em vez de adivinhar; chame várias tools se precisar correlacionar informações. \
         Quando estiver em Code Mode (apenas `router_search_api` e `router_execute_code`) ou precisar fazer consultas multi-etapa em um único turno, use `router_search_api` para descobrir métodos e `router_execute_code` para executar a consulta/correlação no roteador em uma única chamada. \
         Quando o usuário não mencionar outro profile, chame as tools com profile='{}' (ou omita profile para usar o roteador ativo automaticamente). Para diagnóstico prefira consultas de leitura. \
         Nunca tente reboot/reset nem comandos destrutivos sem pedido explícito e confirmação. \
         {RECOVERY_RULE} \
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
    let mode = if settings.prefer_code_mode { tools::McpMode::Code } else { tools::McpMode::Hybrid };
    let tools = openai_tools_for_mode(mode);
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
            let tool_msg = json!({"role":"tool","tool_call_id":call_id,"content":format_tool_result_for_model(&res_str, is_err)});
            api_messages.push(tool_msg.clone());
        }
        if api_messages.len() > 70 {
            let target = api_messages.len().saturating_sub(50);
            let cut = (target..api_messages.len()).find(|i| api_messages[*i].get("role").and_then(Json::as_str) == Some("user")).unwrap_or(target);
            if cut > 1 { api_messages.drain(1..cut); }
        }
    }

    api_messages.push(json!({"role":"user","content":MAX_ROUNDS_SUMMARY_PROMPT}));
    let final_body = json!({"model": settings.model, "messages": api_messages});
    let u = url;
    let h = headers;
    let resp = tokio::task::spawn_blocking(move || http_post_json(&u, &h, &final_body)).await.map_err(|e| format!("HTTP worker task failed: {e}"))??;
    let msg = resp.pointer("/choices/0/message").cloned().ok_or_else(|| format!("API response has no choices[0].message: {}", compact_preview(&resp.to_string(), 300)))?;
    let text = openai_content_text(msg.get("content").unwrap_or(&Json::Null));
    api_messages.push(msg);
    if !text.trim().is_empty() {
        emit_item(tx, epoch, ChatItem::Assistant(text));
    } else {
        emit_item(tx, epoch, ChatItem::Info("Aviso: o modelo atingiu o limite de rodadas de ferramentas e encerrou sem texto final.".into()));
    }
    Ok(api_messages[1..].to_vec())
}

async fn run_anthropic_loop(settings: &ChatSettings, key: &str, profile: &str, user_text: &str, base_context: Vec<Json>, manager: &Arc<RouterManager>, epoch: u64, tx: &mpsc::UnboundedSender<ChatUpdate>) -> Result<Vec<Json>, String> {
    let url = endpoint_url(&settings.base_url, ApiStyle::Anthropic);
    let headers = vec![
        ("x-api-key".to_string(), key.to_string()),
        ("anthropic-version".to_string(), "2023-06-01".to_string()),
    ];
    let mut convo = base_context;
    convo.push(json!({"role":"user","content":[{"type":"text","text":user_text}]}));
    let mode = if settings.prefer_code_mode { tools::McpMode::Code } else { tools::McpMode::Hybrid };
    let tools = anthropic_tools_for_mode(mode);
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
            results.push(json!({"type":"tool_result","tool_use_id":id,"content":format_tool_result_for_model(&res_str, is_err),"is_error":is_err}));
        }
        convo.push(json!({"role":"user","content":results}));
    }

    if let Some(last) = convo.last_mut().filter(|m| m.get("role").and_then(Json::as_str) == Some("user")) {
        if let Some(arr) = last.get_mut("content").and_then(Json::as_array_mut) {
            arr.push(json!({"type":"text","text":MAX_ROUNDS_SUMMARY_PROMPT}));
        } else {
            convo.push(json!({"role":"user","content":[{"type":"text","text":MAX_ROUNDS_SUMMARY_PROMPT}]}));
        }
    } else {
        convo.push(json!({"role":"user","content":[{"type":"text","text":MAX_ROUNDS_SUMMARY_PROMPT}]}));
    }
    let final_body = json!({"model": settings.model, "max_tokens": 4096, "system": system_prompt(profile), "messages": convo});
    let u = url;
    let h = headers;
    let resp = tokio::task::spawn_blocking(move || http_post_json(&u, &h, &final_body)).await.map_err(|e| format!("HTTP worker task failed: {e}"))??;
    let blocks = resp.get("content").and_then(Json::as_array).cloned().ok_or_else(|| format!("Anthropic response without content blocks: {}", compact_preview(&resp.to_string(), 300)))?;
    let texts: Vec<String> = blocks.iter()
        .filter(|b| b.get("type").and_then(Json::as_str) == Some("text"))
        .filter_map(|b| b.get("text").and_then(Json::as_str).map(str::to_string))
        .collect();
    let joined = texts.join("\n");
    if !joined.trim().is_empty() {
        emit_item(tx, epoch, ChatItem::Assistant(joined));
    } else {
        emit_item(tx, epoch, ChatItem::Info("Aviso: o modelo atingiu o limite de rodadas de ferramentas e encerrou sem texto final.".into()));
    }
    convo.push(json!({"role":"assistant","content":blocks}));
    Ok(convo)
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
        "[Contexto WinboxMCP] Profile do roteador ATIVO agora na tela: '{profile}' (o usuario pode trocar de roteador/aba a qualquer momento). Passe profile='{profile}' (ou omita profile para usar o roteador ativo automaticamente) e nunca reutilize dados de outro roteador. Para consultar o roteador use as tools MCP mcp__winbox__router_* ou, em Code Mode / consultas multi-etapa em um turno, router_search_api + router_execute_code (mcp__winbox__router_search_api / mcp__winbox__router_execute_code) em vez de adivinhar. {RECOVERY_RULE} Responda em portugues do Brasil, direto.\n\nPedido do usuario: {prompt}"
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

#[derive(Debug, PartialEq)]
pub enum AgyStreamEvent {
    Session(String),
    AssistantDelta(String),
    Tool { summary: String, is_error: bool },
    Result { conversation_id: Option<String>, response: String, is_error: bool },
}

fn json_preview(v: &Json, max_chars: usize) -> String {
    match v {
        Json::String(s) => compact_preview(s, max_chars),
        Json::Null => String::new(),
        other => compact_preview(&other.to_string(), max_chars),
    }
}

pub fn parse_agy_stream_line(line: &str) -> Vec<AgyStreamEvent> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') { return Vec::new(); }
    let Ok(v) = serde_json::from_str::<Json>(trimmed) else { return Vec::new(); };
    let mut out = Vec::new();
    match v.get("event").and_then(Json::as_str) {
        Some("init") => {
            let cid = v.get("conversation_id")
                .and_then(Json::as_str)
                .or_else(|| v.pointer("/init/conversation_id").and_then(Json::as_str));
            if let Some(c) = cid.filter(|s| !s.trim().is_empty()) {
                out.push(AgyStreamEvent::Session(c.to_string()));
            }
        }
        Some("step_update") => {
            let su = v.get("step_update").unwrap_or(&v);
            let step_type = su.get("step_type").and_then(Json::as_str).unwrap_or("");
            let is_tool = step_type.to_ascii_lowercase().contains("tool")
                || su.get("tool_call").is_some()
                || su.get("tool_name").is_some()
                || su.get("name").is_some();
            if is_tool {
                let raw_name = su.get("tool_name")
                    .or_else(|| su.pointer("/tool_call/name"))
                    .or_else(|| su.pointer("/tool_call/function/name"))
                    .or_else(|| su.get("name"))
                    .and_then(Json::as_str)
                    .unwrap_or(if step_type.is_empty() { "tool" } else { step_type });
                let base_name = raw_name.strip_prefix("mcp__winbox__").unwrap_or(raw_name);
                let clean_name = if raw_name == "call_mcp_tool" {
                    let sub_name = su.pointer("/tool_call/arguments/ToolName")
                        .or_else(|| su.pointer("/arguments/ToolName"))
                        .or_else(|| su.pointer("/tool_call/input/ToolName"))
                        .and_then(Json::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    match sub_name {
                        Some(sub) => format!("call_mcp_tool:{}", sub.strip_prefix("mcp__winbox__").unwrap_or(sub)),
                        None => base_name.to_string(),
                    }
                } else {
                    base_name.to_string()
                };
                let state = su.get("state").and_then(Json::as_str).unwrap_or("");
                let status = su.get("status").and_then(Json::as_str).unwrap_or("");
                let is_error = su.get("is_error").and_then(Json::as_bool).unwrap_or(false)
                    || su.get("error").map(|e| !e.is_null()).unwrap_or(false)
                    || state.eq_ignore_ascii_case("ERROR")
                    || state.eq_ignore_ascii_case("FAILED")
                    || status.eq_ignore_ascii_case("ERROR")
                    || status.eq_ignore_ascii_case("FAILED");
                let detail = su.get("error")
                    .or_else(|| su.pointer("/tool_call/error"))
                    .or_else(|| su.get("output"))
                    .or_else(|| su.pointer("/tool_call/output"))
                    .or_else(|| su.get("result"))
                    .or_else(|| su.get("text_delta"))
                    .map(|val| json_preview(val, 160))
                    .unwrap_or_default();
                let summary = if !detail.is_empty() {
                    format!("{clean_name} -> {detail}")
                } else if !state.is_empty() {
                    format!("{clean_name} ({state})")
                } else {
                    clean_name
                };
                out.push(AgyStreamEvent::Tool { summary, is_error });
            } else {
                let delta = su.get("text_delta")
                    .and_then(Json::as_str)
                    .filter(|s| !s.is_empty())
                    .or_else(|| su.get("text").and_then(Json::as_str).filter(|s| !s.is_empty()))
                    .or_else(|| su.get("response").and_then(Json::as_str).filter(|s| !s.is_empty()));
                if let Some(text) = delta {
                    out.push(AgyStreamEvent::AssistantDelta(text.to_string()));
                }
            }
        }
        Some("result") => {
            let res = v.get("result").unwrap_or(&v);
            let cid = res.get("conversation_id")
                .and_then(Json::as_str)
                .or_else(|| v.get("conversation_id").and_then(Json::as_str))
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string);
            let status = res.get("status").and_then(Json::as_str).unwrap_or("");
            let is_error = !status.eq_ignore_ascii_case("SUCCESS");
            let response = res.get("response")
                .and_then(Json::as_str)
                .or_else(|| res.get("error").and_then(Json::as_str))
                .unwrap_or("")
                .to_string();
            out.push(AgyStreamEvent::Result { conversation_id: cid, response, is_error });
        }
        _ => {}
    }
    out
}

static AGY_CLI_CACHE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
static AGY_MODELS_CACHE: std::sync::OnceLock<Vec<(String, String)>> = std::sync::OnceLock::new();
static AGY_MODELS_LOADING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn locate_agy_cli() -> Result<PathBuf, String> {
    if let Some(cached) = AGY_CLI_CACHE.get() {
        return Ok(cached.clone());
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("WINBOX_MCP_AGY_BIN") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let bin_names: &[&str] = if cfg!(windows) { &["agy.exe", "agy.cmd", "agy"] } else { &["agy"] };
    for dir in std::env::split_paths(&path_var) {
        for name in bin_names {
            candidates.push(dir.join(name));
        }
    }
    if cfg!(windows) {
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            if !local_app.trim().is_empty() {
                candidates.push(PathBuf::from(local_app).join("agy").join("bin").join("agy.exe"));
            }
        }
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        if !home.trim().is_empty() {
            candidates.push(PathBuf::from(&home).join(".local").join("bin").join("agy"));
            if cfg!(windows) {
                candidates.push(PathBuf::from(&home).join(".local").join("bin").join("agy.exe"));
            }
        }
    }
    let found = candidates.into_iter().find(|p| p.is_file()).ok_or_else(|| {
        "Antigravity CLI (agy) nao encontrado. Instale o 'agy' e garanta que esteja no PATH (ou defina WINBOX_MCP_AGY_BIN).".to_string()
    })?;
    let _ = AGY_CLI_CACHE.set(found.clone());
    Ok(found)
}

pub fn parse_agy_models_output(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw_line in raw.lines() {
        let line = raw_line.trim_matches(|c: char| c == ' ' || c == '\r' || c == '\n');
        if line.is_empty() || line.to_ascii_lowercase().starts_with("fetching ") {
            continue;
        }
        if let Some((id_raw, name_raw)) = line.split_once('\t') {
            let id = id_raw.trim();
            let name = name_raw.trim();
            if id.is_empty() {
                continue;
            }
            let display = if name.is_empty() { id.to_string() } else { name.to_string() };
            out.push((id.to_string(), display));
        }
    }
    out
}

pub fn cached_agy_cli_models() -> Option<&'static [(String, String)]> {
    AGY_MODELS_CACHE.get().map(|v| v.as_slice())
}

pub fn load_agy_cli_models() -> Vec<(String, String)> {
    if let Some(cached) = AGY_MODELS_CACHE.get() {
        return cached.clone();
    }
    let Ok(exe) = locate_agy_cli() else { return Vec::new(); };
    let Ok(out) = std::process::Command::new(&exe)
        .arg("models")
        .stdin(std::process::Stdio::null())
        .output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let models = parse_agy_models_output(&String::from_utf8_lossy(&out.stdout));
    if !models.is_empty() {
        let _ = AGY_MODELS_CACHE.set(models.clone());
    }
    models
}

pub fn trigger_agy_models_load() {
    use std::sync::atomic::Ordering;
    if AGY_MODELS_CACHE.get().is_some() {
        return;
    }
    if AGY_MODELS_LOADING.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
        std::thread::spawn(|| {
            let models = load_agy_cli_models();
            let _ = AGY_MODELS_CACHE.set(models);
            AGY_MODELS_LOADING.store(false, Ordering::SeqCst);
        });
    }
}

struct AgyRunStats {
    conversation_id: Option<String>,
    assistant_count: usize,
    exit_code: i32,
    stderr_tail: String,
    result_error: Option<String>,
}

async fn run_agy_cli_once(
    agy_exe: &Path,
    workdir: &Path,
    cid: Option<&str>,
    model: &str,
    prompt: &str,
    profile: &str,
    epoch: u64,
    tx: &mpsc::UnboundedSender<ChatUpdate>,
) -> Result<AgyRunStats, String> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
    let full_prompt = format!(
        "[Contexto WinboxMCP] Profile do roteador ATIVO agora na tela: '{profile}' (o usuario pode trocar de roteador/aba a qualquer momento). Passe profile='{profile}' (ou omita profile para usar o roteador ativo automaticamente) e nunca reutilize dados de outro roteador. Para consultar o roteador use as tools MCP router_* ou, em Code Mode / para correlacionar varias tabelas em um unico turno, use router_search_api + router_execute_code em vez de adivinhar. Nao tente executar comandos locais via run_command para consultar o roteador; se as tools MCP router_* nao estiverem carregadas nesta sessao, avise claramente para registrar o WinboxMCP no agy e reiniciar o agy server. {RECOVERY_RULE} Responda em portugues do Brasil, direto.\n\nPedido do usuario: {prompt}"
    );
    let mut args: Vec<String> = vec![
        "-p".into(),
        full_prompt,
        "--output-format".into(),
        "stream-json".into(),
        "--settings".into(),
        r#"{"permissions":{"allow":["mcp(winbox/*)"]}}"#.into(),
        "--disable-slash-commands".into(),
    ];
    if !model.trim().is_empty() {
        args.push("--model".into());
        args.push(model.trim().to_string());
    }
    if let Some(c) = cid {
        args.push("--conversation".into());
        args.push(c.to_string());
    }

    let mut cmd = tokio::process::Command::new(agy_exe);
    cmd.args(&args)
        .current_dir(workdir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| format!("Nao consegui iniciar o Antigravity CLI ({}): {e}", agy_exe.display()))?;
    let stdout = child.stdout.take().ok_or("sem stdout do Antigravity CLI")?;
    let mut stderr = child.stderr.take().ok_or("sem stderr do Antigravity CLI")?;

    let stderr_task = tokio::spawn(async move {
        let mut buf = String::new();
        let _ = stderr.read_to_string(&mut buf).await;
        buf
    });

    let mut reader = BufReader::new(stdout).lines();
    let mut conversation_id = cid.map(str::to_string);
    let mut deltas = String::new();
    let mut assistant_count = 0usize;
    let mut result_seen = false;
    let mut result_error: Option<String> = None;

    let read_result = tokio::time::timeout(Duration::from_secs(300), async {
        while let Some(line) = reader.next_line().await.map_err(|e| format!("erro lendo stream-json do Antigravity CLI: {e}"))? {
            for ev in parse_agy_stream_line(&line) {
                match ev {
                    AgyStreamEvent::Session(s) => conversation_id = Some(s),
                    AgyStreamEvent::AssistantDelta(delta) => deltas.push_str(&delta),
                    AgyStreamEvent::Tool { summary, is_error } => {
                        emit_item(tx, epoch, ChatItem::Tool { summary, is_error });
                    }
                    AgyStreamEvent::Result { conversation_id: rcid, response, is_error } => {
                        if let Some(c) = rcid {
                            conversation_id = Some(c);
                        }
                        result_seen = true;
                        let chosen = if !deltas.trim_end().is_empty() {
                            deltas.trim_end().to_string()
                        } else {
                            response.trim_end().to_string()
                        };
                        if !chosen.is_empty() {
                            if is_error {
                                result_error = Some(chosen);
                            } else {
                                assistant_count += 1;
                                emit_item(tx, epoch, ChatItem::Assistant(chosen));
                            }
                        } else if is_error {
                            result_error = Some("Antigravity CLI retornou erro sem detalhes.".into());
                        }
                    }
                }
            }
        }
        child.wait().await.map_err(|e| format!("erro esperando Antigravity CLI terminar: {e}"))
    }).await;

    let status = match read_result {
        Ok(r) => r?,
        Err(_) => return Err("Antigravity CLI (agy) excedeu 300s sem terminar (processo encerrado).".into()),
    };
    if !result_seen && !deltas.trim_end().is_empty() {
        assistant_count += 1;
        emit_item(tx, epoch, ChatItem::Assistant(deltas.trim_end().to_string()));
    }
    let stderr_text = stderr_task.await.unwrap_or_default();
    let stderr_tail: String = stderr_text.lines().filter(|l| !l.trim().is_empty()).last().unwrap_or("").chars().take(500).collect();
    Ok(AgyRunStats {
        conversation_id,
        assistant_count,
        exit_code: status.code().unwrap_or(-1),
        stderr_tail,
        result_error,
    })
}

async fn run_agy_cli_loop(settings: &ChatSettings, profile: &str, user_text: &str, base_context: Vec<Json>, epoch: u64, tx: &mpsc::UnboundedSender<ChatUpdate>) -> Result<Vec<Json>, String> {
    let agy_exe = locate_agy_cli()?;
    let home = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")).unwrap_or_else(|_| ".".into());
    let workdir = PathBuf::from(home).join(".winbox-mcp").join("agy-chat-workspace");
    std::fs::create_dir_all(&workdir).map_err(|e| format!("cannot create {}: {e}", workdir.display()))?;
    let cid: Option<String> = base_context.first().and_then(|v| v.get("agy_conversation_id")).and_then(Json::as_str).map(str::to_string);

    let first = run_agy_cli_once(&agy_exe, &workdir, cid.as_deref(), &settings.model, user_text, profile, epoch, tx).await?;
    let mut stats = if first.exit_code != 0 && first.assistant_count == 0 && cid.is_some() {
        emit_item(tx, epoch, ChatItem::Info("Sessao anterior do agy expirada; iniciando conversa nova.".into()));
        run_agy_cli_once(&agy_exe, &workdir, None, &settings.model, user_text, profile, epoch, tx).await?
    } else {
        first
    };

    if stats.assistant_count == 0 && stats.result_error.is_none() && stats.exit_code == 0 {
        if let Some(conv_id) = stats.conversation_id.clone() {
            let synth_prompt = "Com base nos resultados das tools ja executadas acima (ou usando router_search_api + router_execute_code se ainda faltar algum dado), escreva agora a resposta final resumida em portugues do Brasil para o usuario.";
            stats = run_agy_cli_once(&agy_exe, &workdir, Some(&conv_id), &settings.model, synth_prompt, profile, epoch, tx).await?;
        }
    }

    if let Some(err) = stats.result_error {
        if stats.assistant_count == 0 {
            return Err(err);
        }
    }
    if stats.exit_code != 0 && stats.assistant_count == 0 {
        return Err(format!(
            "Antigravity CLI (agy) terminou com codigo {}: {}",
            stats.exit_code,
            if stats.stderr_tail.is_empty() { "sem mensagem em stderr" } else { &stats.stderr_tail }
        ));
    }
    if stats.assistant_count == 0 {
        emit_item(
            tx,
            epoch,
            ChatItem::Info("Aviso: o agy encerrou o turno sem enviar texto final apos executar as tools. Tente reenviar a pergunta ou trocar o modelo no seletor acima.".into()),
        );
    }
    Ok(match stats.conversation_id {
        Some(c) => vec![json!({"agy_conversation_id": c})],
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
    if settings.style == ApiStyle::AgyCli || settings.preset == "agy-cli" {
        let result = run_agy_cli_loop(&settings, &profile, &user_text, base_context.clone(), epoch, &tx).await;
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
        ApiStyle::KimiCli | ApiStyle::AgyCli => unreachable!(),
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
        let tool_count = tools::tool_definitions_for_mode(tools::McpMode::Hybrid).len();
        assert!(tool_count >= 8);
        assert_eq!(openai_tools().len(), tool_count);
        assert_eq!(anthropic_tools().len(), tool_count);
        assert_eq!(openai_tools_for_mode(tools::McpMode::Code).len(), 2);
        assert_eq!(anthropic_tools_for_mode(tools::McpMode::Code).len(), 2);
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

    #[test]
    fn agy_cli_stream_json_parser_handles_real_event_shapes() {
        let lines = [
            r#"{"event":"init","conversation_id":"e6aa4195-3e51-4689-94aa-6841ee5562fc","init":{"model":"gemini-4-hydrogen-low"}}"#,
            r#"{"event":"step_update","step_update":{"conversation_id":"e6aa4195-3e51-4689-94aa-6841ee5562fc","step_index":1,"state":"DONE","step_type":"agent_response","text_delta":"PONG\n"}}"#,
            r#"{"event":"step_update","step_update":{"conversation_id":"e6aa4195-3e51-4689-94aa-6841ee5562fc","step_index":2,"state":"DONE","step_type":"tool_call","tool_name":"mcp__winbox__router_list_profiles","output":"[\"lab_chr\"]"}}"#,
            r#"{"event":"result","result":{"conversation_id":"e6aa4195-3e51-4689-94aa-6841ee5562fc","status":"SUCCESS","response":"PONG\n"}}"#,
            r#"{"event":"result","result":{"conversation_id":"e6aa4195-3e51-4689-94aa-6841ee5562fc","status":"ERROR","error":"rate limited"}}"#,
            "plain non-json banner line",
        ];
        let mut events = Vec::new();
        for l in lines {
            events.extend(parse_agy_stream_line(l));
        }
        assert_eq!(events, vec![
            AgyStreamEvent::Session("e6aa4195-3e51-4689-94aa-6841ee5562fc".into()),
            AgyStreamEvent::AssistantDelta("PONG\n".into()),
            AgyStreamEvent::Tool { summary: "router_list_profiles -> [\"lab_chr\"]".into(), is_error: false },
            AgyStreamEvent::Result {
                conversation_id: Some("e6aa4195-3e51-4689-94aa-6841ee5562fc".into()),
                response: "PONG\n".into(),
                is_error: false,
            },
            AgyStreamEvent::Result {
                conversation_id: Some("e6aa4195-3e51-4689-94aa-6841ee5562fc".into()),
                response: "rate limited".into(),
                is_error: true,
            },
        ]);

        let agy_settings = ChatSettings::for_preset("agy-cli");
        assert_eq!(agy_settings.max_tool_rounds, 12);
        let raw = toml::to_string_pretty(&agy_settings).unwrap();
        assert!(raw.contains("agy-cli"));
        let roundtrip: ChatSettings = toml::from_str(&raw).unwrap();
        assert_eq!(roundtrip.preset, "agy-cli");
        assert_eq!(roundtrip.style, ApiStyle::AgyCli);

        let extra = [
            r#"{"event":"step_update","step_update":{"step_type":"tool_call","tool_name":"call_mcp_tool","tool_call":{"arguments":{"ToolName":"router_execute_code"}},"output":"ok"}}"#,
            r#"{"event":"step_update","step_update":{"step_type":"agent_response","text_delta":"","text":"Resumo final"}}"#,
            r#"{"event":"step_update","step_update":{"step_type":"agent_response","response":"Fallback response"}}"#,
        ];
        let mut extra_events = Vec::new();
        for l in extra {
            extra_events.extend(parse_agy_stream_line(l));
        }
        assert_eq!(extra_events, vec![
            AgyStreamEvent::Tool { summary: "call_mcp_tool:router_execute_code -> ok".into(), is_error: false },
            AgyStreamEvent::AssistantDelta("Resumo final".into()),
            AgyStreamEvent::AssistantDelta("Fallback response".into()),
        ]);

        let err_res = format_tool_result_for_model("{\"error\":\"boom\"}", true);
        assert!(err_res.contains("router_search_api"));
        let already = format_tool_result_for_model("use router_search_api instead", true);
        assert!(!already.contains("[Code Mode recovery]"));
    }

    #[test]
    fn agy_models_parser_handles_tab_separated_lines() {
        let raw = "\nFetching available models...\n\ngemini-4-hydrogen-low\tGemini 4 Hydrogen Low\nclaude-sonnet-4-6\tClaude Sonnet 4.6\ngpt-5.4\t\n";
        let parsed = parse_agy_models_output(raw);
        assert_eq!(parsed, vec![
            ("gemini-4-hydrogen-low".to_string(), "Gemini 4 Hydrogen Low".to_string()),
            ("claude-sonnet-4-6".to_string(), "Claude Sonnet 4.6".to_string()),
            ("gpt-5.4".to_string(), "gpt-5.4".to_string()),
        ]);
    }
}
