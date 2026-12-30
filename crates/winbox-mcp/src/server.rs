use crate::router::RouterManager;
use crate::tools::{dispatch, tool_definitions_for_mode, McpMode};
use serde_json::{json, Value as Json};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

pub async fn run_stdio(manager: Arc<RouterManager>) -> std::io::Result<()> {
    run_stdio_with_mode(manager, McpMode::Hybrid).await
}

pub async fn run_stdio_with_mode(manager: Arc<RouterManager>, mode: McpMode) -> std::io::Result<()> {
    run_on_streams_with_mode(tokio::io::stdin(), tokio::io::stdout(), manager, mode).await
}

pub async fn run_on_streams<R, W>(reader: R, writer: W, manager: Arc<RouterManager>) -> std::io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    run_on_streams_with_mode(reader, writer, manager, McpMode::Hybrid).await
}

pub async fn run_on_streams_with_mode<R, W>(
    reader: R,
    writer: W,
    manager: Arc<RouterManager>,
    mode: McpMode,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut lines = BufReader::new(reader);
    let shared_writer = Arc::new(Mutex::new(writer));
    let mut buf: Vec<u8> = Vec::with_capacity(8192);

    loop {
        buf.clear();
        let n = lines.read_until(b'\n', &mut buf).await?;
        if n == 0 {
            break;
        }
        while matches!(buf.last(), Some(b'\n') | Some(b'\r')) {
            buf.pop();
        }
        if buf.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }

        let parsed: Result<Json, _> = serde_json::from_slice(&buf);
        let msg: Json = match parsed {
            Ok(v) => v,
            Err(e) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                write_message(&shared_writer, &resp).await?;
                continue;
            }
        };

        let Some(obj) = msg.as_object() else {
            let resp = json!({
                "jsonrpc": "2.0", "id": null,
                "error": { "code": -32600, "message": "Invalid Request: expected JSON-RPC object" }
            });
            write_message(&shared_writer, &resp).await?;
            continue;
        };

        // Responses from client (no method) or notifications (no id) are handled without reply.
        let Some(method) = obj.get("method").and_then(Json::as_str).map(str::to_string) else {
            continue;
        };
        let Some(id) = obj.get("id").cloned() else {
            continue;
        };
        if obj.get("id") == Some(&Json::Null) && !obj.contains_key("id") {
            continue;
        }

        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
        let mgr = manager.clone();
        let writer_arc = shared_writer.clone();

        tokio::spawn(async move {
            let result_or_err = handle_request(&mgr, mode, &method, &params).await;
            let resp = match result_or_err {
                Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
                Err((code, message)) => json!({
                    "jsonrpc": "2.0", "id": id,
                    "error": { "code": code, "message": message }
                }),
            };
            let _ = write_message(&writer_arc, &resp).await;
        });
    }

    // Wait briefly for already-spawned response tasks to flush their last writes.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    Ok(())
}

async fn write_message<W: AsyncWrite + Unpin>(w: &Arc<Mutex<W>>, value: &Json) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    line.push(b'\n');
    let mut guard = w.lock().await;
    guard.write_all(&line).await?;
    guard.flush().await
}

async fn handle_request(
    mgr: &Arc<RouterManager>,
    mode: McpMode,
    method: &str,
    params: &Json,
) -> Result<Json, (i64, String)> {
    match method {
        "initialize" => {
            let requested = params.get("protocolVersion").and_then(Json::as_str).unwrap_or("2024-11-05");
            let supported = match requested {
                "2024-11-05" | "2025-03-26" | "2025-06-18" => requested,
                _ => "2025-03-26",
            };
            let instructions = match mode {
                McpMode::Code => "WinboxMCP (mode: code) exposes MikroTik RouterOS routers via Code Mode (ALWAYS available): call router_search_api to discover the sandboxed Rhai `wb.*` API and live .jg router schemas, then run multi-step queries or dry-run/write-gated scripts in router_execute_code. Recovery rule: if any tool fails, do NOT give up—call router_search_api to discover wb.* methods and live .jg schemas, recover via router_execute_code, and always return a clear answer.",
                McpMode::Full | McpMode::Hybrid => "WinboxMCP exposes MikroTik RouterOS routers over WinBox M2 (and SSH for router_run_command) via 30 classic domain tools plus Code Mode (ALWAYS available: router_search_api + router_execute_code for sandboxed Rhai `wb.*` scripts). Call router_list_profiles or router_search_api to begin. Recovery rule: if any tool fails, do NOT give up—call router_search_api to discover wb.* methods and live .jg schemas, recover via router_execute_code, and always return a clear answer.",
            };
            Ok(json!({
                "protocolVersion": supported,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": {
                    "name": "winbox-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": instructions
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_definitions_for_mode(mode) })),
        "tools/call" => {
            let name = params.get("name").and_then(Json::as_str).ok_or_else(|| {
                (-32602i64, "Invalid params: 'name' string is required for tools/call".to_string())
            })?;
            let advertised = tool_definitions_for_mode(mode);
            if !advertised.iter().any(|d| d.get("name").and_then(Json::as_str) == Some(name)) {
                let err = json!({"error": {"kind": "mode_restricted", "message": format!("Tool '{name}' is not enabled in the current MCP mode ({}). Use a tool advertised by tools/list.", mode.as_str())}});
                return Ok(json!({
                    "content": [{"type": "text", "text": serde_json::to_string_pretty(&err).unwrap_or_else(|_| err.to_string())}],
                    "structuredContent": err,
                    "isError": true
                }));
            }
            let empty = json!({});
            let arguments = params.get("arguments").filter(|v| v.is_object()).unwrap_or(&empty);
            let (value, is_error) = dispatch(mgr, name, arguments).await;
            let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
            Ok(json!({
                "content": [{ "type": "text", "text": text }],
                "structuredContent": value,
                "isError": is_error
            }))
        }
        _ => Err((-32601i64, format!("Method not found: {method}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn code_mode_server_rejects_unadvertised_classic_tools() {
        let temp = std::env::temp_dir().join(format!("winbox-mcp-mode-test-{}.toml", std::process::id()));
        std::fs::write(&temp, "[profiles.lab]
host = \"127.0.0.1\"
username = \"admin\"
password = \"x\"
").unwrap();
        let mgr = Arc::new(RouterManager::new(temp.clone()));
        let res = handle_request(&mgr, McpMode::Code, "tools/call", &json!({"name": "router_list_profiles", "arguments": {}})).await.unwrap();
        assert_eq!(res.get("isError").and_then(Json::as_bool), Some(true));
        assert_eq!(res.pointer("/structuredContent/error/kind").and_then(Json::as_str), Some("mode_restricted"));
        let res2 = handle_request(&mgr, McpMode::Code, "tools/call", &json!({"name": "router_remove_item", "arguments": {"confirm": true}})).await.unwrap();
        assert_eq!(res2.get("isError").and_then(Json::as_bool), Some(true));
        assert_eq!(res2.pointer("/structuredContent/error/kind").and_then(Json::as_str), Some("mode_restricted"));
        let res_h = handle_request(&mgr, McpMode::Hybrid, "tools/call", &json!({"name": "router_list_profiles", "arguments": {}})).await.unwrap();
        assert_eq!(res_h.get("isError").and_then(Json::as_bool), Some(false));
        let _ = std::fs::remove_file(temp);
    }

    #[tokio::test]
    async fn mcp_initialize_list_and_profiles_over_stdio_protocol() {
        let temp = std::env::temp_dir().join(format!("winbox-mcp-test-{}.toml", std::process::id()));
        std::fs::write(&temp, "default_profile = \"lab\"\n[profiles.lab]\nhost = \"127.0.0.1\"\nusername = \"admin\"\npassword = \"topsecret-never-leak\"\n").unwrap();
        let mgr = Arc::new(RouterManager::new(temp.clone()));

        let (client_half, server_half) = tokio::io::duplex(65536);
        let (cr, cw) = tokio::io::split(client_half);
        let (sr, sw) = tokio::io::split(server_half);
        tokio::spawn(async move { run_on_streams(sr, sw, mgr).await.unwrap() });

        let mut cr = cr;
        let mut cw = cw;
        let mut inbox = String::new();

        async fn send_line(cw: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>, v: Json) {
            let mut b = serde_json::to_vec(&v).unwrap();
            b.push(b'\n');
            cw.write_all(&b).await.unwrap();
        }

        let mut pending: std::collections::HashMap<i64, Json> = std::collections::HashMap::new();
        async fn read_matching(
            buf: &mut String,
            cr: &mut tokio::io::ReadHalf<tokio::io::DuplexStream>,
            pending: &mut std::collections::HashMap<i64, Json>,
            want_id: i64,
        ) -> Json {
            if let Some(v) = pending.remove(&want_id) {
                return v;
            }
            loop {
                if let Some(idx) = buf.find('\n') {
                    let line = buf[..idx].to_string();
                    *buf = buf[idx + 1..].to_string();
                    let v: Json = serde_json::from_str(&line).unwrap();
                    let id = v.get("id").and_then(Json::as_i64).unwrap_or(-1);
                    if id == want_id {
                        return v;
                    }
                    pending.insert(id, v);
                } else {
                    let mut chunk = [0u8; 4096];
                    let n = tokio::time::timeout(std::time::Duration::from_secs(10), cr.read(&mut chunk))
                        .await.expect("timed out waiting for response").unwrap();
                    assert!(n > 0, "server closed before response for id {want_id}");
                    buf.push_str(std::str::from_utf8(&chunk[..n]).unwrap());
                }
            }
        }

        send_line(&mut cw, json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"unit-test","version":"1"}}})).await;
        send_line(&mut cw, json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}})).await;
        send_line(&mut cw, json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})).await;
        send_line(&mut cw, json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"router_list_profiles","arguments":{}}})).await;
        send_line(&mut cw, json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"router_get_interfaces","arguments":{}}})).await;
        send_line(&mut cw, json!({"jsonrpc":"2.0","id":5,"method":"ping","params":{}})).await;

        let r1 = read_matching(&mut inbox, &mut cr, &mut pending, 1).await;
        assert_eq!(r1["result"]["serverInfo"]["name"], "winbox-mcp");
        assert_eq!(r1["result"]["protocolVersion"], "2024-11-05");
        let r2 = read_matching(&mut inbox, &mut cr, &mut pending, 2).await;
        assert_eq!(r2["result"]["tools"].as_array().unwrap().len(), 32);
        let r3 = read_matching(&mut inbox, &mut cr, &mut pending, 3).await;
        assert_eq!(r3["result"]["isError"], false);
        let text3 = r3["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!text3.contains("topsecret-never-leak"), "password must never appear in tool output");
        let r4 = read_matching(&mut inbox, &mut cr, &mut pending, 4).await;
        assert_eq!(r4["result"]["isError"], true, "connecting to 127.0.0.1:8291 should fail cleanly with isError=true");
        assert_eq!(r4["result"]["structuredContent"]["error"]["kind"], "connection");
        let r5 = read_matching(&mut inbox, &mut cr, &mut pending, 5).await;
        assert_eq!(r5["result"], json!({}));

        drop(cw);
        std::fs::remove_file(&temp).ok();
    }

    #[tokio::test]
    async fn mcp_code_mode_exposes_two_tools_and_dry_run_works() {
        let temp = std::env::temp_dir().join(format!("winbox-mcp-codemode-test-{}.toml", std::process::id()));
        std::fs::write(&temp, "default_profile = \"lab\"\n[profiles.lab]\nhost = \"127.0.0.1\"\nusername = \"admin\"\npassword = \"secret\"\n").unwrap();
        let mgr = Arc::new(RouterManager::new(temp.clone()));

        let (client_half, server_half) = tokio::io::duplex(65536);
        let (cr, cw) = tokio::io::split(client_half);
        let (sr, sw) = tokio::io::split(server_half);
        tokio::spawn(async move { run_on_streams_with_mode(sr, sw, mgr, McpMode::Code).await.unwrap() });

        let mut cr = cr;
        let mut cw = cw;
        let mut inbox = String::new();
        let mut pending: std::collections::HashMap<i64, Json> = std::collections::HashMap::new();

        async fn send_line(cw: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>, v: Json) {
            let mut b = serde_json::to_vec(&v).unwrap();
            b.push(b'\n');
            cw.write_all(&b).await.unwrap();
        }

        async fn read_matching(
            buf: &mut String,
            cr: &mut tokio::io::ReadHalf<tokio::io::DuplexStream>,
            pending: &mut std::collections::HashMap<i64, Json>,
            want_id: i64,
        ) -> Json {
            if let Some(v) = pending.remove(&want_id) {
                return v;
            }
            loop {
                if let Some(idx) = buf.find('\n') {
                    let line = buf[..idx].to_string();
                    *buf = buf[idx + 1..].to_string();
                    let v: Json = serde_json::from_str(&line).unwrap();
                    let id = v.get("id").and_then(Json::as_i64).unwrap_or(-1);
                    if id == want_id {
                        return v;
                    }
                    pending.insert(id, v);
                } else {
                    let mut chunk = [0u8; 4096];
                    let n = tokio::time::timeout(std::time::Duration::from_secs(10), cr.read(&mut chunk))
                        .await.expect("timed out waiting for response").unwrap();
                    assert!(n > 0, "server closed before response for id {want_id}");
                    buf.push_str(std::str::from_utf8(&chunk[..n]).unwrap());
                }
            }
        }

        send_line(&mut cw, json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}})).await;
        send_line(&mut cw, json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})).await;
        send_line(&mut cw, json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"router_search_api","arguments":{"query":"ping","include_router_schemas":false}}})).await;
        send_line(&mut cw, json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"router_execute_code","arguments":{"dry_run":true,"code":"let r = wb.add_item(\"Bridge\", #{ name: \"br-dry\" }); wb.log(\"planned\"); r"}}})).await;

        let r1 = read_matching(&mut inbox, &mut cr, &mut pending, 1).await;
        assert!(r1["result"]["instructions"].as_str().unwrap().contains("code"));

        let r2 = read_matching(&mut inbox, &mut cr, &mut pending, 2).await;
        let names: Vec<&str> = r2["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["router_search_api", "router_execute_code"]);

        let r3 = read_matching(&mut inbox, &mut cr, &mut pending, 3).await;
        assert_eq!(r3["result"]["isError"], false);
        assert!(r3["result"]["structuredContent"]["matched_count"].as_u64().unwrap() >= 1);

        let r4 = read_matching(&mut inbox, &mut cr, &mut pending, 4).await;
        assert_eq!(r4["result"]["isError"], false);
        let sc = &r4["result"]["structuredContent"];
        assert_eq!(sc["ok"], true);
        assert_eq!(sc["dry_run"], true);
        assert_eq!(sc["mutations"][0]["action"], "router_add_item");
        assert_eq!(sc["mutations"][0]["status"], "dry_run_planned");
        assert_eq!(sc["logs"], json!(["planned"]));

        drop(cw);
        std::fs::remove_file(&temp).ok();
    }
}
