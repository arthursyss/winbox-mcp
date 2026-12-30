use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct ToolError {
    pub kind: &'static str,
    pub message: String,
    pub hint: String,
}

impl ToolError {
    pub fn new(kind: &'static str, message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self { kind, message: message.into(), hint: hint.into() }
    }

    pub fn to_json(&self) -> Value {
        let mut err = json!({
            "kind": self.kind,
            "message": self.message,
            "hint": self.hint,
        });
        if !matches!(self.kind, "config" | "authentication" | "permission" | "invalid_params" | "mode_restricted") {
            err["code_mode_recovery"] = json!(
                "If a tool call fails, use Code Mode: call router_search_api(query=...) to discover exact wb.* helpers and live RouterOS .jg schemas, then call router_execute_code(...) to inspect/correlate data and always deliver a complete answer."
            );
        }
        json!({ "error": err })
    }

    pub fn from_wb(e: winbox_protocol::Error) -> Self {
        use winbox_protocol::Error as E;
        match e {
            E::AuthRejected(msg) => ToolError::new(
                "authentication",
                format!("RouterOS rejected WinBox authentication: {msg}"),
                "Check username and password (or password_env) for this profile in ~/.winbox-mcp/config.toml.",
            ),
            E::Timeout(d) => ToolError::new(
                "timeout",
                format!("Operation timed out after {}s", d.as_secs()),
                "Check host reachability, TCP port 8291 firewall rules and that the WinBox service is enabled.",
            ),
            E::Io(io) => ToolError::new(
                "connection",
                format!("TCP connection error: {io}"),
                "Verify router IP/host and WinBox TCP port (default 8291). Confirm 'winbox' is enabled and allowed in /ip service.",
            ),
            E::ServerError { status, errno, message } => {
                let m = message.clone().unwrap_or_else(|| "router returned error".into());
                let ml = m.to_lowercase();
                if ml.contains("permission") || ml.contains("policy") || ml.contains("not allowed") {
                    ToolError::new(
                        "permission",
                        format!("RouterOS permission denied: {m} (status={status:?}, errno={errno:?})"),
                        "Use a RouterOS user with sufficient policy permissions (e.g. 'read' or 'winbox' + specific policies) for this resource.",
                    )
                } else {
                    ToolError::new(
                        "router",
                        format!("RouterOS error reply: {m} (status={status:?}, errno={errno:?})"),
                        "Check handler availability on this RouterOS version and profile settings.",
                    )
                }
            }
            E::HmacMismatch | E::BadPadding | E::Format(_) | E::BadMagic | E::UnknownType(_) | E::LengthMismatch { .. } | E::UnexpectedEof { .. } => {
                ToolError::new(
                    "protocol",
                    format!("WinBox protocol/transport error: {e}"),
                    "The cached session was reset; retry the request to establish a fresh session.",
                )
            }
        }
    }

    pub fn from_ssh(e: crate::ssh_exec::SshError) -> Self {
        match e.kind {
            "authentication" => ToolError::new("authentication", e.message, "Verify SSH username/password and that SSH password authentication is enabled (/ip ssh)."),
            "permission" => ToolError::new("permission", e.message, "Check that the user is allowed to open SSH exec channels and run commands."),
            "timeout" => ToolError::new("timeout", e.message, "Increase timeout_secs or check network latency / SSH port."),
            _ => ToolError::new("connection", e.message, "Verify SSH service is enabled (/ip service set ssh disabled=no) and tcp port (default 22) is reachable."),
        }
    }
}
