#![forbid(unsafe_code)]
#![doc = "WinboxMCP: stdio MCP server exposing MikroTik routers as structured domain tools via winbox-protocol."]

pub mod agent_chat;
pub mod chat_panel;
pub mod code_mode;
pub mod code_mode_panel;
pub mod config;
pub mod crud_dialog;
pub mod gui;
pub mod plugplay;
pub mod theme;
pub mod router;
pub mod server;
pub mod singleton_panel;
pub mod ssh_exec;
pub mod terminal_panel;
pub mod term_session;
pub mod tool_error;
pub mod tools;
pub mod tools_panel;
pub mod traffic_graph;
