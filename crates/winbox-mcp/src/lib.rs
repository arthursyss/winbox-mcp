#![forbid(unsafe_code)]
#![doc = "WinboxMCP: stdio MCP server exposing MikroTik routers as structured domain tools via winbox-protocol."]

pub mod config;
pub mod gui;
pub mod plugplay;
pub mod theme;
pub mod router;
pub mod server;
pub mod ssh_exec;
pub mod tool_error;
pub mod tools;
