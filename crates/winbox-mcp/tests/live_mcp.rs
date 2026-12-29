use std::path::PathBuf;
use std::sync::Arc;
use serde_json::{json, Value as Json};
use winbox_mcp::config::default_config_path;
use winbox_mcp::router::RouterManager;
use winbox_mcp::tools::dispatch;

fn manager() -> Arc<RouterManager> {
    let path = std::env::var("WINBOX_MCP_TEST_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| default_config_path());
    Arc::new(RouterManager::new(path))
}

#[tokio::test]
#[ignore = "requires local lab CHR and ~/.winbox-mcp/config.toml"]
async fn live_all_domain_tools_and_profiles() {
    let mgr = manager();
    let (prof, is_err) = dispatch(&mgr, "router_list_profiles", &json!({})).await;
    assert!(!is_err, "profiles error: {prof}");
    assert_eq!(prof["configured"], true);
    assert_eq!(prof["profiles"].as_array().unwrap().len(), 2);

    for (tool, args) in [
        ("router_get_interfaces", json!({"limit": 10})),
        ("router_get_routes", json!({"limit": 10})),
        ("router_get_firewall_rules", json!({})),
        ("router_get_pppoe_active", json!({})),
        ("router_get_dhcp_leases", json!({})),
        ("router_list_neighbors", json!({})),
        ("router_get_interfaces", json!({"profile": "lab_chr_alt", "limit": 5})),
        ("router_list_neighbors", json!({"discover_l2": true})),
    ] {
        let (val, is_err) = dispatch(&mgr, tool, &args).await;
        assert!(!is_err, "{tool} failed: {val}");
        let items = val.get("items").and_then(Json::as_array).expect("items array in structured output");
        println!("{tool} args={args} -> count={}", items.len());
    }
}

#[tokio::test]
#[ignore = "requires local lab CHR SSH and ~/.winbox-mcp/config.toml"]
async fn live_router_run_command_over_ssh() {
    let mgr = manager();
    let (val, is_err) = dispatch(&mgr, "router_run_command", &json!({"command": "/system identity print; /system resource print"})).await;
    assert!(!is_err, "run_command failed: {val}");
    assert_eq!(val["exit_status"], json!(0));
    assert_eq!(val["timed_out"], json!(false));
    let stdout = val["stdout"].as_str().unwrap_or("");
    assert!(stdout.contains("CHR") || stdout.contains("RouterOS"), "unexpected router stdout: {stdout}");
    println!("SSH run_command stdout:\n{stdout}");

    let (err, is_err2) = dispatch(&mgr, "router_run_command", &json!({"command": "/system reboot"})).await;
    assert!(is_err2, "reboot command must be blocked by safety guard");
    assert_eq!(err["error"]["kind"], json!("permission"));

    let (unknown_prof, is_err3) = dispatch(&mgr, "router_get_interfaces", &json!({"profile": "nonexistent-profile"})).await;
    assert!(is_err3);
    assert_eq!(unknown_prof["error"]["kind"], json!("profile"));
}
