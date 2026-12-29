#!/usr/bin/env python3
"""End-to-end MCP stdio smoke test using a clean HOME/USERPROFILE and minimal PATH.

Usage: python scripts/smoke_mcp.py <binary> [--no-stdio-flag] [--clean-home DIR]
"""
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
from pathlib import Path


def main() -> None:
    argv = sys.argv[1:]
    if not argv:
        raise SystemExit("usage: smoke_mcp.py <binary> [--no-stdio-flag] [--clean-home DIR]")
    binary = os.path.abspath(argv.pop(0))
    use_stdio_flag = True
    clean_home = None
    i = 0
    while i < len(argv):
        if argv[i] == "--no-stdio-flag":
            use_stdio_flag = False
            i += 1
        elif argv[i] == "--clean-home":
            clean_home = Path(argv[i + 1])
            i += 2
        else:
            raise SystemExit(f"unknown option {argv[i]}")

    temp_clean = None
    if clean_home is None:
        temp_clean = Path(__import__("tempfile").mkdtemp(prefix="winbox-smoke-home-"))
        clean_home = temp_clean
    clean_home.mkdir(parents=True, exist_ok=True)

    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    if os.name == "nt":
        path_env = os.path.join(system_root, "System32")
    else:
        path_env = "/usr/bin:/bin:/sbin:/usr/sbin"
    child_env = {
        "HOME": str(clean_home),
        "USERPROFILE": str(clean_home),
        "PATH": path_env,
        "TEMP": str(clean_home),
        "TMP": str(clean_home),
    }
    if "SystemRoot" in os.environ:
        child_env["SystemRoot"] = system_root
    child_env.pop("WINBOX_MCP_CONFIG", None)

    cmd = [binary] + (["--stdio"] if use_stdio_flag else [])
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1, env=child_env)
    responses = queue.Queue()
    stderr_lines = []

    def read_stdout():
        for line in proc.stdout:
            line = line.strip()
            if line:
                responses.put(line)

    def read_stderr():
        for line in proc.stderr:
            stderr_lines.append(line.rstrip())

    threading.Thread(target=read_stdout, daemon=True).start()
    threading.Thread(target=read_stderr, daemon=True).start()

    def call(msg, expect_id, timeout=15):
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        deadline_timeout = timeout
        while True:
            try:
                raw = responses.get(timeout=deadline_timeout)
            except queue.Empty:
                raise AssertionError(f"no response for id={expect_id} within {deadline_timeout}s; stderr={stderr_lines[-5:]}")
            data = json.loads(raw)
            if data.get("id") == expect_id:
                assert "result" in data, f"JSON-RPC error in response: {data}"
                return data["result"]

    try:
        init = call({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "clean-smoke", "version": "1"}}}, 1)
        assert init.get("serverInfo", {}).get("name") == "winbox-mcp", init.get("serverInfo")
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        proc.stdin.flush()
        tools = call({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, 2)["tools"]
        names = sorted(t["name"] for t in tools)
        expected = {
            "router_list_profiles", "router_list_neighbors", "router_get_interfaces",
            "router_get_routes", "router_get_firewall_rules", "router_get_pppoe_active",
            "router_get_dhcp_leases", "router_run_command",
            "router_add_item", "router_update_item", "router_remove_item",
        }
        assert len(names) == 11 and expected.issubset(set(names)), names
        prof = call({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "router_list_profiles", "arguments": {}}}, 3)
        sc = prof.get("structuredContent") or {}
        assert sc.get("configured") is True, sc
        pnames = [p.get("name") for p in sc.get("profiles", []) if isinstance(p, dict)]
        assert "example" in pnames, f"expected example profile auto-created, got {sc}"

        cfg_file = clean_home / ".winbox-mcp" / "config.toml"
        assert cfg_file.is_file() and "[profiles.example]" in cfg_file.read_text(encoding="utf-8"), cfg_file
        assert not (clean_home / ".rustup").exists() and not (clean_home / ".cargo").exists(), "clean home should not have Rust toolchains"
        print(f"SMOKE OK: mode={cmd[1:] or ['auto-pipe']} tools={len(names)} auto_config={cfg_file} profiles={pnames}")
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        try:
            code = proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            code = proc.wait(timeout=5)
        if code != 0:
            print(f"WARNING: server exit code on stdin close was {code}; stderr tail={stderr_lines[-3:]}")
    if temp_clean is not None:
        shutil.rmtree(temp_clean, ignore_errors=True)


if __name__ == "__main__":
    main()
