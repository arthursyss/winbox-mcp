# WinboxMCP

**Single-binary MikroTik WinBox MCP server + native desktop GUI — written from scratch in Rust (MIT).**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Release workflow](https://github.com/arthursyss/winbox-mcp/actions/workflows/release.yml/badge.svg)](https://github.com/arthursyss/winbox-mcp/actions/workflows/release.yml)

[Português (PT-BR)](README.pt-BR.md)

![WinboxMCP GUI, router data, login screen and Pixel Art theme](docs/assets/demo.gif)

WinboxMCP speaks MikroTik's proprietary **WinBox M2** protocol over TCP **8291** (EC-SRP5 Curve25519 handshake, AES-128-CBC + HMAC-SHA1 records, M2 TLV, gzip file download and runtime `.jg` GUI schema parsing for field labels), discovers neighbors over **MNDP** (UDP **5678**), and can execute diagnostic commands over **SSH** — without requiring MikroTik's WinBox at runtime and without bundling any MikroTik code, logos or bitmaps.

It exposes the same `RouterManager` core through two interfaces:
- an **MCP stdio server** for AI agents (Kimi Code, Claude Code, Codex, Cursor, or any MCP stdio client);
- a **native GUI** (`egui`/`eframe`) styled after WinBox 4 dark, with a login screen, MNDP neighbor discovery, live themes and a Pixel Art mode.

**One downloadable binary per OS. No Rust, Node, Python, runtime, DLL redistributable or installer.**

---

## 1. Download and verify (Releases)

Grab the latest release at **<https://github.com/arthursyss/winbox-mcp/releases/latest>**.

| Asset | Platform | Linking / runtime |
| --- | --- | --- |
| `winbox-mcp.exe` | Windows x86_64 | Static CRT (`+crt-static`); only Windows system DLLs imported |
| `winbox-mcp` | Linux x86_64 | `x86_64-unknown-linux-musl` — fully static ELF (no `PT_INTERP`, no `DT_NEEDED`) |
| `SHA256SUMS.txt` | Integrity | SHA-256 of both binaries |

### Windows x64

Download `winbox-mcp.exe` and `SHA256SUMS.txt` into a folder (for example `C:\Tools\winbox-mcp\`), then verify in PowerShell:

```powershell
cd C:\Tools\winbox-mcp
(Get-FileHash .\winbox-mcp.exe -Algorithm SHA256).Hash.ToLower()
Get-Content .\SHA256SUMS.txt   # compare the hash on the first line with the line for winbox-mcp.exe
```

### Linux x64

```bash
mkdir -p ~/.local/winbox-mcp && cd ~/.local/winbox-mcp
curl -fLO https://github.com/arthursyss/winbox-mcp/releases/latest/download/winbox-mcp
curl -fLO https://github.com/arthursyss/winbox-mcp/releases/latest/download/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
chmod +x winbox-mcp
./winbox-mcp --version
```

> **Linux musl static note:** the musl binary is 100% self-contained and runs MCP stdio and all CLI tools on any x86_64 Linux distro without glibc or shared libraries. A statically linked musl binary generally **cannot `dlopen` host X11/OpenGL shared libraries**, so Linux graphical desktop users should build the GUI locally for glibc (`cargo build --release --bin winbox-mcp`) or test `--gui` in their desktop session. On headless systems the auto GUI path never crashes: it creates the example config, prints a clear message and exits cleanly (exit code 0). Windows uses the native GUI seamlessly.

---

## 2. Double-click vs. MCP stdio (never open a window in stdio mode)

One binary has to do two very different jobs. Mode selection is deterministic:

| How it is launched | Mode | Window / console behavior |
| --- | --- | --- |
| Double-click in Explorer (or `--gui`) | Native GUI | Windows private console window is immediately hidden if the process owns it (process list count `<= 1`); shared terminal consoles are never hidden. First run also offers MCP agent registration. |
| `--stdio` **or** stdin is a pipe/socket | MCP stdio server | JSON-RPC 2.0 newline-delimited on stdout; logs only on stderr; GUI event loop is never entered. Private console is hidden. |
| Terminal run with `--help` or `--version` | CLI | Prints text and exits **without creating any files**. |
| `--detect-agents`, `--setup`, `--install` | Plug-and-play CLI | Runs agent detection/registration and exits (never starts the GUI). |

Backward compatibility: existing agent configs that invoke `winbox-mcp` **without** `--stdio` still work, because MCP hosts connect stdin as a pipe — the binary auto-detects the pipe and runs stdio. Our generated registrations always add `--stdio` explicitly anyway.

---

## 3. Plug-and-play first run

On first execution (GUI, `--stdio` server, `--setup` or `--install`), if `~/.winbox-mcp/config.toml` does not exist yet, WinboxMCP creates `~/.winbox-mcp/` with an editable example router profile (`[profiles.example]`, host `192.168.88.1`, `password = "CHANGE_ME"`). Existing configs are **never** overwritten.

### Detected MCP agents

| Agent | Config file written | Format / key |
| --- | --- | --- |
| **Kimi Code** | `~/.kimi-code/mcp.json` (or `$KIMI_CODE_HOME/mcp.json`) | JSON `mcpServers.winbox` |
| **Claude Code** | `~/.claude.json` | JSON `mcpServers.winbox` |
| **Codex** | `~/.codex/config.toml` | TOML `[mcp_servers.winbox]` |
| **Cursor** | `~/.cursor/mcp.json` | JSON `mcpServers.winbox` |

Detection checks standard home-directory config locations plus agent binaries on `PATH`.

### How registration protects your configs

1. **Backup before any modification**: if the target file exists, an exact copy is saved as `<file>.winbox-mcp.bak-<timestamp>` (with `-1`, `-2` suffixes if multiple backups happen in the same second). New files report `new config file (nothing to back up)`.
2. **Surgical merge**: other MCP servers (e.g. `rea`, `node_repl`) and unrelated JSON fields are preserved. For Codex, `toml_edit` preserves comments and formatting.
3. **Safe entry shape** (absolute path to the running executable, forward slashes normalized):
   - `command`: path to `winbox-mcp` / `winbox-mcp.exe`
   - `args`: `["--stdio", "--config", "/path/to/.winbox-mcp/config.toml"]`
   - `env`: `{"WINBOX_MCP_CONFIG": "/path/to/.winbox-mcp/config.toml"}`
4. Atomic replacement via temporary file + rename (with fallback), preserving file permissions on Unix. Invalid pre-existing JSON/TOML causes an error — the backup is kept and WinboxMCP never blindly clobbers a corrupt config.

### CLI and GUI ways to register

```bash
# Inspect what would be detected (JSON, read-only, creates nothing):
winbox-mcp --detect-agents

# Interactive setup: asks y/N per detected agent (stdin EOF defaults to skip, never hangs):
winbox-mcp --setup

# Non-interactive setup: registers ALL detected agents:
winbox-mcp --setup --yes

# Register only specific agents (aliases: kimi, claude, codex, cursor):
winbox-mcp --install kimi-code,cursor

# Custom config path:
winbox-mcp --config /path/to/config.toml --setup
```

In the **GUI**, the first run opens the **MCP agent plug-and-play** modal listing detected agents (already registered ones are unchecked by default):

![First-run MCP agent registration dialog with backups](docs/screenshots/gui-first-run-agent-offer.png)

Full acceptance evidence and environment notes: [`docs/ACCEPTANCE.md`](docs/ACCEPTANCE.md). Clicking **Register selected (with backup)** shows the config path and backup path for each result. You can reopen this dialog anytime from the top-bar **Agents** button. Restart your MCP agent(s) after registering so they reload their server list.

---

## 4. Manual per-agent installation

If you prefer editing files by hand, use `--stdio` so the agent never opens a GUI window. Replace `<EXE>` with the absolute path to the binary and optionally omit `"--config"` to use `~/.winbox-mcp/config.toml` (or `WINBOX_MCP_CONFIG` in `env`).

### Kimi Code — `~/.kimi-code/mcp.json` (user level) or `.kimi-code/mcp.json` (project)

```json
{
  "mcpServers": {
    "winbox": {
      "command": "C:/Tools/winbox-mcp/winbox-mcp.exe",
      "args": ["--stdio"]
    }
  }
}
```

On Linux, `"command": "/home/you/.local/winbox-mcp/winbox-mcp"`. In headless Kimi runs with project-level config, see Kimi's workspace-trust docs or use the user-level file above.

### Claude Code

```bash
claude mcp add-json winbox '{"command":"/path/to/winbox-mcp","args":["--stdio"]}' -s user
```

Or edit `~/.claude.json` (`"mcpServers"`) with the same object as Kimi Code above.

### Codex — `~/.codex/config.toml`

```toml
[mcp_servers.winbox]
command = "C:/Tools/winbox-mcp/winbox-mcp.exe"
args = ["--stdio"]

[mcp_servers.winbox.env]
WINBOX_MCP_CONFIG = "C:/Users/you/.winbox-mcp/config.toml"
```

Or run `codex mcp add winbox -- <path-to-binary> --stdio`.

### Cursor — `~/.cursor/mcp.json`

Same JSON shape as Kimi Code (`{"mcpServers": {"winbox": {"command": "...", "args": ["--stdio"]}}}`), then restart/reload Cursor MCP servers.

Tool names appear as `mcp__winbox__<tool_name>` in clients (for example `mcp__winbox__router_get_interfaces`).

---

## 5. Router profiles (`~/.winbox-mcp/config.toml`)

Edit `[profiles.example]` after first run, or add multiple profiles and set `default_profile`:

```toml
default_profile = "home-core"

[profiles.home-core]
host = "192.168.88.1"
port = 8291               # optional, WinBox M2 port (default 8291)
username = "admin"
password = "replace-me"   # or password_env = "ROUTER_PASSWORD" (preferred)
timeout_secs = 12
ssh_port = 22             # used by router_run_command and GUI tables via SSH
ssh_host = "192.168.88.1" # optional, defaults to host
ssh_username = "admin"    # optional, defaults to username
mndp_bind_ip = "192.168.88.1"     # optional local IP for active L2 MNDP
mndp_broadcast = "192.168.88.255"
allow_shell = true        # set false to disable router_run_command entirely
allow_dangerous_commands = false
```

- Password resolution order: `password` → `password_env` environment variable → `WINBOX_PASSWORD` environment variable.
- `router_list_profiles` **never** returns password strings — only a `password_configured` boolean and profile metadata.
- Every router tool accepts optional `"profile": "<name>"` to choose a router per call. GUI sessions and login entries use the same profiles or temporary in-memory profiles created at login.

---

## 6. MCP tools (11)

| Tool | What it does | Notable arguments |
| --- | --- | --- |
| `router_list_profiles` | Lists configured profiles (no secrets) and config path/errors | none |
| `router_list_neighbors` | MNDP/WinBox discovery neighbors | `discover_l2` (active UDP 5678 probe ~4s) |
| `router_get_interfaces` | Interfaces via M2 `CMD_GETALL` with `.jg` schema labels | `limit`, `contains` |
| `router_get_routes` | Routing table | `limit`, `contains` |
| `router_get_firewall_rules` | IPv4 firewall filter rules | `chain`, `limit`, `contains` |
| `router_get_pppoe_active` | Active PPP/PPPoE sessions | `limit`, `contains` |
| `router_get_dhcp_leases` | DHCP server leases | `limit`, `contains` |
| `router_run_command` | RouterOS CLI over SSH exec, structured `stdout`/`stderr`/`exit_status` | `command` (required), `timeout_secs` |
| `router_add_item` | Create a configuration item via M2 `CMD_ADDOBJ` (`handler_title` such as `Bridge`, or `path`) | `fields` (required), `path` or `handler_title` |
| `router_update_item` | Update items via M2 `CMD_SETOBJ` (`{"disabled": true}` or `{"comment": "..."}`) | `item_ids` and `fields` (required), `path` or `handler_title` |
| `router_remove_item` | Remove items via M2 `CMD_REMOVEOBJ` — **refuses without explicit confirmation** | `item_ids` (required), `confirm: true` (required), `path` or `handler_title` |

Every list tool accepts `profile`, `limit` (default 50, max 1000) and case-insensitive `contains`. Results return both `structuredContent` and pretty JSON text. Failures return `isError: true` with structured `{kind, message, hint}` (`config`, `profile`, `connection`, `auth`, `permission`, `timeout`, `protocol`, `ssh`, ...).

**Safety defaults:**
- M2 read tools are read-only (`CMD_GETALL`); the three write tools above explicitly modify configuration (`router_remove_item` never touches the router unless `confirm` is boolean `true`).
- `router_run_command` blocks `reset-configuration`, `reboot`, `shutdown`, `halt` and `system package uninstall` unless `allow_dangerous_commands = true` is explicitly set in the profile.
- Profiles can set `allow_shell = false` to disable shell execution completely.

---

## 7. Native GUI (Phase 6 + login)

![Terminal persistente, Live Log e Chat integrado](docs/screenshots/gui-kimi-cli-chat.jpg)

- **Login screen**: custom geometric emblem (no MikroTik assets), `Connect to`, `Login`, masked `Password`, `remember password`, `Workspace`, `Connect` and `open in new`. Right pane tabs `Saved` (config profiles + saved logins) and `Neighbors` (live MNDP discovery). Click a row to fill the form; double-click to connect. Auth errors show a coral banner without revealing secrets.
- **Sessions**: top-bar session tabs with green/red/amber status dot, `+` opens the login screen for a new session without closing current ones, RouterOS version badge, green/red connection indicator.
- **Navigation & tables**: collapsible sidebar tree with menu search (`Interface`, `Bridge`, `IP` → Addresses/Firewall/Routes/DNS/DHCP, `IPv6`, `PPP`, `Routing`, `System`, `Queues`, `Tools`, `Terminal`, `Log`, `Neighbors`); horizontal section tabs; sub-tabs (`Filter Rules`, `NAT`, ...); proportional columns, alternating rows, hover, selection, click-to-sort headers, text filter and **Columns** visibility picker; `running`/`disabled` badges; Actions side panel and status footer.
- **Core reuse**: GUI calls the exact same `RouterManager` (`query_domain`, `run_command_tool`, `with_client`) as MCP tools on a background Tokio runtime. Custom login credentials become in-memory profiles via `register_runtime_profile` (nothing written to `config.toml` unless you use save options).
- **Real CRUD tables (WinBox M2 writes, same core as MCP)**: on the map-backed screens — `Interfaces`, `Bridge`, `IP → Addresses`, `IP → Firewall` (`Filter Rules` and `NAT` sub-tabs), `IP → Routes` and `IP → DHCP Leases` — the toolbar works like WinBox 4: `+ New` opens a schema-driven form (fields from `.jg` schema via `schema_fields_for_map`) with `Cancel`, `Apply` (keeps dialog open, greys out until dirty, modified labels turn blue) and `OK`; double-click a row (or `Properties` in Actions / right-click menu) opens `Properties` pre-filled; single-click selects (blue highlight, footer `[x] n selected`), **Ctrl+click** multi-selects, right-click opens the contextual menu (`Properties`, `Comment`, `Enable`, `Disable`, `Remove`, `Table settings`); `Enable` and `Disable` are both enabled when rows are selected, `Comment` edits comment(s) in bulk, and `Remove` shows a `Confirmation needed` modal (`Do not ask again` option) before calling `remove_map_items`. Success and router errors appear both in toasts (bottom-right, WinBox style) and inside the dialog without closing on error, and tables auto-refresh after writes. Read-only/KV screens (`Resources`, `Clock`, `Log`, `Connections`, non-main sub-tabs) keep `New` disabled with an explanatory tooltip. Limitations of schema-driven forms: enum fields (`chain`, `action`) offer common presets but optional reference fields (for example numeric `interface` reference IDs on IP Addresses) are plain inputs; Bridge CRUD and payload flow are live-tested on RouterOS 7.24.
- **Integrated Agent Chat (right-side `Chat` dock)**: default provider is now **Kimi CLI (login do PC)** — launches your locally installed Kimi Code CLI (`node .../@moonshot-ai/kimi-code/dist/main.mjs -p --stdin --output-format stream-json`, docs: [getting started](https://www.kimi.com/code/docs/en/kimi-code-cli/guides/getting-started.html), [kimi command](https://www.kimi.com/code/docs/en/kimi-code-cli/reference/kimi-command.html)) reusing the OAuth login in `~/.kimi-code` and the `mcp.json` server registrations, so **no API key is needed**. Multi-turn memory uses a dedicated Kimi CLI session (`-S <session_id>` parsed from `session.resume_hint` stream-json events); it never hijacks `-c` from your interactive terminal. **Cancel** aborts the child process (`kill_on_drop`), and switching to `Limpar` also resets the session. A **Modelo** dropdown below the provider lists every model alias from `~/.kimi-code/config.toml` (passed to the CLI via `-m`; switching starts a fresh chat session so the model applies cleanly) and persists in `chat-settings.toml`. The status chip shows green `login local` when the CLI is found, or `CLI nao achado` if you need `npm install -g @moonshot-ai/kimi-code` (Node ≥ 22.19). Also available via the dropdown: native HTTP API loop with the exact same tool definitions and `tools::dispatch` core entry point as the MCP server (**Kimi / Moonshot API**, **OpenAI**, **OpenRouter**, **Ollama local (no API key needed)** and **Anthropic Claude**), multi-round tool calls, quick prompts, selectable/copyable answers and memory-only API key (never saved to disk; Base URL/model saved in `~/.winbox-mcp/chat-settings.toml`). Open from the top-bar **Chat** button or CLI `winbox-mcp --chat --chat-prompt "Quais interfaces estao ativas?"`.
- **Persistent streaming Terminal + continuous Live Log**: replaces the old one-SSH-connection-per-command model. `New Terminal` reuses **one persistent SSH connection** and opens concurrent **non-PTY `exec` channels** per command: `/ping` keeps streaming rows live while the UI stays responsive and you can issue other commands. **Ctrl+C** aborts only the running exec channels without dropping the SSH connection — the next command answers immediately in the same session. Non-PTY avoids RouterOS interactive ANSI cursor-probe stalls and gives clean plain-text output. Includes Up/Down command history, Reconnect, Clear view and auto-scroll toggle. Sidebar **Log** (or `Live Log ao vivo` inside Terminal) opens a continuous **`/log print follow`** stream (verified on RouterOS 7.24 to emit initial history and stream new entries in real time), with local filter and `Parar live`/`Iniciar live` controls that close/reopen the follow channel so streaming never silently stalls. CLI helpers: `winbox-mcp --profile lab_chr --open-screen terminal --term-cmd "/ping 192.168.23.2"`.
- **Shell safety**: Interactive shell commands and Live Log use the persistent SSH session manager (`allow_shell = false` in a profile disables them and the safety guards remain active for `router_run_command` in MCP). `New`/`Properties`/`Enable`/`Disable`/`Remove` write through `add_map_item`/`update_map_items`/`remove_map_items` on `RouterManager` — the exact functions behind the three write MCP tools.

### Themes and Pixel Art

Themes live in `~/.winbox-mcp/themes/*.toml` (seeded once, never overwritten by upgrades), with source presets in `themes/`:

1. **Winbox 4 Dark** (default) — `#1d252d` / `#293139` / `#193b55` / `#1192f0`.
2. **Winbox 4 Light**.
3. **High Contrast**.
4. **Pixel Art** — bundled Press Start 2P font (SIL OFL), `subpixel_binning` disabled, MSAA `0`, `radius = 0`, 1px square borders and 8x8 pixel sprite icons, with strong contrast.

Switching themes from the dropdown applies **instantly without reconnecting**, and editing the active `.toml` on disk hot-reloads in ~1.5s. Create your own theme by copying a `.toml` with a new `name` and overriding only the `[colors]` / sizes you want.

---

## 8. Automated Releases (GitHub Actions)

Workflow: [`.github/workflows/release.yml`](.github/workflows/release.yml).

- **Triggers:** pushing any tag `v*` publishes a GitHub Release; `workflow_dispatch` builds and uploads test artifacts **without** creating a release.
- **Linux job:** unit tests → `x86_64-unknown-linux-musl` release with `+crt-static` → `verify_artifacts.py verify-linux` (asserts no `PT_INTERP` and no `DT_NEEDED`) → stdio smoke tests in a clean HOME with minimal PATH → **clean offline `debian:12-slim` container acceptance** (`--network none`) checking no `rustc`/`node`/`python` exist, `ldd` static output, MCP initialize + `tools/list` handshake, first-run example config and headless `./winbox-mcp` graceful exit.
- **Windows job:** unit tests → `winbox-mcp.exe` with `+crt-static` → `verify_artifacts.py verify-windows` (asserts no MSVC/Python/Node runtime DLL imports) → stdio smoke tests with stripped child `PATH` and fresh `USERPROFILE`/`HOME`.
- **Release job:** downloads both artifacts, computes `SHA256SUMS.txt` for `winbox-mcp.exe` and `winbox-mcp`, renders notes with per-agent install snippets and uploads raw binaries (no installer, no archive required) plus checksums.

After authenticating `gh` as `arthursyss`, publish with:

```powershell
.\scripts\publish.ps1 -Repo arthursyss/winbox-mcp -Tag v0.1.0 -Watch
```

`scripts/publish.ps1` refuses to run if the active `gh` login does not match the repository owner, preventing accidental publication under the wrong account.

---

## 9. Build and test from source

Requirements: Rust **1.85+** stable (developed and tested with Rust 1.101 MSVC on Windows 10 Pro). `ring` builds its C/asm code through the target C compiler (MSVC build tools on Windows; `musl-tools` on Debian/Ubuntu for musl).

```bash
# Native single binary (MCP stdio + GUI)
cargo build --release --bin winbox-mcp

# Run tests (pure protocol vectors, crypto, framing, M2, MNDP, .jg parser, config, plug-and-play, themes, parsers)
cargo test --workspace

# Cross Linux static musl from a Linux host:
sudo apt-get install -y musl-tools
rustup target add x86_64-unknown-linux-musl
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target x86_64-unknown-linux-musl --bin winbox-mcp

# Local smoke & static checks:
python scripts/verify_artifacts.py verify-linux target/x86_64-unknown-linux-musl/release/winbox-mcp
python scripts/verify_artifacts.py verify-windows target/release/winbox-mcp.exe
python scripts/smoke_mcp.py target/release/winbox-mcp --no-stdio-flag
```

Repository layout:
- `crates/winbox-protocol` — clean-room protocol crate (`#![forbid(unsafe_code)]`): EC-SRP5, AES/HMAC, framing, M2 TLV, `.jg` parser, MNDP.
- `crates/winbox-mcp` — `RouterManager`, MCP stdio server, 11 tools, SSH exec, TOML themes, `egui` GUI and `plugplay` registration.
- `scripts/` — static artifact verifier, MCP smoke client, guarded publish helper.
- `docs/` — [`PROTOCOL.md`](docs/PROTOCOL.md), [`protocol-test-vectors.json`](docs/protocol-test-vectors.json), [`WINBOX4-VISUAL-REFERENCE.md`](docs/WINBOX4-VISUAL-REFERENCE.md) and demo GIFs/screenshots of our GUI.

## Team workflow: protected `main` and automated releases

- **Required CI on every PR to `main` and every push to `main`**: `.github/workflows/ci.yml` runs `cargo test --workspace` and builds the static release binary on both Windows (MSVC static CRT) and Linux (`x86_64-unknown-linux-musl`), plus artifact linkage checks and clean-HOME MCP smoke tests (11 tools).
- **Branch protection on `main`** (applies to everyone, including admins via `enforce_admins`): merges require both checks green (`CI - Linux static musl + tests` and `CI - Windows CRT-static + tests`) and an up-to-date branch (`strict: true` — use GitHub's *Update branch* button when another PR lands first). **Zero human approvals required**, so collaborators merge their own PRs as soon as CI passes. Force-push and branch deletion are disabled.
- **Collaborator permissions on personal repos**: GitHub allows at most `write` for collaborators on a user-owned repository (API returns `422 Cannot assign ... permission of admin` for `admin`). With `write` a collaborator can push branches, open/merge PRs and create tags/releases, but cannot edit repo Settings/branch protection/secrets (that requires transferring the repo to a GitHub Organization).
- **Automated version bump + release PR (works with protected `main`)**:
  1. `python scripts/prepare_release.py patch` (or `minor` / `major`) — checks the tag does not already exist on origin, branches from latest `origin/main`, bumps `Cargo.toml` and `Cargo.lock`, runs unit tests, pushes branch `release/vX.Y.Z`, opens a PR and turns on **auto-merge (squash)**. Preview safely with `--dry-run`.
  2. As soon as CI goes green the release PR merges itself into `main`. Then run `python scripts/prepare_release.py --tag-only` locally — it fast-forwards your local `main`, creates annotated tag `vX.Y.Z` and pushes it with your credentials, which triggers `release.yml` normally.
  - Manual alternative for a version already on `main`: `git tag -a vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z`.

---

## License, attribution and clean-room notice

MIT License — see [`LICENSE`](LICENSE).

Press Start 2P font is copyright its authors and bundled under the SIL Open Font License 1.1 (`crates/winbox-mcp/assets/fonts/OFL-PressStart2P.txt`). No MikroTik binaries, `.jg` files, logos, icons or screenshots of MikroTik UI are redistributed by the application or release binaries (`.jg` schemas are downloaded at runtime from your own router when needed for field labels). RouterOS, MikroTik and WinBox are trademarks of SIA "Mikrotīkls". This is an independent clean-room interoperability project and is not affiliated with MikroTik.
