# Acceptance evidence — Phase 7 (single binary, static linkage, plug-and-play)

This document separates what was verified on a **fresh/isolated machine environment** from what was only verified on an isolated profile of a developer machine. Nothing below claims a clean-OS result that was not actually run.

## 1. Linux x86_64 musl binary — static verification

Locally cross-compiled for `x86_64-unknown-linux-musl` with `+crt-static` (via `zig cc` cross toolchain on Windows; the CI workflow builds the tagged source natively on `ubuntu-latest` with `musl-tools`).

Verified with `scripts/verify_artifacts.py verify-linux` (pure ELF header parsing, no external tools):
- ELF64 x86-64, `e_type=2 (EXEC)`;
- **no `PT_INTERP` segment** (no `/lib/ld-musl...` or `ld-linux` dynamic loader path embedded);
- **no `DT_NEEDED` entries** (no shared libraries needed at load time);
- final local test binary size: **13,154,808 bytes** (~12.55 MiB). Includes the MCP stdio server, CLI tools and the GUI code in one executable.

## 2. Linux — mandatory clean machine acceptance (PASSED)

**Environment:** disposable **Alpine Linux 3.20.3** VM (`kernel 6.6.49-0-virt x86_64`) in VMware Workstation 17.6.4, launched **headless (`vmrun ... nogui`)** with:
- **RAM-only root** (tmpfs), **no virtual hard disk**;
- **no network card** (`ethernet0.present="FALSE"`, offline);
- verified inside the guest before running anything: **no `rustc`, `cargo`, `node`, `npm`, `python3` or `python`** on PATH or standard system paths.

The binary was transferred offline inside the custom boot initramfs to a RAM disk and checked with BusyBox `sha256sum -c` against the host SHA-256 before running. All checks **passed** on the exact final local musl ELF (`FAILS=0`, `ACCEPT_OVERALL=PASS`):

- `--version` returns `winbox-mcp 0.1.0` (exit 0);
- `--help` returns 0 and **does not** create `~/.winbox-mcp/config.toml`;
- automatic MCP stdio detection via stdin pipe **without** passing `--stdio` answered `initialize` (`serverInfo`) and `tools/list` (`router_get_interfaces`), and auto-created `~/.winbox-mcp/config.toml` containing `[profiles.example]`;
- explicit `--stdio` answered `tools/call router_list_profiles` with the auto-created `example` profile;
- headless `./winbox-mcp < /dev/null` (GUI auto-path in an offline machine with **no X server/display**) exited **0**, created its config and printed the graceful fallback message (no window, no panic/crash);
- `--setup --yes` detected a simulated installed Kimi agent, registered `winbox` with `--stdio` args, created a `.winbox-mcp.bak-*` backup of the existing `mcp.json` and **kept the pre-existing `keep` MCP server**;
- `--detect-agents` emitted valid JSON output.

Evidence transcript: [`acceptance/linux-clean-alpine-vm-transcript.txt`](acceptance/linux-clean-alpine-vm-transcript.txt). The VM was powered off and deleted after the run; the pre-existing CHR VM was never stopped or altered.

**CI additionally gates every Release:** [`.github/workflows/release.yml`](../.github/workflows/release.yml) runs the tagged Linux artifact inside a clean, network-disabled **`debian:12-slim`** container (`docker run --rm --network none`) before the GitHub Release is created. The release job only runs after this container acceptance and the Windows checks pass.

## 3. Windows x64 — what was verified and what was not

### Verified on the unified `winbox-mcp.exe` release build (`+crt-static`)

- **PE import table inspection** (`verify_artifacts.py verify-windows`): no `msvcr*`, `vcruntime*`, `msvcp*`, Python, Node or other redistributable/runtime DLLs. Imported DLLs are only OS components (`kernel32.dll`, `user32.dll`, `advapi32.dll`, `bcrypt.dll`, `dwmapi.dll`, `gdi32.dll`, `imm32.dll`, `ntdll.dll`, `ole32.dll`, `oleaut32.dll`, `opengl32.dll`, `shell32.dll`, `uxtheme.dll`, `ws2_32.dll`, `bcryptprimitives.dll`, `api-ms-win-core-synch-l1-2-0.dll`).
- **MCP smoke tests with fresh isolated `HOME`/`USERPROFILE` and stripped child `PATH`** (only `C:\Windows\System32` — no cargo, rustc, Node or Python directories): passed for both explicit `--stdio` and automatic pipe detection. Verified `initialize`, all 8 `tools/list` tools, `router_list_profiles` returning the auto-created `example` profile, config creation on disk and clean exit code `0` after stdin close.
- **Plug-and-play all four agents (isolated HOME, never touching real user configs):**
  - `--setup --yes` registered `kimi-code`, `claude-code`, `codex` and `cursor`, created backups for the 3 pre-existing config files (`backups=3`), preserved an existing JSON server (`keep`) and a TOML server/comment (`node_repl`-style, `# comment keep`), and inserted `--stdio` arguments.
  - Interactive `--setup` with piped answers `y, n, n, n` registered only the accepted agent (Kimi) and skipped the others — and never mis-entered stdio mode despite stdin being a pipe.
  - GUI double-click simulation (no arguments, stdin `NUL` character device, fresh HOME): auto-created the example config, opened the native login window on the designated desktop monitor with `SWP_NOACTIVATE` and displayed the **MCP agent plug-and-play** modal. A registration action in that modal wrote a new agent config and refreshed the checkbox state to `already in config` live. Screenshot: [`screenshots/gui-first-run-agent-offer.png`](screenshots/gui-first-run-agent-offer.png).

### Honest limitation: fresh-imaged Windows OS

A **clean, freshly imaged Windows OS installation** (no Rust, no Node, nothing else preinstalled at the OS level) was **not** available to run in this environment:
- Windows Sandbox (`Containers-DisposableClientVM`) is present but **Disabled** (enabling it requires a reboot, which was avoided so as not to interrupt an active game/session);
- WSL2 cannot start (`hypervisorlaunchtype` off / HCS Hyper-V unavailable), and WSL1 import failed before a WSL update; Hyper-V changes/reboots were intentionally avoided;
- the only existing VMware VMs are the live RouterOS CHR lab and an EVE-NG VM — neither is a clean Windows machine — and no clean Windows ISO is available locally.

The Windows tests above therefore prove **static CRT / system-only PE imports**, **clean empty user profile**, and **no toolchain/runtime directories in PATH or HOME** — a strong compatibility proof, but **not** a fresh-OS installation test. Run the exact Release binary on a fresh Windows Sandbox or clean Windows VM to close that specific item:

```powershell
# On a fresh Windows machine (replace <URL> with the published release download URL):
Invoke-WebRequest <URL_WINBOX_MCP_EXE> -OutFile C:\Temp\winbox-mcp.exe
Invoke-WebRequest <URL_SHA256SUMS> -OutFile C:\Temp\SHA256SUMS.txt
(Get-FileHash C:\Temp\winbox-mcp.exe -Algorithm SHA256).Hash.ToLower()
# Compare with the winbox-mcp.exe line in SHA256SUMS.txt, then double-click winbox-mcp.exe
# and also run the CLI checks (no Python/Rust required):
C:\Temp\winbox-mcp.exe --version
C:\Temp\winbox-mcp.exe --detect-agents
```

## 4. Published GitHub Release download verification (PASSED)

- **Release:** <https://github.com/arthursyss/winbox-mcp/releases/tag/v0.1.0> (tag `v0.1.0` on commit `332f157`, published non-draft by workflow run <https://github.com/arthursyss/winbox-mcp/actions/runs/52613520350>, overall conclusion **success**).
- **CI gates on that exact tag:** Linux musl build + offline `debian:12-slim` container acceptance passed in **3m58s**; Windows CRT-static PE/import checks and clean-HOME smoke tests passed in **5m1s**; release publication job passed in **32s**. (Only informational annotations: GitHub forcing Node 24 runtime for `actions/checkout@v4` / `upload-artifact@v4`.)
- Downloaded all three release assets into a fresh directory. Both match `SHA256SUMS.txt` byte-for-byte:
  - `winbox-mcp.exe` (13,651,968 bytes): SHA-256 `653b4dc1ef5d4babf4ac5b1ff42d227973d9617b32d7734ca108fb3726478a65` — PE verified system-only imports and passed clean-HOME/minimal-PATH smoke tests in both `--stdio` and auto-pipe modes.

  > Historical note: those were the hashes of the very first `v0.1.0` build. Moving the tag reference through the GitHub Git Refs API later triggered a second tag workflow (`52615595807`), which rebuilt and re-uploaded the `v0.1.0` assets. We re-downloaded and verified that the current `v0.1.0` assets match their attached `SHA256SUMS.txt` (current values: `winbox-mcp.exe` `f68e816b707c5e1e7cb3a4ad630a7d2f32a6b01644a81847b25717d7c4e04d94`, `winbox-mcp` unchanged `ea93283f2c573870ef23368bd66b3df1dfcff7520c463b1ec13863a6654c9071`). Always verify against the `SHA256SUMS.txt` attached to the release you download.
  - `winbox-mcp` (17,390,408 bytes): SHA-256 `ea93283f2c573870ef23368bd66b3df1dfcff7520c463b1ec13863a6654c9071` — Linux ELF `e_type=3` (static PIE), `PT_INTERP=none`, `DT_NEEDED=none`.
- **Public unauthenticated downloads:** HTTP `HEAD` requests without credentials/tokens to the public release URLs for `winbox-mcp.exe` and `winbox-mcp` both returned **HTTP 200** with matching content lengths.
- **Clean Linux VM with the downloaded Release binary:** the `winbox-mcp` file downloaded from the GitHub Release (not the local build) was re-tested inside the same offline, diskless, NIC-less, RAM-only Alpine VM environment with zero Rust/Node/Python: **all checks passed (`FAILS=0`, `ACCEPT_OVERALL=PASS`)**.

Second transcript (downloaded Release binary in clean VM): [`acceptance/linux-release-download-alpine-transcript.txt`](acceptance/linux-release-download-alpine-transcript.txt).


## 5. Release v0.2.0 — Agent Chat + persistent Terminal/Live Log (PASSED)

- **Release:** <https://github.com/arthursyss/winbox-mcp/releases/tag/v0.2.0> — CI run <https://github.com/arthursyss/winbox-mcp/actions/runs/52627462765> concluded **success** (Linux musl + offline clean `debian:12-slim` container gate 4m11s; Windows CRT-static + clean-HOME smoke 8m16s; publish job 22s).
- Downloaded the published assets into a clean directory and verified `SHA256SUMS.txt` byte-for-byte:
  - `winbox-mcp.exe` (15,911,936 bytes): SHA-256 `2d2fc71fd484761a185bb6a46c9cb2257defe9a23c911a554bc6016bde029756` — PE system-only imports verified; downloaded exe reported `winbox-mcp 0.2.0` and passed clean-HOME/minimal-PATH smoke tests in both `--stdio` and auto-pipe modes.
  - `winbox-mcp` (20,426,320 bytes): SHA-256 `e1ad614dededda018bb0517e953190a593f0080ddcf4ac919d794d561289515d` — static ELF PIE (`e_type=3`, `PT_INTERP=none`, `DT_NEEDED=none`).
- `/releases/latest` resolves to `v0.2.0`, and unauthenticated HTTP `HEAD` to both `.../releases/latest/download/winbox-mcp.exe` and `.../winbox-mcp` returned **HTTP 200**.

### Live functional proof of the new terminal and chat

- **Persistent Shell (non-PTY concurrent `exec` channels over one persistent SSH connection):** an ignored live test against `lab_chr` ran continuous `/ping`, observed **7 streamed output batches over ~6.0s while still running**, sent **Ctrl+C** (aborting only exec channels), confirmed the SSH session stayed open, and ran `/system identity print` **in the same session**, receiving `name: CHR`. Verified visually in the GUI screenshot `screenshots/gui-terminal-live-ping.png` (rows streaming live, green streaming status).
  - Root cause found during development: interactive RouterOS PTY sends VT100 cursor probes (`ESC Z`, `ESC[6n`) that block without a full screen emulator. Switching Shell to non-PTY exec channels on a reused SSH connection eliminated both the probes and stale per-command reconnects.
- **Continuous Live Log (`/log print follow`):** opened the live stream in GUI, then separately injected a NEW log line `/log info winbox-live-marker-777` on the router — the line `script,info winbox-live-marker-777` appeared in the already-open GUI stream in real time (screenshot `screenshots/gui-live-log-streaming.png`). Subagent live tests also verified clean close stops the follow channel.
- **Integrated Agent Chat:** loop unit/integration test with a local mock HTTP server executed **two real HTTP requests** (initial assistant `tool_calls` -> real `tools::dispatch` executing `router_list_profiles` -> tool result back to model -> final assistant answer), plus tests asserting API keys are never written to `chat-settings.toml`. GUI screenshot `screenshots/gui-agent-chat.png` shows the dock working with live session profile context and graceful key guidance when no API key is set. (No paid external LLM API call was made during tests.)


## 6. Release v0.3.0 — Real M2 CRUD, 11 MCP tools, Kimi CLI login chat and WinBox 4 parity (local gates PASSED)

- **WinBox 4.5 reference behaviors re-observed live via Computer Use** (window on secondary `DISPLAY1` only): Properties opens on row double-click with blue header breadcrumb (`Interface > name`), bottom-left `RUNNING` badge and right `Copy/Remove` panel; `Apply` stays grey until a field is modified, modified field labels turn blue, clicking `Apply` saves without closing, shows a green `OK` toast bottom-right and greys `Apply` again; disabled bridge changes flag `R -> X` and toast `OK "wb-gui-test-br"`; `Remove` dims background and opens `Confirmation needed` (`Do you want to delete "..." ?`, `Do not ask again`, Cancel/OK). Test bridge `wb-gui-test-br` was removed inside WinBox (`Removed "wb-gui-test-br"`, count 0). Also observed `Find` inline search box, `Filter` condition bar (`[Name] [contains] [value]` + `+`/`−` + `Apply`), `New Terminal` ping + Ctrl+C summary line, `Log` table (`# Time Buffer Topics Message` + `Filter` + `Live`), IP flat flyout and Tools flyout.
- **Core CRUD:** `router_add_item` (`CMD_ADDOBJ`), `router_update_item` (`CMD_SETOBJ`) and `router_remove_item` (`CMD_REMOVEOBJ`, hard-refuses without `confirm: true`) added to `RouterManager` and MCP (`tools/list` now 11; `scripts/smoke_mcp.py` asserts all 11). Live `router::crud_tests::live_map_crud_bridge_lab` passed on `lab_chr` and removed `wb-mcp-crud-test` (0 remaining). `.jg` map facts verified: Bridge interfaces live on `[20,0]` with `type=12` and are filtered/injected when `cache_label = "Bridge"`; IP NAT handler is `[20,5]`; IP Addresses is `[20,1]`; Filter Rules is `[20,3]`.
- **GUI CRUD live E2E (exact GUI code path):** an example harness using `map_binding_for(ScreenKind::Bridge, 0)` + `CrudDialog::for_new`/`apply_schema`/`build_payload` created bridge `wb-gui-e2e-br` (`id=9`, comment `gui-e2e-created`), updated `disabled=true` and `comment="gui-e2e-updated"` (verified via `query_map_path` on router), removed it by id and asserted **0 remaining bridges with that name**. `active_profile()` startup fallback bug (profile `"default"` during async auto-login when `--open-new` fired immediately) was caught by visual GUI inspection and fixed. Screenshots: `screenshots/gui-crud-new-bridge.jpg` (New Bridge modal with blue header, Enabled checkbox and blue Apply/OK), `screenshots/gui-kimi-cli-chat.jpg` (M2 Interfaces rows + Chat default `Kimi CLI (login do PC)` with green `login local`).
- **Chat Kimi CLI backend live E2E:** `run_turn` with default `ChatSettings` (`ApiStyle::KimiCli`) spawned local Kimi Code CLI v2.11.1 (`node .../main.mjs -p --stdin --output-format stream-json`) using existing OAuth credentials from `~/.kimi-code`. Turn 1 answered `GUARDADO` and returned `context = [{"cli_session_id": "session_..."}]`; turn 2 resumed with `-S` and recalled the secret word `BANANA42`. No API key used or stored. Cancel aborts the spawned child via `JoinHandle::abort()` + `kill_on_drop(true)`.
- **Register selected modal fix:** `run_register` no longer calls `configure_agent_offer(false)` (which cleared `agent_results` and reset checkboxes); results stay visible under a dedicated heading, binary path is shown, checkboxes and open modal are preserved, and `configure_agent_offer` only clears results/checkboxes on explicit open (`offer_now = true`).
- **Local gates:** `cargo test --workspace` green (26 `winbox-mcp` lib tests + 13 `winbox-protocol` tests); `target/release/winbox-mcp.exe --version` = `winbox-mcp 0.3.0`; clean-HOME/minimal-PATH smoke test passed with `tools=11`.

### Published Release v0.3.0 verification (downloaded assets)

- **Release:** <https://github.com/arthursyss/winbox-mcp/releases/tag/v0.3.0> — CI run <https://github.com/arthursyss/winbox-mcp/actions/runs/52634685351> concluded **success** (Linux musl + clean offline `debian:12-slim` container gate 5m05s; Windows CRT-static + clean-HOME smoke 9m0s; publish job 8s).
- Downloaded release assets matched `SHA256SUMS.txt` byte-for-byte (`sha256sum -c`: `OK` for both):
  - `winbox-mcp.exe` (17,031,680 bytes): SHA-256 `f778349ed20cf050d3fd4212a914447acd6b266ff5936f7905ebd5c145efd510` — PE machine `0x8664`, system-only DLL imports verified; `--version` reported `winbox-mcp 0.3.0` and clean-HOME/minimal-PATH smoke passed with `tools=11`.
  - `winbox-mcp` (21,363,792 bytes): SHA-256 `4e62d50d7223a91f323054fb795bf4db3a806a900454eae62aab8c661b890fef` — ELF `e_type=3`, `PT_INTERP=none`, `DT_NEEDED=none`.
- Unauthenticated `HEAD` to `https://github.com/arthursyss/winbox-mcp/releases/latest/download/winbox-mcp.exe` and `.../winbox-mcp` returned **HTTP 200** with the matching sizes above.
- Local install from the verified Release asset: copied to `~/.winbox-mcp/bin/winbox-mcp.exe` and ran `--install kimi-code` — `~/.kimi-code/mcp.json` now points `winbox` to the 0.3.0 binary (with timestamped backup `mcp.json.winbox-mcp.bak-*` and other servers such as `rea` preserved).


### v0.3.1 and v0.3.2 — follow-up fixes from live user testing

- **Root cause of user's "New does nothing" session:** the window open on the user's machine was `Downloads\winbox-mcp(2).exe`, whose SHA-256 (`2d2fc71f...`) matches **Release v0.2.0** (the Firefox release tab open was still on v0.2.0). Other loose files in `Downloads` were v0.1.0 and another v0.2.0 copy. Verified fix installed at `C:\Users\Administrator\Desktop\WinboxMCP.exe` and `~/.winbox-mcp/bin/winbox-mcp.exe` (`--version` = 0.3.2; running new session opened on `DISPLAY1`, screenshot confirmed Routes table rendering clean values).
- **Ctrl+C proof (`live_lab_chr_ping_streams_and_ctrl_c_keeps_shell` re-run PASS):** first attempt of stricter test caught a real watch-channel bug (cloned `watch::Receiver` without marked-seen version replayed the stop signal to newly spawned exec tasks, killing their output). Fixed by creating per-task receivers via `stop_tx.subscribe()`, explicit `write_half.close()` on stop signal, and drain before emitting `[^C` marker. Re-run result: 7 streamed ping batches over ~6.2s, Ctrl+C -> **zero ping rows after `[^C` marker**, and `/system identity print` on the same SSH connection returned `name: CHR`. Keyboard Ctrl+C in Terminal also calls the interrupt handler.
- **Session `x` click fix:** removed parent Frame `response.interact(Sense::click())` in topbar session tabs that was outranking child `x` button clicks in egui hit-testing; `x` now renders even with one session and closing the last session returns to Login.
- **Model selector:** `Kimi CLI (login do PC)` shows a `Modelo:` dropdown populated from `~/.kimi-code/config.toml` `[models]` aliases (7 aliases on this machine, default `kimi-code/k3.2-flash`), passed to CLI via official `-m` flag; switching starts a fresh session and saves only settings (no secrets).
- **Published Release v0.3.2:** <https://github.com/arthursyss/winbox-mcp/releases/tag/v0.3.2> — CI run <https://github.com/arthursyss/winbox-mcp/actions/runs/52640739945> concluded **success** (Windows 7m27s, Linux musl + offline clean container 5m09s, publish 13s). Downloaded assets matched `SHA256SUMS.txt` byte-for-byte (`OK` for both):
  - `winbox-mcp.exe` (17,077,760 bytes): SHA-256 `dec96716c117cedd4c75c975deb5ce14ed18d1566ddc3b5ad3700db6540e5d0c` — PE verified system-only imports, `--version` `winbox-mcp 0.3.2`, clean-HOME/minimal-PATH smoke OK with `tools=11`.
  - `winbox-mcp` (21,420,608 bytes): SHA-256 `ac35a3fcb115a8fa78ac1e75a92023f64c6a79a0db94716cf8dd6d61bb4abea7` — ELF static PIE (`PT_INTERP=none`, `DT_NEEDED=none`).
