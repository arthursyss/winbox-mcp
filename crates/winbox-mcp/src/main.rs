use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use winbox_mcp::config::default_config_path;
use winbox_mcp::plugplay;
use winbox_mcp::router::RouterManager;

#[cfg(windows)]
mod os {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "C" {
        fn GetStdHandle(n_std_handle: u32) -> *mut c_void;
        fn GetFileType(h_file: *mut c_void) -> u32;
        fn GetConsoleProcessList(lp_process_list: *mut u32, dw_max_count: u32) -> u32;
    }
    #[link(name = "user32")]
    extern "C" {
        fn GetConsoleWindow() -> *mut c_void;
        fn ShowWindow(h_wnd: *mut c_void, n_cmd_show: i32) -> i32;
    }
    pub fn stdin_is_pipe() -> bool {
        unsafe {
            let h = GetStdHandle(-10i32 as u32);
            if h.is_null() || h as isize == -1 { return false; }
            GetFileType(h) == 3
        }
    }
    pub fn hide_private_console() {
        unsafe {
            let w = GetConsoleWindow();
            if w.is_null() { return; }
            let mut pids = [0u32; 64];
            let count = GetConsoleProcessList(pids.as_mut_ptr(), 64);
            if count <= 1 { ShowWindow(w, 0); }
        }
    }
}

#[cfg(not(windows))]
mod os {
    use std::io::IsTerminal;
    pub fn stdin_is_pipe() -> bool {
        for base in ["/proc/self/fd/0", "/dev/fd/0"] {
            if let Ok(target) = std::fs::read_link(base) {
                let s = target.to_string_lossy();
                return s.starts_with("pipe:") || s.starts_with("socket:") || s.starts_with("anon_inode:");
            }
        }
        !std::io::stdin().is_terminal()
    }
    pub fn hide_private_console() {}
}

struct Cli {
    stdio: bool,
    gui: bool,
    config: Option<PathBuf>,
    theme: Option<String>,
    profile: Option<String>,
    login_tab: Option<String>,
    open_screen: Option<String>,
    open_new: bool,
    chat_open: bool,
    term_cmd: Option<String>,
    chat_prompt: Option<String>,
    setup: bool,
    yes: bool,
    detect_agents: bool,
    install: Vec<String>,
    mcp_mode: winbox_mcp::tools::McpMode,
    help: bool,
    version: bool,
}

fn parse_args() -> Result<Cli, String> {
    let mut cli = Cli { stdio: false, gui: false, config: None, theme: None, profile: None, login_tab: None, open_screen: None, open_new: false, chat_open: false, term_cmd: None, chat_prompt: None, setup: false, yes: false, detect_agents: false, install: Vec::new(), mcp_mode: winbox_mcp::tools::McpMode::Hybrid, help: false, version: false };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--stdio" => cli.stdio = true,
            "--gui" => cli.gui = true,
            "--config" => cli.config = Some(PathBuf::from(args.next().ok_or("--config requires a path")?)),
            "--theme" => cli.theme = Some(args.next().ok_or("--theme requires a theme name")?),
            "--profile" => cli.profile = Some(args.next().ok_or("--profile requires a profile name")?),
            "--login-tab" => cli.login_tab = Some(args.next().ok_or("--login-tab requires saved or neighbors")?),
            "--open-screen" => cli.open_screen = Some(args.next().ok_or("--open-screen requires a screen name")?),
            "--open-new" => cli.open_new = true,
            "--chat" => cli.chat_open = true,
            "--term-cmd" => cli.term_cmd = Some(args.next().ok_or("--term-cmd requires a command string")?),
            "--chat-prompt" => cli.chat_prompt = Some(args.next().ok_or("--chat-prompt requires a question")?),
            "--setup" => cli.setup = true,
            "--yes" | "-y" => cli.yes = true,
            "--detect-agents" => cli.detect_agents = true,
            "--install" => {
                let raw = args.next().ok_or("--install requires agent id(s): kimi-code,claude-code,codex,cursor,antigravity")?;
                cli.install.extend(raw.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
            }
            "--mcp-mode" => {
                let raw = args.next().ok_or("--mcp-mode requires hybrid, code, or full")?;
                cli.mcp_mode = winbox_mcp::tools::McpMode::from_str_opt(&raw)
                    .ok_or_else(|| format!("invalid --mcp-mode '{raw}' (expected hybrid, code, or full)"))?;
            }
            "--code-mode" => cli.mcp_mode = winbox_mcp::tools::McpMode::Code,
            "-h" | "--help" => cli.help = true,
            "-V" | "--version" => cli.version = true,
            other => return Err(format!("unknown argument '{other}' (try --help)")),
        }
    }
    Ok(cli)
}

fn print_help() {
    println!("winbox-mcp {} — single-binary WinBox/M2 MCP server + native GUI (WinboxMCP)", env!("CARGO_PKG_VERSION"));
    println!();
    println!("USAGE:");
    println!("  winbox-mcp [OPTIONS]                 Auto: GUI on double-click, stdio when stdin is a pipe");
    println!("  winbox-mcp --stdio                   Force MCP stdio server (never opens a window)");
    println!("  winbox-mcp --gui                     Force native GUI (Windows double-click / Linux desktop)");
    println!("  --mcp-mode <hybrid|code|full>        MCP tool mode: hybrid (32 tools, default), code (2 Code Mode tools), or full (32 tools)");
    println!("  --code-mode                          Shorthand for --mcp-mode code (exposes router_search_api + router_execute_code only)");
    println!();
    println!("PLUG-AND-PLAY (first run creates ~/.winbox-mcp/config.toml with an example profile):");
    println!("  --detect-agents                      List detected agents (Kimi Code, Claude Code, Codex, Cursor, Antigravity/agy) as JSON");
    println!("  --setup [--yes]                      Interactive (or non-interactive with --yes) agent registration with backups");
    println!("  --install <ids>                      Register specific agent(s) (kimi-code,claude-code,codex,cursor,antigravity/agy), comma-separated (with backups), then exit");
    println!();
    println!("GUI / RUNTIME OPTIONS:");
    println!("  --config <path.toml>                 Router profile config (default ~/.winbox-mcp/config.toml or WINBOX_MCP_CONFIG)");
    println!("  --theme <name>                       GUI theme preset (Winbox 4 Dark, Winbox 4 Light, High Contrast, Pixel Art)");
    println!("  --profile <name>                     GUI: auto-connect a saved profile after login");
    println!("  --login-tab saved|neighbors          GUI: initial tab on the login screen");
    println!("  --open-screen <section>              GUI: open section after auto-connect (interfaces, terminal, log, firewall...)");
    println!("  --chat                               GUI: open the integrated AI agent chat dock");
    println!("  --open-new                           GUI: open the New item dialog for the opened section");
    println!("  -h, --help                           Show this help (no files created)");
    println!("  -V, --version                        Show version (no files created)");
}

fn run_stdio_server(config_path: PathBuf, mcp_mode: winbox_mcp::tools::McpMode) -> i32 {
    let manager = Arc::new(RouterManager::new(config_path.clone()));
    eprintln!("winbox-mcp: starting MCP stdio server (mode: {}, config: {})", mcp_mode.as_str(), config_path.display());
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(4).build() {
        Ok(rt) => rt,
        Err(e) => { eprintln!("winbox-mcp: failed to build tokio runtime: {e}"); return 1; }
    };
    match rt.block_on(winbox_mcp::server::run_stdio_with_mode(manager, mcp_mode)) {
        Ok(()) => 0,
        Err(e) => { eprintln!("winbox-mcp: fatal stdio error: {e}"); 1 }
    }
}

fn run_gui(config_path: PathBuf, theme: Option<String>, profile: Option<String>, login_tab: Option<String>, open_screen: Option<String>, chat_open: bool, term_cmd: Option<String>, chat_prompt: Option<String>, offer_setup: bool, open_new: bool) -> Result<(), String> {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("WinboxMCP")
            .with_position([1400.0, -270.0])
            .with_inner_size([1500.0, 960.0])
            .with_min_inner_size([1024.0, 640.0])
            .with_app_id("winbox-mcp")
            .with_maximized(false)
            .with_active(true),
        multisampling: 0,
        ..Default::default()
    };
    eframe::run_native(
        "WinboxMCP",
        options,
        Box::new(move |cc| {
            winbox_mcp::theme::install_fonts(&cc.egui_ctx);
            let manager = Arc::new(RouterManager::new(config_path));
            let mut app = winbox_mcp::gui::WinboxGuiApp::new(cc, manager, theme.as_deref(), profile.as_deref(), login_tab.as_deref());
            app.configure_agent_offer(offer_setup);
            if let Some(sec) = open_screen.as_deref() { app.open_named_screen(sec); }
            if chat_open { app.open_chat_panel(); }
            if open_new { app.open_crud_new(); }
            if let Some(cmd) = term_cmd { if open_screen.is_none() { app.open_named_screen("terminal"); } app.queue_terminal_command(cmd); }
            if let Some(p) = chat_prompt { app.queue_chat_prompt(p); }
            Ok(Box::new(app))
        }),
    ).map_err(|e| format!("GUI startup failed: {e}"))
}

fn run_cli_agents(cli: &Cli, config_path: &PathBuf) -> Option<i32> {
    let reg_opts = plugplay::RegisterOptions {
        code_mode: cli.mcp_mode == winbox_mcp::tools::McpMode::Code,
    };
    if cli.detect_agents {
        match serde_json::to_string_pretty(&plugplay::detect_agents()) {
            Ok(json) => { println!("{json}"); return Some(0); }
            Err(e) => { eprintln!("cannot serialize agent list: {e}"); return Some(1); }
        }
    }
    if cli.setup {
        let exe = match std::env::current_exe() { Ok(p) => p, Err(e) => { eprintln!("cannot resolve exe path: {e}"); return Some(1); } };
        let agents: Vec<_> = plugplay::detect_agents().into_iter().filter(|a| a.detected).collect();
        println!("WinboxMCP plug-and-play setup");
        println!("Config: {} | executable: {}", config_path.display(), exe.display());
        if agents.is_empty() { println!("No MCP agents detected (Kimi Code, Claude Code, Codex, Cursor, Antigravity/agy)."); return Some(0); }
        let mut failures = 0;
        for info in &agents {
            let mut yes = cli.yes;
            if !cli.yes {
                println!("Register WinboxMCP in {} ({})? [y/N] ", info.label, info.config_path.display());
                use std::io::Write;
                let _ = std::io::stdout().flush();
                let mut line = String::new();
                match std::io::stdin().read_line(&mut line) {
                    Ok(0) => yes = false,
                    Ok(_) => yes = matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes" | "s" | "sim"),
                    Err(_) => yes = false,
                }
            }
            if !yes { continue; }
            match plugplay::register_agent_with_options(info, &exe, config_path, reg_opts) {
                Ok(out) => {
                    let b = out.backup_path.map(|p| p.display().to_string()).unwrap_or_else(|| "new config file (nothing to back up)".into());
                    println!("OK {} -> {} | backup: {}", out.label, out.config_path.display(), b);
                }
                Err(e) => { eprintln!("ERROR {}: {}", info.label, e); failures += 1; }
            }
        }
        println!("Setup complete. Restart your MCP agent(s) so they reload server configs.");
        return Some(if failures == 0 { 0 } else { 1 });
    }
    if !cli.install.is_empty() {
        let exe = match std::env::current_exe() { Ok(p) => p, Err(e) => { eprintln!("cannot resolve exe path: {e}"); return Some(1); } };
        let mut failures = 0;
        for id in &cli.install {
            let Some(info) = plugplay::agent_by_id(id) else {
                eprintln!("unknown agent '{id}' (expected kimi-code, claude-code, codex, cursor or antigravity/agy)");
                failures += 1;
                continue;
            };
            match plugplay::register_agent_with_options(&info, &exe, config_path, reg_opts) {
                Ok(out) => {
                    let b = out.backup_path.map(|p| p.display().to_string()).unwrap_or_else(|| "new config file (nothing to back up)".into());
                    println!("OK {} -> {} | backup: {}", out.label, out.config_path.display(), b);
                }
                Err(e) => { eprintln!("ERROR {}: {}", info.label, e); failures += 1; }
            }
        }
        return Some(if failures == 0 { 0 } else { 1 });
    }
    None
}

fn main() {
    os::hide_private_console();
    let cli = match parse_args() {
        Ok(c) => c,
        Err(e) => { eprintln!("winbox-mcp: {e}"); process::exit(2); }
    };
    if cli.help { print_help(); return; }
    if cli.version { println!("winbox-mcp {}", env!("CARGO_PKG_VERSION")); return; }

    let config_path = cli.config.clone().unwrap_or_else(default_config_path);
    let cli_agent_action = cli.setup || cli.detect_agents || !cli.install.is_empty();
    let created_config = match plugplay::ensure_config(&config_path) {
        Ok(created) => {
            if created { eprintln!("winbox-mcp: created example router profile config at {} — edit [profiles.example] with your router details.", config_path.display()); }
            created
        }
        Err(e) => { eprintln!("winbox-mcp: warning creating initial config: {e}"); false }
    };

    if let Some(code) = run_cli_agents(&cli, &config_path) {
        process::exit(code);
    }
    if cli_agent_action { process::exit(0); }

    let auto_stdio = !cli.gui && (cli.stdio || os::stdin_is_pipe());
    if auto_stdio {
        process::exit(run_stdio_server(config_path, cli.mcp_mode));
    }

    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_gui(config_path.clone(), cli.theme.clone(), cli.profile.clone(), cli.login_tab.clone(), cli.open_screen.clone(), cli.chat_open, cli.term_cmd.clone(), cli.chat_prompt.clone(), created_config, cli.open_new)));
    std::panic::set_hook(prev);
    let outcome = match caught {
        Ok(r) => r,
        Err(_) => Err("GUI initialization panicked (display/OpenGL unavailable)".into()),
    };
    if let Err(err) = outcome {
        if cli.gui {
            eprintln!("winbox-mcp: {err}");
            process::exit(1);
        }
        println!("WinboxMCP plug-and-play config is ready at {}", config_path.display());
        println!("A graphical display/OpenGL session is not available in this environment, so no window was opened.");
        println!("Run winbox-mcp --stdio for an MCP agent, winbox-mcp --setup to register detected agents, or winbox-mcp --detect-agents to inspect them.");
    }
}

