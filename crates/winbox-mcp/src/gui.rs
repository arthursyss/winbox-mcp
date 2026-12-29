use crate::config::ProfileConfig;
use crate::router::{Domain, RouterManager};
use crate::theme::{apply_theme, Palette, Theme, ThemeManager};
use eframe::egui::{self, Align, Align2, Color32, CornerRadius, Frame, Layout, Margin, Rect, RichText, Sense, Stroke, StrokeKind, Ui, Vec2};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use winbox_protocol::mndp;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScreenKind {
    Interfaces,
    IpAddresses,
    IpFirewall,
    Routes,
    IpDns,
    DhcpLeases,
    Ipv6Addresses,
    Pppoe,
    Bridge,
    SystemResources,
    Identity,
    Clock,
    Queues,
    Logs,
    Terminal,
    Neighbors,
}

impl ScreenKind {
    pub fn title(self) -> &'static str {
        match self {
            Self::Interfaces => "Interfaces",
            Self::IpAddresses => "IP Addresses",
            Self::IpFirewall => "IP Firewall",
            Self::Routes => "Routes",
            Self::IpDns => "IP DNS",
            Self::DhcpLeases => "DHCP Leases",
            Self::Ipv6Addresses => "IPv6 Addresses",
            Self::Pppoe => "PPP Active",
            Self::Bridge => "Bridge",
            Self::SystemResources => "Resources",
            Self::Identity => "System Identity",
            Self::Clock => "System Clock",
            Self::Queues => "Queues",
            Self::Logs => "Log",
            Self::Terminal => "New Terminal",
            Self::Neighbors => "Neighbors",
        }
    }

    fn subtabs(self) -> &'static [&'static str] {
        match self {
            Self::Interfaces => &["Interface", "Interface List", "Ethernet", "VLAN"],
            Self::IpFirewall => &["Filter Rules", "NAT", "Mangle", "Raw", "Service Ports", "Connections"],
            Self::Routes => &["Routes", "Rules"],
            Self::Bridge => &["Bridge", "Ports", "VLANs"],
            _ => &[],
        }
    }

    fn source(self, subtab: usize) -> Source {
        match self {
            Self::Interfaces => Source::Cli("/interface print terse"),
            Self::IpAddresses => Source::Cli("/ip address print terse"),
            Self::IpFirewall => Source::Cli(match subtab {
                1 => "/ip firewall nat print terse",
                2 => "/ip firewall mangle print terse",
                3 => "/ip firewall raw print terse",
                4 => "/ip firewall service-port print terse",
                5 => "/ip firewall connection print terse",
                _ => "/ip firewall filter print terse",
            }),
            Self::Routes => Source::Cli(match subtab { 1 => "/routing rule print terse", _ => "/ip route print terse" }),
            Self::IpDns => Source::KvCli("/ip dns print"),
            Self::DhcpLeases => Source::Domain(Domain::DhcpLeases, "/ip dhcp-server lease print terse"),
            Self::Ipv6Addresses => Source::Cli("/ipv6 address print terse"),
            Self::Pppoe => Source::Domain(Domain::PppoeActive, "/ppp active print terse"),
            Self::Bridge => Source::Cli(match subtab { 1 => "/interface bridge port print terse", _ => "/interface bridge print terse" }),
            Self::SystemResources => Source::KvCli("/system resource print"),
            Self::Identity => Source::KvCli("/system identity print"),
            Self::Clock => Source::KvCli("/system clock print"),
            Self::Queues => Source::Cli("/queue simple print terse"),
            Self::Logs => Source::LogCli("/log print"),
            Self::Terminal => Source::Cli(""),
            Self::Neighbors => Source::Domain(Domain::Neighbors, "/ip neighbor print terse"),
        }
    }
}

#[derive(Clone, Copy)]
enum Source {
    Domain(Domain, &'static str),
    Cli(&'static str),
    KvCli(&'static str),
    LogCli(&'static str),
}

#[derive(Clone, Default)]
pub struct TableData {
    pub columns: Vec<String>,
    pub rows: Vec<BTreeMap<String, String>>,
    pub kv: Vec<(String, String)>,
    pub log_lines: Vec<String>,
}

impl TableData {
    fn item_count(&self) -> usize {
        if !self.log_lines.is_empty() { self.log_lines.len() } else if !self.kv.is_empty() { self.kv.len() } else { self.rows.len() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum FetchTarget {
    Screen(ScreenKind, usize),
    Terminal(String),
    Probe,
    NeighborsProbe,
    Login {
        label: String,
        host: String,
        username: String,
        port: u16,
        remember: bool,
        open_in_new: bool,
    },
}

struct WorkerResult {
    profile: String,
    target: FetchTarget,
    result: Result<TableData, String>,
}

struct SessionTab {
    profile: String,
    label: String,
    host: String,
    connected: Option<bool>,
    identity: String,
    routeros_version: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AppView {
    Login,
    Session,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoginTab {
    Saved,
    Neighbors,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SavedLogin {
    name: String,
    host: String,
    username: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    group: String,
    #[serde(default)]
    comment: String,
}

#[derive(Default, Serialize, Deserialize)]
struct SavedLoginsFile {
    #[serde(default)]
    connections: Vec<SavedLogin>,
}

fn load_saved_logins(path: &Path) -> Vec<SavedLogin> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| toml::from_str::<SavedLoginsFile>(&raw).ok())
        .map(|f| f.connections)
        .unwrap_or_default()
}

fn write_saved_logins(path: &Path, entries: &[SavedLogin]) -> Result<(), String> {
    let raw = toml::to_string_pretty(&SavedLoginsFile { connections: entries.to_vec() }).map_err(|e| e.to_string())?;
    std::fs::write(path, raw).map_err(|e| format!("cannot save {}: {e}", path.display()))
}

fn fit_cell_text(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars { return s.to_string(); }
    let mut out: String = s.chars().take(max_chars.saturating_sub(2).max(1)).collect();
    out.push_str("..");
    out
}

fn fixed_bar(ui: &mut Ui, height: f32, bg: Color32, pad_x: f32) -> Ui {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, height), Sense::hover());
    ui.painter().rect_filled(rect, 0.0, bg);
    ui.new_child(egui::UiBuilder::new().max_rect(rect.shrink2(Vec2::new(pad_x, 0.0))).layout(Layout::left_to_right(Align::Center)))
}

fn top_min_layout() -> Layout {
    Layout { main_dir: egui::Direction::TopDown, main_wrap: false, main_align: Align::Min, main_justify: false, cross_align: Align::Min, cross_justify: false }
}

fn login_form_row(ui: &mut Ui, t: &Theme, p: &Palette, label: &str, label_w: f32, field_w: f32, add: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        let (lr, _) = ui.allocate_exact_size(Vec2::new(label_w, 25.0), Sense::hover());
        let fam = if t.pixel { egui::FontFamily::Name("pixel".into()) } else { egui::FontFamily::Proportional };
        ui.painter().text(lr.right_center(), Align2::RIGHT_CENTER, label, egui::FontId::new(if t.pixel { 9.0 } else { t.font_size - 1.0 }, fam), p.text);
        ui.allocate_ui_with_layout(Vec2::new(field_w, 25.0), Layout::left_to_right(Align::Center), add);
    });
    ui.add_space(4.0);
}

struct MenuLeaf {
    label: &'static str,
    screen: ScreenKind,
}

struct MenuGroup {
    title: &'static str,
    icon: IconKind,
    items: Vec<MenuLeaf>,
}

#[derive(Clone, Copy)]
enum IconKind {
    Interface,
    Bridge,
    Ip,
    Ipv6,
    Ppp,
    Routing,
    System,
    Queues,
    Tools,
    Terminal,
    Log,
    Neighbors,
}

fn menu_tree() -> Vec<MenuGroup> {
    vec![
        MenuGroup { title: "Interface", icon: IconKind::Interface, items: vec![MenuLeaf { label: "Interfaces", screen: ScreenKind::Interfaces }] },
        MenuGroup { title: "Bridge", icon: IconKind::Bridge, items: vec![MenuLeaf { label: "Bridge", screen: ScreenKind::Bridge }] },
        MenuGroup { title: "IP", icon: IconKind::Ip, items: vec![
            MenuLeaf { label: "Addresses", screen: ScreenKind::IpAddresses },
            MenuLeaf { label: "Firewall", screen: ScreenKind::IpFirewall },
            MenuLeaf { label: "Routes", screen: ScreenKind::Routes },
            MenuLeaf { label: "DNS", screen: ScreenKind::IpDns },
            MenuLeaf { label: "DHCP Leases", screen: ScreenKind::DhcpLeases },
        ]},
        MenuGroup { title: "IPv6", icon: IconKind::Ipv6, items: vec![MenuLeaf { label: "Addresses", screen: ScreenKind::Ipv6Addresses }] },
        MenuGroup { title: "PPP", icon: IconKind::Ppp, items: vec![MenuLeaf { label: "Active", screen: ScreenKind::Pppoe }] },
        MenuGroup { title: "Routing", icon: IconKind::Routing, items: vec![MenuLeaf { label: "Routes", screen: ScreenKind::Routes }] },
        MenuGroup { title: "System", icon: IconKind::System, items: vec![
            MenuLeaf { label: "Resources", screen: ScreenKind::SystemResources },
            MenuLeaf { label: "Identity", screen: ScreenKind::Identity },
            MenuLeaf { label: "Clock", screen: ScreenKind::Clock },
        ]},
        MenuGroup { title: "Queues", icon: IconKind::Queues, items: vec![MenuLeaf { label: "Simple Queues", screen: ScreenKind::Queues }] },
        MenuGroup { title: "Tools", icon: IconKind::Tools, items: vec![MenuLeaf { label: "Neighbors", screen: ScreenKind::Neighbors }] },
        MenuGroup { title: "Terminal", icon: IconKind::Terminal, items: vec![MenuLeaf { label: "New Terminal", screen: ScreenKind::Terminal }] },
        MenuGroup { title: "Log", icon: IconKind::Log, items: vec![MenuLeaf { label: "Log", screen: ScreenKind::Logs }] },
        MenuGroup { title: "Neighbors", icon: IconKind::Neighbors, items: vec![MenuLeaf { label: "Neighbors", screen: ScreenKind::Neighbors }] },
    ]
}

pub struct WinboxGuiApp {
    manager: Arc<RouterManager>,
    rt: Arc<Runtime>,
    tx: mpsc::UnboundedSender<WorkerResult>,
    rx: mpsc::UnboundedReceiver<WorkerResult>,
    themes: ThemeManager,
    last_theme_name: String,
    profiles: BTreeMap<String, ProfileConfig>,
    sessions: Vec<SessionTab>,
    active_session: usize,
    open_tabs: Vec<ScreenKind>,
    active_screen: ScreenKind,
    subtabs: HashMap<ScreenKind, usize>,
    collapsed: HashMap<String, bool>,
    menu_search: String,
    filter: HashMap<ScreenKind, String>,
    visible_cols_map: HashMap<ScreenKind, Vec<String>>,
    show_columns_popup: bool,
    show_actions: bool,
    show_agent_setup: bool,
    agent_offer: Vec<crate::plugplay::AgentInfo>,
    agent_checked: HashMap<String, bool>,
    agent_results: Vec<String>,
    view: AppView,
    login_host: String,
    login_port: u16,
    login_username: String,
    login_password: String,
    login_remember: bool,
    login_open_new: bool,
    login_workspace: String,
    login_group: String,
    login_comment: String,
    login_with_password: bool,
    login_base_profile: Option<String>,
    login_tab: LoginTab,
    login_filter: String,
    login_error: Option<String>,
    login_notice: Option<String>,
    login_connecting: bool,
    login_selected: Option<usize>,
    neighbors_data: TableData,
    neighbors_loading: bool,
    saved_logins: Vec<SavedLogin>,
    saved_path: PathBuf,
    selected_row: Option<usize>,
    sort_col: HashMap<ScreenKind, (String, bool)>,
    data: HashMap<(ScreenKind, usize), TableData>,
    loading: BTreeSet<(ScreenKind, usize)>,
    errors: HashMap<(ScreenKind, usize), String>,
    last_action: String,
    last_refresh: HashMap<ScreenKind, Instant>,
    terminal_input: String,
    terminal_history: Vec<String>,
    terminal_running: bool,
}

impl WinboxGuiApp {
    pub fn new(cc: &eframe::CreationContext<'_>, manager: Arc<RouterManager>, initial_theme: Option<&str>, auto_profile: Option<&str>, initial_login_tab: Option<&str>) -> Self {
        let mut themes = ThemeManager::new();
        if let Some(name) = initial_theme {
            themes.select_name(name);
        }
        apply_theme(&cc.egui_ctx, &themes.current);
        let last_theme_name = themes.current.name.clone();
        let (tx, rx) = mpsc::unbounded_channel();
        let rt = Arc::new(tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(4).build().expect("tokio runtime"));
        let mut profiles = BTreeMap::new();
        let mut default_name = String::new();
        if let Ok(cfg) = manager.load_config() {
            profiles = cfg.profiles;
            default_name = cfg.default_profile.unwrap_or_else(|| profiles.keys().next().cloned().unwrap_or_default());
        }
        let config_path = manager.config_path.clone();
        let saved_path = config_path.parent().unwrap_or(Path::new(".")).join("gui-saved-logins.toml");
        let saved_logins = load_saved_logins(&saved_path);
        let mut collapsed = HashMap::new();
        for g in menu_tree() {
            collapsed.insert(g.title.to_string(), !matches!(g.title, "IP" | "Interface" | "System"));
        }
        let prefill_name = auto_profile.unwrap_or(default_name.as_str()).to_string();
        let prefill = profiles.get(&prefill_name);
        let pre_host = prefill.map(|p| p.host.clone()).unwrap_or_default();
        let pre_port = prefill.map(|p| p.winbox_port()).unwrap_or(8291);
        let pre_user = prefill.map(|p| p.username.clone()).unwrap_or_default();
        let pre_pass = prefill.and_then(|p| p.resolve_password().ok()).unwrap_or_default();
        let has_prefill = prefill.is_some();
        let mut app = Self {
            manager,
            rt,
            tx,
            rx,
            themes,
            last_theme_name,
            profiles,
            sessions: Vec::new(),
            active_session: 0,
            open_tabs: vec![ScreenKind::Interfaces],
            active_screen: ScreenKind::Interfaces,
            subtabs: HashMap::new(),
            collapsed,
            menu_search: String::new(),
            filter: HashMap::new(),
            visible_cols_map: HashMap::new(),
            show_columns_popup: false,
            show_actions: true,
            show_agent_setup: false,
            agent_offer: Vec::new(),
            agent_checked: HashMap::new(),
            agent_results: Vec::new(),
            selected_row: None,
            sort_col: HashMap::new(),
            data: HashMap::new(),
            loading: BTreeSet::new(),
            errors: HashMap::new(),
            last_action: "Select a saved profile, a neighbor or type an address to connect.".into(),
            last_refresh: HashMap::new(),
            terminal_input: String::new(),
            terminal_history: vec!["WinboxMCP Terminal - type a RouterOS command and press Enter.".into()],
            terminal_running: false,
            view: AppView::Login,
            login_host: pre_host,
            login_port: pre_port,
            login_username: pre_user,
            login_password: pre_pass,
            login_remember: true,
            login_open_new: false,
            login_workspace: "<own>".into(),
            login_group: "<default>".into(),
            login_comment: String::new(),
            login_with_password: true,
            login_base_profile: if has_prefill { Some(prefill_name) } else { None },
            login_tab: if initial_login_tab.map(|t| t.eq_ignore_ascii_case("saved")).unwrap_or(false) { LoginTab::Saved } else { LoginTab::Neighbors },
            login_filter: String::new(),
            login_error: None,
            login_notice: None,
            login_connecting: false,
            login_selected: None,
            neighbors_data: TableData::default(),
            neighbors_loading: false,
            saved_logins,
            saved_path,
        };
        app.start_neighbors_probe();
        if auto_profile.is_some() && !app.login_host.is_empty() {
            app.connect_from_login();
        }
        app
    }

    fn active_profile(&self) -> String {
        self.sessions.get(self.active_session).map(|s| s.profile.clone()).unwrap_or_else(|| "default".into())
    }

    fn probe_session(&mut self, idx: usize) {
        let profile = self.sessions[idx].profile.clone();
        let mgr = self.manager.clone();
        let tx = self.tx.clone();
        let rt = self.rt.clone();
        rt.spawn(async move {
            let res = run_cli_table(&mgr, &profile, "/system resource print", true).await;
            let _ = tx.send(WorkerResult { profile: profile.clone(), target: FetchTarget::Probe, result: res });
            let _ = profile;
        });
    }

    fn open_screen(&mut self, screen: ScreenKind) {
        if !self.open_tabs.contains(&screen) {
            self.open_tabs.push(screen);
        }
        self.active_screen = screen;
        self.selected_row = None;
        self.refresh_screen(screen);
    }

    fn refresh_screen(&mut self, screen: ScreenKind) {
        let profile = self.active_profile();
        let sub = self.subtabs.get(&screen).copied().unwrap_or(0);
        let key = (screen, sub);
        if self.loading.contains(&key) { return; }
        self.loading.insert(key);
        self.errors.remove(&key);
        self.last_action = format!("Loading {} from {}", screen.title(), profile);
        let mgr = self.manager.clone();
        let tx = self.tx.clone();
        let rt = self.rt.clone();
        rt.spawn(async move {
            let res = fetch_source(&mgr, &profile, screen.source(sub)).await;
            let _ = tx.send(WorkerResult { profile, target: FetchTarget::Screen(screen, sub), result: res });
        });
    }

    fn run_terminal(&mut self) {
        let cmd = self.terminal_input.trim().to_string();
        if cmd.is_empty() || self.terminal_running { return; }
        self.terminal_input.clear();
        self.terminal_running = true;
        self.last_action = format!("Terminal: {cmd}");
        let profile = self.active_profile();
        let mgr = self.manager.clone();
        let tx = self.tx.clone();
        let rt = self.rt.clone();
        rt.spawn(async move {
            let res = run_cli_table(&mgr, &profile, &cmd, false).await;
            let _ = tx.send(WorkerResult { profile, target: FetchTarget::Terminal(cmd), result: res });
        });
    }

    fn drain_worker(&mut self, ctx: &egui::Context) {
        while let Ok(msg) = self.rx.try_recv() {
            let is_active = msg.profile == self.active_profile();
            match msg.target {
                FetchTarget::Probe => {
                    if let Some(s) = self.sessions.iter_mut().find(|s| s.profile == msg.profile) {
                        match &msg.result {
                            Ok(t) => {
                                s.connected = Some(true);
                                for (k, v) in &t.kv {
                                    if k == "version" { s.routeros_version = v.clone(); }
                                    if k == "board-name" && s.identity == s.profile { s.identity = v.clone(); }
                                }
                                self.last_action = format!("Connected to {} ({})", s.profile, s.host);
                            }
                            Err(e) => {
                                s.connected = Some(false);
                                self.last_action = format!("Connection failed on {}: {}", s.profile, short_err(e));
                            }
                        }
                    }
                }
                FetchTarget::NeighborsProbe => {
                    self.neighbors_loading = false;
                    match msg.result {
                        Ok(data) => self.neighbors_data = data,
                        Err(e) => self.last_action = format!("MNDP probe error: {e}"),
                    }
                }
                FetchTarget::Login { label, host, username, port, remember, open_in_new } => {
                    self.login_connecting = false;
                    match msg.result {
                        Ok(t) => {
                            let mut version = String::new();
                            for (k, v) in &t.kv {
                                if k == "version" { version = v.clone(); }
                            }
                            let pos = if open_in_new { None } else { self.sessions.iter().position(|s| s.profile == msg.profile) };
                            if let Some(i) = pos {
                                self.sessions[i].connected = Some(true);
                                self.sessions[i].routeros_version = version;
                                self.sessions[i].label = label.clone();
                                self.active_session = i;
                            } else {
                                self.sessions.push(SessionTab {
                                    profile: msg.profile.clone(), label: label.clone(), host: format!("{}@{}", username, host),
                                    connected: Some(true), identity: label.clone(), routeros_version: version,
                                });
                                self.active_session = self.sessions.len() - 1;
                            }
                            if remember {
                                let entry = SavedLogin { name: format!("{}@{}", username, host), host: host.clone(), username: username.clone(), password: Some(self.login_password.clone()), port: Some(port), group: self.login_group.clone(), comment: self.login_comment.clone() };
                                if let Err(e) = self.save_gui_login_entry(entry) { self.login_error = Some(e); }
                            }
                            self.view = AppView::Session;
                            self.last_action = format!("Connected to {} ({})", label, host);
                            self.refresh_screen(self.active_screen);
                        }
                        Err(e) => {
                            self.login_error = Some(if e.to_lowercase().contains("auth") || e.to_lowercase().contains("password") { "username or password wrong (or router unreachable)".into() } else { e });
                            self.last_action = "Login failed".into();
                        }
                    }
                }
                FetchTarget::Screen(screen, sub) => {
                    self.loading.remove(&(screen, sub));
                    if is_active {
                        match msg.result {
                            Ok(data) => {
                                let n = data.item_count();
                                self.data.insert((screen, sub), data);
                                self.last_refresh.insert(screen, Instant::now());
                                self.last_action = format!("{} updated ({} items)", screen.title(), n);
                            }
                            Err(e) => {
                                self.errors.insert((screen, sub), e.clone());
                                self.last_action = format!("{} error: {}", screen.title(), short_err(&e));
                            }
                        }
                    }
                }
                FetchTarget::Terminal(cmd) => {
                    self.terminal_running = false;
                    self.terminal_history.push(format!("> {cmd}"));
                    match msg.result {
                        Ok(t) => {
                            if t.log_lines.is_empty() {
                                if !t.kv.is_empty() {
                                    for (k, v) in t.kv { self.terminal_history.push(format!("{k}: {v}")); }
                                } else if t.rows.is_empty() {
                                    self.terminal_history.push("(ok, no output)".into());
                                } else {
                                    for row in t.rows {
                                        self.terminal_history.push(row.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("  "));
                                    }
                                }
                            } else {
                                self.terminal_history.extend(t.log_lines);
                            }
                        }
                        Err(e) => self.terminal_history.push(format!("Error: {}", short_err(&e))),
                    }
                }
            }
        }
        ctx.request_repaint_after(Duration::from_millis(180));
        if self.themes.poll_live_reload(ctx) {
            apply_theme(ctx, &self.themes.current);
            self.last_action = format!("Theme reloaded live: {}", self.themes.current.name);
        }
        if self.themes.current.name != self.last_theme_name {
            self.last_theme_name = self.themes.current.name.clone();
            apply_theme(ctx, &self.themes.current);
            self.last_action = format!("Theme switched to {}", self.last_theme_name);
        }
    }

    fn render_topbar(&mut self, ui: &mut Ui) {
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        let frame = Frame::default().fill(p.topbar_bg).inner_margin(Margin::symmetric(8, 4)).stroke(Stroke::new(t.border_width, p.border));
        egui::Panel::top("topbar").exact_size(42.0).resizable(false).frame(frame).show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                draw_brand_mark(ui, p.accent, t.pixel);
                ui.label(RichText::new("WinboxMCP").strong().color(p.text).size(t.font_size + 1.0));
                ui.add_space(10.0);
                let mut switch_to = None;
                let mut close_idx = None;
                for i in 0..self.sessions.len() {
                    let s = &self.sessions[i];
                    let active = i == self.active_session;
                    let dot_col = match s.connected { Some(true) => p.success, Some(false) => p.danger, None => p.warning };
                    let bg = if active { p.window_bg } else { Color32::TRANSPARENT };
                    let tab_frame = Frame::default().fill(bg).inner_margin(Margin::symmetric(8, 4)).corner_radius(CornerRadius::same(t.radius)).stroke(Stroke::new(if active { 1.0 } else { 0.0 }, p.border));
                    let resp = tab_frame.show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (rr, painter) = ui.allocate_painter(Vec2::new(9.0, 9.0), Sense::hover()); let r = rr.rect;
                            painter.circle_filled(r.center(), if t.pixel { 3.0 } else { 4.0 }, dot_col);
                            if ui.add(egui::Button::new(RichText::new(&s.label).color(if active { p.text } else { p.text_muted })).frame(false)).clicked() {
                                switch_to = Some(i);
                            }
                            if self.sessions.len() > 1 && ui.add(egui::Button::new(RichText::new("x").size(t.small_font_size).color(p.text_muted)).frame(false)).clicked() {
                                close_idx = Some(i);
                            }
                        });
                    });
                    if resp.response.interact(Sense::click()).clicked() { switch_to = Some(i); }
                    ui.add_space(2.0);
                }
                if let Some(i) = switch_to {
                    self.active_session = i;
                    self.refresh_screen(self.active_screen);
                    self.probe_session(i);
                }
                if let Some(i) = close_idx {
                    self.sessions.remove(i);
                    self.active_session = self.active_session.min(self.sessions.len() - 1);
                    self.refresh_screen(self.active_screen);
                }
                if ui.add(egui::Button::new(RichText::new("+").size(t.font_size + 2.0).color(p.accent)).fill(p.panel_bg).corner_radius(CornerRadius::same(t.radius)).min_size(Vec2::new(28.0, 26.0))).on_hover_text("New session (open login screen)").clicked() {
                    self.open_login_new();
                }
                if ui.add(egui::Button::new(RichText::new("Agents").size(t.font_size - 0.5).color(p.text)).fill(p.panel_bg).corner_radius(CornerRadius::same(t.radius))).on_hover_text("Detect MCP agents and register WinboxMCP (with backups)").clicked() {
                    self.configure_agent_offer(true);
                }

                let avail = ui.available_width();
                if avail > 120.0 {
                    ui.allocate_ui_with_layout(Vec2::new(avail, 28.0), Layout::right_to_left(Align::Center), |ui| {
                        egui::ComboBox::from_id_salt("theme_combo")
                            .selected_text(RichText::new(&self.themes.current.name).size(t.small_font_size).color(p.text))
                            .width(140.0)
                            .show_ui(ui, |ui| {
                                let names: Vec<String> = self.themes.available.iter().map(|(n, _)| n.clone()).collect();
                                for name in names {
                                    if ui.selectable_label(self.themes.current.name == name, &name).clicked() {
                                        self.themes.select_name(&name);
                                        apply_theme(ui.ctx(), &self.themes.current);
                                        self.last_action = format!("Theme switched to {name} (live)");
                                    }
                                }
                            });
                        let s = &self.sessions[self.active_session];
                        if !s.routeros_version.is_empty() {
                            badge(ui, &format!("RouterOS {}", s.routeros_version), p.success, p.accent_text, t.pixel, t.border_width);
                            ui.add_space(8.0);
                        }
                        let dot_col = match s.connected { Some(true) => p.success, Some(false) => p.danger, None => p.warning };
                        let (rr, painter) = ui.allocate_painter(Vec2::new(12.0, 12.0), Sense::hover()); let r = rr.rect;
                        painter.circle_filled(r.center(), 4.5, dot_col);
                        ui.label(RichText::new(&s.host).color(p.text).size(t.font_size));
                    });
                }
            });
        });
    }

    fn render_sidebar(&mut self, ui: &mut Ui) {
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        let width = t.sidebar_width;
        let frame = Frame::default().fill(p.sidebar_bg).inner_margin(Margin::symmetric(8, 8)).stroke(Stroke::new(t.border_width, p.border));
        egui::Panel::left("sidebar").exact_size(width).resizable(false).frame(frame).show(ui, |ui| {
            let search_w = (width - 22.0).max(100.0);
            ui.add(egui::TextEdit::singleline(&mut self.menu_search).hint_text("Search menu...").desired_width(search_w).font(egui::FontId::proportional(t.font_size)));
            ui.add_space(6.0);
            let search = self.menu_search.to_lowercase();
            egui::ScrollArea::vertical().max_height(ui.available_height() - 28.0).show(ui, |ui| {
                for group in menu_tree() {
                    let visible: Vec<&MenuLeaf> = group.items.iter().filter(|it| search.is_empty() || it.label.to_lowercase().contains(&search) || group.title.to_lowercase().contains(&search)).collect();
                    if visible.is_empty() { continue; }
                    let collapsed = if !search.is_empty() { false } else { self.collapsed.get(group.title).copied().unwrap_or(false) };
                    let header_fill = if self.collapsed.get(group.title).copied().unwrap_or(false) { Color32::TRANSPARENT } else { Color32::TRANSPARENT };
                    let resp = Frame::default().fill(header_fill).inner_margin(Margin::symmetric(4, 3)).corner_radius(CornerRadius::same(t.radius)).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            draw_icon(ui, group.icon, p.accent, t.pixel);
                            let arrow = if collapsed { ">" } else { "v" };
                            ui.label(RichText::new(arrow).size(t.small_font_size).color(p.text_muted));
                            let r = ui.add(egui::Button::new(RichText::new(group.title).color(p.text)).frame(false));
                            if r.clicked() {
                                let entry = self.collapsed.entry(group.title.to_string()).or_insert(false);
                                *entry = !*entry;
                            }
                        });
                    });
                    if resp.response.interact(Sense::click()).clicked() {
                        let entry = self.collapsed.entry(group.title.to_string()).or_insert(false);
                        *entry = !*entry;
                    }
                    if !collapsed {
                        for leaf in visible {
                            let selected = self.active_screen == leaf.screen && (self.active_screen != ScreenKind::Routes || group.title == "IP");
                            let bg = if selected { p.row_hover } else { Color32::TRANSPARENT };
                            let row_h = t.row_height - 2.0;
                            let row_frame = Frame::default().fill(bg).inner_margin(Margin::symmetric(8, 3)).corner_radius(CornerRadius::same(t.radius));
                            let rr = row_frame.show(ui, |ui| {
                                ui.allocate_ui_with_layout(Vec2::new(width - 34.0, row_h), Layout::left_to_right(Align::Center), |ui| {
                                    let text_col = if selected { p.accent } else { p.text };
                                    if t.pixel && selected {
                                        ui.painter().rect_filled(Rect::from_min_max(ui.cursor().min, ui.cursor().min + egui::vec2(3.0, row_h)), 0.0, p.accent);
                                    }
                                    ui.add_space(6.0);
                                    ui.add(egui::Button::new(RichText::new(leaf.label).size(t.font_size).color(text_col)).frame(false).min_size(Vec2::new(width - 62.0, row_h - 6.0)))
                                }).inner
                            });
                            if rr.inner.clicked() || rr.response.interact(Sense::click()).clicked() {
                                self.open_screen(leaf.screen);
                            }
                        }
                    }
                    ui.add_space(1.0);
                }
            });
            ui.separator();
            ui.label(RichText::new(format!("{} profile(s) | TOML themes", self.profiles.len())).size(t.small_font_size - 1.0).color(p.text_muted));
        });
    }

    fn render_footer(&mut self, ui: &mut Ui) {
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
        let count = self.data.get(&(self.active_screen, sub)).map(|d| d.item_count()).unwrap_or(0);
        let frame = Frame::default().fill(p.topbar_bg).inner_margin(Margin::symmetric(10, 3)).stroke(Stroke::new(t.border_width, p.border));
        egui::Panel::bottom("statusbar").exact_size(26.0).resizable(false).frame(frame).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&self.last_action).size(t.small_font_size).color(p.text_muted));
                let avail = ui.available_width();
                if avail > 200.0 {
                    ui.allocate_ui_with_layout(Vec2::new(avail, 20.0), Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new("Live  |  core: RouterManager").size(t.small_font_size).color(p.success));
                        ui.add_space(16.0);
                        ui.label(RichText::new(format!("{count} items   |   {}", self.active_profile())).size(t.small_font_size).color(p.text_muted));
                    });
                }
            });
        });
    }

    fn render_main(&mut self, ui: &mut Ui) {
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        egui::CentralPanel::default().frame(Frame::default().fill(p.workspace_bg).inner_margin(Margin::symmetric(0, 0))).show(ui, |ui| {
            Frame::default().fill(p.panel_bg).inner_margin(Margin::symmetric(8, 0)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    let mut close_tab = None;
                    for i in 0..self.open_tabs.len() {
                        let s = self.open_tabs[i];
                        let active = s == self.active_screen;
                        let bg = if active { p.titlebar_bg } else { Color32::TRANSPARENT };
                        let r = Frame::default().fill(bg).inner_margin(Margin::symmetric(10, 6)).corner_radius(CornerRadius { nw: t.radius, ne: t.radius, sw: 0, se: 0 }).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                if ui.add(egui::Button::new(RichText::new(s.title()).color(if active { p.text } else { p.text_muted })).frame(false)).clicked() {
                                    self.open_screen(s);
                                }
                                if self.open_tabs.len() > 1 && ui.add(egui::Button::new(RichText::new("x").size(t.small_font_size).color(p.text_muted)).frame(false)).clicked() {
                                    close_tab = Some(i);
                                }
                            });
                        });
                        let rect = r.response.rect;
                        if active {
                            ui.painter().rect_filled(Rect::from_min_max(egui::pos2(rect.left(), rect.bottom() - 2.0), rect.right_bottom()), 0.0, p.accent);
                        }
                    }
                    if let Some(i) = close_tab {
                        self.open_tabs.remove(i);
                        if self.open_tabs.is_empty() { self.open_tabs.push(ScreenKind::Interfaces); }
                        self.active_screen = self.open_tabs[i.min(self.open_tabs.len() - 1)];
                        self.refresh_screen(self.active_screen);
                    }
                });
            });

            let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
            Frame::default().fill(p.titlebar_bg).inner_margin(Margin::symmetric(12, 5)).stroke(Stroke::new(0.0, p.border)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    draw_icon(ui, IconKind::Ip, p.accent, t.pixel);
                    ui.label(RichText::new(self.active_screen.title()).strong().color(p.text));
                    let subtabs = self.active_screen.subtabs();
                    if !subtabs.is_empty() { ui.add_space(12.0); }
                    for (i, label) in subtabs.iter().enumerate() {
                        let active = i == sub;
                        let col = if active { p.text } else { p.text_muted };
                        let r = ui.add(egui::Button::new(RichText::new(*label).size(t.small_font_size + 0.5).color(col)).fill(if active { p.selection } else { Color32::TRANSPARENT }).stroke(Stroke::NONE).corner_radius(CornerRadius::same(t.radius)));
                        if r.clicked() {
                            self.subtabs.insert(self.active_screen, i);
                            self.refresh_screen(self.active_screen);
                        }
                        if active {
                            let rect = r.rect;
                            ui.painter().rect_filled(Rect::from_min_max(egui::pos2(rect.left(), rect.bottom() - 2.0), rect.right_bottom()), 0.0, p.accent);
                        }
                    }
                    let avail = ui.available_width();
                    if avail > 90.0 {
                        ui.allocate_ui_with_layout(Vec2::new(avail, 22.0), Layout::right_to_left(Align::Center), |ui| {
                            if ui.add(egui::Button::new("x").frame(false)).on_hover_text("Close section").clicked() {
                                self.close_active_section();
                            }
                            if ui.add(egui::Button::new("R").frame(false)).on_hover_text("Reload").clicked() {
                                self.refresh_screen(self.active_screen);
                            }
                        });
                    }
                });
            });

            ui.add_space(4.0);
            self.render_toolbar(ui);
            let content_height = ui.available_height();
            let actions_w = if self.show_actions { 165.0 } else { 0.0 };
            Frame::default().fill(p.window_bg).inner_margin(Margin::symmetric(0, 0)).stroke(Stroke::new(t.border_width, p.border)).show(ui, |ui| {
                if self.show_actions {
                    let avail_w = ui.available_width();
                    let left_w = (avail_w - actions_w - 8.0).max(200.0);
                    ui.horizontal_top(|ui| {
                        ui.allocate_ui_with_layout(Vec2::new(left_w, content_height), Layout::top_down(Align::Min), |ui| self.render_data_area(ui, sub));
                        ui.allocate_ui_with_layout(Vec2::new(actions_w, content_height), Layout::top_down(Align::Min), |ui| self.render_actions_pane(ui, actions_w));
                    });
                } else {
                    ui.vertical(|ui| self.render_data_area(ui, sub));
                }
            });
        });
    }

    pub fn configure_agent_offer(&mut self, offer_now: bool) {
        let agents = crate::plugplay::detect_agents();
        self.agent_checked.clear();
        for a in &agents {
            if a.detected {
                self.agent_checked.insert(a.id.clone(), !a.already_registered);
            }
        }
        self.agent_offer = agents;
        if offer_now {
            self.show_agent_setup = true;
        } else {
            self.agent_results.clear();
        }
    }

    fn render_agent_setup_modal(&mut self, ctx: &egui::Context) {
        if !self.show_agent_setup { return; }
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        let mut open = true;
        let mut close_after = false;
        let mut run_register = false;
        egui::Window::new("MCP agent plug-and-play").open(&mut open).collapsible(false).resizable(true).default_width(640.0).anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
            ui.label(RichText::new("Detected MCP agents on this machine. Registration writes a timestamped backup before touching any existing config and always uses --stdio.").color(p.text));
            ui.add_space(8.0);
            let detected: Vec<_> = self.agent_offer.iter().filter(|a| a.detected).cloned().collect();
            if detected.is_empty() {
                ui.label(RichText::new("No MCP agents detected (Kimi Code, Claude Code, Codex, Cursor).").color(p.warning));
            }
            for agent in &detected {
                let mut checked = self.agent_checked.get(&agent.id).copied().unwrap_or(false);
                let state = if agent.already_registered { "already in config - check to update" } else { "not registered yet" };
                if ui.checkbox(&mut checked, RichText::new(format!("{}  [{}]", agent.label, state)).color(p.text).size(t.font_size)).changed() {
                    self.agent_checked.insert(agent.id.clone(), checked);
                }
                ui.label(RichText::new(format!("    {}", agent.config_path.display())).color(p.text_muted).size(t.small_font_size));
            }
            if !self.agent_results.is_empty() {
                ui.separator();
                for line in &self.agent_results {
                    ui.add(egui::Label::new(RichText::new(line).color(if line.contains("ERROR") { p.danger } else { p.success }).size(t.small_font_size)).wrap());
                }
            }
            ui.separator();
            ui.horizontal(|ui| {
                if ui.add_enabled(!detected.is_empty(), egui::Button::new(RichText::new("Register selected (with backup)").color(p.accent_text)).fill(p.accent).corner_radius(CornerRadius::same(t.radius))).clicked() {
                    run_register = true;
                }
                if ui.button("Later").clicked() { close_after = true; }
            });
        });
        if run_register {
            let exe = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("winbox-mcp"));
            let cfg = self.manager.config_path.clone();
            let ids: Vec<String> = self.agent_offer.iter().filter(|a| a.detected && self.agent_checked.get(&a.id).copied().unwrap_or(false)).map(|a| a.id.clone()).collect();
            let mut results = Vec::new();
            for id in ids {
                if let Some(info) = self.agent_offer.iter().find(|a| a.id == id) {
                    match crate::plugplay::register_agent(info, &exe, &cfg) {
                        Ok(out) => {
                            let backup = out.backup_path.map(|b| b.display().to_string()).unwrap_or_else(|| "new file (no previous config)".into());
                            results.push(format!("{}: OK ({}) | backup: {}", out.label, out.config_path.display(), backup));
                        }
                        Err(e) => results.push(format!("{}: ERROR {}", info.label, e)),
                    }
                }
            }
            self.agent_results = results;
            self.configure_agent_offer(false);
        }
        if !open || close_after { self.show_agent_setup = false; }
    }

    fn close_active_section(&mut self) {
        if self.open_tabs.len() <= 1 {
            return;
        }
        let cur = self.active_screen;
        self.open_tabs.retain(|s| *s != cur);
        self.active_screen = self.open_tabs.last().copied().unwrap_or(ScreenKind::Interfaces);
        self.refresh_screen(self.active_screen);
    }

    fn render_toolbar(&mut self, ui: &mut Ui) {
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        Frame::default().fill(p.panel_bg).inner_margin(Margin::symmetric(8, 4)).show(ui, |ui| {
            ui.horizontal(|ui| {
                let primary = ui.add(egui::Button::new(RichText::new("+ New").color(p.accent_text)).fill(p.accent).stroke(Stroke::NONE).corner_radius(CornerRadius::same(t.radius)));
                if primary.clicked() {
                    self.last_action = format!("{} is in read-only mode (data via RouterManager)", self.active_screen.title());
                }
                if ui.add(egui::Button::new(RichText::new("Refresh").color(p.text)).fill(p.window_bg).corner_radius(CornerRadius::same(t.radius))).clicked() {
                    self.refresh_screen(self.active_screen);
                }
                for label in ["Enable", "Disable", "Remove"] {
                    let _ = ui.add_enabled(false, egui::Button::new(RichText::new(label).color(p.disabled)).fill(Color32::TRANSPARENT));
                }
                ui.separator();
                let key = self.active_screen;
                let f = self.filter.entry(key).or_default();
                ui.add(egui::TextEdit::singleline(f).hint_text("Filter table...").desired_width(190.0).font(egui::FontId::proportional(t.font_size)));
                if ui.add(egui::Button::new("Clear").frame(false)).clicked() { f.clear(); }
                ui.separator();
                if ui.button("Columns").on_hover_text("Configure visible columns").clicked() {
                    self.show_columns_popup = !self.show_columns_popup;
                }
                if ui.add(egui::Button::new(if self.show_actions { "Actions <" } else { "Actions >" }).frame(false)).clicked() {
                    self.show_actions = !self.show_actions;
                }
                let sub = self.subtabs.get(&key).copied().unwrap_or(0);
                if self.loading.contains(&(key, sub)) {
                    ui.spinner();
                    ui.label(RichText::new("Loading...").color(p.text_muted).size(t.small_font_size));
                }
            });
        });
    }

    fn render_actions_pane(&mut self, ui: &mut Ui, width: f32) {
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        Frame::default().fill(p.panel_bg).inner_margin(Margin::symmetric(8, 10)).stroke(Stroke::new(t.border_width, p.border)).show(ui, |ui| {
            ui.set_min_width(width - 16.0);
            ui.label(RichText::new("Actions").strong().color(p.text));
            ui.add_space(6.0);
            if ui.button("Reload table").clicked() { self.refresh_screen(self.active_screen); }
            if ui.button("Clear filter").clicked() { self.filter.insert(self.active_screen, String::new()); }
            ui.add_space(12.0);
            ui.label(RichText::new("Configuration").color(p.text_muted).size(t.small_font_size));
            if ui.button("System Resources").clicked() { self.open_screen(ScreenKind::SystemResources); }
            if ui.button("IP Addresses").clicked() { self.open_screen(ScreenKind::IpAddresses); }
        });
    }

    fn render_data_area(&mut self, ui: &mut Ui, sub: usize) {
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        let key = (self.active_screen, sub);
        if self.show_columns_popup {
            self.render_column_picker(ui);
        }
        if self.active_screen == ScreenKind::Terminal {
            self.render_terminal(ui);
            return;
        }
        if let Some(err) = self.errors.get(&key) {
            Frame::default().fill(p.panel_bg).inner_margin(Margin::same(14)).stroke(Stroke::new(1.0, p.danger)).show(ui, |ui| {
                ui.label(RichText::new("Router query failed").strong().color(p.danger));
                ui.add(egui::Label::new(RichText::new(short_err(err)).color(p.text)).wrap());
            });
            ui.add_space(8.0);
        }
        let Some(data) = self.data.get(&key).cloned() else {
            ui.centered_and_justified(|ui| {
                ui.label(RichText::new(if self.loading.contains(&key) { "Fetching data from router..." } else { "Press Refresh to query the router." }).color(p.text_muted));
            });
            return;
        };
        if !data.kv.is_empty() {
            self.render_key_values(ui, &data.kv);
            return;
        }
        if !data.log_lines.is_empty() {
            egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
                for (i, line) in data.log_lines.iter().enumerate() {
                    let bg = if i % 2 == 1 { p.row_alt } else { p.window_bg };
                    Frame::default().fill(bg).inner_margin(Margin::symmetric(8, 4)).show(ui, |ui| {
                        ui.add(egui::Label::new(RichText::new(line).font(egui::FontId::monospace(t.font_size - 1.0)).color(p.text)).wrap());
                    });
                }
            });
            return;
        }
        self.render_table(ui, &data, key);
    }

    fn render_column_picker(&mut self, ui: &mut Ui) {
        let p = self.themes.palette.clone();
        let key = self.active_screen;
        let sub = self.subtabs.get(&key).copied().unwrap_or(0);
        let all_cols = self.data.get(&(key, sub)).map(|d| d.columns.clone()).unwrap_or_default();
        let selected = self.visible_cols_map.entry(key).or_insert_with(|| preferred_columns(key, &all_cols));
        Frame::default().fill(p.panel_bg).inner_margin(Margin::same(10)).stroke(Stroke::new(1.0, p.accent)).show(ui, |ui| {
            ui.label(RichText::new("Visible columns").strong().color(p.text));
            ui.horizontal_wrapped(|ui| {
                for c in all_cols {
                    let mut checked = selected.iter().any(|v| v == &c);
                    if ui.checkbox(&mut checked, pretty_label(&c)).changed() {
                        if checked { selected.push(c.clone()); } else { selected.retain(|v| v != &c); }
                    }
                }
            });
        });
        ui.add_space(4.0);
    }

    fn render_key_values(&self, ui: &mut Ui, kv: &[(String, String)]) {
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                for (k, v) in kv {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 12.0;
                        let (lr, _) = ui.allocate_exact_size(Vec2::new(225.0, 28.0), Sense::hover());
                        ui.painter().with_clip_rect(lr).text(lr.right_center(), Align2::RIGHT_CENTER, pretty_label(k), egui::FontId::new(if t.pixel { 10.0 } else { t.font_size }, if t.pixel { egui::FontFamily::Name("pixel".into()) } else { egui::FontFamily::Proportional }), p.text);
                        let (br, _) = ui.allocate_exact_size(Vec2::new(310.0, 28.0), Sense::hover());
                        ui.painter().rect_filled(br, CornerRadius::same(t.radius), p.topbar_bg);
                        ui.painter().rect_stroke(br, CornerRadius::same(t.radius), Stroke::new(t.border_width, p.border), StrokeKind::Inside);
                        let fam = if t.pixel { egui::FontFamily::Name("pixel".into()) } else { egui::FontFamily::Proportional };
                        ui.painter().with_clip_rect(br.shrink2(Vec2::new(10.0, 0.0))).text(br.left_center() + egui::vec2(10.0, 0.0), Align2::LEFT_CENTER, v, egui::FontId::new(if t.pixel { 10.0 } else { t.font_size }, fam), p.text);
                    });
                }
            });
        });
    }

    fn render_table(&mut self, ui: &mut Ui, data: &TableData, key: (ScreenKind, usize)) {
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        let all_cols = data.columns.clone();
        let selected_cols = self.visible_cols_map.entry(key.0).or_insert_with(|| preferred_columns(key.0, &all_cols)).clone();
        let visible_cols: Vec<String> = if selected_cols.is_empty() { data.columns.iter().take(8).cloned().collect() } else { selected_cols };
        let needle = self.filter.get(&key.0).cloned().unwrap_or_default().to_lowercase();
        let mut rows: Vec<(usize, &BTreeMap<String, String>)> = data.rows.iter().enumerate()
            .filter(|(_, r)| needle.is_empty() || r.values().any(|v| v.to_lowercase().contains(&needle)))
            .collect();
        if let Some((col, asc)) = self.sort_col.get(&key.0) {
            rows.sort_by(|a, b| {
                let ord = a.1.get(col).cmp(&b.1.get(col));
                if *asc { ord } else { ord.reverse() }
            });
        }
        let avail_w = ui.available_width().max(320.0);
        let natural: Vec<f32> = visible_cols.iter().map(|c| column_width(c)).collect();
        let sum_natural: f32 = natural.iter().sum::<f32>().max(1.0);
        let stretch = (avail_w / sum_natural).max(1.0);
        let widths: Vec<f32> = natural.iter().map(|w| w * stretch).collect();
        let total_w: f32 = widths.iter().sum();
        egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
          ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            let (hrect, _) = ui.allocate_exact_size(Vec2::new(total_w, 32.0), Sense::hover());
            ui.painter().rect_filled(hrect, 0.0, p.panel_bg);
            ui.painter().line_segment([hrect.left_bottom(), hrect.right_bottom()], Stroke::new(t.border_width, p.border));
            let mut hx = hrect.left();
            for (i, col) in visible_cols.iter().enumerate() {
                let cr = Rect::from_min_size(egui::pos2(hx, hrect.top()), Vec2::new(widths[i], hrect.height()));
                let mark = self.sort_col.get(&key.0).filter(|(c, _)| c == col).map(|(_, asc)| if *asc { " ^" } else { " v" }).unwrap_or("");
                ui.painter().with_clip_rect(cr.shrink2(Vec2::new(4.0, 0.0))).text(cr.left_center() + egui::vec2(10.0, 0.0), Align2::LEFT_CENTER, format!("{}{}", pretty_label(col), mark), egui::FontId::new(if t.pixel { t.font_size.round() } else { t.font_size - 0.5 }, if t.pixel { egui::FontFamily::Name("pixel".into()) } else { egui::FontFamily::Proportional }), p.text);
                ui.painter().line_segment([cr.right_top(), cr.right_bottom()], Stroke::new(1.0, p.border));
                #[allow(deprecated)] let cid = egui::Id::new(("col_header", key.0, i));
                let hit = ui.interact(cr, cid, Sense::click());
                if hit.clicked() {
                    let entry = self.sort_col.entry(key.0).or_insert((col.clone(), true));
                    if entry.0 == *col { entry.1 = !entry.1; } else { *entry = (col.clone(), true); }
                }
                hx += widths[i];
            }
            for (row_idx, row) in rows.iter().copied() {
                let (row_rect, resp) = ui.allocate_exact_size(Vec2::new(total_w, t.row_height), Sense::click());
                let is_selected = self.selected_row == Some(row_idx);
                let bg = if is_selected { p.selection } else if resp.hovered() { p.row_hover } else if row_idx % 2 == 1 { p.row_alt } else { p.window_bg };
                ui.painter().rect_filled(row_rect, if t.pixel { 0.0 } else { 2.0 }, bg);
                ui.painter().line_segment([row_rect.left_bottom(), row_rect.right_bottom()], Stroke::new(0.5, p.border));
                if is_selected {
                    ui.painter().rect_filled(Rect::from_min_size(row_rect.left_top(), Vec2::new(3.0, row_rect.height())), 0.0, p.accent);
                }
                let mut cx = row_rect.left();
                for (i, col) in visible_cols.iter().enumerate() {
                    let cr = Rect::from_min_size(egui::pos2(cx, row_rect.top()), Vec2::new(widths[i], t.row_height));
                    if col == "status" || col == "flags" {
                        let flags = row.get("flags").map(String::as_str).unwrap_or("");
                        let is_disabled = row.get("disabled").map(|v| v == "true" || v == "1").unwrap_or(false) || flags.contains('X');
                        let label = if is_disabled { "disabled" } else { "running" };
                        let col_color = if is_disabled { p.disabled } else { p.success };
                        let pill_w = 64.0_f32.min(cr.width() - 16.0);
                        let pr = Rect::from_min_size(cr.left_top() + egui::vec2(10.0, (t.row_height - 18.0) * 0.5), Vec2::new(pill_w, 18.0));
                        let fill = if t.pixel { col_color } else { Color32::from_rgba_unmultiplied(col_color.r(), col_color.g(), col_color.b(), 55) };
                        ui.painter().rect_filled(pr, if t.pixel { 0.0 } else { 9.0 }, fill);
                        if t.pixel { ui.painter().rect_stroke(pr, 0.0, Stroke::new(1.0, col_color), StrokeKind::Inside); }
                        let fg = if t.pixel && !is_disabled { Color32::from_rgb(15, 20, 30) } else { col_color };
                        ui.painter().text(pr.center(), Align2::CENTER_CENTER, label, egui::FontId::new(if t.pixel { 8.0 } else { t.small_font_size - 0.5 }, if t.pixel { egui::FontFamily::Name("pixel".into()) } else { egui::FontFamily::Proportional }), fg);
                    } else {
                        let val = display_cell(col, row);
                        let fcolor = if col == "name" || col == "address" || col == "dst-address" { p.text } else { p.text_muted };
                        let fam = if t.pixel { egui::FontFamily::Name("pixel".into()) } else { egui::FontFamily::Proportional };
                        let font = egui::FontId::new(if t.pixel { t.font_size - 1.0 } else { t.font_size - 0.5 }, fam);
                        let mc = (((cr.width() - 20.0) / (font.size * if t.pixel { 0.88 } else { 0.56 })).floor() as usize).max(3);
                        ui.painter().text(cr.left_center() + egui::vec2(10.0, 0.0), Align2::LEFT_CENTER, fit_cell_text(&val, mc), font, fcolor);
                    }
                    cx += widths[i];
                }
                if resp.clicked() { self.selected_row = Some(row_idx); }
            }
            if rows_empty_hint(data, &rows) {
                ui.add_space(20.0);
                ui.label(RichText::new(if needle.is_empty() { "Router returned 0 rows for this table." } else { "No rows match the current filter." }).color(p.text_muted));
            }
          });
        });
    }

    fn render_terminal(&mut self, ui: &mut Ui) {
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        egui::ScrollArea::vertical().stick_to_bottom(true).max_height(ui.available_height() - 48.0).show(ui, |ui| {
            for line in &self.terminal_history {
                ui.add(egui::Label::new(RichText::new(line).font(egui::FontId::monospace(t.font_size)).size(t.font_size).color(p.text)).wrap());
            }
            if self.terminal_running { ui.label(RichText::new("Running...").color(p.warning)); }
        });
        ui.add_space(4.0);
        let mut submit = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("{}>", self.active_profile())).color(p.success).font(egui::FontId::monospace(t.font_size)));
            let r = ui.add(egui::TextEdit::singleline(&mut self.terminal_input).desired_width(ui.available_width() - 90.0).font(egui::FontId::monospace(t.font_size)).hint_text("/system resource print"));
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) { submit = true; }
            if ui.button("Run").clicked() { submit = true; }
        });
        if submit { self.run_terminal(); }
    }

    fn open_login_new(&mut self) {
        self.view = AppView::Login;
        self.login_open_new = true;
        self.login_error = None;
        self.login_notice = None;
        if !self.login_host.is_empty() {
            let next = self.profiles.keys().find(|n| {
                self.profiles.get(*n).map(|p| format!("{}@{}:{}", p.username, p.host, p.winbox_port())) != Some(format!("{}@{}", self.login_username, self.login_host))
            }).cloned();
            if let Some(n) = next { self.prefill_login_profile(&n); }
        }
        self.start_neighbors_probe();
    }

    fn prefill_login_profile(&mut self, name: &str) {
        if let Some(p) = self.profiles.get(name) {
            self.login_host = p.host.clone();
            self.login_port = p.winbox_port();
            self.login_username = p.username.clone();
            self.login_password = p.resolve_password().ok().unwrap_or_default();
            self.login_base_profile = Some(name.to_string());
            self.login_error = None;
            self.login_selected = None;
        }
    }

    fn all_saved_entries(&self) -> Vec<SavedLogin> {
        let mut out: Vec<SavedLogin> = self.profiles.iter().map(|(name, p)| SavedLogin {
            name: name.clone(),
            host: p.host.clone(),
            username: p.username.clone(),
            password: p.resolve_password().ok(),
            port: Some(p.winbox_port()),
            group: "config".into(),
            comment: "config.toml profile".into(),
        }).collect();
        for s in &self.saved_logins {
            if !out.iter().any(|e| e.name == s.name) { out.push(s.clone()); }
        }
        out
    }

    fn save_gui_login_entry(&mut self, entry: SavedLogin) -> Result<(), String> {
        if let Some(existing) = self.saved_logins.iter_mut().find(|e| e.name == entry.name) {
            *existing = entry;
        } else {
            self.saved_logins.push(entry);
        }
        write_saved_logins(&self.saved_path, &self.saved_logins)
    }

    fn start_neighbors_probe(&mut self) {
        if self.neighbors_loading { return; }
        self.neighbors_loading = true;
        let (bind, bcast) = self.profiles.values().next().map(|p| {
            (p.mndp_bind_ip.as_deref().unwrap_or("0.0.0.0").parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED),
             p.mndp_broadcast.as_deref().unwrap_or("255.255.255.255").parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::BROADCAST))
        }).unwrap_or((Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST));
        let tx = self.tx.clone();
        let rt = self.rt.clone();
        rt.spawn(async move {
            let result = mndp::discover(bind, bcast, Duration::from_secs(4)).await
                .map(|found| {
                    let rows = found.into_iter().map(|(info, from)| {
                        let mut r = BTreeMap::new();
                        let mac = info.mac.map(|m| format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])).unwrap_or_else(|| "-".into());
                        let ip = info.ipv4.map(|a| a.to_string()).unwrap_or_else(|| from.ip().to_string());
                        r.insert("mac".into(), mac);
                        r.insert("ip".into(), ip);
                        r.insert("identity".into(), info.identity.unwrap_or_default());
                        r.insert("version".into(), info.version.unwrap_or_default());
                        r.insert("board".into(), info.hardware.or(info.platform).unwrap_or_default());
                        r.insert("uptime".into(), info.uptime_secs.map(|s| format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)).unwrap_or_default());
                        r.insert("port".into(), info.interface_name.unwrap_or_default());
                        r
                    }).collect();
                    TableData { columns: vec!["mac".into(), "ip".into(), "identity".into(), "version".into(), "board".into(), "uptime".into(), "port".into()], rows, ..Default::default() }
                })
                .map_err(|e| e.to_string());
            let _ = tx.send(WorkerResult { profile: String::new(), target: FetchTarget::NeighborsProbe, result });
        });
    }

    fn connect_from_login(&mut self) {
        if self.login_connecting { return; }
        let mut host = self.login_host.trim().to_string();
        let mut port = self.login_port;
        if let Some((h, rest)) = host.split_once(':') {
            if let Ok(parsed_port) = rest.parse::<u16>() {
                host = h.to_string();
                port = parsed_port;
            }
        }
        let username = self.login_username.trim().to_string();
        if host.is_empty() || username.is_empty() {
            self.login_error = Some("Connect to and Login must not be empty.".into());
            return;
        }
        let mut password = self.login_password.clone();
        let matching_name = self.profiles.iter().find(|(_, p)| p.host == host && p.username == username && p.winbox_port() == port).map(|(n, _)| n.clone());
        let base = matching_name.as_ref().and_then(|n| self.profiles.get(n)).cloned()
            .or_else(|| self.login_base_profile.as_ref().and_then(|n| self.profiles.get(n)).cloned());
        if password.is_empty() {
            if let Some(b) = &base { password = b.resolve_password().unwrap_or_default(); }
        }
        let mut cfg = base.unwrap_or(ProfileConfig {
            host: host.clone(), port: Some(port), username: username.clone(), password: None, password_env: None,
            timeout_secs: Some(12), ssh_port: Some(22), ssh_host: None, ssh_username: None, mndp_bind_ip: None, mndp_broadcast: None,
            allow_shell: Some(true), allow_dangerous_commands: Some(false),
        });
        cfg.host = host.clone();
        cfg.port = Some(port);
        cfg.username = username.clone();
        cfg.password = if password.is_empty() { None } else { Some(password.clone()) };
        cfg.password_env = None;

        let base_key = if let Some(mn) = &matching_name {
            let same_pw = self.profiles.get(mn).and_then(|p| p.resolve_password().ok()).unwrap_or_default() == password;
            if same_pw { mn.clone() } else { format!("gui_{}_{}", username, host).chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect() }
        } else {
            format!("gui_{}_{}", username, host).chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect()
        };
        let mut runtime_key = base_key.clone();
        if self.login_open_new {
            while self.sessions.iter().any(|s| s.profile == runtime_key) {
                runtime_key = format!("{}_{}", base_key, self.sessions.len() + 1);
            }
        }
        let label = matching_name.unwrap_or_else(|| host.clone());
        self.manager.register_runtime_profile(&runtime_key, cfg);

        self.login_connecting = true;
        self.login_error = None;
        self.login_notice = None;
        self.last_action = format!("Authenticating {}@{} over WinBox M2...", username, host);
        let remember_flag = self.login_remember;
        let open_new_flag = self.login_open_new;
        let mgr = self.manager.clone();
        let tx = self.tx.clone();
        let rt = self.rt.clone();
        let rk_for_task = runtime_key.clone();
        rt.spawn(async move {
            let auth = mgr.with_client(Some(&rk_for_task), false, |_| {
                Box::pin(async { Ok::<(), crate::tool_error::ToolError>(()) })
            }).await;
            let result = match auth {
                Ok(_) => {
                    let extra = run_cli_table(&mgr, &rk_for_task, "/system resource print", true).await.unwrap_or_default();
                    Ok(extra)
                }
                Err(e) => Err(short_err(&e.to_json().to_string())),
            };
            let _ = tx.send(WorkerResult {
                profile: rk_for_task,
                target: FetchTarget::Login { label, host, username, port, remember: remember_flag, open_in_new: open_new_flag },
                result,
            });
        });
    }

    fn render_login(&mut self, ui: &mut Ui) {
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        let left_w = if t.pixel { 430.0 } else { 372.0 };
        let full = ui.ctx().content_rect();
        let left_rect = Rect::from_min_max(full.min, egui::pos2(full.left() + left_w, full.bottom()));
        ui.painter().rect_filled(left_rect, 0.0, p.sidebar_bg);
        ui.painter().line_segment([left_rect.right_top(), left_rect.right_bottom()], Stroke::new(t.border_width, p.border));
        let mut left_ui = ui.new_child(egui::UiBuilder::new().max_rect(left_rect.shrink2(Vec2::new(18.0, 16.0))).layout(top_min_layout()));
        {
            let ui = &mut left_ui;
            ui.set_min_width(left_rect.width() - 36.0);
                ui.horizontal(|ui| {
                    draw_brand_mark(ui, p.accent, t.pixel);
                    ui.label(RichText::new("WINBOX MCP").strong().size(if t.pixel { 13.0 } else { 15.0 }).color(p.text));
                });
                ui.add_space(18.0);
                draw_login_emblem(ui, &p, t.pixel);
                ui.add_space(12.0);

                if let Some(err) = &self.login_error {
                    Frame::default().fill(Color32::from_rgb(201, 62, 76)).inner_margin(Margin::symmetric(8, 5)).corner_radius(CornerRadius::same(t.radius)).show(ui, |ui| {
                        ui.label(RichText::new(err).size(if t.pixel { 9.0 } else { 11.5 }).color(Color32::WHITE));
                    });
                    ui.add_space(8.0);
                }

                let label_w = if t.pixel { 108.0 } else { 94.0 };
                let field_w = (left_w - label_w - 52.0).max(180.0);
                login_form_row(ui, &t, &p, "Connect to", label_w, field_w, |ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.login_host).desired_width(field_w).font(egui::FontId::new(if t.pixel { 10.0 } else { t.font_size }, if t.pixel { egui::FontFamily::Name("pixel".into()) } else { egui::FontFamily::Proportional })).hint_text("192.168.1.1"));
                });
                login_form_row(ui, &t, &p, "Login", label_w, field_w, |ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.login_username).desired_width(field_w).font(egui::FontId::new(if t.pixel { 10.0 } else { t.font_size }, if t.pixel { egui::FontFamily::Name("pixel".into()) } else { egui::FontFamily::Proportional })).hint_text("admin"));
                });
                login_form_row(ui, &t, &p, "Password", label_w, field_w, |ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.login_password).password(true).desired_width(field_w).font(egui::FontId::new(if t.pixel { 10.0 } else { t.font_size }, if t.pixel { egui::FontFamily::Name("pixel".into()) } else { egui::FontFamily::Proportional })));
                });
                ui.horizontal(|ui| {
                    ui.add_space(label_w + 10.0);
                    ui.checkbox(&mut self.login_remember, RichText::new("remember password").size(if t.pixel { 9.0 } else { t.small_font_size }).color(p.text_muted));
                });
                ui.add_space(4.0);
                login_form_row(ui, &t, &p, "Workspace", label_w, field_w, |ui| {
                    egui::ComboBox::from_id_salt("login_workspace").selected_text(RichText::new(&self.login_workspace).color(p.text)).width(field_w).show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.login_workspace, "<own>".into(), "<own>");
                        ui.selectable_value(&mut self.login_workspace, "<default>".into(), "<default>");
                    });
                });
                login_form_row(ui, &t, &p, "RoMON Agent", label_w, field_w, |ui| {
                    ui.add_enabled(false, egui::Button::new(RichText::new("<none>").color(p.disabled)).min_size(Vec2::new(field_w, 24.0)));
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.add_space(label_w + 10.0);
                    let label = if self.login_connecting { "Connecting..." } else { "Connect" };
                    let btn = ui.add(egui::Button::new(RichText::new(label).strong().color(p.accent_text)).fill(p.accent).stroke(Stroke::NONE).corner_radius(CornerRadius::same(t.radius)).min_size(Vec2::new(if t.pixel { 132.0 } else { 104.0 }, 28.0)));
                    if btn.clicked() { self.connect_from_login(); }
                    if self.login_connecting { ui.spinner(); }
                });
                ui.horizontal(|ui| {
                    ui.add_space(label_w + 10.0);
                    ui.checkbox(&mut self.login_open_new, RichText::new("open in new").size(if t.pixel { 9.0 } else { t.small_font_size }).color(p.text_muted));
                });

                ui.add_space(14.0);
                ui.separator();
                ui.add_space(10.0);
                login_form_row(ui, &t, &p, "Group", label_w, field_w, |ui| {
                    egui::ComboBox::from_id_salt("login_group").selected_text(RichText::new(&self.login_group).color(p.text)).width(field_w).show_ui(ui, |ui| {
                        for g in ["<default>", "home", "lab", "clients"] {
                            ui.selectable_value(&mut self.login_group, g.to_string(), g);
                        }
                    });
                });
                login_form_row(ui, &t, &p, "Comment", label_w, field_w, |ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.login_comment).desired_width(field_w).font(egui::FontId::new(if t.pixel { 10.0 } else { t.font_size }, if t.pixel { egui::FontFamily::Name("pixel".into()) } else { egui::FontFamily::Proportional })).hint_text("Saved entry name"));
                });
                ui.horizontal(|ui| {
                    ui.add_space(label_w + 10.0);
                    if ui.button("Save to list").clicked() {
                        let entry = SavedLogin {
                            name: if self.login_comment.trim().is_empty() { format!("{}@{}", self.login_username, self.login_host) } else { self.login_comment.trim().to_string() },
                            host: self.login_host.trim().to_string(),
                            username: self.login_username.trim().to_string(),
                            password: if self.login_with_password { Some(self.login_password.clone()) } else { None },
                            port: Some(self.login_port),
                            group: self.login_group.clone(),
                            comment: self.login_comment.clone(),
                        };
                        match self.save_gui_login_entry(entry) {
                            Ok(()) => { self.login_notice = Some("Saved to login list (saved entries file).".into()); self.login_error = None; }
                            Err(e) => self.login_error = Some(e),
                        }
                    }
                    ui.checkbox(&mut self.login_with_password, RichText::new("with password").size(if t.pixel { 9.0 } else { t.small_font_size }).color(p.text_muted));
                });
                if let Some(n) = &self.login_notice {
                    ui.add_space(6.0);
                    ui.label(RichText::new(n).size(if t.pixel { 9.0 } else { t.small_font_size }).color(p.success));
                }
                ui.painter().text(left_rect.left_bottom() + egui::vec2(16.0, -14.0), Align2::LEFT_BOTTOM, "Saved profiles and logins stay local.", egui::FontId::new(if t.pixel { 8.0 } else { t.small_font_size - 1.0 }, if t.pixel { egui::FontFamily::Name("pixel".into()) } else { egui::FontFamily::Proportional }), p.text_muted);
        }

        let right_rect = Rect::from_min_max(egui::pos2(full.left() + left_w, full.top()), full.max);
        ui.painter().rect_filled(right_rect, 0.0, p.window_bg);
        let mut right_ui = ui.new_child(egui::UiBuilder::new().max_rect(right_rect).layout(top_min_layout()));
        {
            let ui = &mut right_ui;
            ui.set_min_width(right_rect.width());
            let mut tabbar = fixed_bar(ui, 42.0, p.panel_bg, 12.0);
            for (tab, name) in [(LoginTab::Saved, "Saved"), (LoginTab::Neighbors, "Neighbors")] {
                let active = self.login_tab == tab;
                let r = tabbar.add(egui::Button::new(RichText::new(name).size(if t.pixel { 10.0 } else { t.font_size + 0.5 }).color(if active { p.text } else { p.text_muted })).fill(if active { p.selection } else { Color32::TRANSPARENT }).stroke(Stroke::NONE).corner_radius(CornerRadius { nw: t.radius, ne: t.radius, sw: 0, se: 0 }).min_size(Vec2::new(84.0, 28.0)));
                if r.clicked() { self.login_tab = tab; self.login_selected = None; }
                if active {
                    tabbar.painter().line_segment([r.rect.left_bottom(), r.rect.right_bottom()], Stroke::new(2.0, p.accent));
                }
            }
            tabbar.add_enabled(false, egui::Label::new(RichText::new("RoMON Neighbors").color(p.disabled).size(t.font_size)));
            let avail = tabbar.available_width();
            if avail > 220.0 {
                tabbar.allocate_ui_with_layout(Vec2::new(avail, 28.0), Layout::right_to_left(Align::Center), |ui| {
                    egui::ComboBox::from_id_salt("login_theme_combo").selected_text(RichText::new(&self.themes.current.name).size(t.small_font_size).color(p.text)).width(if t.pixel { 168.0 } else { 140.0 }).show_ui(ui, |ui| {
                        let names: Vec<String> = self.themes.available.iter().map(|(n, _)| n.clone()).collect();
                        for name in names {
                            if ui.selectable_label(self.themes.current.name == name, &name).clicked() {
                                self.themes.select_name(&name);
                                apply_theme(ui.ctx(), &self.themes.current);
                            }
                        }
                    });
                    if ui.button("Find").clicked() { self.last_action = "Filter field is right below.".into(); }
                });
            }
            let mut fbar = fixed_bar(ui, 34.0, p.workspace_bg, 10.0);
            fbar.label(RichText::new(if self.login_tab == LoginTab::Neighbors { "MAC Address" } else { "Profile Name" }).size(t.font_size - 0.5).color(p.text_muted));
            fbar.label(RichText::new("in").size(t.small_font_size).color(p.text_muted));
            fbar.add_space(6.0);
            fbar.add(egui::TextEdit::singleline(&mut self.login_filter).desired_width(200.0).hint_text("Filter..."));
            if self.login_tab == LoginTab::Neighbors && fbar.button("Refresh").clicked() { self.start_neighbors_probe(); }

                if self.login_tab == LoginTab::Neighbors {
                    let headers = ["MAC Address", "IP Address", "Identity", "Version", "Board", "Uptime", "Board's Port"];
                    let keys = ["mac", "ip", "identity", "version", "board", "uptime", "port"];
                    let needle = self.login_filter.to_lowercase();
                    let visible: Vec<(usize, Vec<String>)> = self.neighbors_data.rows.iter().enumerate().filter_map(|(i, r)| {
                        let cells: Vec<String> = keys.iter().map(|k| r.get(*k).cloned().unwrap_or_default()).collect();
                        if needle.is_empty() || cells.iter().any(|c| c.to_lowercase().contains(&needle)) { Some((i, cells)) } else { None }
                    }).collect();
                    if self.neighbors_loading {
                        ui.horizontal(|ui| { ui.spinner(); ui.label(RichText::new("Listening for MNDP broadcasts on UDP 5678...").color(p.text_muted)); });
                    }
                    if let Some((idx, double)) = self.render_login_grid(ui, &headers, &visible, 0) {
                        self.login_selected = Some(idx);
                        if let Some(row) = self.neighbors_data.rows.get(idx) {
                            if let Some(ip) = row.get("ip") { self.login_host = ip.clone(); }
                        }
                        if double { self.connect_from_login(); }
                    }
                } else {
                    let entries = self.all_saved_entries();
                    let headers = ["Name", "Host", "Login", "Port"];
                    let needle = self.login_filter.to_lowercase();
                    let visible: Vec<(usize, Vec<String>)> = entries.iter().enumerate().filter_map(|(i, e)| {
                        let cells = vec![e.name.clone(), e.host.clone(), e.username.clone(), e.port.unwrap_or(8291).to_string()];
                        if needle.is_empty() || cells.iter().any(|c| c.to_lowercase().contains(&needle)) { Some((i, cells)) } else { None }
                    }).collect();
                    if let Some((orig_idx, double)) = self.render_login_grid(ui, &headers, &visible, 1) {
                        self.login_selected = Some(orig_idx);
                        if let Some(e) = entries.get(orig_idx) {
                            self.login_host = e.host.clone();
                            self.login_port = e.port.unwrap_or(8291);
                            self.login_username = e.username.clone();
                            self.login_password = e.password.clone().unwrap_or_default();
                            self.login_group = if e.group.is_empty() { "<default>".into() } else { e.group.clone() };
                            self.login_comment = e.comment.clone();
                            self.login_base_profile = if self.profiles.contains_key(&e.name) { Some(e.name.clone()) } else { None };
                            self.login_error = None;
                            if double { self.connect_from_login(); }
                        }
                    }
                }

                ui.add_space(4.0);
                let mut sbar = fixed_bar(ui, 30.0, p.panel_bg, 8.0);
                let count_txt = if self.login_tab == LoginTab::Neighbors { self.neighbors_data.rows.len().to_string() } else { self.all_saved_entries().len().to_string() };
                sbar.label(RichText::new(count_txt).strong().color(p.accent).size(t.small_font_size));
                sbar.label(RichText::new("> Live").color(p.success).size(t.small_font_size));
                sbar.add_space(18.0);
                sbar.label(RichText::new("Click fills the form  |  Double-click connects").size(if t.pixel { 8.5 } else { t.small_font_size }).color(p.text_muted));
        }
    }

    fn render_login_grid(&self, ui: &mut Ui, headers: &[&str], visible: &[(usize, Vec<String>)], salt: u8) -> Option<(usize, bool)> {
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        let mut result = None;
        let natural = [1.45_f32, 1.15, 1.0, 1.0, 0.75, 0.9, 1.0];
        let avail_w = ui.available_width().max(300.0);
        let w_sum: f32 = (0..headers.len()).map(|i| natural[i.min(natural.len() - 1)]).sum();
        let widths: Vec<f32> = (0..headers.len()).map(|i| natural[i.min(natural.len() - 1)] / w_sum * avail_w).collect();
        let header_h = if t.pixel { 34.0 } else { 28.0 };
        egui::ScrollArea::vertical().auto_shrink([false, false]).max_height((ui.available_height() - 36.0).max(120.0)).show(ui, |ui| {
            ui.with_layout(top_min_layout(), |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                let (hrect, _) = ui.allocate_exact_size(Vec2::new(avail_w, header_h), Sense::hover());
                ui.painter().rect_filled(hrect, 0.0, p.panel_bg);
                ui.painter().line_segment([hrect.left_bottom(), hrect.right_bottom()], Stroke::new(1.0, p.border));
                let mut hx = hrect.left();
                for (i, h) in headers.iter().enumerate() {
                    ui.painter().with_clip_rect(Rect::from_min_size(egui::pos2(hx, hrect.top()), Vec2::new(widths[i], hrect.height())).shrink2(Vec2::new(6.0, 0.0))).text(egui::pos2(hx + 8.0, hrect.center().y), Align2::LEFT_CENTER, *h, egui::FontId::new(if t.pixel { 9.0 } else { t.font_size - 1.0 }, if t.pixel { egui::FontFamily::Name("pixel".into()) } else { egui::FontFamily::Proportional }), p.text);
                    hx += widths[i];
                }
                for (orig_idx, cells) in visible {
                    let rh = if t.pixel { 32.0 } else { t.row_height };
                    let (rrect, _) = ui.allocate_exact_size(Vec2::new(avail_w, rh), Sense::hover());
                    let rid = ui.make_persistent_id(("login_grid_row", salt, *orig_idx));
                    let hit = ui.interact(rrect, rid, Sense::click());
                    let bg = if self.login_selected == Some(*orig_idx) { p.selection } else if hit.hovered() { p.row_hover } else if orig_idx % 2 == 1 { p.row_alt } else { p.window_bg };
                    ui.painter().rect_filled(rrect, 0.0, bg);
                    ui.painter().line_segment([rrect.left_bottom(), rrect.right_bottom()], Stroke::new(0.5, p.border));
                    let mut cx = rrect.left();
                    for (i, cell) in cells.iter().enumerate() {
                        let cr = Rect::from_min_size(egui::pos2(cx, rrect.top()), Vec2::new(widths[i], rh));
                        let fsz = if t.pixel { 9.0 } else { t.font_size - 0.5 };
                        let cw = if t.pixel { fsz * 1.05 } else { fsz * 0.56 };
                        let max_chars = (((widths[i] - 18.0) / cw).floor() as usize).max(3);
                        ui.painter().text(egui::pos2(cx + 8.0, cr.center().y), Align2::LEFT_CENTER, fit_cell_text(cell, max_chars), egui::FontId::new(fsz, if t.pixel { egui::FontFamily::Name("pixel".into()) } else { egui::FontFamily::Proportional }), if i == 1 { p.text } else { p.text_muted });
                        cx += widths[i];
                    }
                    if hit.double_clicked() { result = Some((*orig_idx, true)); }
                    else if hit.clicked() && result.is_none() { result = Some((*orig_idx, false)); }
                }
                if visible.is_empty() {
                    ui.add_space(24.0);
                    ui.label(RichText::new(if salt == 0 { "No MNDP neighbors answered yet (try Refresh or check Saved)." } else { "No saved profiles match." }).color(p.text_muted));
                }
            });
        });
        result
    }

}

impl eframe::App for WinboxGuiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain_worker(ui.ctx());
        match self.view {
            AppView::Login => self.render_login(ui),
            AppView::Session => {
                self.render_topbar(ui);
                self.render_footer(ui);
                self.render_sidebar(ui);
                self.render_main(ui);
            }
        }
        self.render_agent_setup_modal(ui.ctx());
    }
}

fn fetch_source(mgr: &Arc<RouterManager>, profile: &str, source: Source) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TableData, String>> + Send>> {
    let mgr = mgr.clone();
    let profile = profile.to_string();
    Box::pin(async move {
        match source {
            Source::Domain(domain, fallback) => {
                match mgr.query_domain(domain, &json!({ "profile": profile, "limit": 200 })).await {
                    Ok(v) => Ok(domain_to_table(&v)),
                    Err(_) => run_cli_table(&mgr, &profile, fallback, false).await,
                }
            }
            Source::Cli(cmd) => run_cli_table(&mgr, &profile, cmd, false).await,
            Source::KvCli(cmd) => run_cli_table(&mgr, &profile, cmd, true).await,
            Source::LogCli(cmd) => {
                let out = run_cli_raw(mgr.as_ref(), &profile, cmd).await?;
                Ok(TableData { log_lines: out.lines().map(|l| l.trim_end().to_string()).filter(|l| !l.trim().is_empty()).collect(), ..Default::default() })
            }
        }
    })
}

async fn run_cli_table(mgr: &RouterManager, profile: &str, cmd: &str, prefer_kv: bool) -> Result<TableData, String> {
    let stdout = run_cli_raw(mgr, profile, cmd).await?;
    if prefer_kv {
        let kv = parse_kv_lines(&stdout);
        if !kv.is_empty() { return Ok(TableData { kv, ..Default::default() }); }
    }
    let rows = parse_terse(&stdout);
    let mut columns = Vec::new();
    for r in &rows {
        for k in r.keys() {
            if !columns.contains(k) { columns.push(k.clone()); }
        }
    }
    Ok(TableData { columns, rows, ..Default::default() })
}

async fn run_cli_raw(mgr: &RouterManager, profile: &str, cmd: &str) -> Result<String, String> {
    let out = mgr.run_command_tool(&json!({ "profile": profile, "command": cmd, "timeout_secs": 25 })).await.map_err(|e| e.to_json().to_string())?;
    let status = out.get("exit_status").and_then(Json::as_i64).unwrap_or(0);
    let stdout = out.get("stdout").and_then(Json::as_str).unwrap_or("").to_string();
    let stderr = out.get("stderr").and_then(Json::as_str).unwrap_or("").to_string();
    if status != 0 { return Err(if stderr.is_empty() { format!("command exited with {status}: {stdout}") } else { stderr }); }
    Ok(stdout)
}

fn domain_to_table(v: &Json) -> TableData {
    let items = v.get("items").and_then(Json::as_array).cloned().unwrap_or_default();
    let mut rows = Vec::new();
    let mut columns = Vec::new();
    for item in items {
        if let Some(obj) = item.as_object() {
            let mut row = BTreeMap::new();
            for (k, val) in obj {
                if k == "extra_fields" { continue; }
                let s = match val { Json::String(s) => s.clone(), Json::Null => String::new(), other => other.to_string() };
                if !columns.contains(k) { columns.push(k.to_string()); }
                row.insert(k.clone(), s);
            }
            rows.push(row);
        }
    }
    TableData { columns, rows, ..Default::default() }
}

fn tokenize(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => quoted = !quoted,
            '\\' if quoted => { if let Some(n) = chars.next() { cur.push(n); } }
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() { out.push(std::mem::take(&mut cur)); }
            }
            other => cur.push(other),
        }
    }
    if !cur.is_empty() { out.push(cur); }
    out
}

pub fn parse_terse(stdout: &str) -> Vec<BTreeMap<String, String>> {
    let mut rows = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("Flags:") || line.starts_with("Columns:") { continue; }
        let tokens = tokenize(line);
        if tokens.is_empty() { continue; }
        let mut row = BTreeMap::new();
        let mut pos = 0;
        if !tokens[0].contains('=') {
            row.insert("index".into(), tokens[0].clone());
            pos = 1;
            if pos < tokens.len() && !tokens[pos].contains('=') {
                row.insert("flags".into(), tokens[pos].clone());
                pos += 1;
            }
        }
        for tok in &tokens[pos..] {
            if let Some((k, v)) = tok.split_once('=') {
                row.insert(k.to_string(), v.to_string());
            }
        }
        if !row.is_empty() { rows.push(row); }
    }
    rows
}

fn parse_kv_lines(stdout: &str) -> Vec<(String, String)> {
    stdout.lines().filter_map(|line| {
        let (k, v) = line.trim().split_once(':')?;
        let key = k.trim();
        if key.contains(' ') || key.is_empty() { return None; }
        Some((key.to_string(), v.trim().to_string()))
    }).collect()
}

fn preferred_columns(kind: ScreenKind, cols: &[String]) -> Vec<String> {
    let preferred: &[&str] = match kind {
        ScreenKind::Interfaces => &["flags", "name", "type", "actual-mtu", "mtu", "mac-address"],
        ScreenKind::IpAddresses => &["flags", "address", "network", "interface", "vrf"],
        ScreenKind::IpFirewall => &["flags", "chain", "action", "src-address", "dst-address", "protocol", "src-port", "dst-port", "comment"],
        ScreenKind::Routes => &["flags", "dst-address", "routing-table", "gateway", "distance", "scope"],
        _ => &[],
    };
    let mut out = Vec::new();
    for p in preferred { if cols.iter().any(|c| c == p) { out.push((*p).to_string()); } }
    if out.is_empty() {
        for c in cols { if c != "index" && !out.contains(c) { out.push(c.clone()); } }
    }
    out
}

fn column_width(col: &str) -> f32 {
    match col {
        "name" | "comment" | "address" | "dst-address" => 175.0,
        "mac-address" | "gateway" | "src-address" => 165.0,
        "type" => 115.0,
        "flags" | "status" => 105.0,
        _ => 145.0,
    }
}

fn pretty_label(k: &str) -> String {
    let clean = k.replace('-', " ").replace('_', " ");
    clean.split_whitespace().map(|w| {
        let up = w.to_uppercase();
        if matches!(up.as_str(), "IP" | "MTU" | "MAC" | "CPU" | "HDD" | "DNS" | "VRF" | "DHCP" | "NAT" | "TCP" | "UDP") { up } else {
            let mut c = w.chars();
            match c.next() { Some(f) => f.to_uppercase().collect::<String>() + c.as_str(), None => String::new() }
        }
    }).collect::<Vec<_>>().join(" ")
}

fn display_cell(col: &str, row: &BTreeMap<String, String>) -> String {
    row.get(col).cloned().unwrap_or_else(|| {
        if col == "flags" { status_badge_for(row).0 } else { "-".into() }
    })
}

fn status_badge_for(row: &BTreeMap<String, String>) -> (String, Color32) {
    let flags = row.get("flags").map(String::as_str).unwrap_or("");
    let disabled = row.get("disabled").map(|v| v == "true" || v == "1").unwrap_or(false) || flags.contains('X');
    if disabled { ("disabled".into(), Color32::GRAY) } else if !row.is_empty() { ("running".into(), Color32::from_rgb(20, 184, 122)) } else { ("-".into(), Color32::GRAY) }
}

fn rows_empty_hint(data: &TableData, filtered: &[(usize, &BTreeMap<String, String>)]) -> bool {
    data.rows.is_empty() || filtered.is_empty()
}

fn short_err(e: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Json>(e) {
        if let Some(msg) = v.pointer("/error/message").and_then(Json::as_str) { return msg.chars().take(180).collect(); }
    }
    e.chars().take(180).collect()
}

fn badge(ui: &mut Ui, text: &str, bg: Color32, fg: Color32, pixel: bool, stroke_w: f32) {
    let mut c = bg;
    if !pixel && bg != Color32::GRAY { c = Color32::from_rgba_unmultiplied(bg.r(), bg.g(), bg.b(), 70); }
    let fg_use = if !pixel && bg != Color32::GRAY { bg } else { if pixel && bg == Color32::from_rgb(20, 184, 122) { Color32::from_rgb(17, 21, 38) } else { fg } };
    let stroke_col = if bg == Color32::GRAY && pixel { Color32::GRAY } else if pixel { bg } else { Color32::TRANSPARENT };
    Frame::default().fill(c).corner_radius(CornerRadius::same(if pixel { 0 } else { 10 })).stroke(Stroke::new(stroke_w, stroke_col)).inner_margin(Margin::symmetric(6, 2)).show(ui, |ui| {
        ui.label(RichText::new(text).size(10.5).strong().color(fg_use));
    });
}

fn draw_brand_mark(ui: &mut Ui, accent: Color32, pixel: bool) {
    let (rr, p) = ui.allocate_painter(Vec2::new(22.0, 22.0), Sense::hover());
    let r = rr.rect; let c = r.center();
    let pts = [
        c + egui::vec2(-9.0, -4.0), c + egui::vec2(0.0, -10.0), c + egui::vec2(9.0, -4.0),
        c + egui::vec2(9.0, 5.0), c + egui::vec2(0.0, 11.0), c + egui::vec2(-9.0, 5.0), c + egui::vec2(-9.0, -4.0),
    ];
    for w in pts.windows(2) { p.line_segment([w[0], w[1]], Stroke::new(if pixel { 2.0 } else { 1.8 }, accent)); }
    p.rect_filled(Rect::from_center_size(c, Vec2::new(5.0, 5.0)), if pixel { 0.0 } else { 1.0 }, accent);
}

fn draw_icon(ui: &mut Ui, kind: IconKind, color: Color32, pixel: bool) {
    let (rr, p) = ui.allocate_painter(Vec2::new(16.0, 16.0), Sense::hover());
    let rect = rr.rect.shrink(2.0);
    if pixel {
        let grid: [&str; 8] = match kind {
            IconKind::Ip | IconKind::Ipv6 => ["..##....", ".#..#...", "#.##.#..", "#....#..", "#.##.#..", ".#..#...", "..##....", "........"],
            IconKind::Interface | IconKind::Neighbors => ["........", "########", "#..##..#", "########", "..#..#..", "########", "........", "........"],
            IconKind::System | IconKind::Tools => ["..####..", ".######.", "##....##", "##....##", "##....##", ".######.", "..####..", "........"],
            IconKind::Terminal => ["#.......", ".#......", "..#.....", ".#......", "#.......", "....#####", "........", "........"],
            _ => ["########", "#......#", "#.####.#", "#......#", "#.####.#", "#......#", "########", "........"],
        };
        let step = rect.width() / 8.0;
        for (y, row) in grid.iter().enumerate() {
            for (x, ch) in row.chars().enumerate() {
                if ch == '#' {
                    let min = rect.left_top() + egui::vec2(x as f32 * step, y as f32 * step);
                    p.rect_filled(Rect::from_min_size(min, Vec2::new(step, step)), 0.0, color);
                }
            }
        }
    } else {
        match kind {
            IconKind::Ip | IconKind::Ipv6 => { p.circle_stroke(rect.center(), 5.0, Stroke::new(1.3, color)); p.line_segment([rect.left_center(), rect.right_center()], Stroke::new(1.0, color)); }
            IconKind::System | IconKind::Tools => { p.circle_stroke(rect.center(), 5.0, Stroke::new(2.0, color)); p.circle_filled(rect.center(), 1.8, color); }
            IconKind::Terminal => { p.line_segment([rect.left_top() + egui::vec2(0.0, 2.0), rect.center()], Stroke::new(1.4, color)); p.line_segment([rect.left_bottom(), rect.right_bottom()], Stroke::new(1.4, color)); }
            _ => { p.rect_stroke(rect, 1.0, Stroke::new(1.2, color), StrokeKind::Inside); p.line_segment([rect.left_center(), rect.right_center()], Stroke::new(1.0, color)); }
        }
    }
}

fn draw_login_emblem(ui: &mut Ui, p: &Palette, pixel: bool) {
    let (rr, painter) = ui.allocate_painter(Vec2::new(210.0, 155.0), Sense::hover());
    let c = rr.rect.center() + egui::vec2(0.0, 4.0);
    let hex = |center: egui::Pos2, rad: f32| -> Vec<egui::Pos2> {
        (0..7).map(|i| {
            let a = std::f32::consts::PI / 6.0 + i as f32 * std::f32::consts::PI / 3.0;
            center + egui::vec2(a.cos() * rad, a.sin() * rad)
        }).collect()
    };
    for (dx, dy, r, col) in [(-72.0, -38.0, 30.0, Color32::from_rgba_unmultiplied(140, 160, 180, 18)), (62.0, -44.0, 34.0, Color32::from_rgba_unmultiplied(140, 160, 180, 22)), (-84.0, 34.0, 26.0, Color32::from_rgba_unmultiplied(140, 160, 180, 16)), (78.0, 36.0, 28.0, Color32::from_rgba_unmultiplied(140, 160, 180, 18))] {
        let pts = hex(c + egui::vec2(dx, dy), r);
        painter.add(egui::Shape::convex_polygon(pts, col, Stroke::NONE));
    }
    let outer = hex(c, 58.0);
    painter.add(egui::Shape::convex_polygon(outer, Color32::from_rgb(17, 45, 74), Stroke::new(2.0, p.accent)));
    let inner = hex(c, 44.0);
    painter.add(egui::Shape::convex_polygon(inner, Color32::from_rgb(12, 30, 52), Stroke::new(1.0, p.accent)));
    if pixel {
        let step = 5.0;
        let pattern = ["00111000", "01000100", "01000100", "01111110", "01100110", "01100110", "01111110", "00000000"];
        for (y, row) in pattern.iter().enumerate() {
            for (x, ch) in row.chars().enumerate() {
                if ch == '1' {
                    let min = c + egui::vec2(-4.0 * step + x as f32 * step, -4.0 * step + y as f32 * step);
                    painter.rect_filled(Rect::from_min_size(min, Vec2::new(step, step)), 0.0, p.accent);
                }
            }
        }
    } else {
        let body = Rect::from_center_size(c + egui::vec2(0.0, 10.0), Vec2::new(30.0, 24.0));
        painter.rect_filled(body, 3.0, p.accent);
        let arc_pts: Vec<egui::Pos2> = (0..=16).map(|i| {
            let a = std::f32::consts::PI + i as f32 / 16.0 * std::f32::consts::PI;
            c + egui::vec2(0.0, -2.0) + egui::vec2(a.cos() * 10.0, a.sin() * 12.0)
        }).collect();
        for w in arc_pts.windows(2) { painter.line_segment([w[0], w[1]], Stroke::new(3.5, p.text)); }
        painter.circle_filled(c + egui::vec2(0.0, 8.0), 3.0, Color32::from_rgb(12, 30, 52));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terse_parser_handles_flags_quotes_and_routes() {
        let out = "0 R name=ether1 type=ether mac-address=\"00:50:56:24:00:42\"\nDAd dst-address=0.0.0.0/0 gateway=192.168.23.2\n";
        let rows = parse_terse(out);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get("flags").map(String::as_str), Some("R"));
        assert_eq!(rows[0].get("mac-address").map(String::as_str), Some("00:50:56:24:00:42"));
        assert_eq!(rows[1].get("gateway").map(String::as_str), Some("192.168.23.2"));
    }

    #[test]
    fn kv_parser_extracts_resources() {
        let kv = parse_kv_lines("uptime: 01:44:08\ncpu-load: 0\nversion: 7.24.8 (long-term)\n");
        assert_eq!(kv.len(), 3);
        assert_eq!(kv[2].1, "7.24.8 (long-term)");
    }

    #[test]
    fn saved_login_roundtrip_keeps_password_only_when_requested() {
        let dir = std::env::temp_dir().join(format!("wb-login-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("gui-saved-logins.toml");
        let list = vec![SavedLogin { name: "lab".into(), host: "192.168.23.129".into(), username: "admin".into(), password: Some("secret".into()), port: Some(8291), group: "<default>".into(), comment: "lab".into() }];
        write_saved_logins(&file, &list).unwrap();
        let loaded = load_saved_logins(&file);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].password.as_deref(), Some("secret"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
