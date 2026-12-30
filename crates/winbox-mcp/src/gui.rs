use crate::config::ProfileConfig;
use crate::crud_dialog::{self, CommentDialogState, ConfirmRemoveState, CrudDialog, CrudDialogAction, CrudMode};
use crate::router::{FormFieldSpec, RouterManager};
use crate::singleton_panel::{SingletonAction, SingletonPanel};
use crate::theme::{apply_theme, Palette, Theme, ThemeManager};
use crate::tools_panel::{sanitize_param, DiagToolKind, ToolsPanel};
use crate::traffic_graph::TrafficGraphPanel;
use eframe::egui::{self, Align, Align2, Color32, CornerRadius, Frame, Layout, Margin, Mesh, Pos2, Rect, RichText, Sense, Shape, Stroke, StrokeKind, Ui, Vec2};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use winbox_protocol::m2::{Field, Value, STD_ID};
use winbox_protocol::mndp;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScreenKind {
    Interfaces,
    IpArp,
    IpAddresses,
    IpDhcpClient,
    IpFirewall,
    IpPool,
    Routes,
    IpServices,
    IpSettings,
    IpCloud,
    IpDns,
    DhcpLeases,
    Ipv6Addresses,
    Ipv6Firewall,
    Ipv6Neighbors,
    Ipv6Nd,
    Ipv6Pool,
    Pppoe,
    Bridge,
    Queues,
    Files,
    SystemResources,
    Identity,
    Clock,
    SystemUsers,
    SystemPackages,
    SystemScripts,
    SystemScheduler,
    SystemLogging,
    SystemHistory,
    SystemNote,
    SystemWatchdog,
    SystemNtp,
    SystemLicense,
    SystemPassword,
    SystemExport,
    ToolPing,
    ToolTraceroute,
    ToolTorch,
    ToolProfile,
    ToolIpScan,
    ToolBandwidthTest,
    ToolPacketSniffer,
    ToolWol,
    ToolCodeMode,
    ToolNetwatch,
    ToolTrafficMonitor,
    ToolMacServer,
    ToolRomon,
    ToolEmail,
    Logs,
    Terminal,
    Neighbors,
}

impl ScreenKind {
    pub fn title(self) -> &'static str {
        match self {
            Self::Interfaces => "Interfaces",
            Self::IpArp => "ARP",
            Self::IpAddresses => "IP Addresses",
            Self::IpDhcpClient => "DHCP Client",
            Self::IpFirewall => "IP Firewall",
            Self::IpPool => "IP Pool",
            Self::Routes => "Routes",
            Self::IpServices => "IP Services",
            Self::IpSettings => "IP Settings",
            Self::IpCloud => "IP Cloud",
            Self::IpDns => "IP DNS",
            Self::DhcpLeases => "DHCP Server",
            Self::Ipv6Addresses => "IPv6 Addresses",
            Self::Ipv6Firewall => "IPv6 Firewall",
            Self::Ipv6Neighbors => "IPv6 Neighbors",
            Self::Ipv6Nd => "IPv6 ND",
            Self::Ipv6Pool => "IPv6 Pool",
            Self::Pppoe => "PPP",
            Self::Bridge => "Bridge",
            Self::Queues => "Queues",
            Self::Files => "Files",
            Self::SystemResources => "Resources",
            Self::Identity => "System Identity",
            Self::Clock => "System Clock",
            Self::SystemUsers => "Users",
            Self::SystemPackages => "Packages",
            Self::SystemScripts => "Scripts",
            Self::SystemScheduler => "Scheduler",
            Self::SystemLogging => "Logging",
            Self::SystemHistory => "History",
            Self::SystemNote => "System Note",
            Self::SystemWatchdog => "Watchdog",
            Self::SystemNtp => "NTP Client",
            Self::SystemLicense => "License",
            Self::SystemPassword => "Password",
            Self::SystemExport => "Export Config",
            Self::ToolPing => "Ping",
            Self::ToolTraceroute => "Traceroute",
            Self::ToolTorch => "Torch",
            Self::ToolProfile => "Profile",
            Self::ToolIpScan => "IP Scan",
            Self::ToolBandwidthTest => "Bandwidth Test",
            Self::ToolPacketSniffer => "Packet Sniffer",
            Self::ToolWol => "Wake on LAN",
            Self::ToolCodeMode => "Code Mode",
            Self::ToolNetwatch => "Netwatch",
            Self::ToolTrafficMonitor => "Traffic Monitor",
            Self::ToolMacServer => "MAC Server",
            Self::ToolRomon => "RoMON",
            Self::ToolEmail => "Email",
            Self::Logs => "Log",
            Self::Terminal => "New Terminal",
            Self::Neighbors => "Neighbors",
        }
    }

    fn subtabs(self) -> &'static [&'static str] {
        match self {
            Self::Interfaces => &["Interface", "Interface List", "List Members", "Ethernet", "VLAN", "WireGuard", "Traffic"],
            Self::Bridge => &["Bridge", "Ports", "VLANs", "Hosts", "Filters", "NAT", "Settings"],
            Self::IpFirewall => &["Filter Rules", "NAT", "Mangle", "Raw", "Address Lists", "Service Ports", "Connections"],
            Self::Routes => &["Routes", "Rules", "Tables"],
            Self::DhcpLeases => &["Leases", "DHCP", "Networks", "Options"],
            Self::IpDns => &["Settings", "Static", "Cache"],
            Self::IpPool => &["Pools", "Used Addresses"],
            Self::Ipv6Firewall => &["Filter Rules", "NAT", "Mangle", "Raw", "Address Lists"],
            Self::Pppoe => &["Active", "Secrets", "Profiles", "PPPoE Servers"],
            Self::Queues => &["Simple Queues", "Queue Tree", "Queue Types"],
            Self::SystemUsers => &["Users", "Groups", "Active"],
            Self::SystemPackages => &["Packages", "Check For Updates"],
            Self::SystemScripts => &["Scripts", "Jobs", "Environment"],
            Self::SystemLogging => &["Rules", "Actions"],
            Self::ToolMacServer => &["Active Sessions", "MAC WinBox", "MAC Telnet", "MAC Ping"],
            Self::ToolRomon => &["Settings", "Ports"],
            _ => &[],
        }
    }

    fn source(self, subtab: usize) -> Source {
        if let Some((_, path, cache_label)) = map_binding_for(self, subtab) {
            let fallback = match (self, subtab) {
                (Self::Interfaces, 1) => "/interface list print terse",
                (Self::Interfaces, 2) => "/interface list member print terse",
                (Self::Interfaces, 3) => "/interface ethernet print terse",
                (Self::Interfaces, 4) => "/interface vlan print terse",
                (Self::Interfaces, 5) => "/interface wireguard peers print terse",
                (Self::Interfaces, _) => "/interface print terse",
                (Self::Bridge, 1) => "/interface bridge port print terse",
                (Self::Bridge, 2) => "/interface bridge vlan print terse",
                (Self::Bridge, 3) => "/interface bridge host print terse",
                (Self::Bridge, 4) => "/interface bridge filter print terse",
                (Self::Bridge, 5) => "/interface bridge nat print terse",
                (Self::Bridge, _) => "/interface bridge print terse",
                (Self::IpArp, _) => "/ip arp print terse",
                (Self::IpAddresses, _) => "/ip address print terse",
                (Self::IpDhcpClient, _) => "/ip dhcp-client print terse",
                (Self::DhcpLeases, 1) => "/ip dhcp-server print terse",
                (Self::DhcpLeases, 2) => "/ip dhcp-server network print terse",
                (Self::DhcpLeases, 3) => "/ip dhcp-server option print terse",
                (Self::DhcpLeases, _) => "/ip dhcp-server lease print terse",
                (Self::IpDns, 1) => "/ip dns static print terse",
                (Self::IpDns, 2) => "/ip dns cache print terse",
                (Self::IpFirewall, 1) => "/ip firewall nat print terse",
                (Self::IpFirewall, 2) => "/ip firewall mangle print terse",
                (Self::IpFirewall, 3) => "/ip firewall raw print terse",
                (Self::IpFirewall, 4) => "/ip firewall address-list print terse",
                (Self::IpFirewall, 5) => "/ip firewall service-port print terse",
                (Self::IpFirewall, 6) => "/ip firewall connection print terse",
                (Self::IpFirewall, _) => "/ip firewall filter print terse",
                (Self::IpPool, 1) => "/ip pool used print terse",
                (Self::IpPool, _) => "/ip pool print terse",
                (Self::Routes, 1) => "/routing rule print terse",
                (Self::Routes, 2) => "/routing table print terse",
                (Self::Routes, _) => "/ip route print terse",
                (Self::IpServices, _) => "/ip service print terse",
                (Self::Ipv6Addresses, _) => "/ipv6 address print terse",
                (Self::Ipv6Firewall, 1) => "/ipv6 firewall nat print terse",
                (Self::Ipv6Firewall, 2) => "/ipv6 firewall mangle print terse",
                (Self::Ipv6Firewall, 3) => "/ipv6 firewall raw print terse",
                (Self::Ipv6Firewall, 4) => "/ipv6 firewall address-list print terse",
                (Self::Ipv6Firewall, _) => "/ipv6 firewall filter print terse",
                (Self::Ipv6Neighbors, _) => "/ipv6 neighbor print terse",
                (Self::Ipv6Nd, _) => "/ipv6 nd print terse",
                (Self::Ipv6Pool, _) => "/ipv6 pool print terse",
                (Self::Pppoe, 1) => "/ppp secret print terse",
                (Self::Pppoe, 2) => "/ppp profile print terse",
                (Self::Pppoe, 3) => "/interface pppoe-server server print terse",
                (Self::Pppoe, _) => "/ppp active print terse",
                (Self::Queues, 1) => "/queue tree print terse",
                (Self::Queues, 2) => "/queue type print terse",
                (Self::Queues, _) => "/queue simple print terse",
                (Self::Files, _) => "/file print terse",
                (Self::SystemUsers, 1) => "/user group print terse",
                (Self::SystemUsers, 2) => "/user active print terse",
                (Self::SystemUsers, _) => "/user print terse",
                (Self::SystemPackages, _) => "/system package print terse",
                (Self::SystemScripts, 1) => "/system script job print terse",
                (Self::SystemScripts, 2) => "/system script environment print terse",
                (Self::SystemScripts, _) => "/system script print terse",
                (Self::SystemScheduler, _) => "/system scheduler print terse",
                (Self::SystemLogging, 1) => "/system logging action print terse",
                (Self::SystemLogging, _) => "/system logging print terse",
                (Self::SystemHistory, _) => "/system history print terse",
                (Self::ToolNetwatch, _) => "/tool netwatch print terse",
                (Self::ToolTrafficMonitor, _) => "/tool traffic-monitor print terse",
                (Self::ToolMacServer, 0) => "/tool mac-server sessions print terse",
                (Self::ToolRomon, 1) => "/tool romon port print terse",
                (Self::Neighbors, _) => "/ip neighbor print terse",
                _ => "",
            };
            return Source::Map { path, cache_label, fallback };
        }
        match self {
            Self::IpDns => Source::KvCli("/ip dns print"),
            Self::SystemResources => Source::KvCli("/system resource print"),
            Self::Identity => Source::KvCli("/system identity print"),
            Self::Clock => Source::KvCli("/system clock print"),
            Self::Logs => Source::LogCli("/log print"),
            Self::Terminal => Source::Cli(""),
            _ => Source::Cli(""),
        }
    }
}

pub fn map_binding_for(screen: ScreenKind, sub: usize) -> Option<(&'static str, Vec<u32>, &'static str)> {
    match (screen, sub) {
        (ScreenKind::Interfaces, 0) => Some(("Interface", vec![20, 0], "Interface")),
        (ScreenKind::Interfaces, 1) => Some(("Interface List", vec![20, 90], "Interface List")),
        (ScreenKind::Interfaces, 2) => Some(("List Members", vec![20, 91], "Interface List Member")),
        (ScreenKind::Interfaces, 3) => Some(("Ethernet", vec![20, 0], "Ethernet")),
        (ScreenKind::Interfaces, 4) => Some(("VLAN", vec![20, 0], "VLAN")),
        (ScreenKind::Interfaces, 5) => Some(("WireGuard", vec![20, 110], "Wireguard Peer")),
        (ScreenKind::Bridge, 0) => Some(("Bridge", vec![20, 0], "Bridge")),
        (ScreenKind::Bridge, 1) => Some(("Bridge Port", vec![16, 2], "Bridge Port")),
        (ScreenKind::Bridge, 2) => Some(("Bridge VLAN", vec![16, 13], "Bridge VLAN")),
        (ScreenKind::Bridge, 3) => Some(("Bridge Host", vec![16, 3], "Host")),
        (ScreenKind::Bridge, 4) => Some(("Bridge Filter", vec![20, 31], "Bridge Filter Rule")),
        (ScreenKind::Bridge, 5) => Some(("Bridge NAT", vec![20, 29], "Bridge NAT Rule")),
        (ScreenKind::IpArp, 0) => Some(("ARP", vec![20, 8], "ARP")),
        (ScreenKind::IpAddresses, 0) => Some(("IP Address", vec![20, 1], "winbox_gui_ip_addresses")),
        (ScreenKind::IpDhcpClient, 0) => Some(("DHCP Client", vec![43, 1], "DHCP Client")),
        (ScreenKind::DhcpLeases, 0) => Some(("DHCP Lease", vec![23, 1], "winbox_gui_dhcp_leases")),
        (ScreenKind::DhcpLeases, 1) => Some(("DHCP Server", vec![23, 0], "DHCP Server")),
        (ScreenKind::DhcpLeases, 2) => Some(("DHCP Network", vec![23, 2], "DHCP Network")),
        (ScreenKind::DhcpLeases, 3) => Some(("DHCP Option", vec![23, 6], "DHCP Option")),
        (ScreenKind::IpDns, 1) => Some(("DNS Static", vec![14, 3], "DNS Static Entry")),
        (ScreenKind::IpDns, 2) => Some(("DNS Cache", vec![14, 1], "DNS Entry")),
        (ScreenKind::IpFirewall, 0) => Some(("Firewall Filter", vec![20, 3], "winbox_gui_firewall_rules")),
        (ScreenKind::IpFirewall, 1) => Some(("NAT Rule", vec![20, 5], "winbox_gui_nat_rules")),
        (ScreenKind::IpFirewall, 2) => Some(("Mangle Rule", vec![20, 7], "Mangle Rule")),
        (ScreenKind::IpFirewall, 3) => Some(("Raw Rule", vec![20, 87], "Raw Rule")),
        (ScreenKind::IpFirewall, 4) => Some(("Address List", vec![20, 35], "Firewall Address List")),
        (ScreenKind::IpFirewall, 5) => Some(("Service Port", vec![20, 33], "Firewalling Service")),
        (ScreenKind::IpFirewall, 6) => Some(("Connection", vec![20, 32], "Connection")),
        (ScreenKind::IpPool, 0) => Some(("IP Pool", vec![84, 2], "IP Pool")),
        (ScreenKind::IpPool, 1) => Some(("Used Address", vec![84, 1], "IP Pool Address")),
        (ScreenKind::Routes, 0) => Some(("Route", vec![44, 21], "winbox_gui_routes")),
        (ScreenKind::Routes, 1) => Some(("Routing Rule", vec![44, 18], "Policy Routing Rule")),
        (ScreenKind::Routes, 2) => Some(("Routing Table", vec![44, 20], "Routing Table")),
        (ScreenKind::IpServices, 0) => Some(("IP Service", vec![68, 1], "IP Service")),
        (ScreenKind::Ipv6Addresses, 0) => Some(("IPv6 Address", vec![20, 37], "IPv6 Address")),
        (ScreenKind::Ipv6Firewall, 0) => Some(("IPv6 Filter", vec![20, 42], "Firewall Rule")),
        (ScreenKind::Ipv6Firewall, 1) => Some(("IPv6 NAT", vec![20, 111], "NAT Rule")),
        (ScreenKind::Ipv6Firewall, 2) => Some(("IPv6 Mangle", vec![20, 44], "Mangle Rule")),
        (ScreenKind::Ipv6Firewall, 3) => Some(("IPv6 Raw", vec![20, 89], "Raw Rule")),
        (ScreenKind::Ipv6Firewall, 4) => Some(("IPv6 AddrList", vec![20, 48], "Firewall IPv6 Address List")),
        (ScreenKind::Ipv6Neighbors, 0) => Some(("IPv6 Neighbor", vec![20, 38], "IPv6 Neighbor")),
        (ScreenKind::Ipv6Nd, 0) => Some(("IPv6 ND", vec![31, 1], "ND")),
        (ScreenKind::Ipv6Pool, 0) => Some(("IPv6 Pool", vec![30, 1], "IPv6 Pool")),
        (ScreenKind::Pppoe, 0) => Some(("PPP Active", vec![27, 103], "PPP Active User")),
        (ScreenKind::Pppoe, 1) => Some(("PPP Secret", vec![27, 101], "PPP Secret")),
        (ScreenKind::Pppoe, 2) => Some(("PPP Profile", vec![27, 102], "PPP Profile")),
        (ScreenKind::Pppoe, 3) => Some(("PPPoE Server", vec![27, 12], "PPPoE Service")),
        (ScreenKind::Queues, 0) => Some(("Simple Queue", vec![20, 9], "Simple Queue")),
        (ScreenKind::Queues, 1) => Some(("Queue Tree", vec![20, 12], "Queue")),
        (ScreenKind::Queues, 2) => Some(("Queue Type", vec![20, 10], "Queue Type")),
        (ScreenKind::Files, 0) => Some(("File", vec![72], "File")),
        (ScreenKind::SystemUsers, 0) => Some(("User", vec![13, 1], "User")),
        (ScreenKind::SystemUsers, 1) => Some(("Group", vec![13, 2], "Group")),
        (ScreenKind::SystemUsers, 2) => Some(("Active User", vec![13, 4], "Active User")),
        (ScreenKind::SystemPackages, 0) => Some(("Package", vec![24, 23], "Package")),
        (ScreenKind::SystemScripts, 0) => Some(("Script", vec![48, 101], "Script")),
        (ScreenKind::SystemScripts, 1) => Some(("Job", vec![48, 102], "Job")),
        (ScreenKind::SystemScripts, 2) => Some(("Environment", vec![48, 8], "Variable")),
        (ScreenKind::SystemScheduler, 0) => Some(("Scheduler", vec![48, 3], "Schedule")),
        (ScreenKind::SystemLogging, 0) => Some(("Log Rule", vec![3, 2], "Log Rule")),
        (ScreenKind::SystemLogging, 1) => Some(("Log Action", vec![3, 1], "Log Action")),
        (ScreenKind::SystemHistory, 0) => Some(("History", vec![17], "History")),
        (ScreenKind::ToolNetwatch, 0) => Some(("Netwatch", vec![51, 1], "Netwatch Host")),
        (ScreenKind::ToolTrafficMonitor, 0) => Some(("Traffic Monitor", vec![20, 49], "Traffic Monitor")),
        (ScreenKind::ToolMacServer, 0) => Some(("MAC Session", vec![15, 2], "MAC Session")),
        (ScreenKind::ToolRomon, 1) => Some(("RoMON Port", vec![127, 1], "RoMON Port")),
        (ScreenKind::Neighbors, 0) => Some(("Neighbor", vec![10, 1], "Neighbour")),
        _ => None,
    }
}

pub fn singleton_binding_for(screen: ScreenKind, sub: usize) -> Option<(&'static str, Vec<u32>, &'static str)> {
    match (screen, sub) {
        (ScreenKind::Identity, 0) => Some(("Identity", vec![24, 1], "Identity")),
        (ScreenKind::Clock, 0) => Some(("Clock", vec![24, 0], "Clock")),
        (ScreenKind::IpDns, 0) => Some(("DNS Settings", vec![14, 2], "DNS Settings")),
        (ScreenKind::SystemResources, 0) => Some(("Resources", vec![24, 2], "Resources")),
        (ScreenKind::SystemNote, 0) => Some(("System Note", vec![24, 33], "System Note")),
        (ScreenKind::SystemWatchdog, 0) => Some(("Watchdog", vec![129, 1], "Watchdog")),
        (ScreenKind::SystemNtp, 0) => Some(("NTP Client", vec![47, 1], "NTP Client")),
        (ScreenKind::SystemLicense, 0) => Some(("License", vec![65], "License")),
        (ScreenKind::SystemPackages, 1) => Some(("Check For Updates", vec![24, 24], "Check For Updates")),
        (ScreenKind::IpSettings, 0) => Some(("IP Settings", vec![20, 17], "IP Settings")),
        (ScreenKind::Bridge, 6) => Some(("Bridge Settings", vec![20, 17], "Bridge Settings")),
        (ScreenKind::IpCloud, 0) => Some(("Cloud", vec![123, 1], "Cloud")),
        (ScreenKind::ToolEmail, 0) => Some(("Email Settings", vec![40], "Email Settings")),
        (ScreenKind::ToolMacServer, 1) => Some(("MAC WinBox Server", vec![2, 1], "MAC WinBox Server")),
        (ScreenKind::ToolMacServer, 2) => Some(("MAC Telnet Server", vec![15, 1], "MAC Telnet Server")),
        (ScreenKind::ToolMacServer, 3) => Some(("MAC Ping Server", vec![18], "MAC Ping Server")),
        (ScreenKind::ToolRomon, 0) => Some(("RoMON Settings", vec![127, 2], "RoMON Settings")),
        _ => None,
    }
}

/// Returns true for table tabs that support resetting byte/packet counters.
pub fn supports_reset_counters(screen: ScreenKind, sub: usize) -> bool {
    matches!(
        (screen, sub),
        (ScreenKind::IpFirewall, 0..=3)
            | (ScreenKind::Ipv6Firewall, 0..=3)
            | (ScreenKind::Bridge, 4..=5)
            | (ScreenKind::Queues, 0..=1)
    )
}

/// Computes RAM usage percentage in `[0.0, 100.0]`, returning `None` when total is non-positive or non-finite.
pub fn ram_used_percent(free_mb: f64, total_mb: f64) -> Option<f32> {
    if !free_mb.is_finite() || !total_mb.is_finite() || total_mb <= 0.0 {
        return None;
    }
    let pct = (((total_mb - free_mb) / total_mb) * 100.0) as f32;
    Some(pct.clamp(0.0, 100.0))
}

pub fn diag_kind_for(screen: ScreenKind) -> Option<DiagToolKind> {
    match screen {
        ScreenKind::ToolPing => Some(DiagToolKind::Ping),
        ScreenKind::ToolTraceroute => Some(DiagToolKind::Traceroute),
        ScreenKind::ToolTorch => Some(DiagToolKind::Torch),
        ScreenKind::ToolProfile => Some(DiagToolKind::Profile),
        ScreenKind::ToolIpScan => Some(DiagToolKind::IpScan),
        ScreenKind::ToolBandwidthTest => Some(DiagToolKind::BandwidthTest),
        ScreenKind::ToolPacketSniffer => Some(DiagToolKind::PacketSniffer),
        ScreenKind::ToolWol => Some(DiagToolKind::WakeOnLan),
        _ => None,
    }
}

fn screen_for_diag(kind: DiagToolKind) -> ScreenKind {
    match kind {
        DiagToolKind::Ping => ScreenKind::ToolPing,
        DiagToolKind::Traceroute => ScreenKind::ToolTraceroute,
        DiagToolKind::Torch => ScreenKind::ToolTorch,
        DiagToolKind::Profile => ScreenKind::ToolProfile,
        DiagToolKind::IpScan => ScreenKind::ToolIpScan,
        DiagToolKind::BandwidthTest => ScreenKind::ToolBandwidthTest,
        DiagToolKind::PacketSniffer => ScreenKind::ToolPacketSniffer,
        DiagToolKind::WakeOnLan => ScreenKind::ToolWol,
    }
}

fn is_system_screen(screen: ScreenKind) -> bool {
    matches!(
        screen,
        ScreenKind::SystemResources
            | ScreenKind::Identity
            | ScreenKind::Clock
            | ScreenKind::SystemUsers
            | ScreenKind::SystemPackages
            | ScreenKind::SystemScripts
            | ScreenKind::SystemScheduler
            | ScreenKind::SystemLogging
            | ScreenKind::SystemHistory
            | ScreenKind::SystemNote
            | ScreenKind::SystemWatchdog
            | ScreenKind::SystemNtp
            | ScreenKind::SystemLicense
            | ScreenKind::SystemPassword
            | ScreenKind::SystemExport
    )
}

#[derive(Clone)]
enum Source {
    Map { path: Vec<u32>, cache_label: &'static str, fallback: &'static str },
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

enum CrudWorkerMsg {
    Schema {
        cache_label: &'static str,
        result: Result<Vec<FormFieldSpec>, String>,
        dynamic_opts: HashMap<String, Vec<String>>,
    },
    Done { from_dialog: bool, label: String, keep_open: bool, result: Result<String, String> },
}

enum SingletonWorkerMsg {
    Loaded {
        profile: String,
        screen: ScreenKind,
        sub: usize,
        result: Result<(Json, Vec<FormFieldSpec>), String>,
    },
    Saved {
        profile: String,
        screen: ScreenKind,
        sub: usize,
        payload: Json,
        result: Result<String, String>,
    },
}

struct ActionResult {
    label: String,
    refresh_screen: Option<(ScreenKind, usize)>,
    result: Result<String, String>,
}

struct TelemetryResult {
    profile: String,
    res_item: Option<Json>,
    identity: Option<String>,
}

struct PasswordResult {
    profile: String,
    result: Result<String, String>,
}

struct ExportResult {
    profile: String,
    result: Result<String, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PowerAction {
    Reboot,
    Shutdown,
}

struct SessionTab {
    profile: String,
    label: String,
    host: String,
    connected: Option<bool>,
    identity: String,
    routeros_version: String,
    safe_mode: bool,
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
    Files,
    System,
    Queues,
    Tools,
    Terminal,
    Log,
}

fn menu_tree() -> Vec<MenuGroup> {
    vec![
        MenuGroup { title: "Interface", icon: IconKind::Interface, items: vec![MenuLeaf { label: "Interfaces", screen: ScreenKind::Interfaces }] },
        MenuGroup { title: "Bridge", icon: IconKind::Bridge, items: vec![MenuLeaf { label: "Bridge", screen: ScreenKind::Bridge }] },
        MenuGroup { title: "IP", icon: IconKind::Ip, items: vec![
            MenuLeaf { label: "ARP", screen: ScreenKind::IpArp },
            MenuLeaf { label: "Addresses", screen: ScreenKind::IpAddresses },
            MenuLeaf { label: "DHCP Client", screen: ScreenKind::IpDhcpClient },
            MenuLeaf { label: "DHCP Server", screen: ScreenKind::DhcpLeases },
            MenuLeaf { label: "DNS", screen: ScreenKind::IpDns },
            MenuLeaf { label: "Firewall", screen: ScreenKind::IpFirewall },
            MenuLeaf { label: "Pool", screen: ScreenKind::IpPool },
            MenuLeaf { label: "Routes", screen: ScreenKind::Routes },
            MenuLeaf { label: "Services", screen: ScreenKind::IpServices },
            MenuLeaf { label: "Settings", screen: ScreenKind::IpSettings },
            MenuLeaf { label: "Cloud", screen: ScreenKind::IpCloud },
        ]},
        MenuGroup { title: "IPv6", icon: IconKind::Ipv6, items: vec![
            MenuLeaf { label: "Addresses", screen: ScreenKind::Ipv6Addresses },
            MenuLeaf { label: "Firewall", screen: ScreenKind::Ipv6Firewall },
            MenuLeaf { label: "Neighbors", screen: ScreenKind::Ipv6Neighbors },
            MenuLeaf { label: "ND", screen: ScreenKind::Ipv6Nd },
            MenuLeaf { label: "Pool", screen: ScreenKind::Ipv6Pool },
        ]},
        MenuGroup { title: "PPP", icon: IconKind::Ppp, items: vec![MenuLeaf { label: "PPP / Active", screen: ScreenKind::Pppoe }] },
        MenuGroup { title: "Queues", icon: IconKind::Queues, items: vec![MenuLeaf { label: "Simple Queues", screen: ScreenKind::Queues }] },
        MenuGroup { title: "Files", icon: IconKind::Files, items: vec![MenuLeaf { label: "Files", screen: ScreenKind::Files }] },
        MenuGroup { title: "System", icon: IconKind::System, items: vec![
            MenuLeaf { label: "Resources", screen: ScreenKind::SystemResources },
            MenuLeaf { label: "Identity", screen: ScreenKind::Identity },
            MenuLeaf { label: "Clock", screen: ScreenKind::Clock },
            MenuLeaf { label: "Users", screen: ScreenKind::SystemUsers },
            MenuLeaf { label: "Packages", screen: ScreenKind::SystemPackages },
            MenuLeaf { label: "Scripts", screen: ScreenKind::SystemScripts },
            MenuLeaf { label: "Scheduler", screen: ScreenKind::SystemScheduler },
            MenuLeaf { label: "Logging", screen: ScreenKind::SystemLogging },
            MenuLeaf { label: "History", screen: ScreenKind::SystemHistory },
            MenuLeaf { label: "Note", screen: ScreenKind::SystemNote },
            MenuLeaf { label: "Watchdog", screen: ScreenKind::SystemWatchdog },
            MenuLeaf { label: "NTP Client", screen: ScreenKind::SystemNtp },
            MenuLeaf { label: "License", screen: ScreenKind::SystemLicense },
            MenuLeaf { label: "Password", screen: ScreenKind::SystemPassword },
            MenuLeaf { label: "Export Config", screen: ScreenKind::SystemExport },
        ]},
        MenuGroup { title: "Tools", icon: IconKind::Tools, items: vec![
            MenuLeaf { label: "Ping", screen: ScreenKind::ToolPing },
            MenuLeaf { label: "Traceroute", screen: ScreenKind::ToolTraceroute },
            MenuLeaf { label: "Torch", screen: ScreenKind::ToolTorch },
            MenuLeaf { label: "Profile", screen: ScreenKind::ToolProfile },
            MenuLeaf { label: "IP Scan", screen: ScreenKind::ToolIpScan },
            MenuLeaf { label: "Bandwidth Test", screen: ScreenKind::ToolBandwidthTest },
            MenuLeaf { label: "Packet Sniffer", screen: ScreenKind::ToolPacketSniffer },
            MenuLeaf { label: "Netwatch", screen: ScreenKind::ToolNetwatch },
            MenuLeaf { label: "Traffic Monitor", screen: ScreenKind::ToolTrafficMonitor },
            MenuLeaf { label: "Wake on LAN", screen: ScreenKind::ToolWol },
            MenuLeaf { label: "Code Mode", screen: ScreenKind::ToolCodeMode },
            MenuLeaf { label: "MAC Server", screen: ScreenKind::ToolMacServer },
            MenuLeaf { label: "RoMON", screen: ScreenKind::ToolRomon },
            MenuLeaf { label: "Email", screen: ScreenKind::ToolEmail },
            MenuLeaf { label: "Neighbors", screen: ScreenKind::Neighbors },
        ]},
        MenuGroup { title: "Terminal", icon: IconKind::Terminal, items: vec![MenuLeaf { label: "New Terminal", screen: ScreenKind::Terminal }] },
        MenuGroup { title: "Log", icon: IconKind::Log, items: vec![MenuLeaf { label: "Log", screen: ScreenKind::Logs }] },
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
    agents_register_code_mode: bool,
    chat: crate::chat_panel::ChatPanel,
    term_panel: crate::terminal_panel::TerminalPanel,
    code_mode_panel: crate::code_mode_panel::CodeModePanel,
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
    selected_ids: BTreeSet<u64>,
    filter_column: HashMap<ScreenKind, Option<String>>,
    crud_tx: mpsc::UnboundedSender<CrudWorkerMsg>,
    crud_rx: mpsc::UnboundedReceiver<CrudWorkerMsg>,
    crud_dialog: Option<CrudDialog>,
    confirm_remove: Option<ConfirmRemoveState>,
    comment_dialog: Option<CommentDialogState>,
    skip_remove_confirm: bool,
    crud_busy: bool,
    toast: Option<(String, bool, Instant)>,
    ctx_menu: Option<(egui::Pos2, usize)>,
    sort_col: HashMap<ScreenKind, (String, bool)>,
    data: HashMap<(ScreenKind, usize), TableData>,
    loading: BTreeSet<(ScreenKind, usize)>,
    errors: HashMap<(ScreenKind, usize), String>,
    last_action: String,
    last_refresh: HashMap<ScreenKind, Instant>,
    singletons: HashMap<(ScreenKind, usize), SingletonPanel>,
    singleton_tx: mpsc::UnboundedSender<SingletonWorkerMsg>,
    singleton_rx: mpsc::UnboundedReceiver<SingletonWorkerMsg>,
    tools_panel: ToolsPanel,
    traffic_graph: TrafficGraphPanel,
    dynamic_opts: HashMap<String, Vec<String>>,
    action_tx: mpsc::UnboundedSender<ActionResult>,
    action_rx: mpsc::UnboundedReceiver<ActionResult>,
    telemetry_tx: mpsc::UnboundedSender<TelemetryResult>,
    telemetry_rx: mpsc::UnboundedReceiver<TelemetryResult>,
    telemetry_last: Option<Instant>,
    telemetry_inflight: bool,
    telemetry_cpu: Option<u64>,
    telemetry_mem_free_mb: Option<f64>,
    telemetry_mem_total_mb: Option<f64>,
    telemetry_uptime: String,
    cpu_history: Vec<f32>,
    ram_history: Vec<f32>,
    pw_old: String,
    pw_new: String,
    pw_confirm: String,
    pw_busy: bool,
    pw_error: Option<String>,
    pw_notice: Option<String>,
    pw_tx: mpsc::UnboundedSender<PasswordResult>,
    pw_rx: mpsc::UnboundedReceiver<PasswordResult>,
    export_section: String,
    export_compact: bool,
    export_text: String,
    export_busy: bool,
    export_error: Option<String>,
    export_tx: mpsc::UnboundedSender<ExportResult>,
    export_rx: mpsc::UnboundedReceiver<ExportResult>,
    show_backup_modal: bool,
    backup_name: String,
    backup_password: String,
    restore_confirm_file: Option<String>,
    power_confirm: Option<PowerAction>,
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
        let (crud_tx, crud_rx) = mpsc::unbounded_channel();
        let (singleton_tx, singleton_rx) = mpsc::unbounded_channel();
        let (action_tx, action_rx) = mpsc::unbounded_channel();
        let (telemetry_tx, telemetry_rx) = mpsc::unbounded_channel();
        let (pw_tx, pw_rx) = mpsc::unbounded_channel();
        let (export_tx, export_rx) = mpsc::unbounded_channel();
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
        let chat_cfg_path = config_path.clone();
        let term_rt = rt.clone();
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
            agents_register_code_mode: false,
            chat: crate::chat_panel::ChatPanel::new(chat_cfg_path),
            term_panel: crate::terminal_panel::TerminalPanel::new(&term_rt),
            code_mode_panel: Default::default(),
            selected_row: None,
            selected_ids: BTreeSet::new(),
            filter_column: HashMap::new(),
            crud_tx,
            crud_rx,
            crud_dialog: None,
            confirm_remove: None,
            comment_dialog: None,
            skip_remove_confirm: false,
            crud_busy: false,
            toast: None,
            ctx_menu: None,
            sort_col: HashMap::new(),
            data: HashMap::new(),
            loading: BTreeSet::new(),
            errors: HashMap::new(),
            last_action: "Select a saved profile, a neighbor or type an address to connect.".into(),
            last_refresh: HashMap::new(),
            singletons: HashMap::new(),
            singleton_tx,
            singleton_rx,
            tools_panel: ToolsPanel::new(),
            traffic_graph: TrafficGraphPanel::new(),
            dynamic_opts: HashMap::new(),
            action_tx,
            action_rx,
            telemetry_tx,
            telemetry_rx,
            telemetry_last: None,
            telemetry_inflight: false,
            telemetry_cpu: None,
            telemetry_mem_free_mb: None,
            telemetry_mem_total_mb: None,
            telemetry_uptime: String::new(),
            cpu_history: Vec::with_capacity(60),
            ram_history: Vec::with_capacity(60),
            pw_old: String::new(),
            pw_new: String::new(),
            pw_confirm: String::new(),
            pw_busy: false,
            pw_error: None,
            pw_notice: None,
            pw_tx,
            pw_rx,
            export_section: String::new(),
            export_compact: true,
            export_text: String::new(),
            export_busy: false,
            export_error: None,
            export_tx,
            export_rx,
            show_backup_modal: false,
            backup_name: "winbox-backup".to_string(),
            backup_password: String::new(),
            restore_confirm_file: None,
            power_confirm: None,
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
        self.sessions.get(self.active_session).map(|s| s.profile.clone()).unwrap_or_else(|| {
            self.login_base_profile.clone().or_else(|| self.profiles.keys().next().cloned()).unwrap_or_else(|| "default".into())
        })
    }

    fn reset_telemetry(&mut self) {
        self.telemetry_last = None;
        self.telemetry_inflight = false;
        self.telemetry_cpu = None;
        self.telemetry_mem_free_mb = None;
        self.telemetry_mem_total_mb = None;
        self.telemetry_uptime.clear();
        self.cpu_history.clear();
        self.ram_history.clear();
    }

    fn reset_ephemeral_screen_state(&mut self) {
        self.pw_old.clear();
        self.pw_new.clear();
        self.pw_confirm.clear();
        self.pw_busy = false;
        self.pw_error = None;
        self.pw_notice = None;
        self.export_text.clear();
        self.export_busy = false;
        self.export_error = None;
    }

    fn sync_active_session_file(&self) {
        if self.sessions.is_empty() {
            crate::config::remove_active_session(&self.manager.config_path);
            return;
        }
        let mut open_profiles = std::collections::BTreeMap::new();
        for s in &self.sessions {
            if let Ok((name, cfg)) = self.manager.resolve_profile(Some(&s.profile)) {
                open_profiles.insert(name, cfg);
            }
        }
        if open_profiles.is_empty() {
            crate::config::remove_active_session(&self.manager.config_path);
        } else {
            let _ = crate::config::save_active_session(
                &self.manager.config_path,
                &self.active_profile(),
                &open_profiles,
            );
        }
    }

    fn close_session(&mut self, idx: usize) {
        if idx >= self.sessions.len() { return; }
        let closed_label = self.sessions[idx].label.clone();
        self.sessions.remove(idx);
        self.crud_dialog = None;
        self.confirm_remove = None;
        self.comment_dialog = None;
        self.selected_ids.clear();
        self.data.clear();
        self.loading.clear();
        self.singletons.clear();
        self.reset_telemetry();
        self.reset_ephemeral_screen_state();
        if self.sessions.is_empty() {
            self.active_session = 0;
            self.sync_active_session_file();
            self.open_login_new();
            self.login_notice = Some(format!("Session '{closed_label}' closed."));
            self.last_action = format!("Session '{closed_label}' closed — back to login");
        } else {
            self.active_session = if idx < self.active_session { self.active_session - 1 } else { self.active_session.min(self.sessions.len() - 1) };
            self.sync_active_session_file();
            let active = self.active_session;
            self.probe_session(active);
            self.refresh_screen(self.active_screen);
            self.last_action = format!("Closed session '{closed_label}'; active: {}", self.sessions[self.active_session].label);
        }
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
        self.selected_ids.clear();
        self.ctx_menu = None;
        if screen == ScreenKind::Terminal { self.term_panel.set_kind(crate::term_session::TermKind::Shell); }
        if screen == ScreenKind::Logs { self.term_panel.set_kind(crate::term_session::TermKind::LiveLog); }
        if let Some(kind) = diag_kind_for(screen) {
            self.tools_panel.set_kind(kind);
        }
        self.refresh_screen(screen);
    }

    pub fn open_crud_new(&mut self) {
        let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
        let Some((label, path, cache_label)) = map_binding_for(self.active_screen, sub) else {
            self.last_action = format!("New via M2 not available on {}", self.active_screen.title());
            self.toast = Some(("Esta tela/aba usa consulta somente leitura ou singleton; use uma aba de tabela M2 para New.".into(), true, Instant::now()));
            return;
        };
        let profile = self.active_profile();
        let mgr = self.manager.clone();
        let tx = self.crud_tx.clone();
        self.dynamic_opts.clear();
        self.crud_dialog = Some(CrudDialog::for_new(label, cache_label, path.clone()));
        self.last_action = format!("Opening New {label} dialog...");
        let path2 = path.clone();
        self.rt.spawn(async move {
            let (res, dyn_res) = tokio::join!(
                mgr.schema_fields_for_map(Some(&profile), path, cache_label),
                mgr.dynamic_options_for_map(Some(&profile), path2, cache_label),
            );
            let _ = tx.send(CrudWorkerMsg::Schema {
                cache_label,
                result: res.map_err(|e| e.message),
                dynamic_opts: dyn_res.unwrap_or_default(),
            });
        });
    }

    fn open_crud_properties(&mut self, row: &BTreeMap<String, String>) {
        let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
        let Some((label, path, cache_label)) = map_binding_for(self.active_screen, sub) else {
            self.last_action = "Properties M2 nao disponivel nesta aba.".into();
            return;
        };
        let Some(id_num) = row.get("id").and_then(|s| s.trim().parse::<u64>().ok()) else {
            self.toast = Some(("Item sem id M2 (tela em fallback CLI); Refresh e tente de novo.".into(), true, Instant::now()));
            return;
        };
        let item_label = row.get("name").or_else(|| row.get("address")).or_else(|| row.get("dst_address")).or_else(|| row.get("chain")).filter(|s| !s.is_empty()).cloned().unwrap_or_else(|| format!("#{id_num}"));
        let profile = self.active_profile();
        let mgr = self.manager.clone();
        let tx = self.crud_tx.clone();
        self.dynamic_opts.clear();
        self.crud_dialog = Some(CrudDialog::for_properties(label, cache_label, path.clone(), vec![json!(id_num)], item_label, row));
        let path2 = path.clone();
        self.rt.spawn(async move {
            let (res, dyn_res) = tokio::join!(
                mgr.schema_fields_for_map(Some(&profile), path, cache_label),
                mgr.dynamic_options_for_map(Some(&profile), path2, cache_label),
            );
            let _ = tx.send(CrudWorkerMsg::Schema {
                cache_label,
                result: res.map_err(|e| e.message),
                dynamic_opts: dyn_res.unwrap_or_default(),
            });
        });
    }

    fn spawn_map_update(&mut self, ids: Vec<Json>, fields: Json, label: String, from_dialog: bool) {
        let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
        let Some((_, path, cache_label)) = map_binding_for(self.active_screen, sub) else {
            self.toast = Some(("Esta aba nao tem mapa M2 para escrita.".into(), true, Instant::now()));
            return;
        };
        if ids.is_empty() { return; }
        self.crud_busy = true;
        self.last_action = format!("{label} ({} item(s))...", if from_dialog { "Saving" } else { label.as_str() });
        let profile = self.active_profile();
        let mgr = self.manager.clone();
        let tx = self.crud_tx.clone();
        self.rt.spawn(async move {
            let res = mgr.update_map_items(Some(&profile), path, cache_label, &ids, &fields).await
                .map(|v| format!("{} item(s) atualizado(s)", v.get("count").and_then(Json::as_u64).unwrap_or(0)))
                .map_err(|e| e.message);
            let _ = tx.send(CrudWorkerMsg::Done { from_dialog, label, keep_open: false, result: res });
        });
    }

    fn spawn_dialog_save(&mut self, keep_open: bool, payload: Json) {
        let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
        let Some((_, path, cache_label)) = map_binding_for(self.active_screen, sub) else { return; };
        if payload.as_object().map(|o| o.is_empty()).unwrap_or(true) {
            if let Some(d) = &mut self.crud_dialog {
                d.busy = false;
                if !keep_open { d.should_close = true; }
            }
            return;
        }
        if let Some(d) = &mut self.crud_dialog {
            d.begin_save(keep_open);
        }
        let profile = self.active_profile();
        let mgr = self.manager.clone();
        let tx = self.crud_tx.clone();
        let mode_is_new = self.crud_dialog.as_ref().map(|d| d.mode == CrudMode::New).unwrap_or(true);
        let item_ids = self.crud_dialog.as_ref().map(|d| d.item_ids.clone()).unwrap_or_default();
        let path_in = self.crud_dialog.as_ref().map(|d| d.path.clone()).unwrap_or(path);
        self.rt.spawn(async move {
            let res = if mode_is_new {
                mgr.add_map_item(Some(&profile), path_in, cache_label, &payload).await.map(|_| "Item criado no roteador".to_string()).map_err(|e| e.message)
            } else {
                mgr.update_map_items(Some(&profile), path_in, cache_label, &item_ids, &payload).await.map(|_| "Alteracoes aplicadas".to_string()).map_err(|e| e.message)
            };
            let _ = tx.send(CrudWorkerMsg::Done { from_dialog: true, label: if mode_is_new { "Created".into() } else { "Saved".into() }, keep_open, result: res });
        });
    }

    fn start_remove_flow(&mut self, ids: Vec<Json>, summary: String, force_prompt: bool) {
        if ids.is_empty() { return; }
        if self.skip_remove_confirm && !force_prompt {
            let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
            if let Some((_, path, _)) = map_binding_for(self.active_screen, sub) {
                self.confirm_remove = Some(ConfirmRemoveState { ids, path, summary, do_not_ask_again: true, busy: false, error: None });
                self.execute_remove();
            }
            return;
        }
        let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
        if let Some((_, path, _)) = map_binding_for(self.active_screen, sub) {
            self.confirm_remove = Some(ConfirmRemoveState { ids, path, summary, do_not_ask_again: self.skip_remove_confirm, busy: false, error: None });
        }
    }

    fn execute_remove(&mut self) {
        let Some(state) = self.confirm_remove.take() else { return; };
        let profile = self.active_profile();
        let mgr = self.manager.clone();
        let tx = self.crud_tx.clone();
        self.crud_busy = true;
        self.last_action = format!("Removing {} item(s)...", state.ids.len());
        self.rt.spawn(async move {
            let res = mgr.remove_map_items(Some(&profile), state.path, &state.ids).await
                .map(|v| format!("{} item(s) removido(s)", v.get("count").and_then(Json::as_u64).unwrap_or(0)))
                .map_err(|e| e.message);
            let _ = tx.send(CrudWorkerMsg::Done { from_dialog: false, label: "Removed".into(), keep_open: false, result: res });
        });
    }

    fn poll_crud_workers(&mut self) {
        while let Ok(msg) = self.crud_rx.try_recv() {
            match msg {
                CrudWorkerMsg::Schema { cache_label, result, dynamic_opts } => {
                    if let Some(d) = &mut self.crud_dialog {
                        if d.cache_label == cache_label {
                            self.dynamic_opts = dynamic_opts;
                            match result {
                                Ok(specs) => { d.apply_schema(specs); d.error = None; }
                                Err(e) => { d.loading = false; d.error = Some(format!("Falha ao carregar schema do formulario: {e}")); }
                            }
                        }
                    }
                }
                CrudWorkerMsg::Done { from_dialog, label, keep_open, result } => {
                    self.crud_busy = false;
                    match &result {
                        Ok(ok_msg) => {
                            self.toast = Some((format!("OK  {ok_msg}"), false, Instant::now()));
                            self.last_action = format!("{label}: {ok_msg}");
                            self.selected_ids.clear();
                            let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
                            self.loading.remove(&(self.active_screen, sub));
                            self.refresh_screen(self.active_screen);
                        }
                        Err(e) => {
                            self.last_action = format!("{label} erro: {e}");
                            if !from_dialog { self.toast = Some((format!("Erro: {e}"), true, Instant::now())); }
                        }
                    }
                    if from_dialog {
                        if let Some(d) = &mut self.crud_dialog {
                            d.on_save_result(result, keep_open);
                        }
                    }
                }
            }
        }
    }

    fn fetch_singleton(&mut self, screen: ScreenKind, sub: usize) {
        let Some((title, path, cache_label)) = singleton_binding_for(screen, sub) else { return; };
        let profile = self.active_profile();
        let panel = self.singletons.entry((screen, sub)).or_insert_with(|| SingletonPanel::new(title, path.clone(), cache_label));
        if panel.loading { return; }
        panel.loading = true;
        panel.error = None;
        self.last_action = format!("Loading {} from {}", title, profile);
        let mgr = self.manager.clone();
        let tx = self.singleton_tx.clone();
        self.rt.spawn(async move {
            let res = mgr.get_singleton(Some(&profile), path, cache_label).await
                .map(|v| {
                    let item = v.get("item").cloned().unwrap_or(Json::Null);
                    let specs = v.get("fields").map(parse_form_field_specs).unwrap_or_default();
                    (item, specs)
                })
                .map_err(|e| format!("{}: {}", e.kind, e.message));
            let _ = tx.send(SingletonWorkerMsg::Loaded { profile, screen, sub, result: res });
        });
    }

    fn save_singleton(&mut self, screen: ScreenKind, sub: usize, payload: Json) {
        let Some((title, path, cache_label)) = singleton_binding_for(screen, sub) else { return; };
        if payload.as_object().map(|o| o.is_empty()).unwrap_or(true) {
            return;
        }
        let profile = self.active_profile();
        let panel = self.singletons.entry((screen, sub)).or_insert_with(|| SingletonPanel::new(title, path.clone(), cache_label));
        panel.saving = true;
        panel.error = None;
        panel.notice = None;
        self.last_action = format!("Saving {} on {}...", title, profile);
        let mgr = self.manager.clone();
        let tx = self.singleton_tx.clone();
        self.rt.spawn(async move {
            let res = mgr.set_singleton(Some(&profile), path, cache_label, &payload).await
                .map(|_| format!("{title} updated"))
                .map_err(|e| format!("{}: {}", e.kind, e.message));
            let _ = tx.send(SingletonWorkerMsg::Saved { profile, screen, sub, payload, result: res });
        });
    }

    fn poll_singleton_workers(&mut self) {
        while let Ok(msg) = self.singleton_rx.try_recv() {
            match msg {
                SingletonWorkerMsg::Loaded { profile, screen, sub, result } => {
                    if profile != self.active_profile() { continue; }
                    if let Some((title, path, cache_label)) = singleton_binding_for(screen, sub) {
                        let panel = self.singletons.entry((screen, sub)).or_insert_with(|| SingletonPanel::new(title, path, cache_label));
                        match result {
                            Ok((item, specs)) => {
                                panel.load_from_json(&item, specs);
                                self.last_refresh.insert(screen, Instant::now());
                                self.last_action = format!("{} loaded", title);
                            }
                            Err(e) => {
                                panel.loading = false;
                                panel.error = Some(e.clone());
                                self.last_action = format!("{} error: {}", title, short_err(&e));
                            }
                        }
                    }
                }
                SingletonWorkerMsg::Saved { profile, screen, sub, payload, result } => {
                    if profile != self.active_profile() { continue; }
                    let mut new_identity: Option<String> = None;
                    if let Some((title, path, cache_label)) = singleton_binding_for(screen, sub) {
                        let panel = self.singletons.entry((screen, sub)).or_insert_with(|| SingletonPanel::new(title, path, cache_label));
                        panel.on_save_result(result.clone());
                        if result.is_ok() && screen == ScreenKind::Identity {
                            new_identity = payload.get("name")
                                .or_else(|| payload.get("identity"))
                                .and_then(Json::as_str)
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .or_else(|| {
                                    panel.values.get("name")
                                        .or_else(|| panel.values.get("identity"))
                                        .map(|s| s.trim().to_string())
                                        .filter(|s| !s.is_empty())
                                });
                        }
                    }
                    match result {
                        Ok(msg) => {
                            self.toast = Some((format!("OK  {msg}"), false, Instant::now()));
                            self.last_action = msg;
                            if let Some(id_val) = new_identity {
                                if let Some(s) = self.sessions.get_mut(self.active_session) {
                                    s.identity = id_val.clone();
                                    s.label = id_val;
                                }
                            }
                            self.fetch_singleton(screen, sub);
                        }
                        Err(e) => {
                            self.toast = Some((format!("Erro: {e}"), true, Instant::now()));
                            self.last_action = format!("{} save failed: {}", screen.title(), short_err(&e));
                        }
                    }
                }
            }
        }
    }

    fn poll_action_workers(&mut self) {
        while let Ok(ev) = self.action_rx.try_recv() {
            match ev.result {
                Ok(msg) => {
                    self.toast = Some((format!("OK  {msg}"), false, Instant::now()));
                    self.last_action = format!("{}: {}", ev.label, msg);
                    if let Some((screen, sub)) = ev.refresh_screen {
                        self.loading.remove(&(screen, sub));
                        if singleton_binding_for(screen, sub).is_some() {
                            self.fetch_singleton(screen, sub);
                        } else {
                            self.refresh_screen(screen);
                        }
                    }
                }
                Err(e) => {
                    self.toast = Some((format!("Erro: {e}"), true, Instant::now()));
                    self.last_action = format!("{} error: {}", ev.label, short_err(&e));
                }
            }
        }
    }

    fn maybe_spawn_telemetry(&mut self) {
        if self.view != AppView::Session || self.sessions.is_empty() || self.telemetry_inflight {
            return;
        }
        let due = self.telemetry_last.map(|t| t.elapsed() >= Duration::from_secs(3)).unwrap_or(true);
        if !due {
            return;
        }
        self.telemetry_inflight = true;
        let profile = self.active_profile();
        let mgr = self.manager.clone();
        let tx = self.telemetry_tx.clone();
        self.rt.spawn(async move {
            let (res_r, id_r) = tokio::join!(
                mgr.get_singleton(Some(&profile), vec![24, 2], "Resources"),
                mgr.get_singleton(Some(&profile), vec![24, 1], "Identity"),
            );
            let res_item = res_r.ok().and_then(|v| v.get("item").cloned());
            let identity = id_r.ok().and_then(|v| {
                let item = v.get("item")?;
                item.get("name")
                    .or_else(|| item.get("identity"))
                    .and_then(Json::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
            let _ = tx.send(TelemetryResult { profile, res_item, identity });
        });
    }

    fn poll_telemetry(&mut self) {
        while let Ok(ev) = self.telemetry_rx.try_recv() {
            self.telemetry_inflight = false;
            self.telemetry_last = Some(Instant::now());
            if ev.profile != self.active_profile() {
                continue;
            }
            if let Some(item) = &ev.res_item {
                let (cpu, free_mb, total_mb, uptime) = parse_telemetry_resources(item);
                if cpu.is_some() {
                    self.telemetry_cpu = cpu;
                    if let Some(c) = cpu {
                        self.cpu_history.push(c as f32);
                        if self.cpu_history.len() > 60 {
                            let excess = self.cpu_history.len() - 60;
                            self.cpu_history.drain(..excess);
                        }
                    }
                }
                if free_mb.is_some() { self.telemetry_mem_free_mb = free_mb; }
                if total_mb.is_some() { self.telemetry_mem_total_mb = total_mb; }
                if let (Some(f), Some(tot)) = (free_mb, total_mb) {
                    if tot > 0.0 {
                        if let Some(pct) = ram_used_percent(f, tot) {
                            self.ram_history.push(pct);
                            if self.ram_history.len() > 60 {
                                let excess = self.ram_history.len() - 60;
                                self.ram_history.drain(..excess);
                            }
                        }
                    }
                }
                if !uptime.is_empty() { self.telemetry_uptime = uptime; }
            }
            if let Some(id_str) = ev.identity {
                if let Some(s) = self.sessions.get_mut(self.active_session) {
                    s.identity = id_str.clone();
                    s.label = id_str;
                }
            }
        }
    }

    fn poll_password_worker(&mut self) {
        while let Ok(ev) = self.pw_rx.try_recv() {
            if ev.profile != self.active_profile() {
                continue;
            }
            self.pw_busy = false;
            match ev.result {
                Ok(msg) => {
                    self.pw_error = None;
                    self.pw_notice = Some(msg.clone());
                    self.toast = Some((format!("OK  {msg}"), false, Instant::now()));
                    self.last_action = msg;
                }
                Err(e) => {
                    self.pw_error = Some(e.clone());
                    self.pw_notice = None;
                    self.toast = Some((format!("Erro: {e}"), true, Instant::now()));
                    self.last_action = format!("Password change error: {}", short_err(&e));
                }
            }
        }
    }

    fn poll_export_worker(&mut self) {
        while let Ok(ev) = self.export_rx.try_recv() {
            if ev.profile != self.active_profile() {
                continue;
            }
            self.export_busy = false;
            match ev.result {
                Ok(text) => {
                    let lines = text.lines().count();
                    self.export_text = text;
                    self.export_error = None;
                    self.last_action = format!("Exported config ({lines} lines)");
                }
                Err(e) => {
                    self.export_error = Some(e.clone());
                    self.toast = Some((format!("Erro: {e}"), true, Instant::now()));
                    self.last_action = format!("Export error: {}", short_err(&e));
                }
            }
        }
    }

    fn spawn_change_password(&mut self, old: String, new: String) {
        let profile = self.active_profile();
        let mgr = self.manager.clone();
        let tx = self.pw_tx.clone();
        self.pw_busy = true;
        self.pw_error = None;
        self.pw_notice = None;
        self.last_action = format!("Changing password on {profile}...");
        self.rt.spawn(async move {
            let res = mgr
                .change_password(Some(&profile), &old, &new)
                .await
                .map(|_| "Router password updated successfully.".to_string())
                .map_err(|e| format!("{}: {}", e.kind, e.message));
            let _ = tx.send(PasswordResult { profile, result: res });
        });
    }

    fn spawn_export_config(&mut self) {
        let profile = self.active_profile();
        let mgr = self.manager.clone();
        let tx = self.export_tx.clone();
        let section = if self.export_section.trim().is_empty() {
            None
        } else {
            Some(self.export_section.clone())
        };
        let compact = self.export_compact;
        self.export_busy = true;
        self.export_error = None;
        self.last_action = format!("Exporting configuration from {profile}...");
        self.rt.spawn(async move {
            let res = mgr
                .export_config(Some(&profile), section.as_deref(), compact)
                .await
                .map(|v| {
                    v.get("text")
                        .and_then(Json::as_str)
                        .unwrap_or_default()
                        .to_string()
                })
                .map_err(|e| format!("{}: {}", e.kind, e.message));
            let _ = tx.send(ExportResult { profile, result: res });
        });
    }

    fn spawn_reset_counters(
        &self,
        path: Vec<u32>,
        ids: Option<Vec<u64>>,
        screen: ScreenKind,
        sub: usize,
    ) {
        let profile = self.active_profile();
        let mgr = self.manager.clone();
        let tx = self.action_tx.clone();
        let label = if ids.is_some() {
            "Reset Counters"
        } else {
            "Reset All Counters"
        }
        .to_string();
        let lbl = label.clone();
        self.rt.spawn(async move {
            let res = mgr
                .reset_counters(Some(&profile), path, ids.as_deref())
                .await
                .map(|_| format!("{lbl} completed"))
                .map_err(|e| format!("{}: {}", e.kind, e.message));
            let _ = tx.send(ActionResult {
                label: lbl,
                refresh_screen: Some((screen, sub)),
                result: res,
            });
        });
    }

    fn spawn_dhcp_lease_make_static(&self, ids: Vec<u64>) {
        if ids.is_empty() {
            return;
        }
        let profile = self.active_profile();
        let mgr = self.manager.clone();
        let tx = self.action_tx.clone();
        self.rt.spawn(async move {
            let res = async {
                let mut count = 0usize;
                for id in ids {
                    mgr.dhcp_lease_make_static(Some(&profile), id)
                        .await
                        .map_err(|e| format!("{}: {}", e.kind, e.message))?;
                    count += 1;
                }
                Ok(format!("{count} lease(s) converted to static"))
            }
            .await;
            let _ = tx.send(ActionResult {
                label: "Make Static".into(),
                refresh_screen: Some((ScreenKind::DhcpLeases, 0)),
                result: res,
            });
        });
    }

    fn spawn_dhcp_client_action(&self, ids: Vec<u64>, renew: bool) {
        if ids.is_empty() {
            return;
        }
        let profile = self.active_profile();
        let mgr = self.manager.clone();
        let tx = self.action_tx.clone();
        let verb = if renew { "Renew" } else { "Release" }.to_string();
        let verb_inner = verb.clone();
        self.rt.spawn(async move {
            let res = async {
                let mut count = 0usize;
                for id in ids {
                    mgr.dhcp_client_action(Some(&profile), id, renew)
                        .await
                        .map_err(|e| format!("{}: {}", e.kind, e.message))?;
                    count += 1;
                }
                Ok(format!("{verb_inner} sent to {count} DHCP client(s)"))
            }
            .await;
            let _ = tx.send(ActionResult {
                label: verb,
                refresh_screen: Some((ScreenKind::IpDhcpClient, 0)),
                result: res,
            });
        });
    }

    fn spawn_cli_action(&self, label: &str, cmd: String, refresh_screen: Option<(ScreenKind, usize)>) {
        let profile = self.active_profile();
        let mgr = self.manager.clone();
        let tx = self.action_tx.clone();
        let lbl = label.to_string();
        self.rt.spawn(async move {
            let res = run_cli_raw(&mgr, &profile, &cmd).await.map(|out| {
                let trimmed = out.trim();
                if trimmed.is_empty() { format!("{lbl} executed") } else { trimmed.lines().next().unwrap_or("OK").to_string() }
            });
            let _ = tx.send(ActionResult { label: lbl, refresh_screen, result: res });
        });
    }

    fn spawn_doit_action(&self, label: &str, path: Vec<u32>, cmd: u32, fields: Vec<Field>, refresh_screen: Option<(ScreenKind, usize)>) {
        let profile = self.active_profile();
        let mgr = self.manager.clone();
        let tx = self.action_tx.clone();
        let lbl = label.to_string();
        self.rt.spawn(async move {
            let res = mgr.run_doit(Some(&profile), path, cmd, fields).await
                .map(|_| format!("{lbl} completed"))
                .map_err(|e| format!("{}: {}", e.kind, e.message));
            let _ = tx.send(ActionResult { label: lbl, refresh_screen, result: res });
        });
    }

    fn spawn_download_file(&self, filename: String) {
        let profile = self.active_profile();
        let mgr = self.manager.clone();
        let tx = self.action_tx.clone();
        let base_dir = self.manager.config_path.parent().unwrap_or(Path::new(".")).join("downloads");
        self.rt.spawn(async move {
            let res = async {
                let safe_name = Path::new(&filename)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty() && *s != "." && *s != "..")
                    .ok_or_else(|| format!("Invalid filename '{filename}'"))?;
                let bytes = mgr.download_router_file(Some(&profile), &filename).await
                    .map_err(|e| format!("{}: {}", e.kind, e.message))?;
                std::fs::create_dir_all(&base_dir).map_err(|e| format!("Failed creating {}: {e}", base_dir.display()))?;
                let dest = base_dir.join(safe_name);
                std::fs::write(&dest, &bytes).map_err(|e| format!("Failed writing {}: {e}", dest.display()))?;
                Ok(format!("Downloaded {} ({} bytes) -> {}", safe_name, bytes.len(), dest.display()))
            }.await;
            let _ = tx.send(ActionResult { label: "Download".into(), refresh_screen: None, result: res });
        });
    }

    fn refresh_screen(&mut self, screen: ScreenKind) {
        if matches!(
            screen,
            ScreenKind::Terminal
                | ScreenKind::Logs
                | ScreenKind::SystemPassword
                | ScreenKind::SystemExport
                | ScreenKind::ToolCodeMode
        ) || diag_kind_for(screen).is_some()
        {
            return;
        }
        let sub = self.subtabs.get(&screen).copied().unwrap_or(0);
        if screen == ScreenKind::Interfaces && sub == 6 {
            return;
        }
        if singleton_binding_for(screen, sub).is_some() {
            self.fetch_singleton(screen, sub);
            return;
        }
        let profile = self.active_profile();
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
                                    connected: Some(true), identity: label.clone(), routeros_version: version, safe_mode: false,
                                });
                                self.active_session = self.sessions.len() - 1;
                            }
                            self.reset_telemetry();
                            self.sync_active_session_file();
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
                    tab_frame.show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (rr, painter) = ui.allocate_painter(Vec2::new(9.0, 9.0), Sense::hover()); let r = rr.rect;
                            painter.circle_filled(r.center(), if t.pixel { 3.0 } else { 4.0 }, dot_col);
                            if ui.add(egui::Button::new(RichText::new(&s.label).color(if active { p.text } else { p.text_muted })).frame(false)).clicked() {
                                switch_to = Some(i);
                            }
                            if ui.add(egui::Button::new(RichText::new("x").size(t.small_font_size).color(p.text_muted)).frame(false)).on_hover_text("Close this session").clicked() {
                                close_idx = Some(i);
                            }
                        });
                    });
                    ui.add_space(2.0);
                }
                if let Some(i) = switch_to {
                    self.active_session = i;
                    self.sync_active_session_file();
                    self.singletons.clear();
                    self.reset_telemetry();
                    self.reset_ephemeral_screen_state();
                    self.refresh_screen(self.active_screen);
                    self.probe_session(i);
                }
                if let Some(i) = close_idx {
                    self.close_session(i);
                }
                if ui.add(egui::Button::new(RichText::new("+").size(t.font_size + 2.0).color(p.accent)).fill(p.panel_bg).corner_radius(CornerRadius::same(t.radius)).min_size(Vec2::new(28.0, 26.0))).on_hover_text("New session (open login screen)").clicked() {
                    self.open_login_new();
                }
                if ui.add(egui::Button::new(RichText::new("Undo").size(t.small_font_size).color(p.text)).fill(p.panel_bg).corner_radius(CornerRadius::same(t.radius))).on_hover_text("Undo last RouterOS configuration change (/undo)").clicked() {
                    let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
                    self.spawn_cli_action("Undo", "/undo".into(), Some((self.active_screen, sub)));
                }
                if ui.add(egui::Button::new(RichText::new("Redo").size(t.small_font_size).color(p.text)).fill(p.panel_bg).corner_radius(CornerRadius::same(t.radius))).on_hover_text("Redo last undone RouterOS change (/redo)").clicked() {
                    let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
                    self.spawn_cli_action("Redo", "/redo".into(), Some((self.active_screen, sub)));
                }
                if let Some(s) = self.sessions.get_mut(self.active_session) {
                    let sm = s.safe_mode;
                    let sm_fill = if sm { p.warning } else { p.panel_bg };
                    let sm_fg = if sm { Color32::from_rgb(20, 22, 28) } else { p.text };
                    let sm_stroke = if sm { Stroke::new(1.0, p.warning) } else { Stroke::new(t.border_width, p.border) };
                    let sm_label = if sm { "Safe Mode: ON" } else { "Safe Mode" };
                    if ui.add(egui::Button::new(RichText::new(sm_label).size(t.small_font_size).strong().color(sm_fg)).fill(sm_fill).stroke(sm_stroke).corner_radius(CornerRadius::same(t.radius)))
                        .on_hover_text("Safe Mode indicator for this session. When enabled, reminds you changes should be verified; in New Terminal use Ctrl+X to toggle RouterOS CLI safe mode.")
                        .clicked()
                    {
                        s.safe_mode = !s.safe_mode;
                        let now_on = s.safe_mode;
                        self.last_action = if now_on { "Safe Mode badge enabled for active session".into() } else { "Safe Mode badge cleared".into() };
                    }
                }
                if ui.add(egui::Button::new(RichText::new("Agents").size(t.font_size - 0.5).color(p.text)).fill(p.panel_bg).corner_radius(CornerRadius::same(t.radius))).on_hover_text("Detect MCP agents and register WinboxMCP (with backups)").clicked() {
                    self.configure_agent_offer(true);
                }
                if ui.add(egui::Button::new(RichText::new("Chat").size(t.font_size - 0.5).color(if self.chat.open { p.accent } else { p.text })).fill(if self.chat.open { p.selection } else { p.panel_bg }).corner_radius(CornerRadius::same(t.radius))).on_hover_text("Chat integrado com IA e tools do roteador").clicked() {
                    self.chat.toggle();
                    if self.chat.open { self.show_actions = false; }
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
                        if let Some(s) = self.sessions.get(self.active_session) {
                            if !s.routeros_version.is_empty() {
                                badge(ui, &format!("RouterOS {}", s.routeros_version), p.success, p.accent_text, t.pixel, t.border_width);
                                ui.add_space(8.0);
                            }
                            let dot_col = match s.connected { Some(true) => p.success, Some(false) => p.danger, None => p.warning };
                            let (rr, painter) = ui.allocate_painter(Vec2::new(12.0, 12.0), Sense::hover()); let r = rr.rect;
                            painter.circle_filled(r.center(), 4.5, dot_col);
                            ui.label(RichText::new(&s.host).color(p.text).size(t.font_size));
                        }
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
                            let selected = self.active_screen == leaf.screen;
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
        let telemetry_str = {
            let mut parts = Vec::new();
            if let Some(cpu) = self.telemetry_cpu {
                parts.push(format!("CPU {cpu}%"));
            }
            if let (Some(free), Some(total)) = (self.telemetry_mem_free_mb, self.telemetry_mem_total_mb) {
                parts.push(format!("RAM {:.0}/{:.0} MiB", free, total));
            }
            if !self.telemetry_uptime.is_empty() {
                parts.push(format!("Up {}", self.telemetry_uptime));
            }
            parts.join(" | ")
        };
        let frame = Frame::default().fill(p.topbar_bg).inner_margin(Margin::symmetric(10, 3)).stroke(Stroke::new(t.border_width, p.border));
        egui::Panel::bottom("statusbar").exact_size(26.0).resizable(false).frame(frame).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&self.last_action).size(t.small_font_size).color(p.text_muted));
                let avail = ui.available_width();
                if avail > 200.0 {
                    ui.allocate_ui_with_layout(Vec2::new(avail, 20.0), Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new("Live  |  core: RouterManager").size(t.small_font_size).color(p.success));
                        ui.add_space(12.0);
                        let count_label = if matches!(self.active_screen, ScreenKind::Terminal | ScreenKind::Logs) {
                            "live session".to_string()
                        } else if matches!(self.active_screen, ScreenKind::SystemPassword | ScreenKind::SystemExport) {
                            "system tool".to_string()
                        } else if self.active_screen == ScreenKind::ToolCodeMode {
                            "code mode".to_string()
                        } else if diag_kind_for(self.active_screen).is_some() {
                            "diagnostic tool".to_string()
                        } else if singleton_binding_for(self.active_screen, sub).is_some() {
                            "singleton form".to_string()
                        } else if !self.selected_ids.is_empty() {
                            format!("[x] {} selected | {} items", self.selected_ids.len(), count)
                        } else {
                            format!("{count} items")
                        };
                        let right_txt = if telemetry_str.is_empty() {
                            format!("{}   |   {}", count_label, self.active_profile())
                        } else {
                            format!("{}   |   {}   |   {}", telemetry_str, count_label, self.active_profile())
                        };
                        ui.label(RichText::new(right_txt).size(t.small_font_size).color(p.text_muted));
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
                            self.selected_ids.clear();
                            self.selected_row = None;
                            self.ctx_menu = None;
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
            let pane_actions = self.show_actions && !matches!(self.active_screen, ScreenKind::Terminal | ScreenKind::Logs);
            let actions_w = if pane_actions { 165.0 } else { 0.0 };
            Frame::default().fill(p.window_bg).inner_margin(Margin::symmetric(0, 0)).stroke(Stroke::new(t.border_width, p.border)).show(ui, |ui| {
                if pane_actions {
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

    pub fn queue_chat_prompt(&mut self, text: String) {
        self.chat.queue_prompt(text);
    }

    pub fn queue_terminal_command(&mut self, cmd: String) {
        self.term_panel.queue_command(cmd);
    }

    pub fn open_chat_panel(&mut self) {
        self.chat.open = true;
        self.show_actions = false;
    }

    pub fn open_named_screen(&mut self, name: &str) {
        if let Some(screen) = screen_for_named(name) {
            self.open_screen(screen);
        }
    }

    pub fn configure_agent_offer(&mut self, offer_now: bool) {
        let agents = crate::plugplay::detect_agents();
        if offer_now || self.agent_checked.is_empty() {
            self.agent_checked.clear();
            for a in &agents {
                if a.detected {
                    self.agent_checked.insert(a.id.clone(), !a.already_registered || !a.matches_current_exe);
                }
            }
        }
        self.agent_offer = agents;
        if offer_now {
            self.agent_results.clear();
            self.show_agent_setup = true;
        }
    }

    fn render_agent_setup_modal(&mut self, ctx: &egui::Context) {
        if !self.show_agent_setup { return; }
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        let mut open = true;
        let mut close_after = false;
        let mut run_register = false;
        egui::Window::new("MCP agent plug-and-play").order(egui::Order::Foreground).open(&mut open).collapsible(false).resizable(true).default_width(640.0).anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
            ui.label(RichText::new("Detected MCP agents on this machine. Registration writes a timestamped backup before touching any existing config and always uses --stdio.").color(p.text));
            ui.label(RichText::new("Code Mode (router_search_api + router_execute_code) is ALWAYS available for every agent.").color(p.success).size(t.small_font_size));
            let exe_disp = std::env::current_exe().map(|e| e.display().to_string()).unwrap_or_else(|_| "winbox-mcp".into());
            ui.label(RichText::new(format!("Binary registered: {exe_disp}")).color(p.text_muted).size(t.small_font_size));
            ui.add_space(8.0);
            let detected: Vec<_> = self.agent_offer.iter().filter(|a| a.detected).cloned().collect();
            if detected.is_empty() {
                ui.label(RichText::new("No MCP agents detected (Kimi Code, Claude Code, Codex, Cursor, Antigravity (agy)).").color(p.warning));
            }
            for agent in &detected {
                let mut checked = self.agent_checked.get(&agent.id).copied().unwrap_or(false);
                let state = if !agent.already_registered {
                    "not registered yet".to_string()
                } else if !agent.matches_current_exe {
                    let old = agent.registered_command.as_deref().unwrap_or("other binary");
                    format!("outdated binary ({old}) - check to update")
                } else {
                    "up to date (Code Mode active)".to_string()
                };
                if ui.checkbox(&mut checked, RichText::new(format!("{}  [{}]", agent.label, state)).color(p.text).size(t.font_size)).changed() {
                    self.agent_checked.insert(agent.id.clone(), checked);
                }
                ui.label(RichText::new(format!("    {}", agent.config_path.display())).color(p.text_muted).size(t.small_font_size));
            }
            if !self.agent_results.is_empty() {
                ui.separator();
                ui.label(RichText::new("Resultado deste registro (o modal continua aberto para conferencia):").strong().color(p.accent).size(t.small_font_size));
                for line in &self.agent_results {
                    ui.add(egui::Label::new(RichText::new(line).color(if line.contains("ERROR") { p.danger } else { p.success }).size(t.small_font_size)).wrap());
                }
            }
            ui.separator();
            ui.checkbox(
                &mut self.agents_register_code_mode,
                RichText::new("Compact mode (--code-mode: expose ONLY the 2 Code Mode tools; unchecked = all 32 tools)")
                    .color(p.text)
                    .size(t.small_font_size),
            );
            ui.add_space(4.0);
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
                    match crate::plugplay::register_agent_with_options(
                        info,
                        &exe,
                        &cfg,
                        crate::plugplay::RegisterOptions { code_mode: self.agents_register_code_mode },
                    ) {
                        Ok(out) => {
                            let backup = out.backup_path.map(|b| b.display().to_string()).unwrap_or_else(|| "new file (no previous config)".into());
                            results.push(format!("{}: OK ({}) | backup: {}", out.label, out.config_path.display(), backup));
                        }
                        Err(e) => results.push(format!("{}: ERROR {}", info.label, e)),
                    }
                }
            }
            self.agent_results = results;
            self.agent_offer = crate::plugplay::detect_agents();
            self.last_action = format!("Agent registration finished ({} result line(s)); backup saved.", self.agent_results.len());
        }
        if !open || close_after { self.show_agent_setup = false; }
    }

    fn current_selected_ids_vec(&self) -> Option<Vec<Json>> {
        let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
        let data = self.data.get(&(self.active_screen, sub))?;
        let ids: Vec<Json> = data.rows.iter().filter_map(|r| {
            let n: u64 = r.get("id")?.trim().parse().ok()?;
            if self.selected_ids.contains(&n) { crud_dialog::id_to_json(&n.to_string()) } else { None }
        }).collect();
        if ids.is_empty() { None } else { Some(ids) }
    }

    fn remove_selected_flow(&mut self) {
        let Some(ids) = self.current_selected_ids_vec() else { return; };
        let summary = if ids.len() == 1 {
            let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
            let name = self.data.get(&(self.active_screen, sub)).and_then(|d| {
                d.rows.iter().find(|r| r.get("id").and_then(|s| s.trim().parse::<u64>().ok()).map(|n| ids[0] == json!(n)).unwrap_or(false)).and_then(|r| r.get("name").or_else(|| r.get("address")).or_else(|| r.get("chain")).cloned())
            });
            match name { Some(n) if !n.is_empty() => format!("\"{n}\""), _ => format!("item {}", ids[0]) }
        } else {
            format!("{} selected items", ids.len())
        };
        self.start_remove_flow(ids, summary, false);
    }

    fn open_comment_for_selected(&mut self) {
        let Some(ids) = self.current_selected_ids_vec() else { return; };
        let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
        let Some((_, path, _)) = map_binding_for(self.active_screen, sub) else { return; };
        let initial = self.data.get(&(self.active_screen, sub)).and_then(|d| {
            d.rows.iter().find(|r| r.get("id").and_then(|s| s.trim().parse::<u64>().ok()).map(|n| ids[0] == json!(n)).unwrap_or(false)).and_then(|r| r.get("comment").cloned())
        }).unwrap_or_default();
        self.comment_dialog = Some(CommentDialogState { ids, path, text: initial.clone(), initial, busy: false, error: None });
    }

    fn selected_row_data(&self) -> Option<BTreeMap<String, String>> {
        let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
        let data = self.data.get(&(self.active_screen, sub))?;
        data.rows.iter().find(|r| {
            r.get("id").and_then(|s| s.trim().parse::<u64>().ok()).map(|n| self.selected_ids.contains(&n)).unwrap_or(false)
        }).cloned().or_else(|| self.selected_row.and_then(|i| data.rows.get(i).cloned()))
    }

    fn open_properties_for_first_selected(&mut self) {
        if let Some(row) = self.selected_row_data() {
            self.open_crud_properties(&row);
        }
    }

    fn render_crud_overlays(&mut self, ctx: &egui::Context) {
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        let screen = self.active_screen;
        let sub = self.subtabs.get(&screen).copied().unwrap_or(0);

        if let Some(mut dlg) = self.crud_dialog.take() {
            let mut suggestions: HashMap<String, Vec<String>> = HashMap::new();
            for (k, opts) in &self.dynamic_opts {
                let entry = suggestions.entry(k.clone()).or_default();
                for opt in opts {
                    if !entry.contains(opt) {
                        entry.push(opt.clone());
                    }
                }
            }
            if screen == ScreenKind::IpFirewall {
                let nat = sub == 1;
                suggestions.entry("chain".into()).or_insert_with(|| if nat { vec!["srcnat".into(), "dstnat".into()] } else { vec!["input".into(), "forward".into(), "output".into()] });
                suggestions.entry("action".into()).or_insert_with(|| if nat { vec!["masquerade".into(), "src-nat".into(), "dst-nat".into(), "accept".into(), "return".into()] } else { vec!["accept".into(), "drop".into(), "reject".into(), "fasttrack-connection".into(), "return".into(), "passthrough".into()] });
            }
            if let Some(idata) = self.data.get(&(ScreenKind::Interfaces, 0)) {
                let names: Vec<String> = idata.rows.iter().filter_map(|r| r.get("name").cloned()).filter(|s| !s.is_empty()).collect();
                if !names.is_empty() {
                    for k in ["in_interface", "out_interface"] {
                        let entry = suggestions.entry(k.to_string()).or_default();
                        for n in &names {
                            if !entry.contains(n) { entry.push(n.clone()); }
                        }
                    }
                }
            }
            let action = dlg.render(ctx, &p, &t, &suggestions);
            let close = dlg.should_close;
            if !close { self.crud_dialog = Some(dlg); }
            if let CrudDialogAction::Save { keep_open, payload } = action {
                self.spawn_dialog_save(keep_open, payload);
            }
        }

        if let Some(mut state) = self.confirm_remove.take() {
            let mut skip = self.skip_remove_confirm;
            let (confirmed, cancelled) = crud_dialog::render_confirm_remove(ctx, &p, &t, &mut state, &mut skip);
            self.skip_remove_confirm = skip;
            if confirmed {
                self.confirm_remove = Some(state);
                self.execute_remove();
            } else if !cancelled {
                self.confirm_remove = Some(state);
            }
        }

        if let Some(mut state) = self.comment_dialog.take() {
            let (apply, cancel) = crud_dialog::render_comment_dialog(ctx, &p, &t, &mut state);
            if apply {
                let text = state.text.clone();
                self.spawn_map_update(state.ids.clone(), json!({"comment": text}), "Comment".into(), false);
            } else if !cancel {
                self.comment_dialog = Some(state);
            }
        }

        if self.show_backup_modal {
            let mut open = true;
            let mut close_modal = false;
            let mut do_save = false;
            egui::Window::new("Create Router Backup")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .default_width(380.0)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.label(RichText::new("Save a full router backup (.backup) in router flash/files.").color(p.text));
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Name:").color(p.text));
                        ui.add(egui::TextEdit::singleline(&mut self.backup_name).desired_width(240.0));
                    });
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Password (optional):").color(p.text));
                        ui.add(egui::TextEdit::singleline(&mut self.backup_password).password(true).desired_width(180.0));
                    });
                    ui.separator();
                    ui.horizontal(|ui| {
                        if ui.add(egui::Button::new(RichText::new("Save Backup").color(p.accent_text)).fill(p.accent).corner_radius(CornerRadius::same(t.radius))).clicked() {
                            do_save = true;
                        }
                        if ui.button("Cancel").clicked() { close_modal = true; }
                    });
                });
            if do_save {
                match build_backup_save_cmd(&self.backup_name, &self.backup_password) {
                    Ok(cmd) => {
                        self.spawn_cli_action("Backup Save", cmd, Some((ScreenKind::Files, 0)));
                        self.backup_password.clear();
                        close_modal = true;
                    }
                    Err(e) => {
                        self.toast = Some((format!("Erro: {e}"), true, Instant::now()));
                    }
                }
            }
            if !open || close_modal {
                self.show_backup_modal = false;
            }
        }

        if let Some(fname) = self.restore_confirm_file.clone() {
            let mut open = true;
            let mut close_modal = false;
            let mut do_restore = false;
            egui::Window::new("Restore Router Backup")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .default_width(400.0)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.label(RichText::new(format!("Restore router configuration from '{fname}'? The router may reboot to apply the backup.")).color(p.warning));
                    ui.separator();
                    ui.horizontal(|ui| {
                        if ui.add(egui::Button::new(RichText::new("Restore").color(Color32::WHITE)).fill(p.danger).corner_radius(CornerRadius::same(t.radius))).clicked() {
                            do_restore = true;
                        }
                        if ui.button("Cancel").clicked() { close_modal = true; }
                    });
                });
            if do_restore {
                match build_backup_load_cmd(&fname) {
                    Ok(cmd) => {
                        self.spawn_cli_action("Backup Restore", cmd, Some((ScreenKind::Files, 0)));
                        close_modal = true;
                    }
                    Err(e) => {
                        self.toast = Some((format!("Erro: {e}"), true, Instant::now()));
                    }
                }
            }
            if !open || close_modal {
                self.restore_confirm_file = None;
            }
        }

        if let Some(pa) = self.power_confirm {
            let mut open = true;
            let mut close_modal = false;
            let mut do_power = false;
            let verb = match pa {
                PowerAction::Reboot => "Reboot",
                PowerAction::Shutdown => "Shutdown",
            };
            egui::Window::new("Confirmation needed")
                .open(&mut open)
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .default_width(380.0)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.label(RichText::new(format!("{verb} router '{}' now? Active connections will be dropped.", self.active_profile())).color(p.danger).strong());
                    ui.separator();
                    ui.horizontal(|ui| {
                        if ui.add(egui::Button::new(RichText::new("OK").color(Color32::WHITE)).fill(p.danger).corner_radius(CornerRadius::same(t.radius)).min_size(Vec2::new(72.0, 26.0))).clicked() {
                            do_power = true;
                        }
                        if ui.add(egui::Button::new("Cancel").min_size(Vec2::new(72.0, 26.0))).clicked() {
                            close_modal = true;
                        }
                    });
                });
            if do_power {
                let cmd = match pa {
                    PowerAction::Reboot => 5,
                    PowerAction::Shutdown => 6,
                };
                self.spawn_doit_action(verb, vec![24], cmd, Vec::new(), None);
                close_modal = true;
            }
            if !open || close_modal {
                self.power_confirm = None;
            }
        }

        if let Some((pos, row_idx)) = self.ctx_menu {
            let row = self.data.get(&(screen, sub)).and_then(|d| d.rows.get(row_idx)).cloned();
            if let Some(row) = row {
                let can_m2 = map_binding_for(screen, sub).is_some() && row.get("id").is_some();
                let mut menu_act: Option<&str> = None;
                let iface_name = row.get("name").cloned().unwrap_or_default();
                let ping_ip = row.get("address")
                    .or_else(|| row.get("active_address"))
                    .or_else(|| row.get("ip"))
                    .map(|s| strip_cidr_prefix(s))
                    .unwrap_or_default();
                let script_name = row.get("name").cloned().unwrap_or_default();
                #[allow(deprecated)]
                egui::Area::new(egui::Id::new("wb_table_ctx_menu")).fixed_pos(pos).order(egui::Order::Foreground).show(ctx, |ui| {
                    Frame::default().fill(p.panel_bg).stroke(Stroke::new(1.0, p.accent)).corner_radius(CornerRadius::same(t.radius)).inner_margin(Margin::symmetric(6, 6)).show(ui, |ui| {
                        ui.set_min_width(180.0);
                        if ui.add_enabled(can_m2, egui::Button::new("Properties").frame(false)).clicked() { menu_act = Some("props"); }
                        if ui.add_enabled(can_m2, egui::Button::new("Comment").frame(false)).clicked() { menu_act = Some("comment"); }
                        ui.separator();
                        if ui.add_enabled(can_m2, egui::Button::new("Enable").frame(false)).clicked() { menu_act = Some("enable"); }
                        if ui.add_enabled(can_m2, egui::Button::new("Disable").frame(false)).clicked() { menu_act = Some("disable"); }
                        if ui.add_enabled(can_m2, egui::Button::new(RichText::new("Remove").color(p.danger)).frame(false)).clicked() { menu_act = Some("remove"); }
                        if screen == ScreenKind::Interfaces && !iface_name.is_empty() {
                            ui.separator();
                            if ui.add(egui::Button::new("Traffic Graph").frame(false)).clicked() { menu_act = Some("traffic_graph"); }
                            if ui.add(egui::Button::new("Torch").frame(false)).clicked() { menu_act = Some("torch"); }
                            if ui.add_enabled(can_m2, egui::Button::new("Reset Counters").frame(false)).clicked() { menu_act = Some("reset_counters"); }
                        } else if matches!(screen, ScreenKind::IpAddresses | ScreenKind::IpArp | ScreenKind::DhcpLeases | ScreenKind::Neighbors) && !ping_ip.is_empty() {
                            ui.separator();
                            if ui.add(egui::Button::new("Ping").frame(false)).clicked() { menu_act = Some("ping"); }
                            if ui.add(egui::Button::new("Traceroute").frame(false)).clicked() { menu_act = Some("traceroute"); }
                        } else if screen == ScreenKind::SystemScripts && sub == 0 && !script_name.is_empty() {
                            ui.separator();
                            if ui.add(egui::Button::new("Run Script").frame(false)).clicked() { menu_act = Some("run_script"); }
                        }
                        if supports_reset_counters(screen, sub) {
                            ui.separator();
                            if ui.add_enabled(can_m2, egui::Button::new("Reset Counters").frame(false)).clicked() {
                                menu_act = Some("reset_counters_m2");
                            }
                        }
                        if screen == ScreenKind::DhcpLeases && sub == 0 {
                            ui.separator();
                            if ui.add_enabled(can_m2, egui::Button::new("Make Static").frame(false)).clicked() {
                                menu_act = Some("make_static");
                            }
                        }
                        if screen == ScreenKind::IpDhcpClient && sub == 0 {
                            ui.separator();
                            if ui.add_enabled(can_m2, egui::Button::new("Renew").frame(false)).clicked() {
                                menu_act = Some("dhcp_renew");
                            }
                            if ui.add_enabled(can_m2, egui::Button::new("Release").frame(false)).clicked() {
                                menu_act = Some("dhcp_release");
                            }
                        }
                        ui.separator();
                        if ui.add(egui::Button::new("Table settings (Columns)").frame(false)).clicked() { menu_act = Some("columns"); }
                    });
                });
                match menu_act {
                    Some("props") => { self.ctx_menu = None; self.open_crud_properties(&row); }
                    Some("comment") => { self.ctx_menu = None; self.selected_ids.clear(); if let Some(id) = row.get("id").and_then(|s| s.trim().parse::<u64>().ok()) { self.selected_ids.insert(id); } self.open_comment_for_selected(); }
                    Some("enable") => { self.ctx_menu = None; self.selected_ids.clear(); if let Some(id) = row.get("id").and_then(|s| s.trim().parse::<u64>().ok()) { self.selected_ids.insert(id); } if let Some(ids) = self.current_selected_ids_vec() { self.spawn_map_update(ids, json!({"disabled": false}), "Enable".into(), false); } }
                    Some("disable") => { self.ctx_menu = None; self.selected_ids.clear(); if let Some(id) = row.get("id").and_then(|s| s.trim().parse::<u64>().ok()) { self.selected_ids.insert(id); } if let Some(ids) = self.current_selected_ids_vec() { self.spawn_map_update(ids, json!({"disabled": true}), "Disable".into(), false); } }
                    Some("remove") => { self.ctx_menu = None; self.selected_ids.clear(); if let Some(id) = row.get("id").and_then(|s| s.trim().parse::<u64>().ok()) { self.selected_ids.insert(id); } self.remove_selected_flow(); }
                    Some("traffic_graph") => {
                        self.ctx_menu = None;
                        self.traffic_graph.select_interface(&iface_name);
                        self.subtabs.insert(ScreenKind::Interfaces, 6);
                        self.open_screen(ScreenKind::Interfaces);
                    }
                    Some("torch") => {
                        self.ctx_menu = None;
                        let profile = self.active_profile();
                        self.open_screen(ScreenKind::ToolTorch);
                        self.tools_panel.prefill_and_start(DiagToolKind::Torch, iface_name, self.manager.clone(), &self.rt, profile);
                    }
                    Some("reset_counters") => {
                        self.ctx_menu = None;
                        if let Some(id) = row.get("id").and_then(|s| s.trim().parse::<u64>().ok()) {
                            let fields = vec![Field::new(STD_ID, Value::auto_uint(id))];
                            self.spawn_doit_action("Reset Counters", vec![20, 0], 10, fields, Some((ScreenKind::Interfaces, sub)));
                        }
                    }
                    Some("ping") => {
                        self.ctx_menu = None;
                        let profile = self.active_profile();
                        self.open_screen(ScreenKind::ToolPing);
                        self.tools_panel.prefill_and_start(DiagToolKind::Ping, ping_ip, self.manager.clone(), &self.rt, profile);
                    }
                    Some("traceroute") => {
                        self.ctx_menu = None;
                        let profile = self.active_profile();
                        self.open_screen(ScreenKind::ToolTraceroute);
                        self.tools_panel.prefill_and_start(DiagToolKind::Traceroute, ping_ip, self.manager.clone(), &self.rt, profile);
                    }
                    Some("run_script") => {
                        self.ctx_menu = None;
                        match build_script_run_cmd(&script_name) {
                            Ok(cmd) => self.spawn_cli_action("Run Script", cmd, Some((ScreenKind::SystemScripts, 0))),
                            Err(e) => self.toast = Some((format!("Erro: {e}"), true, Instant::now())),
                        }
                    }
                    Some("reset_counters_m2") => {
                        self.ctx_menu = None;
                        if let (Some(id), Some((_, path, _))) = (
                            row.get("id").and_then(|s| s.trim().parse::<u64>().ok()),
                            map_binding_for(screen, sub),
                        ) {
                            self.spawn_reset_counters(path, Some(vec![id]), screen, sub);
                        }
                    }
                    Some("make_static") => {
                        self.ctx_menu = None;
                        if let Some(id) = row.get("id").and_then(|s| s.trim().parse::<u64>().ok()) {
                            self.spawn_dhcp_lease_make_static(vec![id]);
                        }
                    }
                    Some("dhcp_renew") => {
                        self.ctx_menu = None;
                        if let Some(id) = row.get("id").and_then(|s| s.trim().parse::<u64>().ok()) {
                            self.spawn_dhcp_client_action(vec![id], true);
                        }
                    }
                    Some("dhcp_release") => {
                        self.ctx_menu = None;
                        if let Some(id) = row.get("id").and_then(|s| s.trim().parse::<u64>().ok()) {
                            self.spawn_dhcp_client_action(vec![id], false);
                        }
                    }
                    Some("columns") => { self.ctx_menu = None; self.show_columns_popup = true; }
                    _ => {}
                }
            } else {
                self.ctx_menu = None;
            }
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) { self.ctx_menu = None; }
        }

        let toast_expired = self.toast.as_ref().map(|t| t.2.elapsed() > Duration::from_millis(5500)).unwrap_or(false);
        if toast_expired { self.toast = None; }
        if let Some((msg, is_err, _)) = self.toast.clone() {
            let mut close_toast = false;
            #[allow(deprecated)]
            egui::Area::new(egui::Id::new("wb_toast_overlay")).anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-14.0, -34.0)).order(egui::Order::Foreground).show(ctx, |ui| {
                Frame::default().fill(p.topbar_bg).stroke(Stroke::new(1.2, if is_err { p.danger } else { p.success })).corner_radius(CornerRadius::same(t.radius)).inner_margin(Margin::symmetric(10, 7)).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(msg.chars().take(110).collect::<String>()).color(if is_err { p.danger } else { p.success }).size(t.small_font_size).strong());
                        if ui.small_button("x").clicked() { close_toast = true; }
                    });
                });
            });
            if close_toast { self.toast = None; }
        }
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
        if matches!(self.active_screen, ScreenKind::Terminal | ScreenKind::Logs) {
            let profile = self.active_profile();
            let mgr = self.manager.clone();
            Frame::default().fill(p.panel_bg).inner_margin(Margin::symmetric(8, 4)).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| self.term_panel.render_controls(ui, &profile, &mgr, &p, &t));
            });
            return;
        }
        let screen = self.active_screen;
        let sub = self.subtabs.get(&screen).copied().unwrap_or(0);
        if screen == ScreenKind::Interfaces && sub == 6 {
            Frame::default().fill(p.panel_bg).inner_margin(Margin::symmetric(8, 4)).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Live Interface Traffic (WinBox M2)").strong().color(p.text));
                    ui.separator();
                    if ui.add(egui::Button::new(if self.show_actions { "Actions <" } else { "Actions >" }).frame(false)).clicked() {
                        self.show_actions = !self.show_actions;
                    }
                });
            });
            return;
        }
        if diag_kind_for(screen).is_some() {
            Frame::default().fill(p.panel_bg).inner_margin(Margin::symmetric(8, 4)).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("Diagnostic Tool: {}", screen.title())).strong().color(p.text));
                    ui.separator();
                    if ui.add(egui::Button::new(if self.show_actions { "Actions <" } else { "Actions >" }).frame(false)).clicked() {
                        self.show_actions = !self.show_actions;
                    }
                });
            });
            return;
        }
        if screen == ScreenKind::ToolCodeMode {
            Frame::default().fill(p.panel_bg).inner_margin(Margin::symmetric(8, 4)).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Tool: Code Mode").strong().color(p.text));
                    ui.separator();
                    if ui.add(egui::Button::new(if self.show_actions { "Actions <" } else { "Actions >" }).frame(false)).clicked() {
                        self.show_actions = !self.show_actions;
                    }
                });
            });
            return;
        }
        if matches!(screen, ScreenKind::SystemPassword | ScreenKind::SystemExport) {
            Frame::default().fill(p.panel_bg).inner_margin(Margin::symmetric(8, 4)).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("System: {}", screen.title())).strong().color(p.text));
                    ui.separator();
                    if ui.add(egui::Button::new(if self.show_actions { "Actions <" } else { "Actions >" }).frame(false)).clicked() {
                        self.show_actions = !self.show_actions;
                    }
                    if (screen == ScreenKind::SystemPassword && self.pw_busy)
                        || (screen == ScreenKind::SystemExport && self.export_busy)
                    {
                        ui.spinner();
                        ui.label(RichText::new("Working...").color(p.text_muted).size(t.small_font_size));
                    }
                });
            });
            return;
        }
        if singleton_binding_for(screen, sub).is_some() {
            let loading = self.singletons.get(&(screen, sub)).map(|sp| sp.loading || sp.saving).unwrap_or(false);
            Frame::default().fill(p.panel_bg).inner_margin(Margin::symmetric(8, 4)).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.add(egui::Button::new(RichText::new("Refresh").color(p.text)).fill(p.window_bg).corner_radius(CornerRadius::same(t.radius))).clicked() {
                        self.refresh_screen(screen);
                    }
                    ui.separator();
                    if ui.add(egui::Button::new(if self.show_actions { "Actions <" } else { "Actions >" }).frame(false)).clicked() {
                        self.show_actions = !self.show_actions;
                    }
                    if loading {
                        ui.spinner();
                        ui.label(RichText::new("Loading...").color(p.text_muted).size(t.small_font_size));
                    }
                });
            });
            return;
        }
        let can_m2 = map_binding_for(screen, sub).is_some();
        let has_sel = !self.selected_ids.is_empty();
        let can_act = can_m2 && has_sel && !self.crud_busy;
        let sel_row = self.selected_row_data();
        Frame::default().fill(p.panel_bg).inner_margin(Margin::symmetric(8, 4)).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let mut primary = ui.add_enabled(can_m2, egui::Button::new(RichText::new("+ New").color(p.accent_text)).fill(p.accent).stroke(Stroke::NONE).corner_radius(CornerRadius::same(t.radius)));
                if !can_m2 { primary = primary.on_hover_text("New via M2 not available on this tab"); }
                if primary.clicked() { self.open_crud_new(); }
                if ui.add(egui::Button::new(RichText::new("Refresh").color(p.text)).fill(p.window_bg).corner_radius(CornerRadius::same(t.radius))).clicked() {
                    self.refresh_screen(screen);
                }
                ui.separator();
                if ui.add_enabled(can_act, egui::Button::new("Enable")).on_hover_text("Enable selected items (Ctrl+click selects multiple)").clicked() {
                    if let Some(ids) = self.current_selected_ids_vec() { self.spawn_map_update(ids, json!({"disabled": false}), "Enable".into(), false); }
                }
                if ui.add_enabled(can_act, egui::Button::new("Disable")).on_hover_text("Disable selected items").clicked() {
                    if let Some(ids) = self.current_selected_ids_vec() { self.spawn_map_update(ids, json!({"disabled": true}), "Disable".into(), false); }
                }
                if ui.add_enabled(can_act, egui::Button::new(RichText::new("Remove").color(if can_act { p.danger } else { p.disabled }))).on_hover_text("Delete selected items (asks confirmation)").clicked() {
                    self.remove_selected_flow();
                }
                if ui.add_enabled(can_act, egui::Button::new("Comment")).on_hover_text("Set comment on selected items").clicked() {
                    self.open_comment_for_selected();
                }
                if screen == ScreenKind::IpDns && sub == 2 {
                    ui.separator();
                    if ui.button("Flush Cache").on_hover_text("Flush DNS cache (/ip dns cache flush)").clicked() {
                        self.spawn_cli_action("Flush DNS Cache", "/ip dns cache flush".into(), Some((ScreenKind::IpDns, 2)));
                    }
                } else if screen == ScreenKind::Files {
                    ui.separator();
                    if ui.button("Backup...").on_hover_text("Create a .backup file on the router").clicked() {
                        self.show_backup_modal = true;
                    }
                    let sel_name = sel_row.as_ref().and_then(|r| r.get("name")).cloned().unwrap_or_default();
                    let can_file = !sel_name.is_empty();
                    if ui.add_enabled(can_file, egui::Button::new("Restore...")).on_hover_text("Restore router from selected .backup file").clicked() {
                        self.restore_confirm_file = Some(sel_name.clone());
                    }
                    if ui.add_enabled(can_file, egui::Button::new("Download")).on_hover_text("Download selected file to ~/.winbox-mcp/downloads/").clicked() {
                        self.spawn_download_file(sel_name);
                    }
                    if ui.button("Export .rsc").on_hover_text("Open System -> Export Config (.rsc)").clicked() {
                        self.open_screen(ScreenKind::SystemExport);
                    }
                } else if screen == ScreenKind::SystemScripts && sub == 0 {
                    ui.separator();
                    let script_name = sel_row.as_ref().and_then(|r| r.get("name")).cloned().unwrap_or_default();
                    if ui.add_enabled(!script_name.is_empty(), egui::Button::new("Run Script")).on_hover_text("Execute selected script on router").clicked() {
                        match build_script_run_cmd(&script_name) {
                            Ok(cmd) => self.spawn_cli_action("Run Script", cmd, Some((ScreenKind::SystemScripts, 0))),
                            Err(e) => self.toast = Some((format!("Erro: {e}"), true, Instant::now())),
                        }
                    }
                } else if screen == ScreenKind::DhcpLeases && sub == 0 {
                    ui.separator();
                    let ids: Vec<u64> = self.selected_ids.iter().copied().collect();
                    if ui.add_enabled(!ids.is_empty() && !self.crud_busy, egui::Button::new("Make Static"))
                        .on_hover_text("Convert selected dynamic DHCP lease(s) to static")
                        .clicked()
                    {
                        self.spawn_dhcp_lease_make_static(ids);
                    }
                } else if screen == ScreenKind::IpDhcpClient && sub == 0 {
                    ui.separator();
                    let ids: Vec<u64> = self.selected_ids.iter().copied().collect();
                    let can_dhcp = !ids.is_empty() && !self.crud_busy;
                    if ui.add_enabled(can_dhcp, egui::Button::new("Renew"))
                        .on_hover_text("Renew selected DHCP client(s)")
                        .clicked()
                    {
                        self.spawn_dhcp_client_action(ids.clone(), true);
                    }
                    if ui.add_enabled(can_dhcp, egui::Button::new("Release"))
                        .on_hover_text("Release selected DHCP client(s)")
                        .clicked()
                    {
                        self.spawn_dhcp_client_action(ids, false);
                    }
                }
                if supports_reset_counters(screen, sub) {
                    ui.separator();
                    let ids: Vec<u64> = self.selected_ids.iter().copied().collect();
                    if ui.add_enabled(!ids.is_empty() && !self.crud_busy, egui::Button::new("Reset Counters"))
                        .on_hover_text("Reset counters on selected items")
                        .clicked()
                    {
                        if let Some((_, path, _)) = map_binding_for(screen, sub) {
                            self.spawn_reset_counters(path, Some(ids), screen, sub);
                        }
                    }
                    if ui.add_enabled(!self.crud_busy, egui::Button::new("Reset All Counters"))
                        .on_hover_text("Reset counters on all items in this table")
                        .clicked()
                    {
                        if let Some((_, path, _)) = map_binding_for(screen, sub) {
                            self.spawn_reset_counters(path, None, screen, sub);
                        }
                    }
                }
                ui.separator();
                let f = self.filter.entry(screen).or_default();
                ui.add(egui::TextEdit::singleline(f).hint_text("Filter table...").desired_width(160.0).font(egui::FontId::proportional(t.font_size)));
                if ui.add(egui::Button::new("Clear").frame(false)).clicked() { f.clear(); }
                let cols = self.data.get(&(screen, sub)).map(|d| d.columns.clone()).unwrap_or_default();
                let cur_fcol = self.filter_column.get(&screen).and_then(|o| o.clone());
                let fcol_label = cur_fcol.clone().unwrap_or_else(|| "All cols".into());
                egui::ComboBox::from_id_salt(("filter_col_combo", screen))
                    .selected_text(RichText::new(fcol_label).size(t.small_font_size).color(p.text_muted))
                    .show_ui(ui, |ui| {
                        if ui.selectable_label(cur_fcol.is_none(), "All columns").clicked() { self.filter_column.insert(screen, None); }
                        for c in cols.iter().take(30) {
                            if ui.selectable_label(cur_fcol.as_deref() == Some(c.as_str()), pretty_label(c)).clicked() { self.filter_column.insert(screen, Some(c.clone())); }
                        }
                    });
                ui.separator();
                if ui.button("Columns").on_hover_text("Configure visible columns").clicked() {
                    self.show_columns_popup = !self.show_columns_popup;
                }
                if ui.add(egui::Button::new(if self.show_actions { "Actions <" } else { "Actions >" }).frame(false)).clicked() {
                    self.show_actions = !self.show_actions;
                }
                if self.loading.contains(&(screen, sub)) || self.crud_busy {
                    ui.spinner();
                    ui.label(RichText::new(if self.crud_busy { "Writing..." } else { "Loading..." }).color(p.text_muted).size(t.small_font_size));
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
            let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
            let is_custom_screen = matches!(self.active_screen, ScreenKind::SystemPassword | ScreenKind::SystemExport | ScreenKind::ToolCodeMode);
            if singleton_binding_for(self.active_screen, sub).is_none() && diag_kind_for(self.active_screen).is_none() && !is_custom_screen {
                if map_binding_for(self.active_screen, sub).is_some() {
                    if ui.button("New item...").clicked() { self.open_crud_new(); }
                    let can_edit = !self.selected_ids.is_empty() && !self.crud_busy;
                    if ui.add_enabled(can_edit, egui::Button::new("Properties")).on_hover_text("Edit selected item (or double-click a row)").clicked() {
                        self.open_properties_for_first_selected();
                    }
                    ui.add_space(6.0);
                }
                if ui.button("Reload table").clicked() { self.refresh_screen(self.active_screen); }
                if ui.button("Clear filter").clicked() { self.filter.insert(self.active_screen, String::new()); }
                if !self.selected_ids.is_empty() {
                    if ui.button("Clear selection").clicked() { self.selected_ids.clear(); self.selected_row = None; }
                }
            } else if singleton_binding_for(self.active_screen, sub).is_some() {
                if ui.button("Reload form").clicked() { self.refresh_screen(self.active_screen); }
            }
            if is_system_screen(self.active_screen) {
                ui.add_space(10.0);
                ui.label(RichText::new("Power").color(p.text_muted).size(t.small_font_size));
                if ui.add(egui::Button::new(RichText::new("Reboot...").color(p.warning))).clicked() {
                    self.power_confirm = Some(PowerAction::Reboot);
                }
                if ui.add(egui::Button::new(RichText::new("Shutdown...").color(p.danger))).clicked() {
                    self.power_confirm = Some(PowerAction::Shutdown);
                }
            }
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
        if matches!(self.active_screen, ScreenKind::Terminal | ScreenKind::Logs) {
            let profile = self.active_profile();
            self.term_panel.render_body(ui, &profile, &self.manager, &p, &t);
            return;
        }
        if self.active_screen == ScreenKind::Interfaces && sub == 6 {
            let profile = self.active_profile();
            self.traffic_graph.render(ui, self.manager.clone(), &self.rt, &profile, &p, &t);
            return;
        }
        if let Some(kind) = diag_kind_for(self.active_screen) {
            let profile = self.active_profile();
            let mut known_ifaces: Vec<String> = self.data
                .get(&(ScreenKind::Interfaces, 0))
                .map(|d| d.rows.iter().filter_map(|r| r.get("name").cloned()).filter(|s| !s.is_empty()).collect())
                .unwrap_or_default();
            if known_ifaces.is_empty() {
                known_ifaces.push("ether1".to_string());
            }
            self.tools_panel.set_kind(kind);
            self.tools_panel.render(ui, self.manager.clone(), &self.rt, &profile, &known_ifaces, &p, &t);
            if self.tools_panel.active_kind != kind {
                self.open_screen(screen_for_diag(self.tools_panel.active_kind));
            }
            return;
        }
        if self.active_screen == ScreenKind::ToolCodeMode {
            let profile = self.active_profile();
            self.code_mode_panel.render(ui, self.manager.clone(), self.rt.clone(), &profile, &p, &t);
            return;
        }
        if self.active_screen == ScreenKind::SystemPassword {
            self.render_password_screen(ui);
            return;
        }
        if self.active_screen == ScreenKind::SystemExport {
            self.render_export_screen(ui);
            return;
        }
        if let Some((title, path, cache_label)) = singleton_binding_for(self.active_screen, sub) {
            if self.active_screen == ScreenKind::SystemResources {
                self.render_resources_telemetry_header(ui, &p, &t);
            }
            let extra = if self.active_screen == ScreenKind::SystemPackages && sub == 1 {
                Some("Check Now")
            } else {
                None
            };
            let panel = self.singletons.entry(key).or_insert_with(|| SingletonPanel::new(title, path, cache_label));
            let action = panel.render(ui, &p, &t, extra);
            match action {
                SingletonAction::Save(payload) => self.save_singleton(self.active_screen, sub, payload),
                SingletonAction::Refresh => self.fetch_singleton(self.active_screen, sub),
                SingletonAction::ExtraAction => {
                    if self.active_screen == ScreenKind::SystemPackages && sub == 1 {
                        self.spawn_doit_action(
                            "Check For Updates",
                            vec![24, 24],
                            1,
                            vec![],
                            Some((ScreenKind::SystemPackages, 1)),
                        );
                    }
                }
                SingletonAction::None => {}
            }
            return;
        }
        if self.show_columns_popup {
            self.render_column_picker(ui);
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

    fn render_password_screen(&mut self, ui: &mut Ui) {
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        Frame::default()
            .fill(p.panel_bg)
            .stroke(Stroke::new(t.border_width, p.border))
            .corner_radius(CornerRadius::same(t.radius))
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.set_max_width(480.0);
                ui.label(RichText::new("Change Router Password").strong().size(t.font_size + 2.0).color(p.text));
                ui.label(
                    RichText::new(format!(
                        "Update the password for the current active session ({}). Passwords are kept in memory only until submitted.",
                        self.active_profile()
                    ))
                    .size(t.small_font_size)
                    .color(p.text_muted),
                );
                ui.add_space(12.0);

                let label_w = 130.0;
                let field_w = 240.0;
                ui.horizontal(|ui| {
                    let (lr, _) = ui.allocate_exact_size(Vec2::new(label_w, 24.0), Sense::hover());
                    ui.painter().text(lr.right_center(), Align2::RIGHT_CENTER, "Old password:", egui::FontId::proportional(t.font_size), p.text);
                    ui.add(egui::TextEdit::singleline(&mut self.pw_old).password(true).desired_width(field_w));
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let (lr, _) = ui.allocate_exact_size(Vec2::new(label_w, 24.0), Sense::hover());
                    ui.painter().text(lr.right_center(), Align2::RIGHT_CENTER, "New password:", egui::FontId::proportional(t.font_size), p.text);
                    ui.add(egui::TextEdit::singleline(&mut self.pw_new).password(true).desired_width(field_w));
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let (lr, _) = ui.allocate_exact_size(Vec2::new(label_w, 24.0), Sense::hover());
                    ui.painter().text(lr.right_center(), Align2::RIGHT_CENTER, "Confirm password:", egui::FontId::proportional(t.font_size), p.text);
                    ui.add(egui::TextEdit::singleline(&mut self.pw_confirm).password(true).desired_width(field_w));
                });

                if let Some(err) = &self.pw_error {
                    ui.add_space(8.0);
                    Frame::default()
                        .fill(p.topbar_bg)
                        .stroke(Stroke::new(1.0, p.danger))
                        .corner_radius(CornerRadius::same(t.radius))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.label(RichText::new(err).color(p.danger).size(t.small_font_size));
                        });
                }
                if let Some(notice) = &self.pw_notice {
                    ui.add_space(8.0);
                    Frame::default()
                        .fill(p.topbar_bg)
                        .stroke(Stroke::new(1.0, p.success))
                        .corner_radius(CornerRadius::same(t.radius))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.label(RichText::new(notice).color(p.success).size(t.small_font_size));
                        });
                }

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.add_space(label_w + 8.0);
                    let btn = ui.add_enabled(
                        !self.pw_busy,
                        egui::Button::new(RichText::new(if self.pw_busy { "Updating..." } else { "Change Password" }).color(p.accent_text))
                            .fill(p.accent)
                            .stroke(Stroke::NONE)
                            .corner_radius(CornerRadius::same(t.radius)),
                    );
                    if btn.clicked() {
                        if self.pw_old.is_empty() || self.pw_new.is_empty() || self.pw_confirm.is_empty() {
                            self.pw_error = Some("Old, new, and confirm password fields must not be empty.".into());
                            self.pw_notice = None;
                        } else if self.pw_new != self.pw_confirm {
                            self.pw_error = Some("New password and confirmation do not match.".into());
                            self.pw_notice = None;
                        } else {
                            let old = std::mem::take(&mut self.pw_old);
                            let new = std::mem::take(&mut self.pw_new);
                            self.pw_confirm.clear();
                            self.spawn_change_password(old, new);
                        }
                    }
                    if self.pw_busy {
                        ui.spinner();
                    }
                });
            });
    }

    fn render_export_screen(&mut self, ui: &mut Ui) {
        const SECTIONS: &[(&str, &str)] = &[
            ("", "All (full)"),
            ("interface", "interface"),
            ("interface/bridge", "interface/bridge"),
            ("ip/address", "ip/address"),
            ("ip/firewall", "ip/firewall"),
            ("ip/route", "ip/route"),
            ("ip/dhcp-server", "ip/dhcp-server"),
            ("ip/dns", "ip/dns"),
            ("queue", "queue"),
            ("system", "system"),
            ("tool", "tool"),
        ];
        let p = self.themes.palette.clone();
        let t = self.themes.current.clone();
        Frame::default()
            .fill(p.panel_bg)
            .stroke(Stroke::new(t.border_width, p.border))
            .corner_radius(CornerRadius::same(t.radius))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Section:").color(p.text));
                    let selected_label = SECTIONS
                        .iter()
                        .find(|(val, _)| *val == self.export_section)
                        .map(|(_, lbl)| *lbl)
                        .unwrap_or("All (full)");
                    egui::ComboBox::from_id_salt("export_section_combo")
                        .selected_text(RichText::new(selected_label).color(p.text))
                        .width(170.0)
                        .show_ui(ui, |ui| {
                            for (val, lbl) in SECTIONS {
                                if ui.selectable_label(self.export_section == *val, *lbl).clicked() {
                                    self.export_section = (*val).to_string();
                                }
                            }
                        });
                    ui.checkbox(&mut self.export_compact, "Compact");
                    if ui
                        .add_enabled(
                            !self.export_busy,
                            egui::Button::new(RichText::new(if self.export_busy { "Exporting..." } else { "Run Export" }).color(p.accent_text))
                                .fill(p.accent)
                                .stroke(Stroke::NONE)
                                .corner_radius(CornerRadius::same(t.radius)),
                        )
                        .clicked()
                    {
                        self.spawn_export_config();
                    }
                    let has_text = !self.export_text.is_empty();
                    if ui.add_enabled(has_text, egui::Button::new("Copy")).clicked() {
                        ui.ctx().copy_text(self.export_text.clone());
                        self.toast = Some(("OK  Export copied to clipboard".into(), false, Instant::now()));
                        self.last_action = "Exported config copied to clipboard".into();
                    }
                    if ui.add_enabled(has_text, egui::Button::new("Save .rsc")).clicked() {
                        let ident = self
                            .sessions
                            .get(self.active_session)
                            .map(|s| s.identity.clone())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| self.active_profile());
                        let safe_id = safe_export_identity(&ident);
                        let base_dir = self.manager.config_path.parent().unwrap_or(Path::new(".")).join("downloads");
                        let dest = base_dir.join(format!("{safe_id}-export.rsc"));
                        match std::fs::create_dir_all(&base_dir).and_then(|_| std::fs::write(&dest, &self.export_text)) {
                            Ok(()) => {
                                let msg = format!("Saved {}", dest.display());
                                self.toast = Some((format!("OK  {msg}"), false, Instant::now()));
                                self.last_action = msg;
                            }
                            Err(e) => {
                                let msg = format!("Failed saving {}: {e}", dest.display());
                                self.toast = Some((format!("Erro: {msg}"), true, Instant::now()));
                                self.last_action = msg;
                            }
                        }
                    }
                    if self.export_busy {
                        ui.spinner();
                    }
                });
            });

        if let Some(err) = &self.export_error {
            ui.add_space(6.0);
            Frame::default()
                .fill(p.panel_bg)
                .stroke(Stroke::new(1.0, p.danger))
                .corner_radius(CornerRadius::same(t.radius))
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.label(RichText::new(err).color(p.danger).size(t.small_font_size));
                });
        }

        ui.add_space(6.0);
        Frame::default()
            .fill(p.topbar_bg)
            .stroke(Stroke::new(t.border_width, p.border))
            .corner_radius(CornerRadius::same(t.radius))
            .inner_margin(Margin::same(8))
            .show(ui, |ui| {
                let avail_h = ui.available_height().max(180.0);
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .max_height(avail_h)
                    .show(ui, |ui| {
                        if self.export_text.is_empty() {
                            ui.label(
                                RichText::new(if self.export_busy {
                                    "Running /export on router..."
                                } else {
                                    "Select a section and click Run Export to preview RouterOS .rsc configuration."
                                })
                                .color(p.text_muted),
                            );
                        } else {
                            let mut preview = self.export_text.clone();
                            ui.add(
                                egui::TextEdit::multiline(&mut preview)
                                    .font(egui::FontId::monospace(t.font_size - 0.5))
                                    .desired_width(f32::INFINITY),
                            );
                        }
                    });
            });
    }

    fn render_resources_telemetry_header(&self, ui: &mut Ui, p: &Palette, t: &Theme) {
        let sp = self.singletons.get(&(ScreenKind::SystemResources, 0));
        let cpu = self.telemetry_cpu.or_else(|| {
            sp.and_then(|s| s.values.get("cpu_load")).and_then(|v| v.trim().trim_end_matches('%').parse::<u64>().ok())
        });
        let free_mb = self.telemetry_mem_free_mb.or_else(|| {
            sp.and_then(|s| s.values.get("free_memory")).and_then(|v| parse_kib_or_unit_to_mib(v))
        });
        let total_mb = self.telemetry_mem_total_mb.or_else(|| {
            sp.and_then(|s| s.values.get("total_memory")).and_then(|v| parse_kib_or_unit_to_mib(v))
        });
        let uptime = if !self.telemetry_uptime.is_empty() {
            self.telemetry_uptime.clone()
        } else {
            sp.and_then(|s| s.values.get("uptime")).cloned().unwrap_or_default()
        };

        let cpu_pct = cpu.unwrap_or(0).min(100);
        let ram_pct = match (free_mb, total_mb) {
            (Some(f), Some(tot)) => ram_used_percent(f, tot),
            _ => None,
        };
        let ram_badge_txt = ram_pct.map(|v| format!("{v:.0}%")).unwrap_or_else(|| "—".into());
        let mem_sub = match (free_mb, total_mb) {
            (Some(f), Some(tot)) if tot > 0.0 => {
                let used = (tot - f).max(0.0);
                format!("{used:.1} / {tot:.1} MiB used ({f:.1} MiB free)")
            }
            _ => "Free / Total MiB: —".to_string(),
        };
        let up_sub = if uptime.is_empty() {
            "Uptime: —".to_string()
        } else {
            format!("Uptime: {uptime}")
        };

        ui.columns(2, |cols| {
            render_sparkline_card(
                &mut cols[0],
                p,
                t,
                "CPU Load",
                &format!("{cpu_pct}%"),
                p.accent,
                &up_sub,
                &self.cpu_history,
            );
            render_sparkline_card(
                &mut cols[1],
                p,
                t,
                "RAM Usage",
                &ram_badge_txt,
                p.success,
                &format!("{mem_sub}  |  {up_sub}"),
                &self.ram_history,
            );
        });
        ui.add_space(6.0);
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
        let all_cols = if data.columns.is_empty() {
            match key.0 {
                ScreenKind::Bridge => vec!["flags", "name", "actual_mtu", "mac_address", "protocol_mode", "comment"].into_iter().map(str::to_string).collect(),
                ScreenKind::Interfaces => vec!["flags", "name", "type", "mtu", "mac_address"].into_iter().map(str::to_string).collect(),
                ScreenKind::IpAddresses => vec!["flags", "address", "network", "interface", "comment"].into_iter().map(str::to_string).collect(),
                ScreenKind::IpFirewall => vec!["flags", "chain", "action", "protocol", "comment"].into_iter().map(str::to_string).collect(),
                ScreenKind::Routes => vec!["flags", "dst_address", "gateway", "distance"].into_iter().map(str::to_string).collect(),
                _ => data.columns.clone(),
            }
        } else { data.columns.clone() };
        let selected_cols = self.visible_cols_map.entry(key.0).or_insert_with(|| preferred_columns(key.0, &all_cols)).clone();
        let visible_cols: Vec<String> = if selected_cols.is_empty() { data.columns.iter().take(8).cloned().collect() } else { selected_cols };
        let needle = self.filter.get(&key.0).cloned().unwrap_or_default().to_lowercase();
        let fcol = self.filter_column.get(&key.0).and_then(|o| o.clone());
        let mut rows: Vec<(usize, &BTreeMap<String, String>)> = data.rows.iter().enumerate()
            .filter(|(_, r)| {
                if needle.is_empty() { return true; }
                match &fcol {
                    Some(col) => r.get(col).map(|v| v.to_lowercase().contains(&needle)).unwrap_or(false),
                    None => r.values().any(|v| v.to_lowercase().contains(&needle)),
                }
            })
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
                let row_id_u64 = row.get("id").and_then(|s| s.trim().parse::<u64>().ok());
                let is_selected = row_id_u64.map(|id| self.selected_ids.contains(&id)).unwrap_or(self.selected_row == Some(row_idx));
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
                        let row_disabled = row.get("disabled").map(|v| v == "true" || v == "1").unwrap_or(false);
                        let fcolor = if row_disabled { p.disabled } else if col == "name" || col == "address" || col == "dst-address" || col == "dst_address" { p.text } else { p.text_muted };
                        let fam = if t.pixel { egui::FontFamily::Name("pixel".into()) } else { egui::FontFamily::Proportional };
                        let font = egui::FontId::new(if t.pixel { t.font_size - 1.0 } else { t.font_size - 0.5 }, fam);
                        let mc = (((cr.width() - 20.0) / (font.size * if t.pixel { 0.88 } else { 0.56 })).floor() as usize).max(3);
                        ui.painter().text(cr.left_center() + egui::vec2(10.0, 0.0), Align2::LEFT_CENTER, fit_cell_text(&val, mc), font, fcolor);
                    }
                    cx += widths[i];
                }
                if resp.clicked() {
                    self.ctx_menu = None;
                    self.selected_row = Some(row_idx);
                    let ctrl = ui.input(|i| i.modifiers.ctrl);
                    if let Some(id) = row_id_u64 {
                        if ctrl {
                            if self.selected_ids.contains(&id) { self.selected_ids.remove(&id); } else { self.selected_ids.insert(id); }
                        } else {
                            self.selected_ids.clear();
                            self.selected_ids.insert(id);
                        }
                    } else {
                        self.selected_ids.clear();
                    }
                }
                if resp.double_clicked() && !row.is_empty() {
                    self.open_crud_properties(row);
                }
                if resp.secondary_clicked() {
                    if let Some(id) = row_id_u64 {
                        if !self.selected_ids.contains(&id) {
                            self.selected_ids.clear();
                            self.selected_ids.insert(id);
                        }
                    }
                    self.selected_row = Some(row_idx);
                    let pos = resp.interact_pointer_pos().unwrap_or_else(|| row_rect.center());
                    self.ctx_menu = Some((pos, row_idx));
                }
            }
            if rows_empty_hint(data, &rows) {
                ui.add_space(20.0);
                ui.label(RichText::new(if needle.is_empty() { "Router returned 0 rows for this table." } else { "No rows match the current filter." }).color(p.text_muted));
            }
          });
        });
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
        self.poll_crud_workers();
        self.poll_singleton_workers();
        self.poll_action_workers();
        self.poll_password_worker();
        self.poll_export_worker();
        self.poll_telemetry();
        self.tools_panel.poll();
        self.traffic_graph.poll_results();
        self.term_panel.poll();
        self.chat.poll();
        self.maybe_spawn_telemetry();
        match self.view {
            AppView::Login => self.render_login(ui),
            AppView::Session => {
                self.render_topbar(ui);
                self.render_footer(ui);
                self.render_sidebar(ui);
                let profile = self.active_profile();
                let mgr = self.manager.clone();
                let rt = self.rt.clone();
                let pal = self.themes.palette.clone();
                let th = self.themes.current.clone();
                self.chat.render_panel(ui, mgr, rt, profile, &pal, &th);
                self.render_main(ui);

                let sub = self.subtabs.get(&self.active_screen).copied().unwrap_or(0);
                let wants_kb = ui.ctx().egui_wants_keyboard_input();
                let no_modal = self.crud_dialog.is_none()
                    && self.confirm_remove.is_none()
                    && self.comment_dialog.is_none()
                    && !self.show_agent_setup
                    && !self.show_backup_modal
                    && self.restore_confirm_file.is_none()
                    && self.power_confirm.is_none();

                if ui.ctx().input(|i| i.key_pressed(egui::Key::F5)) {
                    self.refresh_screen(self.active_screen);
                }
                if !wants_kb
                    && !self.selected_ids.is_empty()
                    && map_binding_for(self.active_screen, sub).is_some()
                    && no_modal
                    && ui.ctx().input(|i| i.key_pressed(egui::Key::Delete))
                {
                    self.remove_selected_flow();
                }
                if self.ctx_menu.is_some() && ui.ctx().input(|i| i.key_pressed(egui::Key::Escape)) {
                    self.ctx_menu = None;
                }
            }
        }
        self.render_crud_overlays(ui.ctx());
        self.render_agent_setup_modal(ui.ctx());
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        crate::config::remove_active_session(&self.manager.config_path);
    }
}

fn fetch_source(mgr: &Arc<RouterManager>, profile: &str, source: Source) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TableData, String>> + Send>> {
    let mgr = mgr.clone();
    let profile = profile.to_string();
    Box::pin(async move {
        match source {
            Source::Map { path, cache_label, fallback } => {
                match mgr.query_map_path(Some(&profile), path, cache_label, &json!({ "limit": 500 })).await {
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

fn json_cell_text(key: &str, val: &Json) -> String {
    match val {
        Json::String(s) => s.clone(),
        Json::Null => String::new(),
        Json::Object(map) => {
            let ef = map.get("extra_fields").and_then(Json::as_object).unwrap_or(map);
            if let Some(fam) = ef.get("key_feff1f").and_then(Json::as_u64) {
                match fam {
                    1 => {
                        if let Some(n) = ef.get("key_feff20").and_then(Json::as_u64) {
                            let ip = std::net::Ipv4Addr::from((n as u32).to_le_bytes());
                            if let Some(p) = ef.get("key_feff25").and_then(Json::as_u64) { return format!("{ip}/{p}"); }
                            if key.contains("dst") { return format!("{ip}/0"); }
                            return ip.to_string();
                        }
                    }
                    2 => {
                        if let Some(s) = ef.get("key_feff21").and_then(Json::as_str) {
                            if let Some(p) = ef.get("key_feff25").and_then(Json::as_u64) { return format!("{s}/{p}"); }
                            return s.to_string();
                        }
                    }
                    _ => {}
                }
                if let Some(ifid) = ef.get("key_feff22").and_then(Json::as_u64) {
                    return format!("interface #{ifid}");
                }
            }
            let mut parts = Vec::new();
            for (k, v) in map {
                if k == "extra_fields" || k.starts_with("key_") { continue; }
                parts.push(format!("{k}: {}", json_cell_text(k, v)));
            }
            if parts.is_empty() { "-".into() } else { parts.join(", ") }
        }
        other => other.to_string(),
    }
}

fn domain_to_table(v: &Json) -> TableData {
    let items = v.get("items").and_then(Json::as_array).cloned().unwrap_or_default();
    let mut rows = Vec::new();
    let mut all_cols: BTreeSet<String> = BTreeSet::new();
    for item in items {
        if let Some(obj) = item.as_object() {
            let mut row = BTreeMap::new();
            for (k, val) in obj {
                if k == "extra_fields" || k.starts_with("key_") { continue; }
                let s = json_cell_text(k, val);
                row.insert(k.clone(), s);
            }
            if !row.contains_key("flags") {
                if let Some(d) = row.get("disabled") {
                    let fl = if d == "true" || d == "1" { "X" } else { "R" };
                    row.insert("flags".to_string(), fl.to_string());
                }
            }
            all_cols.extend(row.keys().filter(|k| k.as_str() != "id").cloned());
            rows.push(row);
        }
    }
    let priority = ["flags", "name", "address", "dst_address", "network", "interface", "chain", "action", "src_address", "gateway", "distance", "routing_table", "comment"];
    let mut columns = Vec::new();
    for p in priority {
        if all_cols.remove(p) { columns.push(p.to_string()); }
    }
    for c in all_cols { columns.push(c); }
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
        ScreenKind::Interfaces => &["flags", "name", "type", "actual_mtu", "actual-mtu", "mtu", "mac_address", "mac-address"],
        ScreenKind::IpArp => &["flags", "address", "mac_address", "mac-address", "interface", "comment"],
        ScreenKind::IpAddresses => &["flags", "address", "network", "interface", "vrf"],
        ScreenKind::IpDhcpClient => &["flags", "interface", "address", "status", "use_peer_dns", "add_default_route", "comment"],
        ScreenKind::IpFirewall | ScreenKind::Ipv6Firewall => &["flags", "chain", "action", "src_address", "src-address", "dst_address", "dst-address", "protocol", "dst_port", "dst-port", "comment"],
        ScreenKind::IpPool | ScreenKind::Ipv6Pool => &["name", "ranges", "prefix", "next_pool", "comment"],
        ScreenKind::Routes => &["flags", "dst_address", "dst-address", "gateway", "distance", "scope", "comment"],
        ScreenKind::IpServices => &["flags", "name", "port", "address", "certificate"],
        ScreenKind::Bridge => &["flags", "name", "actual_mtu", "mac_address", "mac-address", "protocol_mode", "comment"],
        ScreenKind::DhcpLeases => &["flags", "address", "mac_address", "host_name", "server", "comment"],
        ScreenKind::Ipv6Addresses => &["flags", "address", "interface", "advertise", "eui_64", "comment"],
        ScreenKind::Ipv6Neighbors => &["flags", "address", "mac_address", "interface", "status"],
        ScreenKind::Pppoe => &["flags", "name", "service", "caller_id", "address", "uptime", "encoding"],
        ScreenKind::Queues => &["flags", "name", "target", "max_limit", "max-limit", "comment"],
        ScreenKind::Files => &["name", "type", "size", "creation_time", "creation-time"],
        ScreenKind::SystemUsers => &["flags", "name", "group", "address", "last_logged_in", "comment"],
        ScreenKind::SystemPackages => &["flags", "name", "version", "build_time", "scheduled"],
        ScreenKind::SystemScripts => &["name", "owner", "policy", "run_count", "last_started", "comment"],
        ScreenKind::SystemScheduler => &["flags", "name", "start_date", "start_time", "interval", "next_run", "run_count", "comment"],
        ScreenKind::SystemLogging => &["flags", "topics", "prefix", "action"],
        ScreenKind::ToolNetwatch => &["flags", "host", "type", "interval", "timeout", "status", "since", "comment"],
        ScreenKind::Neighbors => &["interface", "address", "mac_address", "identity", "platform", "version", "board"],
        _ => &[],
    };
    let mut out = Vec::new();
    for p in preferred {
        if let Some(exact) = cols.iter().find(|c| c.as_str() == *p) {
            if !out.contains(exact) { out.push(exact.clone()); }
        }
    }
    if out.len() < 4 {
        for c in cols {
            if c != "index" && c != "id" && c != "active" && c != "inactive" && c != "rtype" && !(kind == ScreenKind::Routes && c == "type") && !out.contains(c) && out.len() < 9 { out.push(c.clone()); }
        }
    }
    out
}

fn column_width(col: &str) -> f32 {
    match col {
        "name" | "comment" | "address" | "dst-address" | "dst_address" => 175.0,
        "mac-address" | "mac_address" | "gateway" | "src-address" | "src_address" => 165.0,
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
            IconKind::Interface | IconKind::Files => ["........", "########", "#..##..#", "########", "..#..#..", "########", "........", "........"],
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

fn parse_form_field_specs(v: &Json) -> Vec<FormFieldSpec> {
    let Some(arr) = v.as_array() else {
        return Vec::new();
    };
    arr.iter().filter_map(|item| {
        let obj = item.as_object()?;
        let key = obj.get("key").and_then(Json::as_str)?.to_string();
        let label = obj.get("label").and_then(Json::as_str).unwrap_or(&key).to_string();
        let kind = obj.get("kind").and_then(Json::as_str).unwrap_or("string").to_string();
        let numeric_id = obj.get("numeric_id").and_then(Json::as_u64).unwrap_or(0) as u32;
        let default_value = obj.get("default_value").filter(|d| !d.is_null()).cloned();
        let read_only = obj.get("read_only").and_then(Json::as_bool).unwrap_or(false);
        let enum_options = obj.get("enum_options")
            .and_then(Json::as_array)
            .map(|opts| opts.iter().filter_map(Json::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        Some(FormFieldSpec {
            key,
            label,
            kind,
            numeric_id,
            default_value,
            read_only,
            enum_options,
        })
    }).collect()
}

fn strip_cidr_prefix(raw: &str) -> String {
    raw.split('/').next().unwrap_or(raw).trim().to_string()
}

fn sanitize_script_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("script name is required".to_string());
    }
    for ch in trimmed.chars() {
        if ch.is_control() || matches!(ch, '"' | '\'' | '\\' | '$' | '`' | ';' | '[' | ']') {
            return Err(format!("script name contains disallowed character '{}'", ch.escape_default()));
        }
    }
    Ok(trimmed.to_string())
}

fn build_script_run_cmd(name: &str) -> Result<String, String> {
    let clean = sanitize_script_name(name)?;
    Ok(format!("/system/script/run [find name=\"{clean}\"]"))
}

fn build_backup_save_cmd(name: &str, password: &str) -> Result<String, String> {
    let clean_name = sanitize_param("backup name", name, false)?;
    let mut cmd = format!("/system/backup/save name={clean_name}");
    if !password.is_empty() {
        for ch in password.chars() {
            if ch.is_control() || matches!(ch, '"' | '\'' | '\\' | '$' | '`' | ';' | '[' | ']') {
                return Err("backup password contains disallowed character".to_string());
            }
        }
        cmd.push_str(&format!(" password=\"{password}\""));
    }
    Ok(cmd)
}

fn build_backup_load_cmd(name: &str) -> Result<String, String> {
    let clean_name = sanitize_param("backup file", name, false)?;
    Ok(format!("/system/backup/load name={clean_name}"))
}

fn parse_kib_or_unit_to_mib(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(kib) = trimmed.parse::<f64>() {
        return Some(kib / 1024.0);
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(num) = lower.strip_suffix("gib") {
        return num.trim().parse::<f64>().ok().map(|g| g * 1024.0);
    }
    if let Some(num) = lower.strip_suffix("gb") {
        return num.trim().parse::<f64>().ok().map(|g| g * 1024.0);
    }
    if let Some(num) = lower.strip_suffix("mib") {
        return num.trim().parse::<f64>().ok();
    }
    if let Some(num) = lower.strip_suffix("mb") {
        return num.trim().parse::<f64>().ok();
    }
    if let Some(num) = lower.strip_suffix("kib") {
        return num.trim().parse::<f64>().ok().map(|k| k / 1024.0);
    }
    if let Some(num) = lower.strip_suffix("kb") {
        return num.trim().parse::<f64>().ok().map(|k| k / 1024.0);
    }
    if let Some(num) = lower.strip_suffix('b') {
        return num.trim().parse::<f64>().ok().map(|b| b / (1024.0 * 1024.0));
    }
    None
}

fn parse_u64_json(v: &Json) -> Option<u64> {
    match v {
        Json::Number(n) => n.as_u64(),
        Json::String(s) => s.trim().trim_end_matches('%').parse::<u64>().ok(),
        _ => None,
    }
}

fn parse_f64_mib_json(v: &Json) -> Option<f64> {
    match v {
        Json::Number(n) => n.as_f64().map(|kib| kib / 1024.0),
        Json::String(s) => parse_kib_or_unit_to_mib(s),
        _ => None,
    }
}

fn parse_telemetry_resources(item: &Json) -> (Option<u64>, Option<f64>, Option<f64>, String) {
    let cpu = item.get("cpu_load").or_else(|| item.get("cpu-load")).and_then(parse_u64_json);
    let free = item.get("free_memory").or_else(|| item.get("free-memory")).and_then(parse_f64_mib_json);
    let total = item.get("total_memory").or_else(|| item.get("total-memory")).and_then(parse_f64_mib_json);
    let uptime = item.get("uptime").map(|u| match u {
        Json::String(s) => s.clone(),
        Json::Number(n) => {
            let secs = n.as_u64().unwrap_or(0);
            format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
        }
        _ => String::new(),
    }).unwrap_or_default();
    (cpu, free, total, uptime)
}

pub fn screen_for_named(name: &str) -> Option<ScreenKind> {
    let screen = match name.trim().to_ascii_lowercase().as_str() {
        "interfaces" | "interface" => ScreenKind::Interfaces,
        "arp" | "ip-arp" => ScreenKind::IpArp,
        "ip-addresses" | "addresses" | "ipaddresses" => ScreenKind::IpAddresses,
        "dhcp-client" | "ip-dhcp-client" => ScreenKind::IpDhcpClient,
        "dhcp" | "dhcp-server" | "dhcp-leases" => ScreenKind::DhcpLeases,
        "dns" | "ip-dns" => ScreenKind::IpDns,
        "firewall" | "ip-firewall" => ScreenKind::IpFirewall,
        "pool" | "ip-pool" => ScreenKind::IpPool,
        "routes" => ScreenKind::Routes,
        "services" | "ip-services" => ScreenKind::IpServices,
        "ip-settings" => ScreenKind::IpSettings,
        "cloud" | "ip-cloud" => ScreenKind::IpCloud,
        "ipv6-addresses" => ScreenKind::Ipv6Addresses,
        "ipv6-firewall" => ScreenKind::Ipv6Firewall,
        "ipv6-neighbors" => ScreenKind::Ipv6Neighbors,
        "ipv6-nd" => ScreenKind::Ipv6Nd,
        "ipv6-pool" => ScreenKind::Ipv6Pool,
        "ppp" | "pppoe" => ScreenKind::Pppoe,
        "bridge" => ScreenKind::Bridge,
        "queues" => ScreenKind::Queues,
        "files" => ScreenKind::Files,
        "terminal" => ScreenKind::Terminal,
        "log" | "logs" | "live-log" => ScreenKind::Logs,
        "resources" | "system-resources" => ScreenKind::SystemResources,
        "identity" => ScreenKind::Identity,
        "clock" => ScreenKind::Clock,
        "users" | "system-users" => ScreenKind::SystemUsers,
        "packages" | "system-packages" => ScreenKind::SystemPackages,
        "scripts" | "system-scripts" => ScreenKind::SystemScripts,
        "scheduler" | "system-scheduler" => ScreenKind::SystemScheduler,
        "logging" | "system-logging" => ScreenKind::SystemLogging,
        "history" | "system-history" => ScreenKind::SystemHistory,
        "note" | "system-note" => ScreenKind::SystemNote,
        "watchdog" | "system-watchdog" => ScreenKind::SystemWatchdog,
        "ntp" | "ntp-client" | "system-ntp" => ScreenKind::SystemNtp,
        "license" | "system-license" => ScreenKind::SystemLicense,
        "password" | "system-password" => ScreenKind::SystemPassword,
        "export" | "export-config" => ScreenKind::SystemExport,
        "ping" | "tool-ping" => ScreenKind::ToolPing,
        "traceroute" | "tool-traceroute" => ScreenKind::ToolTraceroute,
        "torch" | "tool-torch" => ScreenKind::ToolTorch,
        "profile" | "tool-profile" => ScreenKind::ToolProfile,
        "ip-scan" | "tool-ip-scan" => ScreenKind::ToolIpScan,
        "bandwidth-test" | "btest" => ScreenKind::ToolBandwidthTest,
        "packet-sniffer" | "sniffer" => ScreenKind::ToolPacketSniffer,
        "wol" | "wake-on-lan" => ScreenKind::ToolWol,
        "code-mode" | "codemode" => ScreenKind::ToolCodeMode,
        "netwatch" => ScreenKind::ToolNetwatch,
        "traffic-monitor" => ScreenKind::ToolTrafficMonitor,
        "mac-server" => ScreenKind::ToolMacServer,
        "romon" => ScreenKind::ToolRomon,
        "email" => ScreenKind::ToolEmail,
        "neighbors" => ScreenKind::Neighbors,
        _ => return None,
    };
    Some(screen)
}

fn safe_export_identity(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "router".to_string()
    } else {
        trimmed.to_string()
    }
}

fn render_sparkline_card(
    ui: &mut Ui,
    p: &Palette,
    t: &Theme,
    title: &str,
    badge_txt: &str,
    color: Color32,
    sub_txt: &str,
    history: &[f32],
) {
    Frame::default()
        .fill(p.panel_bg)
        .stroke(Stroke::new(t.border_width, p.border))
        .corner_radius(CornerRadius::same(t.radius))
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(title).strong().size(t.small_font_size + 0.5).color(p.text));
                badge(ui, badge_txt, color, p.accent_text, t.pixel, t.border_width);
            });
            ui.add_space(4.0);
            let avail_w = ui.available_width().max(140.0);
            let (rect, _) = ui.allocate_exact_size(Vec2::new(avail_w, 46.0), Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(rect, CornerRadius::same(t.radius), p.topbar_bg);
            painter.rect_stroke(rect, CornerRadius::same(t.radius), Stroke::new(1.0, p.border), StrokeKind::Inside);

            let inner = rect.shrink(3.0);
            let mid_y = inner.center().y;
            painter.line_segment(
                [Pos2::new(inner.left(), mid_y), Pos2::new(inner.right(), mid_y)],
                Stroke::new(0.5, Color32::from_rgba_unmultiplied(p.border.r(), p.border.g(), p.border.b(), 120)),
            );

            if history.len() >= 2 {
                let n = history.len();
                let pts: Vec<Pos2> = history
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let x = inner.left() + (i as f32 / (n - 1) as f32) * inner.width();
                        let y = inner.bottom() - (v.clamp(0.0, 100.0) / 100.0) * inner.height();
                        Pos2::new(x, y)
                    })
                    .collect();
                let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 42);
                let mut mesh = Mesh::default();
                for w in pts.windows(2) {
                    let p0 = w[0];
                    let p1 = w[1];
                    let b0 = Pos2::new(p0.x, inner.bottom());
                    let b1 = Pos2::new(p1.x, inner.bottom());
                    let base_idx = mesh.vertices.len() as u32;
                    mesh.colored_vertex(p0, fill);
                    mesh.colored_vertex(p1, fill);
                    mesh.colored_vertex(b1, fill);
                    mesh.colored_vertex(b0, fill);
                    mesh.add_triangle(base_idx, base_idx + 1, base_idx + 2);
                    mesh.add_triangle(base_idx, base_idx + 2, base_idx + 3);
                }
                painter.add(Shape::mesh(mesh));
                painter.add(Shape::line(pts, Stroke::new(1.8, color)));
            } else if let Some(&v) = history.first() {
                let y = inner.bottom() - (v.clamp(0.0, 100.0) / 100.0) * inner.height();
                painter.add(Shape::line(
                    vec![Pos2::new(inner.left(), y), Pos2::new(inner.right(), y)],
                    Stroke::new(1.8, color),
                ));
            }
            ui.add_space(4.0);
            ui.label(RichText::new(format!("{sub_txt}  ({}/60)", history.len())).size(t.small_font_size - 0.5).color(p.text_muted));
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_and_script_cmd_builders_sanitize_inputs() {
        assert_eq!(
            build_backup_save_cmd("daily-bk", "").unwrap(),
            "/system/backup/save name=daily-bk"
        );
        assert_eq!(
            build_backup_save_cmd("daily-bk", "s3cr3t").unwrap(),
            "/system/backup/save name=daily-bk password=\"s3cr3t\""
        );
        assert!(build_backup_save_cmd("bad;reboot", "").is_err());
        assert!(build_backup_save_cmd("ok", "bad\"pass").is_err());
        assert_eq!(
            build_backup_load_cmd("daily-bk.backup").unwrap(),
            "/system/backup/load name=daily-bk.backup"
        );
        assert!(build_backup_load_cmd("x; /system reboot").is_err());
        assert_eq!(
            build_script_run_cmd("my-script").unwrap(),
            "/system/script/run [find name=\"my-script\"]"
        );
        assert!(build_script_run_cmd("bad\"; /quit").is_err());
    }

    #[test]
    fn telemetry_and_cidr_helpers_parse_expected_values() {
        assert_eq!(strip_cidr_prefix("192.168.88.1/24"), "192.168.88.1");
        assert_eq!(strip_cidr_prefix("10.0.0.5"), "10.0.0.5");

        let item = json!({
            "cpu_load": 14,
            "free_memory": 811884u64,
            "total_memory": 1048576u64,
            "uptime": "1d02:03:04"
        });
        let (cpu, free, total, up) = parse_telemetry_resources(&item);
        assert_eq!(cpu, Some(14));
        assert!((free.unwrap() - 792.855).abs() < 0.01);
        assert!((total.unwrap() - 1024.0).abs() < 0.01);
        assert_eq!(up, "1d02:03:04");

        assert!((parse_kib_or_unit_to_mib("791.5MiB").unwrap() - 791.5).abs() < 0.01);
        assert!((parse_kib_or_unit_to_mib("1.0GiB").unwrap() - 1024.0).abs() < 0.01);
        assert!((parse_kib_or_unit_to_mib("2048KiB").unwrap() - 2.0).abs() < 0.01);
        assert!((parse_kib_or_unit_to_mib("1048576B").unwrap() - 1.0).abs() < 0.01);
        assert!((parse_kib_or_unit_to_mib("811884").unwrap() - 792.855).abs() < 0.01);
    }

    #[test]
    fn bindings_and_diag_kind_cover_new_screens() {
        assert!(singleton_binding_for(ScreenKind::Identity, 0).is_some());
        assert!(singleton_binding_for(ScreenKind::SystemResources, 0).is_some());
        assert!(singleton_binding_for(ScreenKind::IpDns, 0).is_some());
        assert!(map_binding_for(ScreenKind::IpDns, 1).is_some());
        assert!(singleton_binding_for(ScreenKind::Bridge, 6).is_some());
        assert!(map_binding_for(ScreenKind::Files, 0).is_some());
        assert_eq!(diag_kind_for(ScreenKind::ToolPing), Some(DiagToolKind::Ping));
        assert_eq!(diag_kind_for(ScreenKind::ToolTorch), Some(DiagToolKind::Torch));
        assert_eq!(diag_kind_for(ScreenKind::Interfaces), None);
    }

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
    fn nested_route_unions_render_clean_strings_and_keep_id() {
        let v = json!({"items": [
            {"id": 1, "dst_address": {"extra_fields": {"key_feff1f": 1, "key_feff20": 0}}, "gateway": {"extra_fields": {"key_feff1f": 9, "key_feff22": 2}}, "active": 4, "rtype": 2, "type": 10},
            {"id": 2, "dst_address": {"extra_fields": {"key_feff1f": 1, "key_feff20": 1550528, "key_feff25": 24}}, "gateway": {"extra_fields": {"key_feff1f": 1, "key_feff20": 2165811392u64}}, "active": 4, "type": 2}
        ]});
        let t = domain_to_table(&v);
        assert_eq!(t.rows[0]["dst_address"], "0.0.0.0/0");
        assert_eq!(t.rows[0]["gateway"], "interface #2");
        assert_eq!(t.rows[1]["dst_address"], "192.168.23.0/24");
        assert_eq!(t.rows[1]["gateway"], "192.168.23.129");
        assert_eq!(t.rows[1]["id"], "2");
        assert!(!t.columns.iter().any(|c| c == "extra_fields" || c.starts_with("key_")));
        assert!(!t.rows[0]["dst_address"].contains("extra_fields"));
        let pref = preferred_columns(ScreenKind::Routes, &t.columns);
        assert!(!pref.contains(&"active".to_string()) && !pref.contains(&"rtype".to_string()));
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

    #[test]
    fn phase3_screens_and_updates_bindings() {
        assert_eq!(ScreenKind::SystemPackages.subtabs(), &["Packages", "Check For Updates"]);
        assert_eq!(
            singleton_binding_for(ScreenKind::SystemPackages, 1),
            Some(("Check For Updates", vec![24, 24], "Check For Updates"))
        );

        assert_eq!(ScreenKind::SystemPassword.title(), "Password");
        assert_eq!(ScreenKind::SystemExport.title(), "Export Config");
        assert_eq!(ScreenKind::ToolCodeMode.title(), "Code Mode");
        assert_eq!(screen_for_named("password"), Some(ScreenKind::SystemPassword));
        assert_eq!(screen_for_named("system-password"), Some(ScreenKind::SystemPassword));
        assert_eq!(screen_for_named("export"), Some(ScreenKind::SystemExport));
        assert_eq!(screen_for_named("export-config"), Some(ScreenKind::SystemExport));
        assert_eq!(screen_for_named("code-mode"), Some(ScreenKind::ToolCodeMode));
        assert_eq!(screen_for_named("codemode"), Some(ScreenKind::ToolCodeMode));
        assert_eq!(diag_kind_for(ScreenKind::ToolCodeMode), None);
        assert!(is_system_screen(ScreenKind::SystemPassword));
        assert!(is_system_screen(ScreenKind::SystemExport));

        for sub in 0..=3 {
            assert!(supports_reset_counters(ScreenKind::IpFirewall, sub));
            assert!(supports_reset_counters(ScreenKind::Ipv6Firewall, sub));
        }
        assert!(!supports_reset_counters(ScreenKind::IpFirewall, 4));
        assert!(!supports_reset_counters(ScreenKind::Ipv6Firewall, 4));
        assert!(supports_reset_counters(ScreenKind::Bridge, 4));
        assert!(supports_reset_counters(ScreenKind::Bridge, 5));
        assert!(!supports_reset_counters(ScreenKind::Bridge, 0));
        assert!(supports_reset_counters(ScreenKind::Queues, 0));
        assert!(supports_reset_counters(ScreenKind::Queues, 1));
        assert!(!supports_reset_counters(ScreenKind::Queues, 2));
        assert!(!supports_reset_counters(ScreenKind::Interfaces, 0));
    }

    #[test]
    fn ram_used_percent_clamps_and_handles_zero() {
        assert_eq!(ram_used_percent(0.0, 0.0), None);
        assert_eq!(ram_used_percent(64.0, 0.0), None);
        assert_eq!(ram_used_percent(64.0, -10.0), None);
        assert_eq!(ram_used_percent(f64::NAN, 256.0), None);
        assert_eq!(ram_used_percent(128.0, 256.0), Some(50.0));
        assert_eq!(ram_used_percent(300.0, 256.0), Some(0.0));
        assert_eq!(ram_used_percent(-32.0, 256.0), Some(100.0));
    }
}
