use crate::router::RouterManager;
use crate::theme::{Palette, Theme};
use crate::traffic_graph::{format_bitrate, format_pps};
use eframe::egui::{self, Align2, Color32, CornerRadius, FontId, Frame, Margin, Pos2, Rect, RichText, Sense, Stroke, Ui, Vec2};
use serde_json::{json, Map as JMap, Value as Json};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DiagToolKind {
    Ping,
    Traceroute,
    Torch,
    Profile,
    IpScan,
    BandwidthTest,
    PacketSniffer,
    WakeOnLan,
}

impl DiagToolKind {
    pub fn all() -> &'static [DiagToolKind] {
        &[
            DiagToolKind::Ping,
            DiagToolKind::Traceroute,
            DiagToolKind::Torch,
            DiagToolKind::Profile,
            DiagToolKind::IpScan,
            DiagToolKind::BandwidthTest,
            DiagToolKind::PacketSniffer,
            DiagToolKind::WakeOnLan,
        ]
    }

    pub fn title(self) -> &'static str {
        match self {
            DiagToolKind::Ping => "Ping",
            DiagToolKind::Traceroute => "Traceroute",
            DiagToolKind::Torch => "Torch",
            DiagToolKind::Profile => "Profile",
            DiagToolKind::IpScan => "IP Scan",
            DiagToolKind::BandwidthTest => "Bandwidth Test",
            DiagToolKind::PacketSniffer => "Packet Sniffer",
            DiagToolKind::WakeOnLan => "Wake on LAN",
        }
    }
}

pub fn sanitize_param(label: &str, raw: &str, allow_empty: bool) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return if allow_empty {
            Ok(String::new())
        } else {
            Err(format!("{label} is required"))
        };
    }
    for ch in trimmed.chars() {
        let allowed = ch.is_ascii_alphanumeric()
            || matches!(ch, '.' | '_' | ':' | '/' | '-' | '%' | '@' | '+');
        if !allowed {
            return Err(format!(
                "{label} contains disallowed character '{}'",
                ch.escape_default()
            ));
        }
    }
    Ok(trimmed.to_string())
}

pub fn build_ping_cmd(
    target: &str,
    count: u32,
    size: u32,
    interval: &str,
    interface: &str,
    arp_ping: bool,
) -> Result<String, String> {
    let target = sanitize_param("target", target, false)?;
    let count = count.clamp(1, 50);
    let size = size.clamp(28, 65500);
    let interval = sanitize_param("interval", interval, true)?;
    let interface = sanitize_param("interface", interface, true)?;

    let mut cmd = format!("/tool ping address={target} count={count} size={size}");
    if !interval.is_empty() {
        cmd.push_str(&format!(" interval={interval}"));
    }
    if !interface.is_empty() {
        cmd.push_str(&format!(" interface={interface}"));
    }
    if arp_ping {
        cmd.push_str(" arp-ping=yes");
    }
    Ok(cmd)
}

pub fn build_traceroute_cmd(
    target: &str,
    count: u32,
    size: u32,
    protocol: &str,
    interface: &str,
) -> Result<String, String> {
    let target = sanitize_param("target", target, false)?;
    let count = count.clamp(1, 30);
    let size = size.clamp(28, 65500);
    let protocol = sanitize_param("protocol", protocol, true)?;
    let interface = sanitize_param("interface", interface, true)?;

    let mut cmd = format!("/tool traceroute address={target} count={count} size={size}");
    if !protocol.is_empty() {
        let lower = protocol.to_ascii_lowercase();
        if !matches!(lower.as_str(), "icmp" | "udp") {
            return Err(format!("protocol must be 'icmp' or 'udp', got '{protocol}'"));
        }
        cmd.push_str(&format!(" protocol={lower}"));
    }
    if !interface.is_empty() {
        cmd.push_str(&format!(" interface={interface}"));
    }
    Ok(cmd)
}

pub fn build_torch_cmd(
    interface: &str,
    duration: &str,
    src_address: &str,
    dst_address: &str,
    protocol: &str,
    port: &str,
) -> Result<String, String> {
    let interface = sanitize_param("interface", interface, false)?;
    let duration_raw = if duration.trim().is_empty() { "5s" } else { duration };
    let duration = sanitize_param("duration", duration_raw, false)?;
    let src = sanitize_param("src_address", src_address, true)?;
    let dst = sanitize_param("dst_address", dst_address, true)?;
    let proto = sanitize_param("protocol", protocol, true)?;
    let port = sanitize_param("port", port, true)?;

    let mut cmd = format!("/tool torch interface={interface} duration={duration}");
    if !src.is_empty() {
        cmd.push_str(&format!(" src-address={src}"));
    }
    if !dst.is_empty() {
        cmd.push_str(&format!(" dst-address={dst}"));
    }
    if !proto.is_empty() {
        cmd.push_str(&format!(" protocol={proto}"));
    }
    if !port.is_empty() {
        cmd.push_str(&format!(" port={port}"));
    }
    Ok(cmd)
}

pub fn build_profile_cmd(duration: &str, cpu: &str) -> Result<String, String> {
    let duration_raw = if duration.trim().is_empty() { "5s" } else { duration };
    let duration = sanitize_param("duration", duration_raw, false)?;
    let cpu = sanitize_param("cpu", cpu, true)?;

    let mut cmd = format!("/tool profile duration={duration}");
    if !cpu.is_empty() {
        cmd.push_str(&format!(" cpu={cpu}"));
    }
    Ok(cmd)
}

pub fn build_ip_scan_cmd(
    interface: &str,
    address_range: &str,
    duration: &str,
) -> Result<String, String> {
    let interface = sanitize_param("interface", interface, false)?;
    let range = sanitize_param("address_range", address_range, true)?;
    let duration_raw = if duration.trim().is_empty() { "5s" } else { duration };
    let duration = sanitize_param("duration", duration_raw, false)?;

    let mut cmd = format!("/tool ip-scan interface={interface} duration={duration}");
    if !range.is_empty() {
        cmd.push_str(&format!(" address-range={range}"));
    }
    Ok(cmd)
}

pub fn build_btest_cmd(
    target: &str,
    protocol: &str,
    direction: &str,
    duration: &str,
    user: &str,
    password: &str,
) -> Result<String, String> {
    let target = sanitize_param("target", target, false)?;
    let proto_raw = if protocol.trim().is_empty() { "udp" } else { protocol };
    let protocol = sanitize_param("protocol", proto_raw, false)?.to_ascii_lowercase();
    if !matches!(protocol.as_str(), "udp" | "tcp") {
        return Err(format!("protocol must be 'udp' or 'tcp', got '{protocol}'"));
    }
    let dir_raw = if direction.trim().is_empty() { "both" } else { direction };
    let direction = sanitize_param("direction", dir_raw, false)?.to_ascii_lowercase();
    if !matches!(direction.as_str(), "both" | "transmit" | "receive") {
        return Err(format!(
            "direction must be 'both', 'transmit', or 'receive', got '{direction}'"
        ));
    }
    let dur_raw = if duration.trim().is_empty() { "10s" } else { duration };
    let duration = sanitize_param("duration", dur_raw, false)?;
    let user = sanitize_param("user", user, true)?;

    if !password.is_empty() {
        for ch in password.chars() {
            if ch == '"'
                || ch == '\''
                || ch.is_control()
                || matches!(ch, '\\' | '$' | '`' | ';' | '[' | ']')
            {
                return Err("password contains disallowed quote or control character".to_string());
            }
        }
    }

    let mut cmd = format!(
        "/tool bandwidth-test address={target} protocol={protocol} direction={direction} duration={duration}"
    );
    if !user.is_empty() {
        cmd.push_str(&format!(" user={user}"));
    }
    if !password.is_empty() {
        cmd.push_str(&format!(" password=\"{password}\""));
    }
    Ok(cmd)
}

pub fn build_sniffer_cmd(
    interface: &str,
    filter_ip: &str,
    filter_port: &str,
    duration: &str,
) -> Result<String, String> {
    let interface = sanitize_param("interface", interface, false)?;
    let filter_ip = sanitize_param("filter_ip", filter_ip, true)?;
    let filter_port = sanitize_param("filter_port", filter_port, true)?;
    let dur_raw = if duration.trim().is_empty() { "10s" } else { duration };
    let duration = sanitize_param("duration", dur_raw, false)?;

    let mut cmd = format!("/tool sniffer quick interface={interface} duration={duration}");
    if !filter_ip.is_empty() {
        cmd.push_str(&format!(" ip-address={filter_ip}"));
    }
    if !filter_port.is_empty() {
        cmd.push_str(&format!(" port={filter_port}"));
    }
    Ok(cmd)
}

pub fn build_wol_cmd(mac: &str, interface: &str) -> Result<String, String> {
    let mac = sanitize_param("mac", mac, false)?;
    let parts: Vec<&str> = mac.split([':', '-']).collect();
    let valid_mac = parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()));
    if !valid_mac {
        return Err(format!("mac must be 6 hex octets (e.g. AA:BB:CC:DD:EE:FF), got '{mac}'"));
    }
    let interface = sanitize_param("interface", interface, true)?;
    let mut cmd = format!("/tool wol mac={mac}");
    if !interface.is_empty() {
        cmd.push_str(&format!(" interface={interface}"));
    }
    Ok(cmd)
}

fn looks_like_rtt(tok: &str) -> bool {
    tok.chars().next().is_some_and(|c| c.is_ascii_digit())
        && (tok.contains("ms") || tok.contains("us") || tok.contains("ns") || tok.ends_with('s'))
}

pub fn parse_ping_output(stdout: &str) -> Json {
    let mut replies = Vec::new();
    let mut summary = JMap::new();

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("sent=") && trimmed.contains("received=") {
            for tok in trimmed.split_whitespace() {
                if let Some((k, v)) = tok.split_once('=') {
                    match k {
                        "sent" => {
                            if let Ok(n) = v.parse::<u64>() {
                                summary.insert("sent".into(), json!(n));
                            }
                        }
                        "received" => {
                            if let Ok(n) = v.parse::<u64>() {
                                summary.insert("received".into(), json!(n));
                            }
                        }
                        "packet-loss" => {
                            summary.insert("packet_loss".into(), json!(v));
                        }
                        "min-rtt" => {
                            summary.insert("min_rtt".into(), json!(v));
                        }
                        "avg-rtt" => {
                            summary.insert("avg_rtt".into(), json!(v));
                        }
                        "max-rtt" => {
                            summary.insert("max_rtt".into(), json!(v));
                        }
                        _ => {}
                    }
                }
            }
            continue;
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }
        let Ok(seq) = tokens[0].parse::<u64>() else {
            continue;
        };
        let host = tokens[1];
        if !host.contains('.') && !host.contains(':') {
            continue;
        }
        let rest = &tokens[2..];

        let mut size: Option<u64> = None;
        let mut ttl: Option<u64> = None;
        let mut time: Option<String> = None;
        let mut status: Option<String> = None;

        if rest.len() >= 3 {
            if let (Ok(s), Ok(t)) = (rest[0].parse::<u64>(), rest[1].parse::<u64>()) {
                if looks_like_rtt(rest[2]) {
                    size = Some(s);
                    ttl = Some(t);
                    time = Some(rest[2].to_string());
                    if rest.len() > 3 {
                        status = Some(rest[3..].join(" "));
                    }
                } else {
                    status = Some(rest.join(" "));
                }
            } else if looks_like_rtt(rest[0]) {
                time = Some(rest[0].to_string());
                if rest.len() > 1 {
                    status = Some(rest[1..].join(" "));
                }
            } else {
                status = Some(rest.join(" "));
            }
        } else if looks_like_rtt(rest[0]) {
            time = Some(rest[0].to_string());
            if rest.len() > 1 {
                status = Some(rest[1..].join(" "));
            }
        } else {
            status = Some(rest.join(" "));
        }

        replies.push(json!({
            "seq": seq,
            "host": host,
            "size": size,
            "ttl": ttl,
            "time": time,
            "status": status,
        }));
    }

    json!({
        "replies": replies,
        "summary": Json::Object(summary),
    })
}

pub fn parse_profile_output(stdout: &str) -> Vec<(String, f32)> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        let Some(pct_idx) = tokens.iter().rposition(|t| t.ends_with('%')) else {
            continue;
        };
        if pct_idx == 0 {
            continue;
        }
        let pct_str = tokens[pct_idx].trim_end_matches('%');
        let Ok(pct) = pct_str.parse::<f32>() else {
            continue;
        };
        let mut name_end = pct_idx;
        if name_end > 1 {
            let prev = tokens[name_end - 1];
            if prev.eq_ignore_ascii_case("all") || prev.chars().all(|c| c.is_ascii_digit()) {
                name_end -= 1;
            }
        }
        let name = tokens[..name_end].join(" ");
        if !name.is_empty() && !name.eq_ignore_ascii_case("name") {
            out.push((name, pct));
        }
    }
    out.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    out
}

/// Parse an interval string such as `"1s"`, `"500ms"`, or `"0.5s"` into milliseconds.
pub fn parse_interval_ms(raw: &str) -> u32 {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return 1000;
    }
    let ms = if let Some(prefix) = s.strip_suffix("ms") {
        prefix.trim().parse::<f64>().ok()
    } else if let Some(prefix) = s.strip_suffix('s') {
        prefix.trim().parse::<f64>().ok().map(|v| v * 1000.0)
    } else if let Ok(v) = s.parse::<f64>() {
        if v <= 60.0 {
            Some(v * 1000.0)
        } else {
            Some(v)
        }
    } else {
        None
    };
    match ms {
        Some(v) if v.is_finite() && v > 0.0 => (v.round() as u32).clamp(10, 60_000),
        _ => 1000,
    }
}

/// Parse a RouterOS duration string such as `"5s"`, `"1m"`, or `"500ms"` into whole seconds.
pub fn parse_duration_secs(raw: &str, default_secs: u64) -> u64 {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return default_secs.clamp(1, 300);
    }
    let secs = if let Some(prefix) = s.strip_suffix("ms") {
        prefix
            .trim()
            .parse::<f64>()
            .ok()
            .map(|v| (v / 1000.0).ceil() as u64)
    } else if let Some(prefix) = s.strip_suffix('s') {
        prefix.trim().parse::<f64>().ok().map(|v| v.round() as u64)
    } else if let Some(prefix) = s.strip_suffix('m') {
        prefix
            .trim()
            .parse::<f64>()
            .ok()
            .map(|v| (v * 60.0).round() as u64)
    } else if let Some(prefix) = s.strip_suffix('h') {
        prefix
            .trim()
            .parse::<f64>()
            .ok()
            .map(|v| (v * 3600.0).round() as u64)
    } else {
        s.parse::<f64>().ok().map(|v| v.round() as u64)
    };
    match secs {
        Some(v) if v > 0 => v.clamp(1, 300),
        _ => default_secs.clamp(1, 300),
    }
}

struct DiagResult {
    kind: DiagToolKind,
    transport: &'static str,
    live_json: Option<Json>,
    result: Result<String, String>,
}

pub struct ToolsPanel {
    pub active_kind: DiagToolKind,
    pub ping_target: String,
    pub ping_count: String,
    pub ping_size: String,
    pub ping_interval: String,
    pub ping_interface: String,
    pub ping_arp: bool,

    pub trace_target: String,
    pub trace_count: String,
    pub trace_size: String,
    pub trace_protocol: String,
    pub trace_interface: String,

    pub torch_interface: String,
    pub torch_duration: String,
    pub torch_src: String,
    pub torch_dst: String,
    pub torch_protocol: String,
    pub torch_port: String,

    pub profile_duration: String,
    pub profile_cpu: String,

    pub scan_interface: String,
    pub scan_range: String,
    pub scan_duration: String,

    pub btest_target: String,
    pub btest_protocol: String,
    pub btest_direction: String,
    pub btest_duration: String,
    pub btest_user: String,
    pub btest_password: String,

    pub sniffer_interface: String,
    pub sniffer_filter_ip: String,
    pub sniffer_filter_port: String,
    pub sniffer_duration: String,

    pub wol_mac: String,
    pub wol_interface: String,

    pub running: bool,
    task: Option<tokio::task::JoinHandle<()>>,
    cancel_flag: Option<Arc<AtomicBool>>,
    tx: mpsc::UnboundedSender<DiagResult>,
    rx: mpsc::UnboundedReceiver<DiagResult>,
    update_tx: mpsc::UnboundedSender<(DiagToolKind, Json)>,
    update_rx: mpsc::UnboundedReceiver<(DiagToolKind, Json)>,
    pub live_json: HashMap<DiagToolKind, Json>,
    pub transports: HashMap<DiagToolKind, String>,
    pub outputs: HashMap<DiagToolKind, String>,
    pub errors: HashMap<DiagToolKind, String>,
    pub status: String,
}

impl Default for ToolsPanel {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ToolsPanel {
    fn drop(&mut self) {
        if let Some(flag) = self.cancel_flag.take() {
            flag.store(true, Ordering::Relaxed);
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

impl ToolsPanel {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let (update_tx, update_rx) = mpsc::unbounded_channel();
        Self {
            active_kind: DiagToolKind::Ping,
            ping_target: "8.8.8.8".to_string(),
            ping_count: "10".to_string(),
            ping_size: "56".to_string(),
            ping_interval: "1s".to_string(),
            ping_interface: String::new(),
            ping_arp: false,

            trace_target: "8.8.8.8".to_string(),
            trace_count: "3".to_string(),
            trace_size: "56".to_string(),
            trace_protocol: "icmp".to_string(),
            trace_interface: String::new(),

            torch_interface: "ether1".to_string(),
            torch_duration: "10s".to_string(),
            torch_src: String::new(),
            torch_dst: String::new(),
            torch_protocol: String::new(),
            torch_port: String::new(),

            profile_duration: "5s".to_string(),
            profile_cpu: "all".to_string(),

            scan_interface: "ether1".to_string(),
            scan_range: String::new(),
            scan_duration: "10s".to_string(),

            btest_target: String::new(),
            btest_protocol: "udp".to_string(),
            btest_direction: "both".to_string(),
            btest_duration: "10s".to_string(),
            btest_user: String::new(),
            btest_password: String::new(),

            sniffer_interface: "ether1".to_string(),
            sniffer_filter_ip: String::new(),
            sniffer_filter_port: String::new(),
            sniffer_duration: "10s".to_string(),

            wol_mac: String::new(),
            wol_interface: String::new(),

            running: false,
            task: None,
            cancel_flag: None,
            tx,
            rx,
            update_tx,
            update_rx,
            live_json: HashMap::new(),
            transports: HashMap::new(),
            outputs: HashMap::new(),
            errors: HashMap::new(),
            status: "Ready".to_string(),
        }
    }

    pub fn poll(&mut self) {
        while let Ok((kind, val)) = self.update_rx.try_recv() {
            self.live_json.insert(kind, val);
        }
        while let Ok(ev) = self.rx.try_recv() {
            self.running = false;
            self.task = None;
            self.cancel_flag = None;
            self.transports.insert(ev.kind, ev.transport.to_string());
            if ev.transport != "m2" {
                self.live_json.remove(&ev.kind);
            } else if let Some(j) = ev.live_json {
                self.live_json.insert(ev.kind, j);
            }
            match ev.result {
                Ok(out) => {
                    self.outputs.insert(ev.kind, out);
                    self.errors.remove(&ev.kind);
                    self.status = format!("{} finished", ev.kind.title());
                }
                Err(err) => {
                    self.errors.insert(ev.kind, err);
                    self.status = format!("{} failed", ev.kind.title());
                }
            }
        }
    }

    pub fn set_kind(&mut self, kind: DiagToolKind) {
        self.active_kind = kind;
    }

    pub fn stop(&mut self) {
        if let Some(flag) = self.cancel_flag.as_ref() {
            let already_cancelling = flag.swap(true, Ordering::Relaxed);
            if !already_cancelling {
                self.status = "Cancelling M2 diagnostic...".to_string();
                return;
            }
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
        self.cancel_flag = None;
        self.running = false;
        self.status = "Stopped".to_string();
    }

    fn force_abort_previous(&mut self) {
        if let Some(flag) = self.cancel_flag.take() {
            flag.store(true, Ordering::Relaxed);
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
        self.running = false;
    }

    pub fn prefill_and_start(
        &mut self,
        kind: DiagToolKind,
        target_or_iface: String,
        mgr: Arc<RouterManager>,
        rt: &Arc<Runtime>,
        profile: String,
    ) {
        self.active_kind = kind;
        match kind {
            DiagToolKind::Ping => self.ping_target = target_or_iface,
            DiagToolKind::Traceroute => self.trace_target = target_or_iface,
            DiagToolKind::BandwidthTest => self.btest_target = target_or_iface,
            DiagToolKind::Torch => self.torch_interface = target_or_iface,
            DiagToolKind::IpScan => self.scan_interface = target_or_iface,
            DiagToolKind::PacketSniffer => self.sniffer_interface = target_or_iface,
            DiagToolKind::WakeOnLan => self.wol_mac = target_or_iface,
            DiagToolKind::Profile => {}
        }
        self.start_active(mgr, rt, profile);
    }

    fn build_active_command(&self) -> Result<String, String> {
        match self.active_kind {
            DiagToolKind::Ping => {
                let count = self
                    .ping_count
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| "count must be a positive integer".to_string())?;
                let size = self
                    .ping_size
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| "size must be a positive integer".to_string())?;
                build_ping_cmd(
                    &self.ping_target,
                    count,
                    size,
                    &self.ping_interval,
                    &self.ping_interface,
                    self.ping_arp,
                )
            }
            DiagToolKind::Traceroute => {
                let count = self
                    .trace_count
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| "count must be a positive integer".to_string())?;
                let size = self
                    .trace_size
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| "size must be a positive integer".to_string())?;
                build_traceroute_cmd(
                    &self.trace_target,
                    count,
                    size,
                    &self.trace_protocol,
                    &self.trace_interface,
                )
            }
            DiagToolKind::Torch => build_torch_cmd(
                &self.torch_interface,
                &self.torch_duration,
                &self.torch_src,
                &self.torch_dst,
                &self.torch_protocol,
                &self.torch_port,
            ),
            DiagToolKind::Profile => build_profile_cmd(&self.profile_duration, &self.profile_cpu),
            DiagToolKind::IpScan => {
                build_ip_scan_cmd(&self.scan_interface, &self.scan_range, &self.scan_duration)
            }
            DiagToolKind::BandwidthTest => build_btest_cmd(
                &self.btest_target,
                &self.btest_protocol,
                &self.btest_direction,
                &self.btest_duration,
                &self.btest_user,
                &self.btest_password,
            ),
            DiagToolKind::PacketSniffer => build_sniffer_cmd(
                &self.sniffer_interface,
                &self.sniffer_filter_ip,
                &self.sniffer_filter_port,
                &self.sniffer_duration,
            ),
            DiagToolKind::WakeOnLan => build_wol_cmd(&self.wol_mac, &self.wol_interface),
        }
    }

    fn start_active(&mut self, mgr: Arc<RouterManager>, rt: &Arc<Runtime>, profile: String) {
        if profile.trim().is_empty() {
            self.errors.insert(
                self.active_kind,
                "No router profile selected".to_string(),
            );
            self.status = "No active profile".to_string();
            return;
        }
        let ssh_cmd = match self.build_active_command() {
            Ok(c) => c,
            Err(e) => {
                self.errors.insert(self.active_kind, e);
                self.status = "Invalid parameters".to_string();
                return;
            }
        };

        self.force_abort_previous();
        self.running = true;
        self.errors.remove(&self.active_kind);
        self.live_json.remove(&self.active_kind);
        self.status = format!("Running {}...", self.active_kind.title());

        let kind = self.active_kind;
        let tx = self.tx.clone();
        let panel_upd_tx = self.update_tx.clone();

        let use_m2 = match kind {
            DiagToolKind::Ping => self.ping_target.trim().parse::<IpAddr>().is_ok(),
            DiagToolKind::Traceroute => self.trace_target.trim().parse::<IpAddr>().is_ok(),
            DiagToolKind::Torch
            | DiagToolKind::Profile
            | DiagToolKind::IpScan
            | DiagToolKind::WakeOnLan => true,
            DiagToolKind::BandwidthTest | DiagToolKind::PacketSniffer => false,
        };

        if use_m2 {
            self.transports.insert(kind, "m2".to_string());
            let cancel = Arc::new(AtomicBool::new(false));
            self.cancel_flag = Some(cancel.clone());

            let ping_target = self.ping_target.trim().to_string();
            let ping_count = self.ping_count.trim().parse::<u32>().unwrap_or(10).clamp(1, 50);
            let ping_size = self.ping_size.trim().parse::<u32>().unwrap_or(56).clamp(28, 65500);
            let ping_interval_ms = parse_interval_ms(&self.ping_interval);
            let ping_arp = self.ping_arp;

            let trace_target = self.trace_target.trim().to_string();
            let trace_count = self.trace_count.trim().parse::<u32>().unwrap_or(3).clamp(1, 30);
            let trace_size = self.trace_size.trim().parse::<u32>().unwrap_or(56).clamp(28, 65500);
            let trace_udp = self.trace_protocol.trim().eq_ignore_ascii_case("udp");

            let torch_iface = self.torch_interface.trim().to_string();
            let torch_dur = parse_duration_secs(&self.torch_duration, 10);

            let profile_dur = parse_duration_secs(&self.profile_duration, 5);

            let scan_iface = self.scan_interface.trim().to_string();
            let scan_dur = parse_duration_secs(&self.scan_duration, 10);

            let wol_mac = self.wol_mac.trim().to_string();
            let wol_iface = if self.wol_interface.trim().is_empty() {
                None
            } else {
                Some(self.wol_interface.trim().to_string())
            };

            let handle = rt.spawn(async move {
                let (upd_tx, mut upd_rx) = mpsc::unbounded_channel::<Json>();
                let fwd_tx = panel_upd_tx.clone();
                let fwd = tokio::spawn(async move {
                    while let Some(v) = upd_rx.recv().await {
                        let _ = fwd_tx.send((kind, v));
                    }
                });

                let m2_res = match kind {
                    DiagToolKind::Ping => {
                        mgr.m2_ping(
                            Some(&profile),
                            &ping_target,
                            ping_count,
                            ping_size,
                            ping_interval_ms,
                            ping_arp,
                            Some(upd_tx),
                            Some(cancel.clone()),
                        )
                        .await
                    }
                    DiagToolKind::Traceroute => {
                        mgr.m2_traceroute(
                            Some(&profile),
                            &trace_target,
                            trace_count,
                            trace_size,
                            1000,
                            trace_udp,
                            Some(upd_tx),
                            Some(cancel.clone()),
                        )
                        .await
                    }
                    DiagToolKind::Torch => {
                        mgr.m2_torch(
                            Some(&profile),
                            &torch_iface,
                            torch_dur,
                            Some(upd_tx),
                            Some(cancel.clone()),
                        )
                        .await
                    }
                    DiagToolKind::Profile => {
                        mgr.m2_cpu_profile(
                            Some(&profile),
                            profile_dur,
                            Some(upd_tx),
                            Some(cancel.clone()),
                        )
                        .await
                    }
                    DiagToolKind::IpScan => {
                        mgr.m2_ip_scan(
                            Some(&profile),
                            &scan_iface,
                            scan_dur,
                            Some(upd_tx),
                            Some(cancel.clone()),
                        )
                        .await
                    }
                    DiagToolKind::WakeOnLan => {
                        drop(upd_tx);
                        mgr.m2_wol(Some(&profile), &wol_mac, wol_iface.as_deref())
                            .await
                    }
                    _ => unreachable!(),
                };
                let _ = fwd.await;

                match m2_res {
                    Ok(v) => {
                        let text = summarize_m2_result(kind, &v);
                        let _ = tx.send(DiagResult {
                            kind,
                            transport: "m2",
                            live_json: Some(v),
                            result: Ok(text),
                        });
                    }
                    Err(m2_err) => {
                        if cancel.load(Ordering::Relaxed) {
                            let _ = tx.send(DiagResult {
                                kind,
                                transport: "m2",
                                live_json: None,
                                result: Ok("Cancelled by user.".to_string()),
                            });
                        } else {
                            let ssh_res = run_ssh_command(&mgr, &profile, &ssh_cmd).await;
                            let final_res = match ssh_res {
                                Ok(out) => Ok(out),
                                Err(ssh_err) => Err(format!(
                                    "M2 failed ({}: {}); SSH fallback failed ({ssh_err})",
                                    m2_err.kind, m2_err.message
                                )),
                            };
                            let _ = tx.send(DiagResult {
                                kind,
                                transport: "ssh",
                                live_json: None,
                                result: final_res,
                            });
                        }
                    }
                }
            });
            self.task = Some(handle);
        } else {
            self.transports.insert(kind, "ssh".to_string());
            let handle = rt.spawn(async move {
                let res = run_ssh_command(&mgr, &profile, &ssh_cmd).await;
                let _ = tx.send(DiagResult {
                    kind,
                    transport: "ssh",
                    live_json: None,
                    result: res,
                });
            });
            self.task = Some(handle);
        }
    }

    pub fn render(
        &mut self,
        ui: &mut Ui,
        mgr: Arc<RouterManager>,
        rt: &Arc<Runtime>,
        profile: &str,
        known_interfaces: &[String],
        pal: &Palette,
        t: &Theme,
    ) {
        self.poll();
        if self.running {
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        }

        Frame::default()
            .fill(pal.panel_bg)
            .stroke(Stroke::new(t.border_width, pal.border))
            .corner_radius(CornerRadius::same(t.radius))
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 6.0;

                // Tool switcher strip
                ui.horizontal_wrapped(|ui| {
                    for &k in DiagToolKind::all() {
                        let active = self.active_kind == k;
                        let btn = egui::Button::new(
                            RichText::new(k.title())
                                .size(t.small_font_size)
                                .color(if active { pal.accent_text } else { pal.text }),
                        )
                        .fill(if active { pal.accent } else { pal.topbar_bg })
                        .stroke(Stroke::new(t.border_width, if active { pal.accent } else { pal.border }))
                        .corner_radius(CornerRadius::same(t.radius));
                        if ui.add(btn).clicked() {
                            self.set_kind(k);
                        }
                    }
                });

                ui.separator();

                // Tool-specific form
                match self.active_kind {
                    DiagToolKind::Ping => {
                        form_row(ui, pal, t, "Ping To", |ui| {
                            ui.add(egui::TextEdit::singleline(&mut self.ping_target).desired_width(220.0));
                        });
                        ui.horizontal(|ui| {
                            form_inline(ui, pal, t, "Count", &mut self.ping_count, 70.0);
                            form_inline(ui, pal, t, "Packet Size", &mut self.ping_size, 70.0);
                            form_inline(ui, pal, t, "Interval", &mut self.ping_interval, 70.0);
                        });
                        form_row(ui, pal, t, "Interface", |ui| {
                            iface_input(ui, "ping_iface", &mut self.ping_interface, known_interfaces, pal);
                            ui.checkbox(&mut self.ping_arp, "ARP Ping");
                        });
                    }
                    DiagToolKind::Traceroute => {
                        form_row(ui, pal, t, "Traceroute To", |ui| {
                            ui.add(egui::TextEdit::singleline(&mut self.trace_target).desired_width(220.0));
                        });
                        ui.horizontal(|ui| {
                            form_inline(ui, pal, t, "Count", &mut self.trace_count, 70.0);
                            form_inline(ui, pal, t, "Packet Size", &mut self.trace_size, 70.0);
                            ui.label(RichText::new("Protocol:").color(pal.text));
                            egui::ComboBox::from_id_salt("trace_proto")
                                .selected_text(&self.trace_protocol)
                                .width(85.0)
                                .show_ui(ui, |ui| {
                                    for p in ["icmp", "udp"] {
                                        if ui.selectable_label(self.trace_protocol == p, p).clicked() {
                                            self.trace_protocol = p.to_string();
                                        }
                                    }
                                });
                        });
                        form_row(ui, pal, t, "Interface", |ui| {
                            iface_input(ui, "trace_iface", &mut self.trace_interface, known_interfaces, pal);
                        });
                    }
                    DiagToolKind::Torch => {
                        form_row(ui, pal, t, "Interface", |ui| {
                            iface_input(ui, "torch_iface", &mut self.torch_interface, known_interfaces, pal);
                            ui.label(RichText::new("Duration:").color(pal.text));
                            ui.add(egui::TextEdit::singleline(&mut self.torch_duration).desired_width(70.0));
                        });
                        ui.horizontal(|ui| {
                            form_inline(ui, pal, t, "Src Address", &mut self.torch_src, 130.0);
                            form_inline(ui, pal, t, "Dst Address", &mut self.torch_dst, 130.0);
                        });
                        ui.horizontal(|ui| {
                            form_inline(ui, pal, t, "Protocol", &mut self.torch_protocol, 90.0);
                            form_inline(ui, pal, t, "Port", &mut self.torch_port, 90.0);
                        });
                    }
                    DiagToolKind::Profile => {
                        ui.horizontal(|ui| {
                            form_inline(ui, pal, t, "Duration", &mut self.profile_duration, 80.0);
                            form_inline(ui, pal, t, "CPU", &mut self.profile_cpu, 80.0);
                        });
                    }
                    DiagToolKind::IpScan => {
                        form_row(ui, pal, t, "Interface", |ui| {
                            iface_input(ui, "scan_iface", &mut self.scan_interface, known_interfaces, pal);
                        });
                        ui.horizontal(|ui| {
                            form_inline(ui, pal, t, "Address Range", &mut self.scan_range, 160.0);
                            form_inline(ui, pal, t, "Duration", &mut self.scan_duration, 80.0);
                        });
                    }
                    DiagToolKind::BandwidthTest => {
                        form_row(ui, pal, t, "Test To", |ui| {
                            ui.add(egui::TextEdit::singleline(&mut self.btest_target).desired_width(220.0));
                        });
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Protocol:").color(pal.text));
                            egui::ComboBox::from_id_salt("btest_proto")
                                .selected_text(&self.btest_protocol)
                                .width(80.0)
                                .show_ui(ui, |ui| {
                                    for p in ["udp", "tcp"] {
                                        if ui.selectable_label(self.btest_protocol == p, p).clicked() {
                                            self.btest_protocol = p.to_string();
                                        }
                                    }
                                });
                            ui.label(RichText::new("Direction:").color(pal.text));
                            egui::ComboBox::from_id_salt("btest_dir")
                                .selected_text(&self.btest_direction)
                                .width(95.0)
                                .show_ui(ui, |ui| {
                                    for d in ["both", "transmit", "receive"] {
                                        if ui.selectable_label(self.btest_direction == d, d).clicked() {
                                            self.btest_direction = d.to_string();
                                        }
                                    }
                                });
                            form_inline(ui, pal, t, "Duration", &mut self.btest_duration, 70.0);
                        });
                        ui.horizontal(|ui| {
                            form_inline(ui, pal, t, "User", &mut self.btest_user, 130.0);
                            ui.label(RichText::new("Password:").color(pal.text));
                            ui.add(egui::TextEdit::singleline(&mut self.btest_password).password(true).desired_width(130.0));
                        });
                    }
                    DiagToolKind::PacketSniffer => {
                        form_row(ui, pal, t, "Interface", |ui| {
                            iface_input(ui, "sniff_iface", &mut self.sniffer_interface, known_interfaces, pal);
                            ui.label(RichText::new("Duration:").color(pal.text));
                            ui.add(egui::TextEdit::singleline(&mut self.sniffer_duration).desired_width(70.0));
                        });
                        ui.horizontal(|ui| {
                            form_inline(ui, pal, t, "Filter IP", &mut self.sniffer_filter_ip, 140.0);
                            form_inline(ui, pal, t, "Filter Port", &mut self.sniffer_filter_port, 90.0);
                        });
                    }
                    DiagToolKind::WakeOnLan => {
                        form_row(ui, pal, t, "MAC Address", |ui| {
                            ui.add(egui::TextEdit::singleline(&mut self.wol_mac).hint_text("AA:BB:CC:DD:EE:FF").desired_width(190.0));
                        });
                        form_row(ui, pal, t, "Interface", |ui| {
                            iface_input(ui, "wol_iface", &mut self.wol_interface, known_interfaces, pal);
                        });
                    }
                }

                // Action buttons + status
                ui.horizontal(|ui| {
                    let can_start = !self.running && !profile.trim().is_empty();
                    let start_btn = egui::Button::new(
                        RichText::new("Start").color(if can_start { pal.accent_text } else { pal.text_muted }),
                    )
                    .fill(if can_start { pal.accent } else { pal.topbar_bg })
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(t.radius))
                    .min_size(Vec2::new(68.0, 26.0));
                    if ui.add_enabled(can_start, start_btn).clicked() {
                        self.start_active(mgr.clone(), rt, profile.to_string());
                    }

                    if ui.add_enabled(self.running, egui::Button::new("Stop").min_size(Vec2::new(64.0, 26.0))).clicked() {
                        self.stop();
                    }

                    if ui.add(egui::Button::new("Clear").min_size(Vec2::new(64.0, 26.0))).clicked() {
                        self.outputs.remove(&self.active_kind);
                        self.errors.remove(&self.active_kind);
                        self.live_json.remove(&self.active_kind);
                        self.transports.remove(&self.active_kind);
                        self.status = "Cleared".to_string();
                    }

                    ui.separator();
                    if self.running {
                        ui.spinner();
                    }
                    let status_col = if self.errors.contains_key(&self.active_kind) {
                        pal.danger
                    } else if self.running {
                        pal.accent
                    } else {
                        pal.text_muted
                    };
                    ui.label(RichText::new(&self.status).size(t.small_font_size).color(status_col));

                    if let Some(tr) = self.transports.get(&self.active_kind) {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let (badge_txt, badge_col) = if tr == "m2" {
                                ("M2 native (8291)", pal.success)
                            } else {
                                ("SSH fallback", pal.warning)
                            };
                            Frame::default()
                                .fill(pal.topbar_bg)
                                .stroke(Stroke::new(1.0, badge_col))
                                .corner_radius(CornerRadius::same(t.radius))
                                .inner_margin(Margin::symmetric(8, 2))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(badge_txt)
                                            .size(t.small_font_size)
                                            .color(badge_col),
                                    );
                                });
                        });
                    }
                });

                if let Some(err) = self.errors.get(&self.active_kind) {
                    Frame::default()
                        .fill(pal.topbar_bg)
                        .stroke(Stroke::new(1.0, pal.danger))
                        .corner_radius(CornerRadius::same(t.radius))
                        .inner_margin(Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(RichText::new(err).color(pal.danger).size(t.small_font_size)).wrap());
                        });
                }

                // Live M2 structured visualization when transport is M2
                let is_m2 = self
                    .transports
                    .get(&self.active_kind)
                    .map(String::as_str)
                    == Some("m2");
                if is_m2 {
                    if let Some(live) = self.live_json.get(&self.active_kind) {
                        render_m2_live_view(ui, self.active_kind, live, pal, t);
                        return;
                    }
                }

                // Fallback SSH / raw monospace visualizations
                let current_out = self.outputs.get(&self.active_kind).cloned().unwrap_or_default();
                if self.active_kind == DiagToolKind::Ping && !current_out.is_empty() {
                    let parsed = parse_ping_output(&current_out);
                    if let Some(sum) = parsed.get("summary").and_then(Json::as_object) {
                        if !sum.is_empty() {
                            ui.horizontal_wrapped(|ui| {
                                for (label, key) in [
                                    ("Sent", "sent"),
                                    ("Received", "received"),
                                    ("Loss", "packet_loss"),
                                    ("Min", "min_rtt"),
                                    ("Avg", "avg_rtt"),
                                    ("Max", "max_rtt"),
                                ] {
                                    if let Some(val) = sum.get(key) {
                                        let txt = json_val_str(val);
                                        stat_badge(ui, pal, t, label, &txt);
                                    }
                                }
                            });
                        }
                    }
                } else if self.active_kind == DiagToolKind::Profile && !current_out.is_empty() {
                    let entries = parse_profile_output(&current_out);
                    if !entries.is_empty() {
                        render_profile_bars(ui, &entries, pal, t);
                    }
                }

                // Monospace selectable output view
                Frame::default()
                    .fill(pal.topbar_bg)
                    .stroke(Stroke::new(t.border_width, pal.border))
                    .corner_radius(CornerRadius::same(t.radius))
                    .inner_margin(Margin::same(8))
                    .show(ui, |ui| {
                        let avail_h = ui.available_height().max(160.0);
                        egui::ScrollArea::both()
                            .max_height(avail_h)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                let display = if current_out.is_empty() {
                                    "Click Start to run this diagnostic tool on the active router."
                                } else {
                                    current_out.as_str()
                                };
                                let color = if current_out.is_empty() { pal.text_muted } else { pal.text };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(display)
                                            .monospace()
                                            .size(t.small_font_size)
                                            .color(color),
                                    )
                                    .selectable(true),
                                );
                            });
                    });
            });
    }
}

async fn run_ssh_command(mgr: &RouterManager, profile: &str, cmd: &str) -> Result<String, String> {
    let args = json!({
        "profile": profile,
        "command": cmd,
        "timeout_secs": 90,
    });
    match mgr.run_command_tool(&args).await {
        Ok(v) => {
            let stdout = v.get("stdout").and_then(Json::as_str).unwrap_or("");
            let stderr = v.get("stderr").and_then(Json::as_str).unwrap_or("");
            let exit = v.get("exit_status").and_then(Json::as_u64).unwrap_or(0);
            let timed_out = v.get("timed_out").and_then(Json::as_bool).unwrap_or(false);
            if exit != 0 && stdout.trim().is_empty() {
                Err(if stderr.trim().is_empty() {
                    format!("Command exited with status {exit}")
                } else {
                    stderr.trim().to_string()
                })
            } else {
                let mut text = stdout.to_string();
                if !stderr.trim().is_empty() {
                    if !text.is_empty() && !text.ends_with('\n') {
                        text.push('\n');
                    }
                    text.push_str(stderr);
                }
                if timed_out {
                    text.push_str("\n--- timed out ---\n");
                }
                if text.trim().is_empty() {
                    text = "(no output)".to_string();
                }
                Ok(text)
            }
        }
        Err(e) => Err(format!("{}: {}", e.kind, e.message)),
    }
}

fn summarize_m2_result(kind: DiagToolKind, v: &Json) -> String {
    match kind {
        DiagToolKind::Ping => {
            let sum = &v["summary"];
            if let Some(txt) = sum.get("text").and_then(Json::as_str) {
                if !txt.is_empty() {
                    return txt.to_string();
                }
            }
            format!(
                "sent={} received={} loss={} avg_ms={}",
                json_val_str(&sum["sent"]),
                json_val_str(&sum["received"]),
                json_val_str(&sum["packet_loss"]),
                json_val_str(&sum["avg_ms"])
            )
        }
        DiagToolKind::Traceroute => {
            let n = v["hops"].as_array().map(|a| a.len()).unwrap_or(0);
            format!("Traceroute completed: {n} hops")
        }
        DiagToolKind::Torch => {
            let n = v["flows"].as_array().map(|a| a.len()).unwrap_or(0);
            format!("Torch completed: {n} flows")
        }
        DiagToolKind::Profile => {
            let n = v["entries"].as_array().map(|a| a.len()).unwrap_or(0);
            format!("CPU Profile completed: {n} subsystems")
        }
        DiagToolKind::IpScan => {
            let n = v["hosts"].as_array().map(|a| a.len()).unwrap_or(0);
            format!("IP Scan completed: {n} hosts")
        }
        DiagToolKind::WakeOnLan => {
            format!("Wake-on-LAN packet sent to {}", json_val_str(&v["mac"]))
        }
        _ => serde_json::to_string_pretty(v).unwrap_or_default(),
    }
}

fn json_val_str(v: &Json) -> String {
    match v {
        Json::Null => String::new(),
        Json::String(s) => s.clone(),
        Json::Number(n) => n.to_string(),
        Json::Bool(b) => b.to_string(),
        Json::Array(arr) => arr
            .iter()
            .map(json_val_str)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        other => other.to_string(),
    }
}

fn stat_badge(ui: &mut Ui, pal: &Palette, t: &Theme, label: &str, txt: &str) {
    Frame::default()
        .fill(pal.topbar_bg)
        .stroke(Stroke::new(t.border_width, pal.border))
        .corner_radius(CornerRadius::same(t.radius))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(
                RichText::new(format!("{label}: {txt}"))
                    .size(t.small_font_size)
                    .color(pal.text),
            );
        });
}

fn render_profile_bars(ui: &mut Ui, entries: &[(String, f32)], pal: &Palette, t: &Theme) {
    Frame::default()
        .fill(pal.topbar_bg)
        .stroke(Stroke::new(t.border_width, pal.border))
        .corner_radius(CornerRadius::same(t.radius))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            for (name, pct) in entries.iter().take(16) {
                let bar_col = if name.eq_ignore_ascii_case("idle") {
                    pal.disabled
                } else if *pct >= 85.0 {
                    pal.danger
                } else if *pct >= 50.0 {
                    pal.warning
                } else {
                    pal.accent
                };
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(140.0, 18.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.label(RichText::new(name).size(t.small_font_size).color(pal.text));
                        },
                    );
                    let (rect, _) =
                        ui.allocate_exact_size(Vec2::new(240.0, 14.0), egui::Sense::hover());
                    ui.painter()
                        .rect_filled(rect, CornerRadius::same(t.radius), pal.panel_bg);
                    let frac = (*pct / 100.0).clamp(0.0, 1.0);
                    let fill_rect = egui::Rect::from_min_size(
                        rect.min,
                        Vec2::new(rect.width() * frac, rect.height()),
                    );
                    ui.painter()
                        .rect_filled(fill_rect, CornerRadius::same(t.radius), bar_col);
                    ui.label(
                        RichText::new(format!("{pct:.1}%"))
                            .size(t.small_font_size)
                            .color(pal.text_muted),
                    );
                });
            }
        });
}

fn render_live_table(
    ui: &mut Ui,
    pal: &Palette,
    t: &Theme,
    headers: &[&str],
    weights: &[f32],
    rows: &[Vec<(String, Option<Color32>)>],
    empty_msg: &str,
) {
    let avail_w = ui.available_width().max(320.0);
    let widths: Vec<f32> = weights.iter().map(|w| (avail_w * w).max(46.0)).collect();

    Frame::default()
        .fill(pal.topbar_bg)
        .stroke(Stroke::new(t.border_width, pal.border))
        .corner_radius(CornerRadius::same(t.radius))
        .inner_margin(Margin::same(0))
        .show(ui, |ui| {
            let (hrect, _) = ui.allocate_exact_size(Vec2::new(avail_w, 24.0), Sense::hover());
            ui.painter()
                .rect_filled(hrect, CornerRadius::ZERO, pal.panel_bg);
            ui.painter().line_segment(
                [hrect.left_bottom(), hrect.right_bottom()],
                Stroke::new(t.border_width, pal.border),
            );
            let hfont = FontId::proportional(t.small_font_size);
            let mut hx = hrect.left();
            for (i, hdr) in headers.iter().enumerate() {
                ui.painter().text(
                    Pos2::new(hx + 8.0, hrect.center().y),
                    Align2::LEFT_CENTER,
                    *hdr,
                    hfont.clone(),
                    pal.text,
                );
                hx += widths[i];
            }

            let max_h = ui.available_height().max(150.0);
            egui::ScrollArea::vertical()
                .max_height(max_h)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if rows.is_empty() {
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new(empty_msg)
                                    .size(t.small_font_size)
                                    .color(pal.text_muted),
                            );
                        });
                        return;
                    }
                    let rfont = FontId::monospace(t.small_font_size);
                    for (ridx, row) in rows.iter().enumerate() {
                        let (rrect, _) =
                            ui.allocate_exact_size(Vec2::new(avail_w, 22.0), Sense::hover());
                        let bg = if ridx % 2 == 1 {
                            pal.row_alt
                        } else {
                            pal.topbar_bg
                        };
                        ui.painter().rect_filled(rrect, CornerRadius::ZERO, bg);
                        ui.painter().line_segment(
                            [rrect.left_bottom(), rrect.right_bottom()],
                            Stroke::new(0.5, pal.border),
                        );
                        let mut cx = rrect.left();
                        for (cidx, (val, color_opt)) in row.iter().enumerate() {
                            let w = widths.get(cidx).copied().unwrap_or(80.0);
                            let cell_rect = Rect::from_min_size(
                                Pos2::new(cx, rrect.top()),
                                Vec2::new(w, rrect.height()),
                            );
                            ui.painter()
                                .with_clip_rect(cell_rect.shrink2(Vec2::new(4.0, 0.0)))
                                .text(
                                    Pos2::new(cx + 8.0, rrect.center().y),
                                    Align2::LEFT_CENTER,
                                    val,
                                    rfont.clone(),
                                    color_opt.unwrap_or(pal.text),
                                );
                            cx += w;
                        }
                    }
                });
        });
}

fn render_m2_live_view(
    ui: &mut Ui,
    kind: DiagToolKind,
    live: &Json,
    pal: &Palette,
    t: &Theme,
) {
    match kind {
        DiagToolKind::Ping => {
            if let Some(sum) = live.get("summary").and_then(Json::as_object) {
                ui.horizontal_wrapped(|ui| {
                    for (label, key) in [
                        ("Sent", "sent"),
                        ("Received", "received"),
                        ("Loss", "packet_loss"),
                        ("Min", "min_ms"),
                        ("Avg", "avg_ms"),
                        ("Max", "max_ms"),
                    ] {
                        if let Some(val) = sum.get(key) {
                            let mut txt = json_val_str(val);
                            if !txt.is_empty() && key == "packet_loss" && !txt.ends_with('%') {
                                txt.push('%');
                            } else if !txt.is_empty() && matches!(key, "min_ms" | "avg_ms" | "max_ms") {
                                txt.push_str(" ms");
                            }
                            if !txt.is_empty() {
                                stat_badge(ui, pal, t, label, &txt);
                            }
                        }
                    }
                });
            }
            let rows: Vec<Vec<(String, Option<Color32>)>> = live["replies"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|r| {
                            let status = json_val_str(&r["status"]);
                            let status_col = if status.is_empty()
                                || status.eq_ignore_ascii_case("ok")
                            {
                                Some(pal.success)
                            } else {
                                Some(pal.warning)
                            };
                            vec![
                                (json_val_str(&r["seq"]), Some(pal.text_muted)),
                                (json_val_str(&r["host"]), None),
                                (json_val_str(&r["size"]), Some(pal.text_muted)),
                                (json_val_str(&r["ttl"]), Some(pal.text_muted)),
                                (json_val_str(&r["time_ms"]), Some(pal.accent)),
                                (status, status_col),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            render_live_table(
                ui,
                pal,
                t,
                &["Seq", "Host", "Size", "TTL", "Time (ms)", "Status"],
                &[0.09, 0.30, 0.11, 0.11, 0.17, 0.22],
                &rows,
                "Waiting for ping replies...",
            );
        }
        DiagToolKind::Traceroute => {
            let rows: Vec<Vec<(String, Option<Color32>)>> = live["hops"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|h| {
                            let mut loss = json_val_str(&h["loss"]);
                            if !loss.is_empty() && !loss.ends_with('%') {
                                loss.push('%');
                            }
                            let status = json_val_str(&h["status"]);
                            let scol = if status.eq_ignore_ascii_case("timeout") {
                                Some(pal.warning)
                            } else {
                                Some(pal.text_muted)
                            };
                            vec![
                                (json_val_str(&h["hop"]), Some(pal.text_muted)),
                                (json_val_str(&h["hosts"]), None),
                                (loss, Some(pal.text_muted)),
                                (json_val_str(&h["sent"]), Some(pal.text_muted)),
                                (json_val_str(&h["last_ms"]), Some(pal.accent)),
                                (status, scol),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            render_live_table(
                ui,
                pal,
                t,
                &["Hop", "Host", "Loss %", "Sent", "Last (ms)", "Status"],
                &[0.08, 0.36, 0.12, 0.10, 0.14, 0.20],
                &rows,
                "Waiting for traceroute hops...",
            );
        }
        DiagToolKind::Torch => {
            let rows: Vec<Vec<(String, Option<Color32>)>> = live["flows"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|f| {
                            let src = format_addr_port(&f["src"], &f["src_port"]);
                            let dst = format_addr_port(&f["dst"], &f["dst_port"]);
                            let ip_p = json_val_str(&f["ip_proto"]);
                            let eth_p = json_val_str(&f["eth_proto"]);
                            let proto = if !ip_p.is_empty() { ip_p } else { eth_p };
                            let tx_bps = f["tx_bps"].as_u64().unwrap_or(0);
                            let rx_bps = f["rx_bps"].as_u64().unwrap_or(0);
                            let tx_pps = f["tx_pps"].as_u64().unwrap_or(0);
                            let rx_pps = f["rx_pps"].as_u64().unwrap_or(0);
                            vec![
                                (src, None),
                                (dst, None),
                                (proto, Some(pal.text_muted)),
                                (format_bitrate(tx_bps), Some(pal.accent)),
                                (format_bitrate(rx_bps), Some(pal.success)),
                                (format_pps(tx_pps), Some(pal.accent)),
                                (format_pps(rx_pps), Some(pal.success)),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            render_live_table(
                ui,
                pal,
                t,
                &["Src", "Dst", "Proto", "Tx Rate", "Rx Rate", "Tx p/s", "Rx p/s"],
                &[0.21, 0.21, 0.10, 0.13, 0.13, 0.11, 0.11],
                &rows,
                "Capturing Torch traffic flows...",
            );
        }
        DiagToolKind::Profile => {
            let mut entries: Vec<(String, f32)> = live["entries"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|e| {
                            let name = e.get("name").and_then(Json::as_str)?.to_string();
                            let pct = e.get("usage_pct").and_then(Json::as_f64)? as f32;
                            Some((name, pct))
                        })
                        .collect()
                })
                .unwrap_or_default();
            entries.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
            if entries.is_empty() {
                Frame::default()
                    .fill(pal.topbar_bg)
                    .stroke(Stroke::new(t.border_width, pal.border))
                    .corner_radius(CornerRadius::same(t.radius))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new("Sampling CPU profile...")
                                .size(t.small_font_size)
                                .color(pal.text_muted),
                        );
                    });
            } else {
                render_profile_bars(ui, &entries, pal, t);
            }
        }
        DiagToolKind::IpScan => {
            let rows: Vec<Vec<(String, Option<Color32>)>> = live["hosts"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|h| {
                            vec![
                                (json_val_str(&h["address"]), None),
                                (json_val_str(&h["mac"]), Some(pal.text_muted)),
                                (json_val_str(&h["time_ms"]), Some(pal.accent)),
                                (json_val_str(&h["dns"]), Some(pal.text_muted)),
                                (json_val_str(&h["snmp"]), Some(pal.text_muted)),
                                (json_val_str(&h["netbios"]), Some(pal.text_muted)),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            render_live_table(
                ui,
                pal,
                t,
                &["Address", "MAC", "Time (ms)", "DNS", "SNMP", "NetBIOS"],
                &[0.18, 0.21, 0.11, 0.20, 0.15, 0.15],
                &rows,
                "Scanning subnet for active hosts...",
            );
        }
        DiagToolKind::WakeOnLan => {
            Frame::default()
                .fill(pal.topbar_bg)
                .stroke(Stroke::new(t.border_width, pal.border))
                .corner_radius(CornerRadius::same(t.radius))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "Magic packet sent to {} (interface: {})",
                            json_val_str(&live["mac"]),
                            {
                                let iface = json_val_str(&live["interface"]);
                                if iface.is_empty() { "default".to_string() } else { iface }
                            }
                        ))
                        .size(t.small_font_size)
                        .color(pal.success),
                    );
                });
        }
        _ => {}
    }
}

fn format_addr_port(addr: &Json, port: &Json) -> String {
    let a = json_val_str(addr);
    let p = port.as_u64().unwrap_or(0);
    if p > 0 && !a.is_empty() {
        if a.contains(':') {
            format!("[{a}]:{p}")
        } else {
            format!("{a}:{p}")
        }
    } else {
        a
    }
}

fn form_row(ui: &mut Ui, pal: &Palette, t: &Theme, label: &str, add: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        let (lr, _) = ui.allocate_exact_size(Vec2::new(110.0, 24.0), egui::Sense::hover());
        ui.painter().text(
            lr.right_center() - Vec2::new(6.0, 0.0),
            egui::Align2::RIGHT_CENTER,
            label,
            egui::FontId::proportional(if t.pixel { 10.0 } else { t.font_size }),
            pal.text,
        );
        add(ui);
    });
}

fn form_inline(ui: &mut Ui, pal: &Palette, _t: &Theme, label: &str, value: &mut String, width: f32) {
    ui.label(RichText::new(format!("{label}:")).color(pal.text));
    ui.add(egui::TextEdit::singleline(value).desired_width(width));
}

fn iface_input(
    ui: &mut Ui,
    salt: &str,
    value: &mut String,
    known_interfaces: &[String],
    pal: &Palette,
) {
    ui.add(egui::TextEdit::singleline(value).desired_width(150.0));
    if !known_interfaces.is_empty() {
        egui::ComboBox::from_id_salt(salt)
            .selected_text(RichText::new("pick").color(pal.text_muted))
            .width(120.0)
            .show_ui(ui, |ui| {
                for iface in known_interfaces {
                    if ui.selectable_label(value == iface, iface).clicked() {
                        *value = iface.clone();
                    }
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_param_rejects_injection_characters() {
        assert_eq!(sanitize_param("target", " 8.8.8.8 ", false).unwrap(), "8.8.8.8");
        assert_eq!(sanitize_param("iface", "ether1-wan_0:1", false).unwrap(), "ether1-wan_0:1");
        assert_eq!(sanitize_param("opt", "  ", true).unwrap(), "");
        assert!(sanitize_param("req", "", false).is_err());

        for bad in [
            "8.8.8.8; /system reboot",
            "8.8.8.8\n/quit",
            "$(whoami)",
            "`id`",
            "ether1]",
            "[find]",
            "8.8.8.8 1.1.1.1",
            "ether1 | cat",
            "\"quoted\"",
        ] {
            assert!(sanitize_param("param", bad, false).is_err(), "must reject: {bad}");
        }
    }

    #[test]
    fn command_builders_produce_safe_routeros_cli() {
        assert_eq!(
            build_ping_cmd("8.8.8.8", 4, 56, "1s", "ether1", true).unwrap(),
            "/tool ping address=8.8.8.8 count=4 size=56 interval=1s interface=ether1 arp-ping=yes"
        );
        assert_eq!(
            build_traceroute_cmd("1.1.1.1", 3, 56, "udp", "").unwrap(),
            "/tool traceroute address=1.1.1.1 count=3 size=56 protocol=udp"
        );
        assert_eq!(
            build_torch_cmd("ether1", "5s", "10.0.0.0/24", "", "tcp", "443").unwrap(),
            "/tool torch interface=ether1 duration=5s src-address=10.0.0.0/24 protocol=tcp port=443"
        );
        assert_eq!(
            build_profile_cmd("5s", "all").unwrap(),
            "/tool profile duration=5s cpu=all"
        );
        assert_eq!(
            build_ip_scan_cmd("ether1", "192.168.88.0/24", "5s").unwrap(),
            "/tool ip-scan interface=ether1 duration=5s address-range=192.168.88.0/24"
        );
        assert_eq!(
            build_btest_cmd("192.168.88.1", "udp", "both", "10s", "tester", "s3cr3t!").unwrap(),
            "/tool bandwidth-test address=192.168.88.1 protocol=udp direction=both duration=10s user=tester password=\"s3cr3t!\""
        );
        assert!(build_btest_cmd("192.168.88.1", "udp", "both", "10s", "tester", "bad\"pass").is_err());
        assert!(build_btest_cmd("192.168.88.1", "udp", "both", "10s", "tester", "bad\npass").is_err());
        assert_eq!(
            build_sniffer_cmd("ether1", "8.8.8.8", "53", "10s").unwrap(),
            "/tool sniffer quick interface=ether1 duration=10s ip-address=8.8.8.8 port=53"
        );
        assert_eq!(
            build_wol_cmd("AA:BB:CC:DD:EE:FF", "bridge1").unwrap(),
            "/tool wol mac=AA:BB:CC:DD:EE:FF interface=bridge1"
        );
        assert!(build_wol_cmd("not-a-mac", "").is_err());
    }

    #[test]
    fn parse_ping_output_extracts_replies_and_summary() {
        let sample = "\
  SEQ HOST                                     SIZE TTL TIME       STATUS
    0 8.8.8.8                                    56 118 12ms345us
    1 8.8.8.8                                                  timeout
    2 8.8.8.8                                    56 118 11ms200us
    sent=3 received=2 packet-loss=33% min-rtt=11ms200us avg-rtt=11ms772us max-rtt=12ms345us
";
        let parsed = parse_ping_output(sample);
        let replies = parsed["replies"].as_array().unwrap();
        assert_eq!(replies.len(), 3);
        assert_eq!(replies[0]["seq"], 0);
        assert_eq!(replies[0]["host"], "8.8.8.8");
        assert_eq!(replies[0]["size"], 56);
        assert_eq!(replies[0]["ttl"], 118);
        assert_eq!(replies[0]["time"], "12ms345us");
        assert_eq!(replies[1]["seq"], 1);
        assert_eq!(replies[1]["status"], "timeout");
        assert_eq!(parsed["summary"]["sent"], 3);
        assert_eq!(parsed["summary"]["received"], 2);
        assert_eq!(parsed["summary"]["packet_loss"], "33%");
        assert_eq!(parsed["summary"]["min_rtt"], "11ms200us");
        assert_eq!(parsed["summary"]["avg_rtt"], "11ms772us");
        assert_eq!(parsed["summary"]["max_rtt"], "12ms345us");
    }

    #[test]
    fn parse_profile_output_sorts_descending() {
        let sample = "\
NAME                    CPU        USAGE
management              all         0.5%
networking              all         3.2%
idle                    all        96.3%
";
        let entries = parse_profile_output(sample);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].0, "idle");
        assert!((entries[0].1 - 96.3).abs() < 0.01);
        assert_eq!(entries[1].0, "networking");
        assert!((entries[1].1 - 3.2).abs() < 0.01);
        assert_eq!(entries[2].0, "management");
        assert!((entries[2].1 - 0.5).abs() < 0.01);
    }

    #[test]
    fn parse_interval_ms_and_duration_secs_work() {
        assert_eq!(parse_interval_ms("1s"), 1000);
        assert_eq!(parse_interval_ms("500ms"), 500);
        assert_eq!(parse_interval_ms("0.5s"), 500);
        assert_eq!(parse_interval_ms("2"), 2000);
        assert_eq!(parse_interval_ms("250"), 250);
        assert_eq!(parse_interval_ms(""), 1000);
        assert_eq!(parse_interval_ms("bad"), 1000);

        assert_eq!(parse_duration_secs("5s", 10), 5);
        assert_eq!(parse_duration_secs("1m", 10), 60);
        assert_eq!(parse_duration_secs("500ms", 10), 1);
        assert_eq!(parse_duration_secs("12", 10), 12);
        assert_eq!(parse_duration_secs("", 7), 7);
        assert_eq!(parse_duration_secs("bad", 7), 7);
    }
}
