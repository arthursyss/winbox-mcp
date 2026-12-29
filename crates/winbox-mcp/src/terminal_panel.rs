use crate::router::RouterManager;
use crate::term_session::{TermEvent, TermKind, TermSessionManager};
use crate::theme::{Palette, Theme};
use eframe::egui::{self, CornerRadius, Frame, Key, Margin, RichText, Stroke, TextStyle, Ui};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

pub struct TerminalPanel {
    pub kind: TermKind,
    term_mgr: TermSessionManager,
    tx: mpsc::UnboundedSender<TermEvent>,
    rx: mpsc::UnboundedReceiver<TermEvent>,
    buffers: HashMap<(String, TermKind), String>,
    statuses: HashMap<(String, TermKind), (bool, String)>,
    stopped: BTreeSet<(String, TermKind)>,
    auto_block: BTreeSet<(String, TermKind)>,
    connecting: BTreeSet<(String, TermKind)>,
    input: String,
    auto_scroll: bool,
    live_filter: String,
    pending_startup: Option<String>,
    history: HashMap<String, Vec<String>>,
    history_pos: HashMap<String, usize>,
}

impl TerminalPanel {
    pub fn new(rt: &Runtime) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            kind: TermKind::Shell,
            term_mgr: TermSessionManager::new(rt.handle().clone()),
            tx,
            rx,
            buffers: HashMap::new(),
            statuses: HashMap::new(),
            stopped: BTreeSet::new(),
            auto_block: BTreeSet::new(),
            connecting: BTreeSet::new(),
            input: String::new(),
            auto_scroll: true,
            live_filter: String::new(),
            pending_startup: None,
            history: HashMap::new(),
            history_pos: HashMap::new(),
        }
    }

    pub fn queue_command(&mut self, cmd: String) {
        self.pending_startup = Some(cmd);
        self.stopped.clear();
        self.auto_block.clear();
    }

    pub fn set_kind(&mut self, kind: TermKind) {
        self.kind = kind;
        self.stopped.retain(|(_, k)| *k != kind);
        self.auto_block.retain(|(_, k)| *k != kind);
    }

    pub fn poll(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                TermEvent::Output { profile, kind, text } => {
                    if text.is_empty() { continue; }
                    let key = (profile, kind);
                    let buf = self.buffers.entry(key.clone()).or_default();
                    buf.push_str(&text);
                    let cap = 180_000;
                    if buf.len() > cap {
                        let mut cut = buf.len() - cap;
                        while cut < buf.len() && !buf.is_char_boundary(cut) { cut += 1; }
                        let cut_to_line = buf[cut..].find('\n').map(|i| cut + i + 1).unwrap_or(cut);
                        if cut_to_line < buf.len() { buf.drain(..cut_to_line); }
                        else if cut < buf.len() { buf.drain(..cut); }
                    }
                }
                TermEvent::Status { profile, kind, connected, message } => {
                    let key = (profile, kind);
                    if connected {
                        self.connecting.remove(&key);
                        self.auto_block.remove(&key);
                    }
                    self.statuses.insert(key, (connected, message));
                }
                TermEvent::Closed { profile, kind, reason } => {
                    let key = (profile, kind);
                    self.connecting.remove(&key);
                    self.statuses.insert(key.clone(), (false, format!("Desconectado: {}", reason)));
                    if !self.stopped.contains(&key) {
                        self.auto_block.insert(key);
                    }
                }
            }
        }
    }

    pub fn render_controls(&mut self, ui: &mut Ui, profile: &str, mgr: &Arc<RouterManager>, p: &Palette, t: &Theme) {
        let key = (profile.to_string(), self.kind);
        let is_live = self.kind == TermKind::LiveLog;
        let switch_label = if is_live { "Ir para Shell" } else { "Live Log ao vivo" };
        if ui.button(switch_label).on_hover_text("Alterna entre terminal interativo e stream continuo de log").clicked() {
            self.set_kind(if is_live { TermKind::Shell } else { TermKind::LiveLog });
        }
        ui.separator();
        let running = (self.term_mgr.is_active(profile, self.kind) && !self.stopped.contains(&key)) || self.connecting.contains(&key);

        if is_live {
            if running && !self.stopped.contains(&key) {
                if ui.button("Parar live").on_hover_text("Para o streaming de logs (fecha a conexao follow)").clicked() {
                    self.term_mgr.close_session(profile, self.kind);
                    self.stopped.insert(key.clone());
                    self.connecting.remove(&key);
                    self.statuses.insert(key.clone(), (false, "Live parado (buffer preservado na tela)".into()));
                }
            } else if ui.add(egui::Button::new(RichText::new("Iniciar live").color(p.accent_text)).fill(p.success).stroke(Stroke::NONE).corner_radius(CornerRadius::same(t.radius))).clicked() {
                self.stopped.remove(&key);
                self.auto_block.remove(&key);
                self.connecting.insert(key.clone());
                self.buffers.entry(key.clone()).or_default().push_str("\n--- retomando live log ---\n");
                self.term_mgr.ensure_session(mgr.clone(), profile.to_string(), self.kind, self.tx.clone());
            }
        } else {
            if ui.button("Ctrl+C").on_hover_text("Interrompe comando em execucao (ex.: /ping) sem fechar o terminal — ou aperte Ctrl+C no teclado").clicked() {
                self.send_ctrl_c(profile, mgr);
            }
            if ui.button("Reconectar").on_hover_text("Reinicia a sessao SSH persistente").clicked() {
                self.term_mgr.close_session(profile, self.kind);
                self.stopped.remove(&key);
                self.auto_block.remove(&key);
                self.connecting.insert(key.clone());
                self.buffers.entry(key.clone()).or_default().push_str("\n--- reconectando sessao ---\n");
                self.term_mgr.ensure_session(mgr.clone(), profile.to_string(), self.kind, self.tx.clone());
            }
        }

        if ui.button("Limpar tela").on_hover_text("Limpa apenas a tela local (nao apaga o log do roteador)").clicked() {
            self.buffers.insert(key.clone(), String::new());
        }
        let auto_lbl = if self.auto_scroll { "Auto-scroll: ON" } else { "Auto-scroll: OFF" };
        if ui.button(auto_lbl).clicked() { self.auto_scroll = !self.auto_scroll; }
        ui.separator();
        if is_live {
            ui.label(RichText::new("Filtrar:").size(t.small_font_size).color(p.text_muted));
            ui.add(egui::TextEdit::singleline(&mut self.live_filter).desired_width(180.0).hint_text("ex: firewall, dhcp..."));
        } else {
            let status_col = if self.statuses.get(&key).map(|s| s.0).unwrap_or(false) { p.success } else { p.warning };
            let status_txt = self.statuses.get(&key).map(|s| s.1.clone()).unwrap_or_else(|| "Pronto para conectar".into());
            ui.label(RichText::new(status_txt).size(t.small_font_size).color(status_col));
        }
    }

    pub fn send_ctrl_c(&mut self, profile: &str, mgr: &Arc<RouterManager>) {
        let key = (profile.to_string(), self.kind);
        self.stopped.remove(&key);
        self.auto_block.remove(&key);
        let _ = self.term_mgr.send_input(mgr.clone(), profile.to_string(), self.kind, "\x03".into(), self.tx.clone());
    }

    pub fn render_body(&mut self, ui: &mut Ui, profile: &str, mgr: &Arc<RouterManager>, p: &Palette, t: &Theme) {
        let key = (profile.to_string(), self.kind);
        if self.kind == TermKind::Shell && ui.input(|i| i.modifiers.ctrl && i.key_pressed(Key::C)) {
            self.send_ctrl_c(profile, mgr);
        }
        let should_auto_open = !self.stopped.contains(&key) && !self.auto_block.contains(&key) && !self.connecting.contains(&key);
        if should_auto_open && !self.term_mgr.is_active(profile, self.kind) {
            self.connecting.insert(key.clone());
            self.statuses.insert(key.clone(), (false, if self.kind == TermKind::LiveLog { "Abrindo Live Log persistente...".into() } else { "Conectando terminal SSH persistente...".into() }));
            self.term_mgr.ensure_session(mgr.clone(), profile.to_string(), self.kind, self.tx.clone());
        }

        if self.kind == TermKind::Shell {
            if let Some(cmd) = self.pending_startup.take() {
                self.stopped.remove(&key);
                self.auto_block.remove(&key);
                let _ = self.term_mgr.send_input(mgr.clone(), profile.to_string(), self.kind, format!("{}
", cmd), self.tx.clone());
            }
        }

        if self.kind == TermKind::LiveLog {
            let st = self.statuses.get(&key).cloned().unwrap_or((false, "Aguardando stream".into()));
            let col = if st.0 { p.success } else { p.text_muted };
            ui.horizontal(|ui| {
                let (rr, painter) = ui.allocate_painter(egui::Vec2::new(12.0, 12.0), egui::Sense::hover());
                painter.circle_filled(rr.rect.center(), 4.0, col);
                ui.label(RichText::new(&st.1).size(t.small_font_size).color(col));
            });
        }

        let reserve = if self.kind == TermKind::Shell { 80.0 } else { 16.0 };
        let area_h = (ui.available_height() - reserve).max(100.0);
        let raw_buf = self.buffers.get(&key).cloned().unwrap_or_default();
        let shown_text = if self.kind == TermKind::LiveLog && !self.live_filter.trim().is_empty() {
            let needle = self.live_filter.to_lowercase();
            raw_buf.lines().filter(|l| l.to_lowercase().contains(&needle)).collect::<Vec<_>>().join("\n")
        } else {
            raw_buf
        };

        Frame::default().fill(p.topbar_bg).stroke(Stroke::new(t.border_width, p.border)).inner_margin(Margin::symmetric(10, 6)).show(ui, |ui| {
            egui::ScrollArea::vertical().stick_to_bottom(self.auto_scroll).max_height((area_h - 12.0).max(80.0)).auto_shrink([false, false]).show(ui, |ui| {
                if shown_text.trim().is_empty() {
                    let hint = if self.kind == TermKind::Shell { "Conectado ao shell RouterOS. Digite um comando abaixo (ex.: /ping 192.168.88.1 e depois Ctrl+C)." } else { "Aguardando linhas de log... novas entradas aparecem automaticamente aqui." };
                    ui.label(RichText::new(hint).font(egui::FontId::monospace(t.font_size - 1.0)).color(p.text_muted).size(t.font_size - 1.0));
                } else {
                    ui.add(egui::Label::new(RichText::new(shown_text).font(egui::FontId::monospace(t.font_size - 1.0)).color(p.text).size(t.font_size - 1.0)).wrap().selectable(true));
                }
            });
        });

        if self.kind == TermKind::Shell {
            ui.add_space(4.0);
            let mut run_cmd = false;
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{}>", profile)).color(p.success).font(egui::FontId::monospace(t.font_size)));
                let resp = ui.add(egui::TextEdit::singleline(&mut self.input).desired_width((ui.available_width() - 85.0).max(120.0)).font(TextStyle::Monospace).hint_text("/system resource print  ou  /ping 8.8.8.8"));
                let enter_pressed = resp.has_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                if resp.has_focus() {
                    if ui.input(|i| i.key_pressed(Key::ArrowUp)) {
                        self.move_history(profile, -1);
                    } else if ui.input(|i| i.key_pressed(Key::ArrowDown)) {
                        self.move_history(profile, 1);
                    }
                }
                if enter_pressed || ui.button("Enviar").clicked() { run_cmd = true; }
            });
            if run_cmd {
                let cmd = self.input.trim_end_matches(['\r', '\n']).to_string();
                if !cmd.trim().is_empty() {
                    let hist = self.history.entry(profile.to_string()).or_default();
                    if hist.last() != Some(&cmd) { hist.push(cmd.clone()); }
                    self.history_pos.insert(profile.to_string(), hist.len());
                    self.stopped.remove(&key);
                    self.auto_block.remove(&key);
                    if let Err(e) = self.term_mgr.send_input(mgr.clone(), profile.to_string(), self.kind, format!("{}\n", cmd), self.tx.clone()) {
                        self.buffers.entry(key.clone()).or_default().push_str(&format!("\n[erro ao enviar: {}]\n", e));
                    }
                    self.input.clear();
                } else {
                    let _ = self.term_mgr.send_input(mgr.clone(), profile.to_string(), self.kind, "\n".into(), self.tx.clone());
                    self.input.clear();
                }
            }
        }
    }

    fn move_history(&mut self, profile: &str, delta: i32) {
        let len = self.history.get(profile).map(Vec::len).unwrap_or(0);
        if len == 0 { return; }
        let pos = self.history_pos.entry(profile.to_string()).or_insert(len);
        if delta < 0 {
            *pos = pos.saturating_sub((-delta) as usize);
        } else {
            *pos = (*pos + delta as usize).min(len);
        }
        if *pos < len {
            if let Some(v) = self.history.get(profile).and_then(|h| h.get(*pos)) {
                self.input = v.clone();
            }
        } else {
            self.input.clear();
        }
    }
}
