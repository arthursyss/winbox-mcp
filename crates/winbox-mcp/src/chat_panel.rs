use crate::agent_chat::{
    cached_agy_cli_models, chat_presets, load_chat_settings, load_kimi_cli_models, locate_agy_cli, locate_kimi_cli, resolve_api_key, run_turn, save_chat_settings, trigger_agy_models_load, ApiStyle, ChatItem, ChatSettings, ChatUpdate,
};
use crate::router::RouterManager;
use crate::theme::{Palette, Theme};
use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, Stroke, Ui, Vec2};
use serde_json::Value as Json;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

pub struct ChatPanel {
    pub open: bool,
    pub settings: ChatSettings,
    api_key: String,
    settings_open: bool,
    config_file: PathBuf,
    items: Vec<ChatItem>,
    context: Vec<Json>,
    context_preset: String,
    context_profile: String,
    busy: bool,
    epoch: u64,
    inflight_prompt: String,
    input: String,
    pending_prompt: Option<String>,
    task: Option<tokio::task::JoinHandle<()>>,
    tx: mpsc::UnboundedSender<ChatUpdate>,
    rx: mpsc::UnboundedReceiver<ChatUpdate>,
    mcp_reg_cache: Option<(String, bool, bool, Option<String>, PathBuf)>,
    mcp_reg_code_mode: bool,
    agy_restart_rx: Option<std::sync::mpsc::Receiver<Result<String, String>>>,
    agy_restarting: bool,
}

impl ChatPanel {
    pub fn new(config_file: PathBuf) -> Self {
        let settings = load_chat_settings(&config_file);
        let (tx, rx) = mpsc::unbounded_channel();
        let context_preset = settings.preset.clone();
        Self {
            open: false,
            settings,
            api_key: String::new(),
            settings_open: false,
            config_file,
            items: vec![ChatItem::Info("Chat integrado do WinboxMCP. Suporta Kimi CLI (~/.kimi-code) e Antigravity CLI (agy) instalados neste PC com login local (sem pedir API key). Tambem da para usar Kimi API, OpenAI, Anthropic ou Ollama local em Config.".into())],
            context: Vec::new(),
            context_preset,
            context_profile: String::new(),
            busy: false,
            epoch: 0,
            inflight_prompt: String::new(),
            input: String::new(),
            pending_prompt: None,
            task: None,
            tx,
            rx,
            mcp_reg_cache: None,
            mcp_reg_code_mode: false,
            agy_restart_rx: None,
            agy_restarting: false,
        }
    }

    pub fn queue_prompt(&mut self, text: String) {
        self.pending_prompt = Some(text);
        self.open = true;
    }

    pub fn toggle(&mut self) {
        self.open = !self.open;
    }

    pub fn poll(&mut self) {
        while let Ok(update) = self.rx.try_recv() {
            match update {
                ChatUpdate::Item { epoch, item } => {
                    if epoch == self.epoch {
                        self.items.push(item);
                    }
                }
                ChatUpdate::Done { epoch, context, error } => {
                    if epoch != self.epoch { continue; }
                    self.busy = false;
                    self.task = None;
                    match error {
                        None => self.context = context,
                        Some(e) => {
                            self.items.push(ChatItem::Info(format!("Erro: {e}")));
                            if self.input.trim().is_empty() {
                                self.input = self.inflight_prompt.clone();
                            }
                        }
                    }
                }
            }
        }
        if let Some(rx) = &self.agy_restart_rx {
            match rx.try_recv() {
                Ok(Ok(msg)) => {
                    self.agy_restarting = false;
                    self.agy_restart_rx = None;
                    self.items.push(ChatItem::Info(msg));
                }
                Ok(Err(err)) => {
                    self.agy_restarting = false;
                    self.agy_restart_rx = None;
                    self.items.push(ChatItem::Info(format!("Erro ao reiniciar agy server: {err}")));
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.agy_restarting = false;
                    self.agy_restart_rx = None;
                    self.items.push(ChatItem::Info("Erro ao reiniciar agy server: thread encerrada.".into()));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if self.items.len() > 400 {
            let drop_n = self.items.len() - 400;
            self.items.drain(..drop_n);
        }
    }

    fn cancel(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        if let Some(task) = self.task.take() { task.abort(); }
        self.busy = false;
        self.items.push(ChatItem::Info("Cancelado: processo do agente interrompido.".into()));
    }

    fn send_text(&mut self, text: String, mgr: Arc<RouterManager>, rt: Arc<Runtime>, profile: String) {
        let clean = text.trim().to_string();
        if clean.is_empty() || self.busy { return; }
        if self.context_preset != self.settings.preset {
            self.context.clear();
            self.context_preset = self.settings.preset.clone();
        }
        if !self.context_profile.is_empty() && self.context_profile != profile {
            self.context.clear();
            self.items.push(ChatItem::Info(format!(
                "Roteador ativo mudou para '{}' — iniciando contexto novo para este roteador.",
                profile
            )));
        }
        self.context_profile = profile.clone();
        self.items.push(ChatItem::User(clean.clone()));
        self.inflight_prompt = clean.clone();
        self.input.clear();
        self.busy = true;
        self.epoch = self.epoch.wrapping_add(1);
        let epoch = self.epoch;
        let settings = self.settings.clone();
        let key = self.api_key.clone();
        let context = self.context.clone();
        let tx = self.tx.clone();
        self.task = Some(rt.spawn(run_turn(settings, key, profile, clean, context, epoch, mgr, tx)));
    }

    fn ensure_mcp_reg_cache(&mut self, agent_id: &str) -> (bool, bool, Option<String>, PathBuf) {
        let needs_refresh = match &self.mcp_reg_cache {
            Some((cached_id, _, _, _, _)) => cached_id != agent_id,
            None => true,
        };
        if needs_refresh {
            let (reg, matches_exe, cmd, path) = match crate::plugplay::agent_by_id(agent_id) {
                Some(info) => (info.already_registered, info.matches_current_exe, info.registered_command, info.config_path),
                None => (false, false, None, PathBuf::new()),
            };
            self.mcp_reg_cache = Some((agent_id.to_string(), reg, matches_exe, cmd, path));
        }
        let (_, reg, matches_exe, cmd, path) = self.mcp_reg_cache.as_ref().unwrap();
        (*reg, *matches_exe, cmd.clone(), path.clone())
    }

    fn trigger_agy_restart(&mut self) {
        if self.agy_restarting {
            return;
        }
        self.agy_restarting = true;
        let (tx, rx) = std::sync::mpsc::channel();
        self.agy_restart_rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(crate::plugplay::restart_agy_server());
        });
    }

    fn render_agy_restart_button(&mut self, ui: &mut Ui, t: &Theme) {
        ui.horizontal(|ui| {
            let btn = ui.add_enabled(
                !self.agy_restarting,
                egui::Button::new(RichText::new("Reiniciar agy server").size(t.small_font_size)),
            );
            if btn.on_hover_text("Recarregar agy server (agy server restart --wait)").clicked() {
                self.trigger_agy_restart();
            }
            if self.agy_restarting {
                ui.spinner();
            }
        });
    }

    fn render_mcp_registration_status(
        &mut self,
        ui: &mut Ui,
        agent_id: &str,
        short_name: &str,
        is_agy: bool,
        p: &Palette,
        t: &Theme,
    ) {
        let (already_registered, matches_exe, reg_cmd, _) = self.ensure_mcp_reg_cache(agent_id);
        ui.add_space(4.0);
        if !already_registered || !matches_exe {
            let msg = if !already_registered {
                format!("MCP 'winbox' ainda nao registrado no {short_name} (32 tools + Code Mode sempre ativo)")
            } else {
                let old = reg_cmd.as_deref().unwrap_or("outro binario");
                format!("MCP 'winbox' no {short_name} aponta para outro binario ({old}) — atualize para ter Code Mode + 32 tools!")
            };
            Frame::default()
                .fill(p.window_bg)
                .inner_margin(Margin::symmetric(6, 5))
                .stroke(Stroke::new(1.0, p.warning))
                .corner_radius(CornerRadius::same(t.radius))
                .show(ui, |ui| {
                    ui.add(egui::Label::new(
                        RichText::new(msg)
                            .size(t.small_font_size)
                            .color(p.warning),
                    ).wrap());
                    ui.checkbox(
                        &mut self.mcp_reg_code_mode,
                        RichText::new("Modo compacto (--code-mode: ocultar 30 tools e deixar SO as 2 do Code Mode)")
                            .size(t.small_font_size)
                            .color(p.text),
                    );
                    let mode_lbl = if self.mcp_reg_code_mode { "Code Mode compacto (2 tools)" } else { "32 tools + Code Mode" };
                    let btn_lbl = format!("Registrar/Atualizar winbox no {short_name} ({mode_lbl}, com backup)");
                    if ui.button(RichText::new(btn_lbl).size(t.small_font_size)).clicked() {
                        let res = (|| -> Result<crate::plugplay::RegistrationOutcome, String> {
                            let info = crate::plugplay::agent_by_id(agent_id)
                                .ok_or_else(|| format!("Agente '{agent_id}' nao encontrado"))?;
                            let exe = std::env::current_exe()
                                .map_err(|e| format!("cannot resolve current executable path: {e}"))?;
                            crate::plugplay::register_agent_with_options(
                                &info,
                                &exe,
                                &self.config_file,
                                crate::plugplay::RegisterOptions { code_mode: self.mcp_reg_code_mode },
                            )
                        })();
                        match res {
                            Ok(outcome) => {
                                let new_cmd = std::env::current_exe().ok().map(|e| e.to_string_lossy().replace('\\', "/"));
                                self.mcp_reg_cache = Some((
                                    agent_id.to_string(),
                                    true,
                                    true,
                                    new_cmd,
                                    outcome.config_path.clone(),
                                ));
                                let backup_txt = outcome
                                    .backup_path
                                    .as_ref()
                                    .map(|bp| format!(" (backup: {})", bp.display()))
                                    .unwrap_or_default();
                                let extra = if is_agy {
                                    " Clique em \"Reiniciar agy server\" para carregar as tools nesta sessao."
                                } else {
                                    " Reinicie o agente para recarregar as tools."
                                };
                                self.items.push(ChatItem::Info(format!(
                                    "MCP 'winbox' ({mode_lbl}) registrado em {}{backup_txt}.{extra}",
                                    outcome.config_path.display()
                                )));
                            }
                            Err(e) => {
                                self.items.push(ChatItem::Info(format!(
                                    "Erro ao registrar MCP no {short_name}: {e}"
                                )));
                            }
                        }
                    }
                });
            if is_agy {
                ui.add_space(3.0);
                self.render_agy_restart_button(ui, t);
            }
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("MCP winbox atualizado (Code Mode sempre ativo)")
                        .size(t.small_font_size)
                        .color(p.success),
                );
                if is_agy {
                    self.render_agy_restart_button(ui, t);
                }
            });
        }
    }

    pub fn render_panel(&mut self, ui: &mut Ui, mgr: Arc<RouterManager>, rt: Arc<Runtime>, profile: String, pal: &Palette, theme: &Theme) {
        if !self.open { return; }
        self.poll();
        let p = pal.clone();
        let t = theme.clone();
        let mut close_panel = false;
        egui::Panel::right("agent_chat_dock")
            .default_size(410.0)
            .min_size(330.0)
            .max_size(640.0)
            .resizable(true)
            .frame(Frame::default().fill(p.window_bg).inner_margin(Margin::symmetric(10, 10)).stroke(Stroke::new(t.border_width, p.border)))
            .show(ui, |ui| {
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Agent Chat").strong().size(t.font_size + 1.0).color(p.text));
                    let avail = ui.available_width();
                    if avail > 80.0 {
                        ui.allocate_ui_with_layout(Vec2::new(avail, 24.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("x").on_hover_text("Fechar chat").clicked() { close_panel = true; }
                            if ui.button("Limpar").on_hover_text("Limpar conversa e contexto").clicked() {
                                if let Some(task) = self.task.take() { task.abort(); }
                                self.busy = false;
                                self.context.clear();
                                self.items.clear();
                                self.items.push(ChatItem::Info("Conversa limpa.".into()));
                            }
                            if ui.button("Config").clicked() { self.settings_open = !self.settings_open; }
                        });
                    }
                });
                ui.add_space(4.0);

                let current_label = chat_presets().iter().find(|pr| pr.key == self.settings.preset).map(|pr| pr.label).unwrap_or("Custom");
                ui.horizontal_wrapped(|ui| {
                    egui::ComboBox::from_id_salt("chat_provider_preset")
                        .selected_text(RichText::new(current_label).color(p.text).size(t.font_size - 1.0))
                        .width(if t.pixel { 235.0 } else { 200.0 })
                        .show_ui(ui, |ui| {
                            for pr in chat_presets() {
                                if ui.selectable_label(self.settings.preset == pr.key, pr.label).clicked() {
                                    self.settings.apply_preset(pr.key);
                                    if self.context_preset != self.settings.preset {
                                        self.context.clear();
                                        self.context_preset = self.settings.preset.clone();
                                    }
                                    if pr.key == "ollama" || pr.key == "kimi-cli" || pr.key == "agy-cli" { self.settings_open = false; }
                                }
                            }
                        });
                    if self.settings.style == ApiStyle::KimiCli {
                        let (st, col) = match locate_kimi_cli() {
                            Ok(_) => ("login local".to_string(), p.success),
                            Err(_) => ("CLI nao achado".to_string(), p.warning),
                        };
                        ui.label(RichText::new(st).color(col).size(t.small_font_size));
                    } else if self.settings.style == ApiStyle::AgyCli {
                        let (st, col) = match locate_agy_cli() {
                            Ok(_) => ("login local".to_string(), p.success),
                            Err(_) => ("agy nao achado".to_string(), p.warning),
                        };
                        ui.label(RichText::new(st).color(col).size(t.small_font_size));
                    } else {
                        let has_key = !resolve_api_key(&self.api_key, &self.settings).is_empty();
                        let local_no_key = self.settings.preset == "ollama" || (self.settings.base_url.contains("127.0.0.1") || self.settings.base_url.contains("localhost"));
                        let (st, col) = if has_key || local_no_key { ("pronto".to_string(), p.success) } else { ("sem chave".to_string(), p.warning) };
                        ui.label(RichText::new(st).color(col).size(t.small_font_size));
                    }
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Roteador ativo:").size(t.small_font_size).color(p.text_muted));
                    ui.label(RichText::new(&profile).strong().size(t.small_font_size).color(p.accent));
                });

                if self.settings.style == ApiStyle::KimiCli {
                    Frame::default().fill(p.panel_bg).inner_margin(Margin::symmetric(8, 5)).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(t.radius)).show(ui, |ui| {
                        ui.add(egui::Label::new(RichText::new("Usa o Kimi Code CLI instalado e seu login OAuth de ~/.kimi-code (sem API key). Tools via mcp.json global; memoria pela sessao -S do CLI.").size(t.small_font_size).color(p.text_muted)).wrap());
                        ui.add_space(4.0);
                        let (def_model, models) = load_kimi_cli_models();
                        let cur_lbl = if self.settings.model.trim().is_empty() {
                            format!("Padrao ({})", def_model.clone().unwrap_or_else(|| "auto".into()))
                        } else { self.settings.model.clone() };
                        let mut chosen: Option<String> = None;
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Modelo:").size(t.small_font_size).color(p.text)).on_hover_text("Modelo do Kimi CLI (-m). Trocar inicia sessao nova do chat.");
                            egui::ComboBox::from_id_salt("kimi_cli_model_select")
                                .selected_text(RichText::new(cur_lbl).color(p.accent).size(t.small_font_size))
                                .width((ui.available_width() - 8.0).max(160.0))
                                .show_ui(ui, |ui| {
                                    if ui.selectable_label(self.settings.model.is_empty(), format!("Padrao da config ({})", def_model.as_deref().unwrap_or("auto"))).clicked() {
                                        chosen = Some(String::new());
                                    }
                                    for m in &models {
                                        if ui.selectable_label(self.settings.model == m.as_str(), m).clicked() {
                                            chosen = Some(m.clone());
                                        }
                                    }
                                });
                        });
                        if let Some(new_model) = chosen {
                            if new_model != self.settings.model {
                                self.settings.model = new_model;
                                self.context.clear();
                                let _ = save_chat_settings(&self.config_file, &self.settings);
                                self.items.push(ChatItem::Info("Modelo alterado — proxima mensagem abre sessao nova com o modelo escolhido.".into()));
                            }
                        }
                        self.render_mcp_registration_status(ui, "kimi-code", "Kimi", false, &p, &t);
                    });
                } else if self.settings.style == ApiStyle::AgyCli {
                    trigger_agy_models_load();
                    Frame::default().fill(p.panel_bg).inner_margin(Margin::symmetric(8, 5)).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(t.radius)).show(ui, |ui| {
                        ui.add(egui::Label::new(RichText::new("Usa o Antigravity CLI (agy) instalado neste PC com seu login local. Tools MCP configuradas em ~/.gemini/config/mcp_config.json.").size(t.small_font_size).color(p.text_muted)).wrap());
                        ui.add_space(4.0);
                        let cached = cached_agy_cli_models();
                        let cur_lbl = match cached {
                            None if self.settings.model.trim().is_empty() => "Carregando modelos...".to_string(),
                            _ if self.settings.model.trim().is_empty() => "Padrao (auto)".to_string(),
                            Some(models) => models
                                .iter()
                                .find(|(id, _)| id == self.settings.model.trim())
                                .map(|(id, name)| if name == id { id.clone() } else { format!("{name} ({id})") })
                                .unwrap_or_else(|| self.settings.model.clone()),
                            None => self.settings.model.clone(),
                        };
                        let mut chosen: Option<String> = None;
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Modelo:").size(t.small_font_size).color(p.text)).on_hover_text("Modelo do Antigravity CLI (--model). Trocar inicia conversa nova no chat.");
                            egui::ComboBox::from_id_salt("agy_cli_model_select")
                                .selected_text(RichText::new(cur_lbl).color(p.accent).size(t.small_font_size))
                                .width((ui.available_width() - 8.0).max(160.0))
                                .show_ui(ui, |ui| {
                                    if ui.selectable_label(self.settings.model.is_empty(), "Padrao (auto)").clicked() {
                                        chosen = Some(String::new());
                                    }
                                    match cached {
                                        None => {
                                            ui.label(RichText::new("Carregando modelos...").size(t.small_font_size).color(p.text_muted));
                                        }
                                        Some(models) => {
                                            for (id, name) in models {
                                                let label = if name == id { id.clone() } else { format!("{name} ({id})") };
                                                if ui.selectable_label(self.settings.model == id.as_str(), label).clicked() {
                                                    chosen = Some(id.clone());
                                                }
                                            }
                                        }
                                    }
                                });
                        });
                        if let Some(new_model) = chosen {
                            if new_model != self.settings.model {
                                self.settings.model = new_model;
                                self.context.clear();
                                let _ = save_chat_settings(&self.config_file, &self.settings);
                                self.items.push(ChatItem::Info("Modelo alterado — proxima mensagem abre sessao nova com o modelo escolhido.".into()));
                            }
                        }
                        self.render_mcp_registration_status(ui, "antigravity", "agy", true, &p, &t);
                    });
                }

                if self.settings_open && self.settings.style != ApiStyle::KimiCli && self.settings.style != ApiStyle::AgyCli {
                    Frame::default().fill(p.panel_bg).inner_margin(Margin::symmetric(8, 6)).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(t.radius)).show(ui, |ui| {
                        ui.label(RichText::new(format!("Perfil ativo no chat: {} (tools recebem esse profile por padrão)", profile)).size(t.small_font_size).color(p.accent));
                        ui.add(egui::TextEdit::singleline(&mut self.settings.base_url).hint_text("Base URL (.../v1)").desired_width(ui.available_width()));
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Model:").size(t.small_font_size).color(p.text_muted));
                            ui.add(egui::TextEdit::singleline(&mut self.settings.model).desired_width((ui.available_width() - 12.0).max(120.0)));
                        });
                        ui.add_space(4.0);
                        let key_hint = if self.settings.api_key_env.is_empty() { "API key (opcional local)" } else { "API key (só memória)" };
                        ui.add(egui::TextEdit::singleline(&mut self.api_key).password(true).hint_text(format!("{key_hint} - ou env {}", self.settings.api_key_env)).desired_width(ui.available_width()));
                        ui.add_space(4.0);
                        ui.label(RichText::new("Code Mode (router_search_api + router_execute_code) sempre ativo.").size(t.small_font_size).color(p.success));
                        ui.checkbox(&mut self.settings.prefer_code_mode, RichText::new("Modo compacto (enviar so as 2 tools do Code Mode — economiza ~90% tokens)").size(t.small_font_size).color(p.text));
                        ui.label(RichText::new("A senha/chave NUNCA e salva em disco. Salvar ajustes grava apenas modelo e URL.").size(t.small_font_size - 1.0).color(p.text_muted));
                        if ui.button("Salvar ajustes (sem chave)").clicked() {
                            match save_chat_settings(&self.config_file, &self.settings) {
                                Ok(path) => self.items.push(ChatItem::Info(format!("Ajustes salvos em {}", path.display()))),
                                Err(e) => self.items.push(ChatItem::Info(format!("Erro ao salvar ajustes: {e}"))),
                            }
                        }
                    });
                }

                if !self.busy {
                    ui.horizontal_wrapped(|ui| {
                        let prompts = [
                            ("Resumo rapido", "Faça um resumo do estado atual do roteador (identidade, recursos e interfaces) usando as tools e me explique de forma curta."),
                            ("Interfaces", "Liste as interfaces, diga quais estão ativas/desabilitadas e destaque pontos de atenção."),
                            ("Rotas/Firewall", "Verifique as rotas principais e o firewall filter, dizendo se está aberto ou restrito."),
                        ];
                        for (label, prompt) in prompts {
                            if ui.small_button(label).clicked() {
                                self.send_text(prompt.to_string(), mgr.clone(), rt.clone(), profile.clone());
                            }
                        }
                    });
                }

                if let Some(p) = self.pending_prompt.take() {
                    self.send_text(p, mgr.clone(), rt.clone(), profile.clone());
                }

                let reserve = if self.busy { 142.0 } else { 126.0 };
                let msgs_h = (ui.available_height() - reserve).max(100.0);
                egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).max_height(msgs_h).show(ui, |ui| {
                    for item in &self.items {
                        match item {
                            ChatItem::User(text) => {
                                Frame::default().fill(p.selection).inner_margin(Margin::symmetric(8, 6)).corner_radius(CornerRadius::same(t.radius)).show(ui, |ui| {
                                    ui.add(egui::Label::new(RichText::new(text).color(p.text)).wrap().selectable(true));
                                });
                            }
                            ChatItem::Assistant(text) => {
                                Frame::default().fill(p.panel_bg).inner_margin(Margin::symmetric(8, 6)).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(t.radius)).show(ui, |ui| {
                                    ui.label(RichText::new("Agent").size(t.small_font_size).color(p.accent));
                                    ui.add(egui::Label::new(RichText::new(text).color(p.text)).wrap().selectable(true));
                                });
                            }
                            ChatItem::Tool { summary, is_error } => {
                                Frame::default().fill(p.topbar_bg).inner_margin(Margin::symmetric(6, 4)).corner_radius(CornerRadius::same(t.radius)).show(ui, |ui| {
                                    let col = if *is_error { p.danger } else { p.success };
                                    ui.add(egui::Label::new(RichText::new(format!("> tool {}", summary)).size(t.small_font_size - 0.5).color(col)).wrap().selectable(true));
                                });
                            }
                            ChatItem::Info(text) => {
                                ui.add(egui::Label::new(RichText::new(text).size(t.small_font_size).color(p.text_muted)).wrap());
                            }
                        }
                        ui.add_space(6.0);
                    }
                });

                if self.busy {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new("Agent trabalhando...").size(t.small_font_size).color(p.accent));
                        if ui.button("Cancelar").clicked() { self.cancel(); }
                    });
                } else {
                    let hint = match self.settings.style {
                        ApiStyle::KimiCli => "Enter envia | Shift+Enter quebra linha | Kimi CLI OAuth (~/.kimi-code)",
                        ApiStyle::AgyCli => "Enter envia | Shift+Enter quebra linha | Antigravity CLI (agy)",
                        _ => "Enter envia | Shift+Enter quebra linha | chave só em memória",
                    };
                    ui.label(RichText::new(hint).size(t.small_font_size - 1.5).color(p.text_muted));
                }

                ui.add_space(4.0);
                let resp = ui.add(egui::TextEdit::multiline(&mut self.input).desired_rows(3).desired_width(ui.available_width()).hint_text("Ex: quais interfaces estao ativas?"));
                let enter_send = resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter) && !i.modifiers.shift);
                let mut do_send = false;
                ui.horizontal(|ui| {
                    if ui.add_enabled(!self.busy, egui::Button::new(RichText::new("Enviar").color(p.accent_text)).fill(p.accent).stroke(Stroke::NONE).corner_radius(CornerRadius::same(t.radius)).min_size(Vec2::new(90.0, 28.0))).clicked() {
                        do_send = true;
                    }
                    if ui.button("Limpar texto").clicked() { self.input.clear(); }
                });
                if (enter_send || do_send) && !self.busy {
                    let cleaned = self.input.trim_end_matches(['\r', '\n']).to_string();
                    self.send_text(cleaned, mgr.clone(), rt.clone(), profile.clone());
                }
            });
        if close_panel { self.open = false; }
    }
}
