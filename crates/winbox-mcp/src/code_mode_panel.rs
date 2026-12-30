use crate::code_mode::{execute_code, sample_snippets, search_api, CodeModeOptions, CodeModeResult};
use crate::router::RouterManager;
use crate::theme::{Palette, Theme};
use eframe::egui::{self, Color32, CornerRadius, FontId, Frame, Margin, RichText, Stroke, Ui};
use serde_json::Value as Json;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

/// Fixed-tab GUI panel for `Tools -> Code Mode`.
pub struct CodeModePanel {
    pub code: String,
    pub selected_snippet: usize,
    pub allow_writes: bool,
    pub dry_run: bool,
    pub safe_mode: bool,
    pub timeout_secs: u64,
    pub busy: bool,
    pub last_result: Option<CodeModeResult>,
    pub api_query: String,
    pub api_busy: bool,
    pub api_result: Option<Json>,
    pub output_tab: usize,
    exec_tx: mpsc::UnboundedSender<CodeModeResult>,
    exec_rx: mpsc::UnboundedReceiver<CodeModeResult>,
    api_tx: mpsc::UnboundedSender<Json>,
    api_rx: mpsc::UnboundedReceiver<Json>,
}

impl Default for CodeModePanel {
    fn default() -> Self {
        Self::new()
    }
}

impl CodeModePanel {
    pub fn new() -> Self {
        let (exec_tx, exec_rx) = mpsc::unbounded_channel();
        let (api_tx, api_rx) = mpsc::unbounded_channel();
        let initial_code = sample_snippets()
            .first()
            .map(|(_, body)| (*body).to_string())
            .unwrap_or_default();
        Self {
            code: initial_code,
            selected_snippet: 0,
            allow_writes: false,
            dry_run: true,
            safe_mode: false,
            timeout_secs: 30,
            busy: false,
            last_result: None,
            api_query: String::new(),
            api_busy: false,
            api_result: None,
            output_tab: 0,
            exec_tx,
            exec_rx,
            api_tx,
            api_rx,
        }
    }

    fn poll(&mut self) {
        while let Ok(res) = self.exec_rx.try_recv() {
            self.busy = false;
            self.last_result = Some(res);
        }
        while let Ok(api) = self.api_rx.try_recv() {
            self.api_busy = false;
            self.api_result = Some(api);
        }
    }

    fn start_execute(&mut self, mgr: Arc<RouterManager>, rt: &Arc<Runtime>, profile: &str) {
        if self.busy {
            return;
        }
        self.busy = true;
        let code = self.code.clone();
        let profile_opt = if profile.trim().is_empty() {
            None
        } else {
            Some(profile.to_string())
        };
        let opts = CodeModeOptions {
            profile: profile_opt,
            allow_writes: self.allow_writes,
            dry_run: self.dry_run,
            safe_mode: self.safe_mode,
            timeout_secs: self.timeout_secs.clamp(1, 300),
            ..Default::default()
        };
        let tx = self.exec_tx.clone();
        rt.spawn(async move {
            let res = execute_code(mgr, code, opts).await;
            let _ = tx.send(res);
        });
    }

    fn start_search_api(&mut self, mgr: Arc<RouterManager>, rt: &Arc<Runtime>, profile: &str) {
        if self.api_busy {
            return;
        }
        self.api_busy = true;
        let profile_opt = if profile.trim().is_empty() {
            None
        } else {
            Some(profile.to_string())
        };
        let query_opt = {
            let q = self.api_query.trim();
            if q.is_empty() {
                None
            } else {
                Some(q.to_string())
            }
        };
        let tx = self.api_tx.clone();
        rt.spawn(async move {
            let res = search_api(
                &mgr,
                profile_opt.as_deref(),
                query_opt.as_deref(),
                None,
                true,
            )
            .await;
            let _ = tx.send(res);
        });
    }

    pub fn render(
        &mut self,
        ui: &mut Ui,
        mgr: Arc<RouterManager>,
        rt: Arc<Runtime>,
        profile: &str,
        pal: &Palette,
        theme: &Theme,
    ) {
        self.poll();
        if self.busy || self.api_busy {
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        }

        Frame::default()
            .fill(pal.panel_bg)
            .stroke(Stroke::new(theme.border_width, pal.border))
            .corner_radius(CornerRadius::same(theme.radius))
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 6.0;

                // Top toolbar row (wrapped safely)
                ui.horizontal_wrapped(|ui| {
                    let snippets = sample_snippets();
                    let selected_label = snippets
                        .get(self.selected_snippet)
                        .map(|(name, _)| *name)
                        .unwrap_or("Snippet");
                    ui.label(RichText::new("Snippet:").size(theme.small_font_size).color(pal.text_muted));
                    egui::ComboBox::from_id_salt("cm_snippet_combo")
                        .selected_text(RichText::new(selected_label).color(pal.text))
                        .width(190.0)
                        .show_ui(ui, |ui| {
                            for (idx, (name, body)) in snippets.iter().enumerate() {
                                if ui.selectable_label(self.selected_snippet == idx, *name).clicked() {
                                    self.selected_snippet = idx;
                                    self.code = (*body).to_string();
                                }
                            }
                        });

                    ui.separator();
                    ui.checkbox(&mut self.dry_run, "Dry-run");
                    ui.checkbox(&mut self.allow_writes, "Allow writes");
                    ui.checkbox(&mut self.safe_mode, "Safe Mode");
                    ui.label(RichText::new("Timeout:").size(theme.small_font_size).color(pal.text_muted));
                    ui.add(egui::DragValue::new(&mut self.timeout_secs).range(1..=300).suffix("s"));

                    ui.separator();
                    let can_run = !self.busy;
                    let run_btn = egui::Button::new(
                        RichText::new("Run Script")
                            .color(if can_run { pal.accent_text } else { pal.text_muted }),
                    )
                    .fill(if can_run { pal.accent } else { pal.topbar_bg })
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(theme.radius));
                    if ui.add_enabled(can_run, run_btn).clicked() {
                        self.start_execute(mgr.clone(), &rt, profile);
                    }

                    if ui.add_enabled(!self.api_busy, egui::Button::new("Search API")).clicked() {
                        self.output_tab = 3;
                        self.start_search_api(mgr.clone(), &rt, profile);
                    }

                    if ui.button("Clear Output").clicked() {
                        self.last_result = None;
                        self.api_result = None;
                    }

                    if self.busy || self.api_busy {
                        ui.spinner();
                        ui.label(
                            RichText::new("Running...")
                                .size(theme.small_font_size)
                                .color(pal.text_muted),
                        );
                    }
                });

                // Upper section: code editor
                Frame::default()
                    .fill(pal.topbar_bg)
                    .stroke(Stroke::new(theme.border_width, pal.border))
                    .corner_radius(CornerRadius::same(theme.radius))
                    .inner_margin(Margin::same(8))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("cm_editor_scroll")
                            .max_height(240.0)
                            .show(ui, |ui| {
                                ui.add(
                                    egui::TextEdit::multiline(&mut self.code)
                                        .code_editor()
                                        .font(FontId::monospace(theme.font_size))
                                        .desired_width(f32::INFINITY)
                                        .desired_rows(11),
                                );
                            });
                    });

                // Middle status strip
                if let Some(res) = &self.last_result {
                    ui.horizontal_wrapped(|ui| {
                        if res.ok {
                            status_badge(ui, "OK", pal.success, pal, theme);
                        } else {
                            status_badge(ui, "ERROR", pal.danger, pal, theme);
                        }
                        if res.dry_run {
                            status_badge(ui, "DRY-RUN", pal.warning, pal, theme);
                        }
                        ui.label(
                            RichText::new(format!(
                                "{} ms  |  {} call(s)  |  {} mutation(s)",
                                res.duration_ms,
                                res.calls_made,
                                res.mutations.len()
                            ))
                            .size(theme.small_font_size)
                            .color(pal.text_muted),
                        );
                        if let Some(err) = &res.error {
                            ui.separator();
                            ui.add(
                                egui::Label::new(
                                    RichText::new(err)
                                        .size(theme.small_font_size)
                                        .color(pal.danger),
                                )
                                .wrap(),
                            );
                        }
                    });
                }

                ui.separator();

                // Lower section: tab strip
                let logs_count = self.last_result.as_ref().map(|r| r.logs.len()).unwrap_or(0);
                let muts_count = self
                    .last_result
                    .as_ref()
                    .map(|r| r.mutations.len())
                    .unwrap_or(0);
                let logs_label = format!("Logs ({logs_count})");
                let muts_label = format!("Mutations ({muts_count})");

                ui.horizontal_wrapped(|ui| {
                    let tabs = [
                        (0usize, "JSON Result"),
                        (1usize, logs_label.as_str()),
                        (2usize, muts_label.as_str()),
                        (3usize, "API Reference"),
                    ];
                    for (idx, label) in tabs {
                        let active = self.output_tab == idx;
                        let btn = egui::Button::new(
                            RichText::new(label)
                                .size(theme.small_font_size)
                                .color(if active { pal.accent_text } else { pal.text }),
                        )
                        .fill(if active { pal.accent } else { pal.topbar_bg })
                        .stroke(Stroke::new(
                            theme.border_width,
                            if active { pal.accent } else { pal.border },
                        ))
                        .corner_radius(CornerRadius::same(theme.radius));
                        if ui.add(btn).clicked() {
                            self.output_tab = idx;
                        }
                    }
                });

                // Lower section: tab body
                if self.output_tab == 3 {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new("Query:")
                                .size(theme.small_font_size)
                                .color(pal.text_muted),
                        );
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut self.api_query)
                                .hint_text("e.g. firewall, bridge, address, route")
                                .desired_width(260.0),
                        );
                        let enter_hit =
                            resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if (ui.add_enabled(!self.api_busy, egui::Button::new("Search")).clicked()
                            || enter_hit)
                            && !self.api_busy
                        {
                            self.start_search_api(mgr.clone(), &rt, profile);
                        }
                        if !self.api_query.is_empty() && ui.button("Clear").clicked() {
                            self.api_query.clear();
                        }
                    });
                }

                Frame::default()
                    .fill(pal.topbar_bg)
                    .stroke(Stroke::new(theme.border_width, pal.border))
                    .corner_radius(CornerRadius::same(theme.radius))
                    .inner_margin(Margin::same(8))
                    .show(ui, |ui| {
                        let avail_h = ui.available_height().max(160.0);
                        egui::ScrollArea::both()
                            .id_salt("cm_output_scroll")
                            .max_height(avail_h)
                            .auto_shrink([false, false])
                            .show(ui, |ui| match self.output_tab {
                                0 => {
                                    if let Some(res) = &self.last_result {
                                        let mut pretty =
                                            serde_json::to_string_pretty(&res.result)
                                                .unwrap_or_else(|_| res.result.to_string());
                                        ui.add(
                                            egui::TextEdit::multiline(&mut pretty)
                                                .font(FontId::monospace(theme.small_font_size))
                                                .desired_width(f32::INFINITY),
                                        );
                                    } else {
                                        ui.label(
                                            RichText::new(
                                                "Click Run Script to execute a Code Mode script on the active router.",
                                            )
                                            .color(pal.text_muted),
                                        );
                                    }
                                }
                                1 => {
                                    let logs = self
                                        .last_result
                                        .as_ref()
                                        .map(|r| r.logs.as_slice())
                                        .unwrap_or(&[]);
                                    if logs.is_empty() {
                                        ui.label(
                                            RichText::new("No logs printed")
                                                .color(pal.text_muted),
                                        );
                                    } else {
                                        let text = logs.join("\n");
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(text)
                                                    .monospace()
                                                    .size(theme.small_font_size)
                                                    .color(pal.text),
                                            )
                                            .selectable(true),
                                        );
                                    }
                                }
                                2 => {
                                    if let Some(res) = &self.last_result {
                                        if res.mutations.is_empty() {
                                            ui.label(
                                                RichText::new("No mutations recorded.")
                                                    .color(pal.text_muted),
                                            );
                                        } else {
                                            let note = if res.dry_run {
                                                "Planned mutations (dry-run; not applied to router):"
                                            } else {
                                                "Applied mutations:"
                                            };
                                            ui.label(
                                                RichText::new(note)
                                                    .size(theme.small_font_size)
                                                    .color(if res.dry_run {
                                                        pal.warning
                                                    } else {
                                                        pal.success
                                                    }),
                                            );
                                            let mut pretty =
                                                serde_json::to_string_pretty(&res.mutations)
                                                    .unwrap_or_else(|_| "[]".to_string());
                                            ui.add(
                                                egui::TextEdit::multiline(&mut pretty)
                                                    .font(FontId::monospace(theme.small_font_size))
                                                    .desired_width(f32::INFINITY),
                                            );
                                        }
                                    } else {
                                        ui.label(
                                            RichText::new("No mutations recorded.")
                                                .color(pal.text_muted),
                                        );
                                    }
                                }
                                _ => {
                                    if let Some(api) = &self.api_result {
                                        let mut pretty = serde_json::to_string_pretty(api)
                                            .unwrap_or_else(|_| api.to_string());
                                        ui.add(
                                            egui::TextEdit::multiline(&mut pretty)
                                                .font(FontId::monospace(theme.small_font_size))
                                                .desired_width(f32::INFINITY),
                                        );
                                    } else {
                                        ui.label(
                                            RichText::new(if self.api_busy {
                                                "Searching Code Mode API..."
                                            } else {
                                                "Click Search API (or Search above) to inspect available router tools and schemas."
                                            })
                                            .color(pal.text_muted),
                                        );
                                    }
                                }
                            });
                    });
            });
    }
}

fn status_badge(ui: &mut Ui, text: &str, color: Color32, pal: &Palette, theme: &Theme) {
    Frame::default()
        .fill(pal.topbar_bg)
        .stroke(Stroke::new(1.0, color))
        .corner_radius(CornerRadius::same(theme.radius))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .strong()
                    .size(theme.small_font_size)
                    .color(color),
            );
        });
}
