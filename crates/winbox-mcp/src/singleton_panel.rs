use crate::router::FormFieldSpec;
use crate::theme::{Palette, Theme};
use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, Stroke, Ui, Vec2};
use serde_json::{Map as JMap, Value as Json};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
pub enum SingletonAction {
    None,
    Save(Json),
    Refresh,
    ExtraAction,
}

pub struct SingletonPanel {
    pub title: String,
    pub path: Vec<u32>,
    pub cache_label: String,
    pub specs: Vec<FormFieldSpec>,
    pub values: BTreeMap<String, String>,
    pub bools: BTreeMap<String, bool>,
    pub initial_values: BTreeMap<String, String>,
    pub initial_bools: BTreeMap<String, bool>,
    pub loading: bool,
    pub saving: bool,
    pub error: Option<String>,
    pub notice: Option<String>,
}

impl SingletonPanel {
    pub fn new(title: &str, path: Vec<u32>, cache_label: &str) -> Self {
        Self {
            title: title.to_string(),
            path,
            cache_label: cache_label.to_string(),
            specs: Vec::new(),
            values: BTreeMap::new(),
            bools: BTreeMap::new(),
            initial_values: BTreeMap::new(),
            initial_bools: BTreeMap::new(),
            loading: false,
            saving: false,
            error: None,
            notice: None,
        }
    }

    pub fn load_from_json(&mut self, item: &Json, specs: Vec<FormFieldSpec>) {
        self.values.clear();
        self.bools.clear();

        let final_specs: Vec<FormFieldSpec> = if specs.is_empty() {
            synthesize_readonly_specs(item)
        } else {
            specs
                .into_iter()
                .filter(|s| s.key != "extra_fields" && !s.key.starts_with("key_"))
                .collect()
        };

        for spec in &final_specs {
            let raw = item.get(&spec.key);
            if is_bool_kind(&spec.kind) {
                let b = raw
                    .and_then(json_to_bool)
                    .or_else(|| spec.default_value.as_ref().and_then(json_to_bool))
                    .unwrap_or(false);
                self.bools.insert(spec.key.clone(), b);
            } else {
                let s = raw.map(json_to_display_str).unwrap_or_default();
                self.values.insert(spec.key.clone(), s);
            }
        }

        self.initial_values = self.values.clone();
        self.initial_bools = self.bools.clone();
        self.specs = final_specs;
        self.loading = false;
        self.error = None;
    }

    fn field_dirty(&self, spec: &FormFieldSpec) -> bool {
        if spec.read_only {
            return false;
        }
        if is_bool_kind(&spec.kind) {
            self.bools.get(&spec.key) != self.initial_bools.get(&spec.key)
        } else {
            self.values.get(&spec.key).map(String::as_str).unwrap_or("")
                != self.initial_values.get(&spec.key).map(String::as_str).unwrap_or("")
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.specs.iter().any(|s| self.field_dirty(s))
    }

    pub fn build_payload(&self) -> Json {
        let mut map = JMap::new();
        for spec in &self.specs {
            if spec.read_only {
                continue;
            }
            if is_bool_kind(&spec.kind) {
                let cur = self.bools.get(&spec.key).copied().unwrap_or(false);
                if self.initial_bools.get(&spec.key).copied() != Some(cur) {
                    map.insert(spec.key.clone(), Json::Bool(cur));
                }
            } else {
                let cur = self.values.get(&spec.key).map(String::as_str).unwrap_or("");
                let init = self.initial_values.get(&spec.key).map(String::as_str).unwrap_or("");
                if cur != init {
                    map.insert(spec.key.clone(), Json::String(cur.to_string()));
                }
            }
        }
        Json::Object(map)
    }

    pub fn on_save_result(&mut self, result: Result<String, String>) {
        self.saving = false;
        match result {
            Ok(msg) => {
                self.initial_values = self.values.clone();
                self.initial_bools = self.bools.clone();
                self.error = None;
                self.notice = Some(msg);
            }
            Err(e) => {
                self.error = Some(e);
                self.notice = None;
            }
        }
    }

    pub fn render(&mut self, ui: &mut Ui, pal: &Palette, t: &Theme, extra_action: Option<&str>) -> SingletonAction {
        let mut action = SingletonAction::None;
        let label_font = egui::FontId::proportional(if t.pixel { 10.0 } else { t.font_size });
        let dirty = self.is_dirty();

        Frame::default()
            .fill(pal.panel_bg)
            .stroke(Stroke::new(t.border_width, pal.border))
            .corner_radius(CornerRadius::same(t.radius))
            .inner_margin(Margin::symmetric(14, 12))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 6.0;

                if self.loading && self.specs.is_empty() {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new(format!("Loading {} from router...", self.title)).color(pal.text_muted));
                    });
                } else if self.specs.is_empty() {
                    ui.label(RichText::new("No fields loaded yet. Click Refresh to query the router.").color(pal.text_muted));
                } else {
                    let max_h = (ui.available_height() - 78.0).max(160.0);
                    egui::ScrollArea::vertical()
                        .max_height(max_h)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            for idx in 0..self.specs.len() {
                                let spec = self.specs[idx].clone();
                                let is_mod = self.field_dirty(&spec);
                                let label_color = if spec.read_only {
                                    pal.text_muted
                                } else if is_mod {
                                    pal.accent
                                } else {
                                    pal.text
                                };
                                let label_txt = if spec.label.trim().is_empty() {
                                    pretty_key(&spec.key)
                                } else {
                                    spec.label.clone()
                                };

                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    let (lr, _) = ui.allocate_exact_size(Vec2::new(210.0, 26.0), egui::Sense::hover());
                                    ui.painter().with_clip_rect(lr).text(
                                        lr.right_center() - Vec2::new(8.0, 0.0),
                                        egui::Align2::RIGHT_CENTER,
                                        label_txt,
                                        label_font.clone(),
                                        label_color,
                                    );

                                    if spec.read_only {
                                        let disp = if is_bool_kind(&spec.kind) {
                                            if self.bools.get(&spec.key).copied().unwrap_or(false) { "yes" } else { "no" }.to_string()
                                        } else {
                                            self.values.get(&spec.key).cloned().unwrap_or_default()
                                        };
                                        let show = if disp.is_empty() { "—".to_string() } else { disp };
                                        Frame::default()
                                            .fill(pal.topbar_bg)
                                            .stroke(Stroke::new(t.border_width, pal.border))
                                            .corner_radius(CornerRadius::same(t.radius))
                                            .inner_margin(Margin::symmetric(8, 4))
                                            .show(ui, |ui| {
                                                ui.set_min_width(290.0);
                                                ui.add(egui::Label::new(RichText::new(show).color(pal.text_muted)).selectable(true));
                                            });
                                    } else if is_bool_kind(&spec.kind) {
                                        let mut val = self.bools.get(&spec.key).copied().unwrap_or(false);
                                        if ui.checkbox(&mut val, "").changed() {
                                            self.bools.insert(spec.key.clone(), val);
                                        }
                                    } else if !spec.enum_options.is_empty() {
                                        let entry = self.values.entry(spec.key.clone()).or_default();
                                        let current = if entry.is_empty() { "(empty)".to_string() } else { entry.clone() };
                                        egui::ComboBox::from_id_salt(("singleton_combo", &self.cache_label, &spec.key, spec.numeric_id))
                                            .selected_text(RichText::new(current).color(pal.text))
                                            .width(290.0)
                                            .show_ui(ui, |ui| {
                                                for opt in &spec.enum_options {
                                                    if ui.selectable_label(entry == opt, opt).clicked() {
                                                        *entry = opt.clone();
                                                    }
                                                }
                                            });
                                    } else if matches!(spec.kind.as_str(), "multilinestring" | "script") {
                                        let entry = self.values.entry(spec.key.clone()).or_default();
                                        let mut edit = egui::TextEdit::multiline(entry)
                                            .desired_rows(6)
                                            .desired_width(340.0);
                                        if spec.kind == "script" {
                                            edit = edit.code_editor();
                                        }
                                        ui.add(edit);
                                    } else if matches!(spec.kind.as_str(), "password" | "secret") {
                                        let entry = self.values.entry(spec.key.clone()).or_default();
                                        ui.add(egui::TextEdit::singleline(entry).password(true).desired_width(290.0));
                                    } else {
                                        let entry = self.values.entry(spec.key.clone()).or_default();
                                        let hint = spec
                                            .default_value
                                            .as_ref()
                                            .map(json_to_display_str)
                                            .filter(|s| !s.is_empty())
                                            .map(|s| format!("default: {s}"))
                                            .unwrap_or_default();
                                        ui.add(egui::TextEdit::singleline(entry).hint_text(hint).desired_width(290.0));
                                    }
                                });
                            }
                        });
                }

                if let Some(err) = &self.error {
                    Frame::default()
                        .fill(pal.topbar_bg)
                        .stroke(Stroke::new(1.0, pal.danger))
                        .corner_radius(CornerRadius::same(t.radius))
                        .inner_margin(Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(RichText::new(format!("Router error: {err}")).color(pal.danger).size(t.small_font_size)).wrap());
                        });
                }
                if let Some(n) = &self.notice {
                    ui.label(RichText::new(format!("OK: {n}")).color(pal.success).size(t.small_font_size));
                }

                ui.separator();
                ui.horizontal(|ui| {
                    if dirty {
                        Frame::default()
                            .fill(pal.topbar_bg)
                            .stroke(Stroke::new(1.0, pal.warning))
                            .corner_radius(CornerRadius::same(t.radius))
                            .inner_margin(Margin::symmetric(6, 2))
                            .show(ui, |ui| {
                                ui.label(RichText::new("MODIFIED").color(pal.warning).strong().size(t.small_font_size));
                            });
                    }
                    if self.loading || self.saving {
                        ui.spinner();
                        let msg = if self.saving { "Applying..." } else { "Refreshing..." };
                        ui.label(RichText::new(msg).color(pal.accent).size(t.small_font_size));
                    }

                    let avail = ui.available_width();
                    if avail > 20.0 {
                        ui.allocate_ui_with_layout(Vec2::new(avail, 28.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let busy = self.loading || self.saving;
                            let can_apply = !busy && dirty;
                            let apply_btn = egui::Button::new(RichText::new("Apply").color(if can_apply { pal.accent_text } else { pal.text_muted }))
                                .fill(if can_apply { pal.accent } else { pal.panel_bg })
                                .stroke(Stroke::new(t.border_width, if can_apply { pal.accent } else { pal.border }))
                                .corner_radius(CornerRadius::same(t.radius))
                                .min_size(Vec2::new(72.0, 27.0));
                            if ui.add_enabled(can_apply, apply_btn).clicked() {
                                action = SingletonAction::Save(self.build_payload());
                            }
                            if ui.add_enabled(!busy, egui::Button::new("Refresh").min_size(Vec2::new(72.0, 27.0))).clicked() {
                                action = SingletonAction::Refresh;
                            }
                            if let Some(extra_lbl) = extra_action {
                                if ui.add_enabled(!busy, egui::Button::new(extra_lbl).min_size(Vec2::new(72.0, 27.0))).clicked() {
                                    action = SingletonAction::ExtraAction;
                                }
                            }
                        });
                    }
                });
            });

        action
    }
}

fn synthesize_readonly_specs(item: &Json) -> Vec<FormFieldSpec> {
    let Some(obj) = item.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (idx, (k, v)) in obj.iter().enumerate() {
        if k == "extra_fields" || k.starts_with("key_") {
            continue;
        }
        let kind = match v {
            Json::Bool(_) => "bool",
            Json::Number(_) => "number",
            _ => "string",
        };
        out.push(FormFieldSpec {
            key: k.clone(),
            label: pretty_key(k),
            kind: kind.to_string(),
            numeric_id: idx as u32,
            default_value: None,
            read_only: true,
            enum_options: Vec::new(),
        });
    }
    out
}

fn is_bool_kind(kind: &str) -> bool {
    matches!(kind, "bool" | "flag")
}

fn json_to_bool(v: &Json) -> Option<bool> {
    match v {
        Json::Bool(b) => Some(*b),
        Json::Number(n) => Some(n.as_u64() != Some(0)),
        Json::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "1" | "on" => Some(true),
            "false" | "no" | "0" | "off" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn json_to_display_str(v: &Json) -> String {
    match v {
        Json::String(s) => s.clone(),
        Json::Number(n) => n.to_string(),
        Json::Bool(b) => b.to_string(),
        Json::Array(arr) => arr
            .iter()
            .map(json_to_display_str)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        Json::Object(_) => serde_json::to_string(v).unwrap_or_default(),
        Json::Null => String::new(),
    }
}

fn pretty_key(k: &str) -> String {
    let s = k.replace('_', " ");
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn spec(key: &str, kind: &str, read_only: bool) -> FormFieldSpec {
        FormFieldSpec {
            key: key.to_string(),
            label: pretty_key(key),
            kind: kind.to_string(),
            numeric_id: 1,
            default_value: None,
            read_only,
            enum_options: Vec::new(),
        }
    }

    #[test]
    fn dirty_tracking_ignores_readonly_and_sends_only_changed_fields() {
        let mut p = SingletonPanel::new("IP DNS", vec![20, 4], "IP DNS");
        let item = json!({
            "servers": "1.1.1.1,8.8.8.8",
            "allow_remote_requests": false,
            "dynamic_servers": "10.0.0.1",
            "cache_used": 4096
        });
        let specs = vec![
            spec("servers", "string", false),
            spec("allow_remote_requests", "bool", false),
            spec("dynamic_servers", "string", true),
            spec("cache_used", "number", true),
        ];
        p.load_from_json(&item, specs);
        assert!(!p.is_dirty());
        assert_eq!(p.build_payload(), json!({}));

        // Mutating read-only fields must not mark panel dirty or include them in payload
        p.values.insert("dynamic_servers".into(), "9.9.9.9".into());
        p.values.insert("cache_used".into(), "9999".into());
        assert!(!p.is_dirty());
        assert_eq!(p.build_payload(), json!({}));

        // Mutating editable field shows up alone in payload
        p.bools.insert("allow_remote_requests".into(), true);
        assert!(p.is_dirty());
        assert_eq!(p.build_payload(), json!({"allow_remote_requests": true}));

        p.on_save_result(Ok("saved".into()));
        assert!(!p.is_dirty());
        assert_eq!(p.notice.as_deref(), Some("saved"));
    }

    #[test]
    fn load_from_json_synthesizes_specs_when_empty() {
        let mut p = SingletonPanel::new("Resources", vec![24, 2], "Resources");
        let item = json!({
            "version": "7.15",
            "cpu_count": 2,
            "bad_blocks": false,
            "extra_fields": {"foo": 1},
            "key_abc": "skip"
        });
        p.load_from_json(&item, Vec::new());

        assert_eq!(p.specs.len(), 3);
        assert!(p.specs.iter().all(|s| s.read_only));
        assert!(p.specs.iter().all(|s| s.key != "extra_fields" && !s.key.starts_with("key_")));
        assert_eq!(p.values.get("version").map(String::as_str), Some("7.15"));
        assert_eq!(p.values.get("cpu_count").map(String::as_str), Some("2"));
        assert_eq!(p.bools.get("bad_blocks").copied(), Some(false));
        assert!(!p.is_dirty());
    }
}
