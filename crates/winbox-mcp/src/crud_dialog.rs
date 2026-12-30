use crate::router::FormFieldSpec;
use crate::theme::{Palette, Theme};
use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, Stroke, Vec2};
use serde_json::{json, Map as JMap, Value as Json};
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrudMode {
    New,
    Properties,
}

pub enum CrudDialogAction {
    None,
    Save { keep_open: bool, payload: Json },
}

pub struct CrudDialog {
    pub mode: CrudMode,
    pub module_label: String,
    pub item_label: String,
    pub cache_label: String,
    pub path: Vec<u32>,
    pub item_ids: Vec<Json>,
    pub specs: Vec<FormFieldSpec>,
    pub values: BTreeMap<String, String>,
    pub bools: BTreeMap<String, bool>,
    pub initial_values: BTreeMap<String, String>,
    pub initial_bools: BTreeMap<String, bool>,
    pub loading: bool,
    pub busy: bool,
    pub error: Option<String>,
    pub notice: Option<String>,
    pub should_close: bool,
    close_after_save: bool,
}

impl CrudDialog {
    pub fn for_new(module_label: &str, cache_label: &str, path: Vec<u32>) -> Self {
        Self {
            mode: CrudMode::New,
            module_label: module_label.to_string(),
            item_label: "New...".to_string(),
            cache_label: cache_label.to_string(),
            path,
            item_ids: Vec::new(),
            specs: Vec::new(),
            values: BTreeMap::new(),
            bools: BTreeMap::from([("disabled".to_string(), false)]),
            initial_values: BTreeMap::new(),
            initial_bools: BTreeMap::new(),
            loading: true,
            busy: false,
            error: None,
            notice: None,
            should_close: false,
            close_after_save: false,
        }
    }

    pub fn for_properties(module_label: &str, cache_label: &str, path: Vec<u32>, item_ids: Vec<Json>, item_label: String, row: &BTreeMap<String, String>) -> Self {
        let mut values = BTreeMap::new();
        let mut bools = BTreeMap::new();
        for (k, v) in row {
            if k == "id" || k == "flags" { continue; }
            values.insert(k.clone(), v.clone());
        }
        if let Some(d) = row.get("disabled") {
            bools.insert("disabled".to_string(), d == "true" || d == "1");
        }
        Self {
            mode: CrudMode::Properties,
            module_label: module_label.to_string(),
            item_label,
            cache_label: cache_label.to_string(),
            path,
            item_ids,
            specs: Vec::new(),
            values,
            bools,
            initial_values: BTreeMap::new(),
            initial_bools: BTreeMap::new(),
            loading: true,
            busy: false,
            error: None,
            notice: None,
            should_close: false,
            close_after_save: false,
        }
    }

    pub fn apply_schema(&mut self, specs: Vec<FormFieldSpec>) {
        let hidden_kinds = ["not", "unit", "multibits", "multitristate", "multinumberrange", "numberrange", "set"];
        let hidden_keys = [
            "running", "inactive", "status", "root_bridge", "port_count", "designated_port_count",
            "root_path_cost", "active_role", "state", "is_multicast_router", "declared_vlan_ids",
            "registered_vlan_ids", "mst_config_digest", "root_port", "slave", "power_limited", "passthrough",
        ];
        let mut ordered: Vec<FormFieldSpec> = specs.into_iter()
            .filter(|s| !s.read_only && !s.key.starts_with("field_") && !hidden_keys.contains(&s.key.as_str()) && !hidden_kinds.contains(&s.kind.as_str()))
            .collect();
        ordered.sort_by_key(|s| match s.key.as_str() {
            "name" => 0,
            "comment" => 1,
            "disabled" => 2,
            _ => 3,
        });
        for spec in &ordered {
            if is_bool_kind(&spec.kind) {
                if !self.bools.contains_key(&spec.key) {
                    let def = spec.default_value.as_ref().and_then(Json::as_bool).unwrap_or(false);
                    self.bools.insert(spec.key.clone(), def);
                }
            } else {
                let entry = self.values.entry(spec.key.clone()).or_default();
                if self.mode == CrudMode::Properties && entry.is_empty() {
                    if let Some(def) = spec.default_value.as_ref().map(json_to_input_str).filter(|s| !s.is_empty()) {
                        *entry = def;
                    }
                }
            }
        }
        self.initial_values = self.values.clone();
        self.initial_bools = self.bools.clone();
        self.specs = ordered;
        self.loading = false;
    }

    pub fn is_dirty(&self) -> bool {
        self.values != self.initial_values || self.bools != self.initial_bools
    }

    fn field_dirty(&self, key: &str) -> bool {
        if self.mode == CrudMode::New { return false; }
        self.values.get(key) != self.initial_values.get(key) || self.bools.get(key) != self.initial_bools.get(key)
    }

    pub fn build_payload(&self) -> Json {
        let mut map = JMap::new();
        for spec in &self.specs {
            if is_bool_kind(&spec.kind) {
                let cur = self.bools.get(&spec.key).copied().unwrap_or(false);
                if self.mode == CrudMode::New {
                    if cur { map.insert(spec.key.clone(), Json::Bool(true)); }
                } else if self.initial_bools.get(&spec.key).copied() != Some(cur) {
                    map.insert(spec.key.clone(), Json::Bool(cur));
                }
            } else {
                let cur = self.values.get(&spec.key).map(String::as_str).unwrap_or("");
                let changed = self.initial_values.get(&spec.key).map(String::as_str).unwrap_or("") != cur;
                if (self.mode == CrudMode::New && !cur.trim().is_empty()) || (self.mode == CrudMode::Properties && changed) {
                    map.insert(spec.key.clone(), Json::String(cur.to_string()));
                }
            }
        }
        Json::Object(map)
    }

    pub fn on_save_result(&mut self, result: Result<String, String>, keep_open: bool) {
        self.busy = false;
        match result {
            Ok(msg) => {
                self.initial_values = self.values.clone();
                self.initial_bools = self.bools.clone();
                self.error = None;
                self.notice = Some(msg);
                if !keep_open || self.close_after_save {
                    self.should_close = true;
                }
                self.close_after_save = false;
            }
            Err(e) => {
                self.error = Some(e);
                self.notice = None;
                self.close_after_save = false;
            }
        }
    }

    pub fn begin_save(&mut self, keep_open: bool) {
        self.busy = true;
        self.error = None;
        self.notice = None;
        self.close_after_save = !keep_open;
    }

    pub fn render(&mut self, ctx: &egui::Context, pal: &Palette, t: &Theme, suggestions: &HashMap<String, Vec<String>>) -> CrudDialogAction {
        let mut action = CrudDialogAction::None;
        if self.should_close { return action; }
        let mut win_open = true;
        let title = format!("{}  >  {}", self.module_label, self.item_label);
        let mut do_cancel = false;
        let mut do_save: Option<bool> = None;
        egui::Window::new(title.clone())
            .open(&mut win_open)
            .title_bar(false)
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(false)
            .default_width(if t.pixel { 620.0 } else { 600.0 })
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                Frame::default().fill(pal.titlebar_bg).inner_margin(Margin::symmetric(12, 7)).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&title).strong().color(pal.text).size(t.font_size + 1.0));
                        let avail = ui.available_width();
                        if avail > 30.0 {
                            ui.allocate_ui_with_layout(Vec2::new(avail, 22.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.add(egui::Button::new(RichText::new("x").color(pal.text_muted)).frame(false)).clicked() { do_cancel = true; }
                            });
                        }
                    });
                });
                Frame::default().inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                if self.loading {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new("Loading editable fields from router schema...").color(pal.text_muted));
                    });
                } else {
                    egui::ScrollArea::vertical().max_height(390.0).auto_shrink([false, true]).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        for idx in 0..self.specs.len() {
                            let spec = self.specs[idx].clone();
                            let label_color = if self.field_dirty(&spec.key) { pal.accent } else { pal.text };
                            let label_txt = if spec.key == "disabled" { "Enabled".to_string() } else if spec.label.trim().is_empty() { pretty_key(&spec.key) } else { spec.label.clone() };
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                let (lr, _) = ui.allocate_exact_size(Vec2::new(210.0, 26.0), egui::Sense::hover());
                                ui.painter().with_clip_rect(lr).text(lr.right_center() - Vec2::new(8.0, 0.0), egui::Align2::RIGHT_CENTER, label_txt, egui::FontId::proportional(if t.pixel { 10.0 } else { t.font_size }), label_color);
                                if is_bool_kind(&spec.kind) {
                                    let mut val = self.bools.get(&spec.key).copied().unwrap_or(false);
                                    let mut en = if spec.key == "disabled" { !val } else { val };
                                    if ui.checkbox(&mut en, "").changed() {
                                        val = if spec.key == "disabled" { !en } else { en };
                                        self.bools.insert(spec.key.clone(), val);
                                    }
                                } else {
                                    let entry = self.values.entry(spec.key.clone()).or_default();
                                    let mut merged_opts: Vec<String> = Vec::new();
                                    for opt in &spec.enum_options {
                                        if !opt.is_empty() && !merged_opts.contains(opt) {
                                            merged_opts.push(opt.clone());
                                        }
                                    }
                                    if let Some(dyn_opts) = suggestions.get(&spec.key) {
                                        for opt in dyn_opts {
                                            if !opt.is_empty() && !merged_opts.contains(opt) {
                                                merged_opts.push(opt.clone());
                                            }
                                        }
                                    }
                                    if !merged_opts.is_empty() {
                                        let current = if entry.is_empty() { "(empty)".to_string() } else { entry.clone() };
                                        egui::ComboBox::from_id_salt(("crud_field_combo", spec.numeric_id))
                                            .selected_text(RichText::new(current).color(pal.text))
                                            .width(290.0)
                                            .show_ui(ui, |ui| {
                                                if ui.selectable_label(entry.is_empty(), "(empty)").clicked() { entry.clear(); }
                                                for opt in &merged_opts {
                                                    if ui.selectable_label(entry == opt, opt).clicked() {
                                                        *entry = opt.clone();
                                                    }
                                                }
                                            });
                                    } else if matches!(spec.kind.as_str(), "password" | "secret") {
                                        let def_hint = spec.default_value.as_ref().map(json_to_input_str).filter(|s| !s.is_empty()).map(|s| format!("default: {s}"));
                                        let hint_owned = def_hint.unwrap_or_else(|| default_hint(&spec.key, &spec.kind).to_string());
                                        ui.add(egui::TextEdit::singleline(entry).password(true).hint_text(hint_owned).desired_width(290.0));
                                    } else if matches!(spec.kind.as_str(), "script" | "multilinestring") {
                                        ui.add(egui::TextEdit::multiline(entry).desired_rows(5).code_editor().desired_width(290.0));
                                    } else {
                                        let def_hint = spec.default_value.as_ref().map(json_to_input_str).filter(|s| !s.is_empty()).map(|s| format!("default: {s}"));
                                        let hint_owned = def_hint.unwrap_or_else(|| default_hint(&spec.key, &spec.kind).to_string());
                                        ui.add(egui::TextEdit::singleline(entry).hint_text(hint_owned).desired_width(290.0));
                                    }
                                }
                            });
                        }
                    });
                }
                if let Some(err) = &self.error {
                    Frame::default().fill(pal.topbar_bg).stroke(Stroke::new(1.0, pal.danger)).corner_radius(CornerRadius::same(t.radius)).inner_margin(Margin::symmetric(8, 6)).show(ui, |ui| {
                        ui.add(egui::Label::new(RichText::new(format!("Router error: {err}")).color(pal.danger).size(t.small_font_size)).wrap());
                    });
                }
                if let Some(n) = &self.notice {
                    ui.label(RichText::new(format!("OK: {n}")).color(pal.success).size(t.small_font_size));
                }
                ui.separator();
                ui.horizontal(|ui| {
                    if self.mode == CrudMode::Properties {
                        if self.is_dirty() {
                            ui.label(RichText::new("MODIFIED").color(pal.warning).strong().size(t.small_font_size));
                        } else {
                            let disabled = self.bools.get("disabled").copied().unwrap_or(false);
                            ui.label(RichText::new(if disabled { "DISABLED" } else { "RUNNING" }).color(if disabled { pal.disabled } else { pal.success }).strong().size(t.small_font_size));
                        }
                    }
                    if self.busy {
                        ui.spinner();
                        ui.label(RichText::new("Applying to router...").color(pal.accent).size(t.small_font_size));
                    }
                    let avail = ui.available_width();
                    if avail > 20.0 {
                        ui.allocate_ui_with_layout(Vec2::new(avail, 28.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let can_save = !self.loading && !self.busy && (self.mode == CrudMode::New || self.is_dirty());
                            if ui.add_enabled(can_save, egui::Button::new(RichText::new("OK").color(pal.accent_text)).fill(pal.accent).stroke(Stroke::NONE).corner_radius(CornerRadius::same(t.radius)).min_size(Vec2::new(68.0, 27.0))).clicked() {
                                do_save = Some(false);
                            }
                            if ui.add_enabled(can_save, egui::Button::new(RichText::new("Apply").color(pal.accent_text)).fill(if can_save { pal.accent } else { pal.panel_bg }).stroke(Stroke::NONE).corner_radius(CornerRadius::same(t.radius)).min_size(Vec2::new(68.0, 27.0))).clicked() {
                                do_save = Some(true);
                            }
                            if ui.add_enabled(!self.busy, egui::Button::new("Cancel").min_size(Vec2::new(68.0, 27.0))).clicked() {
                                do_cancel = true;
                            }
                        });
                    }
                });
                });
            });
        if let Some(keep_open) = do_save {
            action = CrudDialogAction::Save { keep_open, payload: self.build_payload() };
        }
        if do_cancel || !win_open { self.should_close = true; }
        action
    }
}

fn is_bool_kind(kind: &str) -> bool {
    matches!(kind, "bool" | "flag")
}

fn json_to_input_str(v: &Json) -> String {
    match v {
        Json::String(s) => s.clone(),
        Json::Number(n) => n.to_string(),
        Json::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn pretty_key(k: &str) -> String {
    let s = k.replace('_', " ");
    let mut c = s.chars();
    match c.next() { Some(f) => f.to_uppercase().collect::<String>() + c.as_str(), None => s }
}

fn default_hint(key: &str, kind: &str) -> &'static str {
    match key {
        "name" => "leave blank for auto name",
        "comment" => "optional comment",
        "address" => "e.g. 192.168.88.1/24",
        "network" => "network",
        "gateway" => "gateway IP",
        "dst_address" => "e.g. 0.0.0.0/0",
        "src_address" => "e.g. 0.0.0.0/0",
        "interface" | "out_interface" | "in_interface" => "interface name (e.g. ether1)",
        _ => match kind {
            "ipaddr" => "IPv4 address",
            "network" => "IPv4 network",
            "number" => "number",
            "macaddr" => "AA:BB:CC:DD:EE:FF",
            _ => "",
        },
    }
}

pub struct ConfirmRemoveState {
    pub ids: Vec<Json>,
    pub path: Vec<u32>,
    pub summary: String,
    pub do_not_ask_again: bool,
    pub busy: bool,
    pub error: Option<String>,
}

pub fn render_confirm_remove(ctx: &egui::Context, pal: &Palette, t: &Theme, state: &mut ConfirmRemoveState, skip_future: &mut bool) -> (bool, bool) {
    let mut confirmed = false;
    let mut cancelled = false;
    let mut open = true;
    egui::Window::new("Confirmation needed")
        .order(egui::Order::Foreground)
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .default_width(420.0)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            ui.add(egui::Label::new(RichText::new(format!("Do you want to delete {} ?", state.summary)).color(pal.text)).wrap());
            ui.add_space(8.0);
            let mut skip = *skip_future || state.do_not_ask_again;
            if ui.checkbox(&mut skip, "Do not ask again").changed() { *skip_future = skip; state.do_not_ask_again = skip; }
            if let Some(err) = &state.error {
                ui.add(egui::Label::new(RichText::new(err).color(pal.danger).size(t.small_font_size)).wrap());
            }
            ui.horizontal(|ui| {
                ui.add_space(230.0);
                if ui.add_enabled(!state.busy, egui::Button::new("Cancel").min_size(Vec2::new(78.0, 26.0))).clicked() { cancelled = true; }
                if ui.add_enabled(!state.busy, egui::Button::new(RichText::new("OK").color(pal.accent_text)).fill(pal.accent).stroke(Stroke::NONE).corner_radius(CornerRadius::same(t.radius)).min_size(Vec2::new(68.0, 26.0))).clicked() { confirmed = true; }
            });
        });
    (confirmed, cancelled || !open)
}

pub struct CommentDialogState {
    pub ids: Vec<Json>,
    pub path: Vec<u32>,
    pub text: String,
    pub initial: String,
    pub busy: bool,
    pub error: Option<String>,
}

pub fn render_comment_dialog(ctx: &egui::Context, pal: &Palette, t: &Theme, state: &mut CommentDialogState) -> (bool, bool) {
    let mut apply = false;
    let mut cancel = false;
    let mut open = true;
    egui::Window::new("Comment")
        .order(egui::Order::Foreground)
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .default_width(440.0)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Comment:").color(pal.text));
                ui.add(egui::TextEdit::singleline(&mut state.text).desired_width(310.0));
            });
            if let Some(err) = &state.error {
                ui.add(egui::Label::new(RichText::new(err).color(pal.danger).size(t.small_font_size)).wrap());
            }
            ui.horizontal(|ui| {
                ui.add_space(260.0);
                if ui.add_enabled(!state.busy, egui::Button::new("Cancel").min_size(Vec2::new(72.0, 26.0))).clicked() { cancel = true; }
                if ui.add_enabled(!state.busy && state.text != state.initial, egui::Button::new(RichText::new("OK").color(pal.accent_text)).fill(pal.accent).stroke(Stroke::NONE).corner_radius(CornerRadius::same(t.radius)).min_size(Vec2::new(62.0, 26.0))).clicked() { apply = true; }
            });
        });
    (apply, cancel || !open)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(key: &str, kind: &str) -> FormFieldSpec {
        FormFieldSpec { key: key.into(), label: key.into(), kind: kind.into(), numeric_id: 1, default_value: None, read_only: false, enum_options: Vec::new() }
    }

    #[test]
    fn apply_schema_excludes_readonly_specs() {
        let mut d = CrudDialog::for_new("Bridge", "Bridge", vec![20, 0]);
        let mut ro = spec("dynamic_state", "string");
        ro.read_only = true;
        d.apply_schema(vec![spec("name", "string"), ro]);
        assert_eq!(d.specs.len(), 1);
        assert_eq!(d.specs[0].key, "name");
    }

    #[test]
    fn new_dialog_payload_only_sends_filled_fields_and_true_bools() {
        let mut d = CrudDialog::for_new("Bridge", "Bridge", vec![20, 0]);
        d.apply_schema(vec![spec("name", "string"), spec("comment", "string"), spec("disabled", "bool"), spec("field_99", "number")]);
        assert_eq!(d.specs.len(), 3);
        d.values.insert("name".into(), "br-a".into());
        let p = d.build_payload();
        assert_eq!(p["name"], "br-a");
        assert!(p.get("comment").is_none());
        assert!(p.get("disabled").is_none());
        assert!(p.get("field_99").is_none());
        if let Some(b) = d.bools.get_mut("disabled") { *b = true; }
        assert_eq!(d.build_payload()["disabled"], true);
    }

    #[test]
    fn properties_dialog_tracks_dirty_and_sends_only_changes() {
        let mut row = BTreeMap::new();
        row.insert("comment".into(), "old".into());
        row.insert("disabled".into(), "false".into());
        let mut d = CrudDialog::for_properties("Bridge", "Bridge", vec![20, 0], vec![json!(7)], "br0".into(), &row);
        d.apply_schema(vec![spec("name", "string"), spec("comment", "string"), spec("disabled", "bool")]);
        assert!(!d.is_dirty());
        d.values.insert("comment".into(), "new".into());
        assert!(d.is_dirty());
        let p = d.build_payload();
        assert_eq!(p, json!({"comment": "new"}));
        d.on_save_result(Ok("saved".into()), true);
        assert!(!d.is_dirty() && !d.should_close);
        d.begin_save(false);
        d.on_save_result(Err("router denied".into()), false);
        assert!(!d.should_close && d.error.is_some());
    }
}

pub fn id_to_json(id_str: &str) -> Option<Json> {
    let trimmed = id_str.trim();
    if let Ok(n) = trimmed.parse::<u64>() { Some(json!(n)) } else if !trimmed.is_empty() { Some(json!(trimmed)) } else { None }
}
