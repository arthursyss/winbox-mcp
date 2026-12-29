use eframe::egui;
use eframe::egui::{Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke, TextStyle, Visuals};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

const PIXEL_FONT: &[u8] = include_bytes!("../assets/fonts/PressStart2P-Regular.ttf");

pub const PRESETS: [(&str, &str); 4] = [
    ("winbox4-dark.toml", include_str!("../../../themes/winbox4-dark.toml")),
    ("winbox4-light.toml", include_str!("../../../themes/winbox4-light.toml")),
    ("high-contrast.toml", include_str!("../../../themes/high-contrast.toml")),
    ("pixel-art.toml", include_str!("../../../themes/pixel-art.toml")),
];

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct ThemeColors {
    pub window_bg: String,
    pub workspace_bg: String,
    pub sidebar_bg: String,
    pub topbar_bg: String,
    pub titlebar_bg: String,
    pub panel_bg: String,
    pub row_alt: String,
    pub row_hover: String,
    pub selection: String,
    pub accent: String,
    pub accent_text: String,
    pub text: String,
    pub text_muted: String,
    pub border: String,
    pub success: String,
    pub warning: String,
    pub danger: String,
    pub disabled: String,
}

impl Default for ThemeColors {
    fn default() -> Self {
        Self {
            window_bg: "#1d252d".into(),
            workspace_bg: "#293139".into(),
            sidebar_bg: "#1d252d".into(),
            topbar_bg: "#1d252d".into(),
            titlebar_bg: "#193b55".into(),
            panel_bg: "#222b34".into(),
            row_alt: "#212a33".into(),
            row_hover: "#2a3642".into(),
            selection: "#1b4268".into(),
            accent: "#1192f0".into(),
            accent_text: "#ffffff".into(),
            text: "#d7dee5".into(),
            text_muted: "#8d9aa6".into(),
            border: "#323d47".into(),
            success: "#14b87a".into(),
            warning: "#e2b93b".into(),
            danger: "#e55353".into(),
            disabled: "#7d8994".into(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct Theme {
    pub name: String,
    pub font_size: f32,
    pub small_font_size: f32,
    pub radius: u8,
    pub border_width: f32,
    pub pixel: bool,
    pub sidebar_width: f32,
    pub row_height: f32,
    pub colors: ThemeColors,
}

impl Default for Theme {
    fn default() -> Self {
        Self {
            name: "Winbox 4 Dark".into(),
            font_size: 12.5,
            small_font_size: 11.0,
            radius: 3,
            border_width: 1.0,
            pixel: false,
            sidebar_width: 212.0,
            row_height: 27.0,
            colors: ThemeColors::default(),
        }
    }
}

pub fn hex_color(s: &str) -> Color32 {
    let h = s.trim().trim_start_matches('#');
    let parse = |r: std::ops::Range<usize>| u8::from_str_radix(&h[r], 16);
    if h.len() >= 6 {
        if let (Ok(r), Ok(g), Ok(b)) = (parse(0..2), parse(2..4), parse(4..6)) {
            return Color32::from_rgb(r, g, b);
        }
    }
    Color32::MAGENTA
}

#[derive(Clone)]
pub struct Palette {
    pub window_bg: Color32,
    pub workspace_bg: Color32,
    pub sidebar_bg: Color32,
    pub topbar_bg: Color32,
    pub titlebar_bg: Color32,
    pub panel_bg: Color32,
    pub row_alt: Color32,
    pub row_hover: Color32,
    pub selection: Color32,
    pub accent: Color32,
    pub accent_text: Color32,
    pub text: Color32,
    pub text_muted: Color32,
    pub border: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub danger: Color32,
    pub disabled: Color32,
}

impl From<&ThemeColors> for Palette {
    fn from(c: &ThemeColors) -> Self {
        Self {
            window_bg: hex_color(&c.window_bg),
            workspace_bg: hex_color(&c.workspace_bg),
            sidebar_bg: hex_color(&c.sidebar_bg),
            topbar_bg: hex_color(&c.topbar_bg),
            titlebar_bg: hex_color(&c.titlebar_bg),
            panel_bg: hex_color(&c.panel_bg),
            row_alt: hex_color(&c.row_alt),
            row_hover: hex_color(&c.row_hover),
            selection: hex_color(&c.selection),
            accent: hex_color(&c.accent),
            accent_text: hex_color(&c.accent_text),
            text: hex_color(&c.text),
            text_muted: hex_color(&c.text_muted),
            border: hex_color(&c.border),
            success: hex_color(&c.success),
            warning: hex_color(&c.warning),
            danger: hex_color(&c.danger),
            disabled: hex_color(&c.disabled),
        }
    }
}

pub fn themes_dir() -> PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".winbox-mcp").join("themes")
}

pub fn ensure_presets(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    for (file, content) in PRESETS {
        let p = dir.join(file);
        if !p.exists() {
            std::fs::write(p, content)?;
        }
    }
    Ok(())
}

pub fn load_theme_file(path: &Path) -> Result<Theme, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    toml::from_str(&raw).map_err(|e| format!("invalid theme TOML {}: {e}", path.display()))
}

pub fn install_fonts(ctx: &Context) {
    let mut defs = FontDefinitions::default();
    let mut pixel_font = FontData::from_static(PIXEL_FONT);
    pixel_font.tweak.subpixel_binning = Some(false);
    defs.font_data.insert("press_start_2p".into(), Arc::new(pixel_font));
    let pixel_key = FontFamily::Name("pixel".into());
    defs.families.insert(pixel_key, vec!["press_start_2p".into()]);
    for fam in [FontFamily::Proportional, FontFamily::Monospace] {
        defs.families.entry(fam).or_default().push("press_start_2p".into());
    }
    let segoe = Path::new(r"C:\Windows\Fonts\segoeui.ttf");
    if let Ok(bytes) = std::fs::read(segoe) {
        defs.font_data.insert("segoe_ui".into(), Arc::new(FontData::from_owned(bytes)));
        defs.families.entry(FontFamily::Proportional).or_default().insert(0, "segoe_ui".into());
    }
    ctx.set_fonts(defs);
}

pub fn apply_theme(ctx: &Context, theme: &Theme) {
    let p = Palette::from(&theme.colors);
    let family = if theme.pixel { FontFamily::Name("pixel".into()) } else { FontFamily::Proportional };
    let mono = if theme.pixel { FontFamily::Name("pixel".into()) } else { FontFamily::Monospace };
    ctx.all_styles_mut(|s| {
        s.text_styles.insert(TextStyle::Body, FontId::new(theme.font_size, family.clone()));
        s.text_styles.insert(TextStyle::Button, FontId::new(theme.font_size - if theme.pixel { 0.0 } else { 0.5 }, family.clone()));
        s.text_styles.insert(TextStyle::Heading, FontId::new(theme.font_size + 2.5, family.clone()));
        s.text_styles.insert(TextStyle::Small, FontId::new(theme.small_font_size, family.clone()));
        s.text_styles.insert(TextStyle::Monospace, FontId::new(theme.font_size - 0.5, mono.clone()));
        s.spacing.item_spacing = egui::vec2(8.0, 6.0);
        s.spacing.button_padding = if theme.pixel { egui::vec2(8.0, 5.0) } else { egui::vec2(10.0, 4.0) };
        s.spacing.interact_size.y = if theme.pixel { 30.0 } else { 24.0 };
        let mut v: Visuals = if theme.pixel || !theme.name.to_lowercase().contains("light") { Visuals::dark() } else { Visuals::light() };
        v.dark_mode = !(theme.name.to_lowercase().contains("light"));
        v.override_text_color = Some(p.text);
        v.weak_text_color = Some(p.text_muted);
        v.panel_fill = p.window_bg;
        v.window_fill = p.window_bg;
        v.extreme_bg_color = p.topbar_bg;
        v.faint_bg_color = p.row_alt;
        v.text_edit_bg_color = Some(p.topbar_bg);
        v.hyperlink_color = p.accent;
        v.selection.bg_fill = p.selection;
        v.selection.stroke = Stroke::new(theme.border_width, p.accent);
        v.window_stroke = Stroke::new(theme.border_width, p.border);
        v.window_corner_radius = CornerRadius::same(theme.radius);
        for w in [&mut v.widgets.noninteractive, &mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
            w.corner_radius = CornerRadius::same(theme.radius);
            w.fg_stroke = Stroke::new(1.0, p.text);
            w.bg_stroke = Stroke::new(theme.border_width, p.border);
        }
        v.widgets.inactive.weak_bg_fill = p.panel_bg;
        v.widgets.hovered.weak_bg_fill = p.row_hover;
        v.widgets.hovered.bg_stroke = Stroke::new(theme.border_width, p.accent);
        v.widgets.active.weak_bg_fill = p.selection;
        s.visuals = v;
    });
    let _ = Margin::ZERO;
}

pub struct ThemeManager {
    pub dir: PathBuf,
    pub current: Theme,
    pub palette: Palette,
    pub available: Vec<(String, PathBuf)>,
    active_path: PathBuf,
    mtimes: BTreeMap<PathBuf, SystemTime>,
    last_scan: Instant,
    pub last_error: Option<String>,
}

impl ThemeManager {
    pub fn new() -> Self {
        let dir = themes_dir();
        Self::with_dir(dir)
    }

    pub fn with_dir(dir: PathBuf) -> Self {
        let _ = ensure_presets(&dir);
        let mut mgr = Self {
            dir,
            current: Theme::default(),
            palette: Palette::from(&ThemeColors::default()),
            available: Vec::new(),
            active_path: PathBuf::new(),
            mtimes: BTreeMap::new(),
            last_scan: Instant::now() - Duration::from_secs(10),
            last_error: None,
        };
        mgr.refresh_list();
        if let Some((_, p)) = mgr.available.first().cloned() {
            let _ = mgr.select_path(&p);
        }
        mgr
    }

    pub fn refresh_list(&mut self) {
        let mut list = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("toml") {
                    if let Ok(t) = load_theme_file(&p) {
                        list.push((t.name, p));
                    }
                }
            }
        }
        list.sort_by(|a, b| {
            let rank = |n: &str| match n {
                "Winbox 4 Dark" => 0,
                "Winbox 4 Light" => 1,
                "High Contrast" => 2,
                "Pixel Art" => 3,
                _ => 4,
            };
            rank(&a.0).cmp(&rank(&b.0)).then_with(|| a.0.cmp(&b.0))
        });
        self.available = list;
    }

    pub fn select_name(&mut self, name: &str) -> bool {
        if let Some((_, p)) = self.available.iter().find(|(n, _)| n == name).cloned() {
            return self.select_path(&p);
        }
        false
    }

    pub fn select_path(&mut self, path: &Path) -> bool {
        match load_theme_file(path) {
            Ok(t) => {
                self.palette = Palette::from(&t.colors);
                self.current = t;
                self.active_path = path.to_path_buf();
                self.mtimes.insert(path.to_path_buf(), mtime_of(path));
                self.last_error = None;
                true
            }
            Err(e) => {
                self.last_error = Some(e);
                false
            }
        }
    }

    pub fn poll_live_reload(&mut self, ctx: &Context) -> bool {
        if self.last_scan.elapsed() < Duration::from_millis(1200) {
            return false;
        }
        self.last_scan = Instant::now();
        let before = self.available.len();
        self.refresh_list();
        let mut changed = before != self.available.len();
        let paths: Vec<PathBuf> = self.available.iter().map(|(_, p)| p.clone()).collect();
        for p in paths {
            let m = mtime_of(&p);
            if self.mtimes.get(&p) != Some(&m) {
                self.mtimes.insert(p.clone(), m);
                if p == self.active_path {
                    changed |= self.select_path(&p);
                }
            }
        }
        if changed {
            apply_theme(ctx, &self.current);
        }
        changed
    }
}

fn mtime_of(p: &Path) -> SystemTime {
    std::fs::metadata(p).and_then(|m| m.modified()).unwrap_or(SystemTime::UNIX_EPOCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_presets_parse_and_have_expected_geometry() {
        for (file, raw) in PRESETS {
            let t: Theme = toml::from_str(raw).unwrap_or_else(|e| panic!("{file}: {e}"));
            assert!(!t.name.is_empty());
            assert_ne!(hex_color(&t.colors.accent), Color32::MAGENTA);
        }
        let pixel: Theme = toml::from_str(PRESETS[3].1).unwrap();
        assert!(pixel.pixel);
        assert_eq!(pixel.radius, 0);
        assert_eq!(pixel.border_width, 1.0);
    }

    #[test]
    fn custom_theme_can_override_only_colors() {
        let raw = "name = 'Custom'\n[colors]\naccent = '#ff0000'\n";
        let t: Theme = toml::from_str(raw).unwrap();
        assert_eq!(t.name, "Custom");
        assert_eq!(hex_color(&t.colors.accent), Color32::from_rgb(255, 0, 0));
        assert!(!t.pixel);
    }
}
