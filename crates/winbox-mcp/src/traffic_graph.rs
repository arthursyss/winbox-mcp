use crate::router::{InterfaceTrafficSample, RouterManager};
use crate::theme::{Palette, Theme};
use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontFamily, FontId, Frame, Margin, Mesh, Pos2, Rect,
    RichText, Sense, Shape, Stroke, StrokeKind, Ui, Vec2,
};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

const MAX_SAMPLES: usize = 60;

/// Format a bit-per-second rate into human-readable units (`bps`, `kbps`, `Mbps`, `Gbps`).
pub fn format_bitrate(bps: u64) -> String {
    if bps < 1_000 {
        format!("{bps} bps")
    } else if bps < 1_000_000 {
        format!("{:.1} kbps", bps as f64 / 1_000.0)
    } else if bps < 1_000_000_000 {
        format!("{:.1} Mbps", bps as f64 / 1_000_000.0)
    } else {
        format!("{:.1} Gbps", bps as f64 / 1_000_000_000.0)
    }
}

/// Format a packet-per-second rate into human-readable units (`p/s`, `kp/s`, `Mp/s`).
pub fn format_pps(pps: u64) -> String {
    if pps < 1_000 {
        format!("{pps} p/s")
    } else if pps < 1_000_000 {
        format!("{:.1} kp/s", pps as f64 / 1_000.0)
    } else {
        format!("{:.1} Mp/s", pps as f64 / 1_000_000.0)
    }
}

/// Live M2 interface traffic monitor with a 60-sample rolling dual-series Tx/Rx chart.
pub struct TrafficGraphPanel {
    pub selected_iface: String,
    paused: bool,
    show_pps: bool,
    samples: HashMap<String, VecDeque<(u64, u64, u64, u64)>>,
    latest: Vec<InterfaceTrafficSample>,
    last_poll: Option<Instant>,
    inflight: bool,
    error: Option<String>,
    tx: mpsc::UnboundedSender<Result<Vec<InterfaceTrafficSample>, String>>,
    rx: mpsc::UnboundedReceiver<Result<Vec<InterfaceTrafficSample>, String>>,
}

impl Default for TrafficGraphPanel {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficGraphPanel {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            selected_iface: String::new(),
            paused: false,
            show_pps: false,
            samples: HashMap::new(),
            latest: Vec::new(),
            last_poll: None,
            inflight: false,
            error: None,
            tx,
            rx,
        }
    }

    pub fn select_interface(&mut self, name: &str) {
        self.selected_iface = name.to_string();
    }

    fn ingest_samples(&mut self, rows: Vec<InterfaceTrafficSample>) {
        for row in &rows {
            let buf = self.samples.entry(row.name.clone()).or_default();
            while buf.len() >= MAX_SAMPLES {
                buf.pop_front();
            }
            buf.push_back((row.tx_bps, row.rx_bps, row.tx_pps, row.rx_pps));
        }
        self.latest = rows;

        let valid_selection = !self.selected_iface.is_empty()
            && self.latest.iter().any(|r| r.name == self.selected_iface);
        if !valid_selection {
            if let Some(chosen) = self
                .latest
                .iter()
                .find(|r| r.running)
                .or_else(|| self.latest.first())
            {
                self.selected_iface = chosen.name.clone();
            }
        }
    }

    /// Drain completed M2 poll results and update the 60-sample ring buffer per interface.
    pub fn poll_results(&mut self) {
        while let Ok(res) = self.rx.try_recv() {
            self.inflight = false;
            match res {
                Ok(rows) => {
                    self.error = None;
                    self.ingest_samples(rows);
                }
                Err(err) => {
                    self.error = Some(err);
                }
            }
        }
    }

    fn fmt_val(&self, v: u64) -> String {
        if self.show_pps {
            format_pps(v)
        } else {
            format_bitrate(v)
        }
    }

    pub fn render(
        &mut self,
        ui: &mut Ui,
        mgr: Arc<RouterManager>,
        rt: &Arc<Runtime>,
        profile: &str,
        pal: &Palette,
        t: &Theme,
    ) {
        self.poll_results();

        if !self.paused && !profile.trim().is_empty() {
            ui.ctx().request_repaint_after(Duration::from_millis(250));
            let due = self
                .last_poll
                .is_none_or(|lp| lp.elapsed() >= Duration::from_secs(1));
            if due && !self.inflight {
                self.inflight = true;
                self.last_poll = Some(Instant::now());
                let prof = profile.to_string();
                let tx = self.tx.clone();
                rt.spawn(async move {
                    let res = mgr
                        .get_interface_traffic(Some(&prof))
                        .await
                        .map_err(|e| format!("{}: {}", e.kind, e.message));
                    let _ = tx.send(res);
                });
            }
        }

        Frame::default()
            .fill(pal.panel_bg)
            .stroke(Stroke::new(t.border_width, pal.border))
            .corner_radius(CornerRadius::same(t.radius))
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;

                // Toolbar
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Interface:").color(pal.text));
                    let selected_label = if self.selected_iface.is_empty() {
                        "(none)".to_string()
                    } else {
                        self.selected_iface.clone()
                    };
                    let mut picked_iface: Option<String> = None;
                    egui::ComboBox::from_id_salt("traffic_graph_iface")
                        .selected_text(selected_label)
                        .width(160.0)
                        .show_ui(ui, |ui| {
                            for row in &self.latest {
                                let label = if row.running {
                                    row.name.clone()
                                } else {
                                    format!("{} (down)", row.name)
                                };
                                if ui
                                    .selectable_label(self.selected_iface == row.name, label)
                                    .clicked()
                                {
                                    picked_iface = Some(row.name.clone());
                                }
                            }
                        });
                    if let Some(name) = picked_iface {
                        self.select_interface(&name);
                    }

                    ui.separator();

                    for (label, is_pps) in [("Bits/s", false), ("Packets/s", true)] {
                        let active = self.show_pps == is_pps;
                        let btn = egui::Button::new(
                            RichText::new(label)
                                .size(t.small_font_size)
                                .color(if active { pal.accent_text } else { pal.text }),
                        )
                        .fill(if active { pal.accent } else { pal.topbar_bg })
                        .stroke(Stroke::new(
                            t.border_width,
                            if active { pal.accent } else { pal.border },
                        ))
                        .corner_radius(CornerRadius::same(t.radius));
                        if ui.add(btn).clicked() {
                            self.show_pps = is_pps;
                        }
                    }

                    let pause_lbl = if self.paused { "Resume" } else { "Pause" };
                    if ui.button(pause_lbl).clicked() {
                        self.paused = !self.paused;
                        if !self.paused {
                            self.last_poll = None;
                        }
                    }

                    if ui.button("Clear").clicked() {
                        self.samples.clear();
                        self.error = None;
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        Frame::default()
                            .fill(pal.topbar_bg)
                            .stroke(Stroke::new(1.0, pal.success))
                            .corner_radius(CornerRadius::same(t.radius))
                            .inner_margin(Margin::symmetric(8, 2))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new("M2 live (8291)")
                                        .size(t.small_font_size)
                                        .color(pal.success),
                                );
                            });
                    });
                });

                if let Some(err) = &self.error {
                    Frame::default()
                        .fill(pal.topbar_bg)
                        .stroke(Stroke::new(1.0, pal.danger))
                        .corner_radius(CornerRadius::same(t.radius))
                        .inner_margin(Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(err).color(pal.danger).size(t.small_font_size),
                                )
                                .wrap(),
                            );
                        });
                }

                // Current & peak metrics for selected interface
                let history = self.samples.get(&self.selected_iface);
                let latest_row = self.latest.iter().find(|r| r.name == self.selected_iface);
                let (tx_cur, rx_cur) = if let Some(row) = latest_row {
                    if self.show_pps {
                        (row.tx_pps, row.rx_pps)
                    } else {
                        (row.tx_bps, row.rx_bps)
                    }
                } else {
                    (0, 0)
                };

                let mut tx_peak = tx_cur;
                let mut rx_peak = rx_cur;
                if let Some(buf) = history {
                    for &(tb, rb, tp, rp) in buf {
                        let (tv, rv) = if self.show_pps { (tp, rp) } else { (tb, rb) };
                        tx_peak = tx_peak.max(tv);
                        rx_peak = rx_peak.max(rv);
                    }
                }

                // Live stat pills
                ui.horizontal_wrapped(|ui| {
                    stat_pill(ui, pal, t, "Tx", &self.fmt_val(tx_cur), pal.accent);
                    stat_pill(ui, pal, t, "Rx", &self.fmt_val(rx_cur), pal.success);
                    stat_pill(ui, pal, t, "Tx Peak", &self.fmt_val(tx_peak), pal.accent);
                    stat_pill(ui, pal, t, "Rx Peak", &self.fmt_val(rx_peak), pal.success);
                });

                // Dual-series rolling chart
                self.render_chart(ui, history, pal, t);

                // Compact live table of all interfaces
                self.render_table(ui, pal, t);
            });
    }

    fn render_chart(
        &self,
        ui: &mut Ui,
        history: Option<&VecDeque<(u64, u64, u64, u64)>>,
        pal: &Palette,
        t: &Theme,
    ) {
        let avail_w = ui.available_width().max(260.0);
        let (resp, painter) = ui.allocate_painter(Vec2::new(avail_w, 230.0), Sense::hover());
        let rect = resp.rect;

        painter.rect_filled(rect, CornerRadius::same(t.radius), pal.topbar_bg);
        painter.rect_stroke(
            rect,
            CornerRadius::same(t.radius),
            Stroke::new(t.border_width, pal.border),
            StrokeKind::Inside,
        );

        let plot_rect = Rect::from_min_max(
            Pos2::new(rect.left() + 74.0, rect.top() + 18.0),
            Pos2::new(rect.right() - 12.0, rect.bottom() - 14.0),
        );
        if plot_rect.width() <= 10.0 || plot_rect.height() <= 10.0 {
            return;
        }

        let mut raw_max: u64 = 0;
        let mut tx_vals = Vec::new();
        let mut rx_vals = Vec::new();
        if let Some(buf) = history {
            for &(tb, rb, tp, rp) in buf {
                let (tv, rv) = if self.show_pps { (tp, rp) } else { (tb, rb) };
                raw_max = raw_max.max(tv).max(rv);
                tx_vals.push(tv);
                rx_vals.push(rv);
            }
        }

        let min_scale = if self.show_pps { 10 } else { 1_000 };
        let y_max = ((raw_max as f64) * 1.15).ceil() as u64;
        let y_max = y_max.max(min_scale);

        let fam = if t.pixel {
            FontFamily::Name("pixel".into())
        } else {
            FontFamily::Proportional
        };
        let label_font = FontId::new(if t.pixel { 8.0 } else { t.small_font_size - 0.5 }, fam.clone());

        // 4 horizontal grid divisions + Y-axis labels at max / mid / 0
        for div in 0..=4 {
            let frac = div as f32 / 4.0;
            let y = plot_rect.bottom() - frac * plot_rect.height();
            painter.line_segment(
                [Pos2::new(plot_rect.left(), y), Pos2::new(plot_rect.right(), y)],
                Stroke::new(1.0, pal.border.gamma_multiply(0.55)),
            );
            if div == 0 || div == 2 || div == 4 {
                let val = match div {
                    4 => y_max,
                    2 => y_max / 2,
                    _ => 0,
                };
                painter.text(
                    Pos2::new(plot_rect.left() - 6.0, y),
                    Align2::RIGHT_CENTER,
                    self.fmt_val(val),
                    label_font.clone(),
                    pal.text_muted,
                );
            }
        }

        let n = tx_vals.len();
        if n > 0 {
            let to_points = |vals: &[u64]| -> Vec<Pos2> {
                vals.iter()
                    .enumerate()
                    .map(|(i, &v)| {
                        let slot = MAX_SAMPLES - n + i;
                        let x_frac = slot as f32 / (MAX_SAMPLES - 1) as f32;
                        let x = plot_rect.left() + x_frac * plot_rect.width();
                        let y_frac = (v as f64 / y_max as f64).clamp(0.0, 1.0) as f32;
                        let y = plot_rect.bottom() - y_frac * plot_rect.height();
                        Pos2::new(x, y)
                    })
                    .collect()
            };

            let rx_pts = to_points(&rx_vals);
            let tx_pts = to_points(&tx_vals);

            paint_area_and_line(&painter, &rx_pts, plot_rect.bottom(), pal.success);
            paint_area_and_line(&painter, &tx_pts, plot_rect.bottom(), pal.accent);
        } else {
            let msg = if self.paused {
                "Paused"
            } else {
                "Waiting for interface traffic samples..."
            };
            painter.text(
                plot_rect.center(),
                Align2::CENTER_CENTER,
                msg,
                label_font.clone(),
                pal.text_muted,
            );
        }

        // Top-right legend
        let leg_font = FontId::new(if t.pixel { 8.0 } else { t.small_font_size }, fam);
        let rx_text_pos = Pos2::new(rect.right() - 16.0, rect.top() + 10.0);
        painter.text(
            rx_text_pos,
            Align2::RIGHT_CENTER,
            "Rx",
            leg_font.clone(),
            pal.text,
        );
        painter.rect_filled(
            Rect::from_center_size(Pos2::new(rx_text_pos.x - 24.0, rx_text_pos.y), Vec2::new(10.0, 3.0)),
            CornerRadius::ZERO,
            pal.success,
        );

        let tx_text_pos = Pos2::new(rx_text_pos.x - 42.0, rx_text_pos.y);
        painter.text(
            tx_text_pos,
            Align2::RIGHT_CENTER,
            "Tx",
            leg_font,
            pal.text,
        );
        painter.rect_filled(
            Rect::from_center_size(Pos2::new(tx_text_pos.x - 24.0, tx_text_pos.y), Vec2::new(10.0, 3.0)),
            CornerRadius::ZERO,
            pal.accent,
        );
    }

    fn render_table(&mut self, ui: &mut Ui, pal: &Palette, t: &Theme) {
        if self.latest.is_empty() {
            return;
        }
        let avail_w = ui.available_width().max(320.0);
        let col_widths = [
            (avail_w * 0.26).max(90.0),
            (avail_w * 0.12).max(52.0),
            (avail_w * 0.17).max(76.0),
            (avail_w * 0.17).max(76.0),
            (avail_w * 0.14).max(62.0),
            (avail_w * 0.14).max(62.0),
        ];

        Frame::default()
            .fill(pal.topbar_bg)
            .stroke(Stroke::new(t.border_width, pal.border))
            .corner_radius(CornerRadius::same(t.radius))
            .inner_margin(Margin::same(0))
            .show(ui, |ui| {
                // Header
                let (hrect, _) = ui.allocate_exact_size(Vec2::new(avail_w, 24.0), Sense::hover());
                ui.painter().rect_filled(hrect, CornerRadius::ZERO, pal.panel_bg);
                ui.painter().line_segment(
                    [hrect.left_bottom(), hrect.right_bottom()],
                    Stroke::new(t.border_width, pal.border),
                );
                let headers = ["Interface", "State", "Tx Rate", "Rx Rate", "Tx p/s", "Rx p/s"];
                let mut hx = hrect.left();
                let hfont = FontId::proportional(t.small_font_size);
                for (i, hdr) in headers.iter().enumerate() {
                    ui.painter().text(
                        Pos2::new(hx + 8.0, hrect.center().y),
                        Align2::LEFT_CENTER,
                        *hdr,
                        hfont.clone(),
                        pal.text,
                    );
                    hx += col_widths[i];
                }

                let mut clicked_iface: Option<String> = None;
                let max_h = ui.available_height().clamp(110.0, 220.0);
                egui::ScrollArea::vertical()
                    .max_height(max_h)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        let rfont = FontId::proportional(t.small_font_size);
                        for (idx, row) in self.latest.iter().enumerate() {
                            let selected = self.selected_iface == row.name;
                            let (rrect, resp) =
                                ui.allocate_exact_size(Vec2::new(avail_w, 23.0), Sense::click());
                            let bg = if selected {
                                pal.selection
                            } else if resp.hovered() {
                                pal.row_hover
                            } else if idx % 2 == 1 {
                                pal.row_alt
                            } else {
                                pal.topbar_bg
                            };
                            ui.painter().rect_filled(rrect, CornerRadius::ZERO, bg);
                            ui.painter().line_segment(
                                [rrect.left_bottom(), rrect.right_bottom()],
                                Stroke::new(0.5, pal.border),
                            );

                            let state_str = if row.running { "up" } else { "down" };
                            let tx_rate = format_bitrate(row.tx_bps);
                            let rx_rate = format_bitrate(row.rx_bps);
                            let tx_pps = format_pps(row.tx_pps);
                            let rx_pps = format_pps(row.rx_pps);
                            let cells = [
                                row.name.as_str(),
                                state_str,
                                tx_rate.as_str(),
                                rx_rate.as_str(),
                                tx_pps.as_str(),
                                rx_pps.as_str(),
                            ];
                            let mut cx = rrect.left();
                            for (ci, val) in cells.iter().enumerate() {
                                let col = match ci {
                                    0 => pal.text,
                                    1 => {
                                        if row.running {
                                            pal.success
                                        } else {
                                            pal.disabled
                                        }
                                    }
                                    2 | 4 => pal.accent,
                                    3 | 5 => pal.success,
                                    _ => pal.text_muted,
                                };
                                let cell_rect = Rect::from_min_size(
                                    Pos2::new(cx, rrect.top()),
                                    Vec2::new(col_widths[ci], rrect.height()),
                                );
                                ui.painter()
                                    .with_clip_rect(cell_rect.shrink2(Vec2::new(4.0, 0.0)))
                                    .text(
                                        Pos2::new(cx + 8.0, rrect.center().y),
                                        Align2::LEFT_CENTER,
                                        *val,
                                        rfont.clone(),
                                        col,
                                    );
                                cx += col_widths[ci];
                            }
                            if resp.clicked() {
                                clicked_iface = Some(row.name.clone());
                            }
                        }
                    });
                if let Some(name) = clicked_iface {
                    self.select_interface(&name);
                }
            });
    }
}

fn stat_pill(ui: &mut Ui, pal: &Palette, t: &Theme, label: &str, value: &str, accent: Color32) {
    Frame::default()
        .fill(pal.topbar_bg)
        .stroke(Stroke::new(t.border_width, pal.border))
        .corner_radius(CornerRadius::same(t.radius))
        .inner_margin(Margin::symmetric(9, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                ui.label(RichText::new(format!("{label}:")).size(t.small_font_size).color(pal.text_muted));
                ui.label(RichText::new(value).size(t.small_font_size).color(accent).strong());
            });
        });
}

fn paint_area_and_line(painter: &egui::Painter, pts: &[Pos2], base_y: f32, color: Color32) {
    if pts.len() >= 2 {
        let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 42);
        let mut mesh = Mesh::default();
        for w in pts.windows(2) {
            let p0 = w[0];
            let p1 = w[1];
            let b0 = Pos2::new(p0.x, base_y);
            let b1 = Pos2::new(p1.x, base_y);
            let base_idx = mesh.vertices.len() as u32;
            mesh.colored_vertex(p0, fill);
            mesh.colored_vertex(p1, fill);
            mesh.colored_vertex(b1, fill);
            mesh.colored_vertex(b0, fill);
            mesh.add_triangle(base_idx, base_idx + 1, base_idx + 2);
            mesh.add_triangle(base_idx, base_idx + 2, base_idx + 3);
        }
        painter.add(Shape::mesh(mesh));
        painter.add(Shape::line(pts.to_vec(), Stroke::new(2.0, color)));
    } else if let Some(&p) = pts.first() {
        painter.circle_filled(p, 3.0, color);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_bitrate_and_pps_units() {
        assert_eq!(format_bitrate(0), "0 bps");
        assert_eq!(format_bitrate(450), "450 bps");
        assert_eq!(format_bitrate(12_400), "12.4 kbps");
        assert_eq!(format_bitrate(3_200_000), "3.2 Mbps");
        assert_eq!(format_bitrate(1_100_000_000), "1.1 Gbps");

        assert_eq!(format_pps(0), "0 p/s");
        assert_eq!(format_pps(42), "42 p/s");
        assert_eq!(format_pps(1_500), "1.5 kp/s");
    }

    #[test]
    fn ring_buffer_caps_at_60_samples() {
        let mut panel = TrafficGraphPanel::new();
        for i in 0..75u64 {
            let sample = InterfaceTrafficSample {
                id: 1,
                name: "ether1".to_string(),
                running: true,
                tx_bps: i * 100,
                rx_bps: i * 200,
                tx_pps: i,
                rx_pps: i * 2,
                fp_tx_bps: 0,
                fp_rx_bps: 0,
            };
            panel.tx.send(Ok(vec![sample])).unwrap();
            panel.poll_results();
        }
        let buf = panel.samples.get("ether1").expect("ether1 ring buffer");
        assert_eq!(buf.len(), 60);
        // Oldest 15 samples (0..15) evicted; first remaining is i=15
        assert_eq!(buf.front().copied(), Some((1500, 3000, 15, 30)));
        assert_eq!(buf.back().copied(), Some((7400, 14800, 74, 148)));
        assert_eq!(panel.selected_iface, "ether1");
    }
}
