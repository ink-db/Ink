//! Interactive view of the global Merkle tree with pan, zoom, record summaries, and navigation actions.

use super::browse::format_timestamp;
use crate::backend::{Backend, MerkleNodeInfo, RecordDetail};
use eframe::egui::{
    self, Align2, Color32, FontId, Pos2, Rect, Response, RichText, Sense, Stroke, Ui, Vec2,
};
use std::collections::HashMap;

/// Navigation action requested by the user from the Merkle tree inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MerkleAction {
    /// Jump to Browse Data and open the Record Details modal for this record ID.
    GoToRecord(u64),
    /// Jump to Browse Data and open the History modal for this record ID.
    ViewHistory(u64),
    /// Jump to Proofs tab and generate an inclusion proof for this record ID.
    CreateProof(u64),
}

/// Interactive state and canvas renderer for the global Merkle tree.
pub struct MerkleView {
    nodes: Vec<MerkleNodeInfo>,
    record_cache: HashMap<u64, RecordDetail>,
    error: Option<String>,
    loaded: bool,
    zoom: f32,
    align_leaves: bool,
    selected_node: Option<usize>,
    hovered_node: Option<usize>,
    scroll_to_node: Option<usize>,
    search_record_id: String,
    search_message: Option<String>,
    copied_hash: Option<String>,
}

impl Default for MerkleView {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            record_cache: HashMap::new(),
            error: None,
            loaded: false,
            zoom: 1.0,
            align_leaves: true,
            selected_node: None,
            hovered_node: None,
            scroll_to_node: None,
            search_record_id: String::new(),
            search_message: None,
            copied_hash: None,
        }
    }
}

impl MerkleView {
    /// Render the Merkle tree view with navigation controls and inspector.
    ///
    /// Returns an optional [`MerkleAction`] when the user clicks a cross-tab navigation button.
    pub fn show(&mut self, ui: &mut Ui, backend: &dyn Backend) -> Option<MerkleAction> {
        let mut action: Option<MerkleAction> = None;

        ui.horizontal_wrapped(|ui| {
            ui.heading("Global Merkle Tree");
            if ui.button("Refresh tree").clicked() || !self.loaded {
                self.reload(backend);
            }
        });
        ui.label(
            "Each leaf is a committed database record. Internal nodes combine child hashes up to the Root (Tree Head). Click any node to inspect details or jump directly to the record.",
        );

        if let Some(error) = &self.error {
            ui.add_space(6.0);
            ui.colored_label(Color32::LIGHT_RED, error);
            return None;
        }

        if self.nodes.is_empty() {
            ui.add_space(6.0);
            ui.label("The database has no records.");
            return None;
        }

        let root_hash = self.nodes[0].hash;
        let leaf_count = self
            .nodes
            .iter()
            .filter_map(|node| node.leaf_index)
            .max()
            .map(|max| max + 1)
            .unwrap_or(0);

        let parents = build_parents(&self.nodes);
        let leaf_ranges = compute_leaf_ranges(&self.nodes);
        let layout = compute_layout(&self.nodes, leaf_count, self.align_leaves);

        // --- Toolbar ---
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("Records: {leaf_count}"));
            ui.separator();
            ui.label("Tree Head:");
            ui.monospace(&hex::encode(root_hash)[..16]);
            ui.separator();

            ui.label("Zoom:");
            if ui.button("-").clicked() {
                self.zoom = (self.zoom - 0.15).max(0.15);
            }
            ui.add(
                egui::Slider::new(&mut self.zoom, 0.15..=2.5)
                    .custom_formatter(|val, _| format!("{:.0}%", val * 100.0)),
            );
            if ui.button("+").clicked() {
                self.zoom = (self.zoom + 0.15).min(2.5);
            }
            if ui.button("100%").clicked() {
                self.zoom = 1.0;
            }

            let available_width = ui.available_width();
            if ui.button("Fit View").clicked() && layout.width > 0.0 {
                let target_zoom = (available_width - 40.0) / layout.width;
                self.zoom = target_zoom.clamp(0.15, 1.5);
            }

            ui.separator();
            ui.checkbox(&mut self.align_leaves, "Align leaves");

            ui.separator();
            ui.label("Find record #:");
            let search_edit = ui.add(
                egui::TextEdit::singleline(&mut self.search_record_id)
                    .desired_width(64.0)
                    .hint_text("ID"),
            );
            let enter_pressed =
                search_edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.button("Go").clicked() || enter_pressed {
                if let Ok(target_id) = self.search_record_id.trim().parse::<u64>() {
                    if let Some(idx) = self
                        .nodes
                        .iter()
                        .position(|n| n.leaf_index == Some(target_id))
                    {
                        self.selected_node = Some(idx);
                        self.scroll_to_node = Some(idx);
                        self.search_message = None;
                    } else {
                        self.search_message =
                            Some(format!("Record #{target_id} not found in tree"));
                    }
                } else {
                    self.search_message = Some("Enter a valid record number".into());
                }
            }

            if let Some(msg) = &self.search_message {
                ui.colored_label(Color32::LIGHT_RED, msg);
            }
        });

        ui.separator();

        // Calculate audit path for the active node
        let active_node = self.hovered_node.or(self.selected_node);
        let audit_info =
            active_node.map(|node_idx| compute_audit_path(node_idx, &self.nodes, &parents));

        // Reserve exact vertical space for the bottom inspector card so there is zero overlap
        let inspector_reserved = if self.selected_node.is_some() {
            165.0
        } else {
            28.0
        };
        let canvas_max_height = (ui.available_height() - inspector_reserved).max(160.0);

        let scaled_width = (layout.width * self.zoom).max(400.0);
        let scaled_height = (layout.height * self.zoom).max(220.0);

        egui::ScrollArea::both()
            .id_salt("merkle_tree_scroll")
            .auto_shrink([false; 2])
            .max_height(canvas_max_height)
            .show(ui, |ui| {
                let (rect, response) = ui.allocate_exact_size(
                    Vec2::new(scaled_width, scaled_height),
                    Sense::click_and_drag(),
                );

                // Drag-to-pan support
                if response.dragged() {
                    ui.scroll_with_delta(response.drag_delta());
                }

                // Auto-scroll to searched/jumped node
                if let Some(target_idx) = self.scroll_to_node.take() {
                    if let Some(pos) = layout.positions.get(target_idx) {
                        let origin = rect.min + Vec2::new(20.0 * self.zoom, 20.0 * self.zoom);
                        let screen_pos = origin + Vec2::new(pos.x * self.zoom, pos.y * self.zoom);
                        ui.scroll_to_rect(
                            Rect::from_center_size(screen_pos, Vec2::splat(160.0)),
                            Some(egui::Align::Center),
                        );
                    }
                }

                self.render_tree(
                    ui,
                    &response,
                    rect,
                    &layout,
                    &leaf_ranges,
                    &audit_info,
                    leaf_count,
                );
            });

        ui.separator();

        // --- Bottom Inspector Card ---
        if let Some(selected_idx) = self.selected_node {
            action = self.render_inspector(ui, selected_idx, &parents, &leaf_ranges);
        } else {
            ui.horizontal(|ui| {
                ui.colored_label(
                    Color32::GRAY,
                    "Tip: Click any node in the tree to inspect its record details, trace its inclusion proof path, or jump to Browse Data.",
                );
            });
        }

        action
    }

    fn reload(&mut self, backend: &dyn Backend) {
        self.loaded = true;
        self.record_cache.clear();
        match backend.get_merkle_nodes() {
            Ok(nodes) => {
                // Pre-fetch record metadata so leaves show table names & correction badges
                for node in &nodes {
                    if let Some(rec_id) = node.leaf_index {
                        if let Ok(detail) = backend.get_record(rec_id) {
                            self.record_cache.insert(rec_id, detail);
                        }
                    }
                }
                self.nodes = nodes;
                self.error = None;
                self.selected_node = None;
                self.hovered_node = None;
            }
            Err(error) => {
                self.nodes.clear();
                self.error = Some(error.to_string());
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_tree(
        &mut self,
        ui: &mut Ui,
        response: &Response,
        canvas_rect: Rect,
        layout: &MerkleLayout,
        leaf_ranges: &[Option<(u64, u64)>],
        audit_info: &Option<AuditPathInfo>,
        leaf_count: u64,
    ) {
        let painter = ui.painter_at(canvas_rect);
        let origin = canvas_rect.min + Vec2::new(20.0 * self.zoom, 20.0 * self.zoom);
        let zoom = self.zoom;

        let screen_positions: Vec<Pos2> = layout
            .positions
            .iter()
            .map(|pos| origin + Vec2::new(pos.x * zoom, pos.y * zoom))
            .collect();

        // Draw connecting edges
        for (index, node) in self.nodes.iter().enumerate() {
            let parent_pos = screen_positions[index];
            for child in [node.left, node.right].into_iter().flatten() {
                if child < screen_positions.len() {
                    let child_pos = screen_positions[child];
                    let is_audit_edge = audit_info
                        .as_ref()
                        .map(|info| info.path_edges.contains(&(index, child)))
                        .unwrap_or(false);

                    let (color, stroke_width) = if is_audit_edge {
                        (Color32::from_rgb(255, 205, 50), 2.8 * zoom.clamp(0.8, 1.5))
                    } else {
                        (Color32::from_rgb(90, 115, 145), 1.5 * zoom.clamp(0.6, 1.2))
                    };

                    painter.line_segment([parent_pos, child_pos], Stroke::new(stroke_width, color));
                }
            }
        }

        // Hit-testing for hover & click
        let mouse_pos = response.hover_pos();
        let mut hovered = None;
        let hit_radius = (18.0 * zoom).max(11.0);

        if let Some(mouse) = mouse_pos {
            for (index, &pos) in screen_positions.iter().enumerate() {
                if (mouse - pos).length() <= hit_radius {
                    hovered = Some(index);
                    break;
                }
            }
        }
        self.hovered_node = hovered;

        if response.clicked() {
            self.selected_node = hovered;
            self.copied_hash = None;
        }

        // Draw Nodes
        let base_radius = (10.0 * zoom).clamp(5.0, 15.0);

        for (index, node) in self.nodes.iter().enumerate() {
            let pos = screen_positions[index];

            if !ui.clip_rect().expand(80.0).contains(pos) {
                continue;
            }

            let is_root = index == 0;
            let is_correction = node
                .leaf_index
                .and_then(|id| self.record_cache.get(&id))
                .map(|rec| rec.is_correction)
                .unwrap_or(false);

            let is_selected = Some(index) == self.selected_node;
            let is_hovered = Some(index) == self.hovered_node;
            let is_in_path = audit_info
                .as_ref()
                .map(|info| info.path_nodes.contains(&index))
                .unwrap_or(false);
            let is_sibling = audit_info
                .as_ref()
                .map(|info| info.sibling_nodes.contains(&index))
                .unwrap_or(false);

            let fill_color = if is_root {
                Color32::from_rgb(225, 155, 30)
            } else if is_correction {
                Color32::from_rgb(220, 115, 45)
            } else if node.leaf_index.is_some() {
                Color32::from_rgb(40, 145, 90)
            } else {
                Color32::from_rgb(55, 110, 180)
            };

            if is_selected {
                painter.circle_stroke(
                    pos,
                    base_radius + 4.0,
                    Stroke::new(2.5, Color32::from_rgb(255, 230, 80)),
                );
            } else if is_hovered {
                painter.circle_stroke(pos, base_radius + 3.0, Stroke::new(2.0, Color32::WHITE));
            } else if is_in_path {
                painter.circle_stroke(
                    pos,
                    base_radius + 2.5,
                    Stroke::new(2.0, Color32::from_rgb(255, 205, 50)),
                );
            } else if is_sibling {
                painter.circle_stroke(
                    pos,
                    base_radius + 2.5,
                    Stroke::new(2.0, Color32::from_rgb(80, 220, 240)),
                );
            }

            painter.circle_filled(pos, base_radius, fill_color);

            // Human-readable pill labels
            if zoom >= 0.50 {
                let (label_text, label_color) = if is_root {
                    (
                        format!("ROOT ({leaf_count})"),
                        Color32::from_rgb(255, 220, 130),
                    )
                } else if let Some(rec_id) = node.leaf_index {
                    if let Some(detail) = self.record_cache.get(&rec_id) {
                        let short_tbl = truncate_text(&detail.table, 12);
                        if detail.is_correction {
                            (
                                format!("#{rec_id} [CORR] {short_tbl}"),
                                Color32::from_rgb(255, 195, 140),
                            )
                        } else {
                            (
                                format!("#{rec_id} · {short_tbl}"),
                                Color32::from_rgb(165, 245, 195),
                            )
                        }
                    } else {
                        (
                            format!("Record #{rec_id}"),
                            Color32::from_rgb(165, 245, 195),
                        )
                    }
                } else if let Some((min_id, max_id)) = leaf_ranges.get(index).copied().flatten() {
                    (
                        format!("#{min_id}–#{max_id}"),
                        Color32::from_rgb(195, 220, 245),
                    )
                } else {
                    (
                        format!("{}…", &hex::encode(node.hash)[..6]),
                        Color32::from_rgb(190, 210, 235),
                    )
                };

                let font_size = (11.0 * zoom).clamp(9.0, 12.0);
                let text_pos = pos + Vec2::new(0.0, base_radius + 4.0);

                let text_layout = painter.layout_no_wrap(
                    label_text.clone(),
                    FontId::proportional(font_size),
                    label_color,
                );
                let pill_rect = Rect::from_center_size(
                    text_pos + Vec2::new(0.0, text_layout.size().y / 2.0),
                    text_layout.size() + Vec2::new(8.0, 3.0),
                );
                painter.rect_filled(
                    pill_rect,
                    3.0,
                    Color32::from_rgba_premultiplied(20, 24, 32, 225),
                );

                painter.text(
                    text_pos,
                    Align2::CENTER_TOP,
                    label_text,
                    FontId::proportional(font_size),
                    label_color,
                );
            }
        }

        // Rich tooltip on hover
        if let Some(hovered_idx) = self.hovered_node {
            let node = &self.nodes[hovered_idx];
            let hash_hex = hex::encode(node.hash);

            response.clone().on_hover_ui_at_pointer(|ui| {
                if hovered_idx == 0 {
                    ui.heading(format!("Root Node (Tree Head · {leaf_count} records)"));
                    ui.label("Cryptographically commits to every record in the database.");
                } else if let Some(id) = node.leaf_index {
                    if let Some(rec) = self.record_cache.get(&id) {
                        let kind = if let Some(orig) = rec.correction_of {
                            format!("Correction of #{orig}")
                        } else {
                            "Record".to_string()
                        };
                        ui.heading(format!("{kind} #{id} in '{}'", rec.table));
                        ui.label(format!("Time: {}", format_timestamp(rec.timestamp)));
                        ui.label(format!("Data: {}", truncate_text(&rec.data_json, 80)));
                    } else {
                        ui.heading(format!("Record #{id} (Leaf Node)"));
                    }
                } else if let Some((min_id, max_id)) =
                    leaf_ranges.get(hovered_idx).copied().flatten()
                {
                    let count = max_id - min_id + 1;
                    ui.heading(format!("Subtree Node (#{min_id}–#{max_id})"));
                    ui.label(format!(
                        "Combines {count} records via BLAKE3(0x01 || Left || Right)."
                    ));
                }
                ui.add_space(4.0);
                ui.monospace(format!("Hash: {}…", &hash_hex[..24]));
                ui.colored_label(Color32::LIGHT_BLUE, "Click to inspect and jump to record");
            });
        }
    }

    fn render_inspector(
        &mut self,
        ui: &mut Ui,
        selected_idx: usize,
        parents: &[Option<usize>],
        leaf_ranges: &[Option<(u64, u64)>],
    ) -> Option<MerkleAction> {
        if selected_idx >= self.nodes.len() {
            return None;
        }

        let mut action: Option<MerkleAction> = None;
        let node = &self.nodes[selected_idx];
        let hash_hex = hex::encode(node.hash);
        let leaf_detail = node
            .leaf_index
            .and_then(|id| self.record_cache.get(&id).cloned());

        egui::Frame::group(ui.style())
            .inner_margin(10.0)
            .show(ui, |ui| {
                // Header row: Badge + Title + Actions + Clear
                ui.horizontal_wrapped(|ui| {
                    if selected_idx == 0 {
                        ui.colored_label(Color32::from_rgb(255, 190, 40), "[ROOT NODE]");
                        ui.strong("Database Tree Head");
                    } else if let Some(rec_id) = node.leaf_index {
                        if let Some(ref rec) = leaf_detail {
                            if let Some(orig) = rec.correction_of {
                                ui.colored_label(
                                    Color32::from_rgb(245, 145, 65),
                                    format!("[CORRECTION OF #{orig}]"),
                                );
                            } else {
                                ui.colored_label(
                                    Color32::from_rgb(60, 200, 120),
                                    "[RECORD LEAF]",
                                );
                            }
                            ui.strong(format!("Record #{rec_id} in '{}'", rec.table));
                        } else {
                            ui.colored_label(Color32::from_rgb(60, 200, 120), "[RECORD LEAF]");
                            ui.strong(format!("Record #{rec_id}"));
                        }
                    } else {
                        ui.colored_label(Color32::from_rgb(80, 150, 240), "[SUBTREE NODE]");
                        if let Some((min_id, max_id)) =
                            leaf_ranges.get(selected_idx).copied().flatten()
                        {
                            let count = max_id - min_id + 1;
                            ui.strong(format!(
                                "Covers Records #{min_id}–#{max_id} ({count} records)"
                            ));
                        } else {
                            ui.strong(format!("Internal Node #{selected_idx}"));
                        }
                    }

                    ui.separator();
                    ui.label("Hash:");
                    ui.monospace(format!("{}…{}", &hash_hex[..12], &hash_hex[52..]));

                    if ui.button("Copy Full Hash").clicked() {
                        ui.ctx().copy_text(hash_hex.clone());
                        self.copied_hash = Some(hash_hex.clone());
                    }
                    if self.copied_hash.is_some() {
                        ui.colored_label(Color32::GREEN, "Copied!");
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Clear").clicked() {
                            self.selected_node = None;
                            self.copied_hash = None;
                        }
                    });
                });

                ui.add_space(4.0);

                // Human-readable details row
                if let Some(ref rec) = leaf_detail {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Time:").strong());
                        ui.label(format_timestamp(rec.timestamp));
                        ui.separator();
                        ui.label(RichText::new("Author:").strong());
                        ui.label(rec.author_label.as_deref().unwrap_or(&rec.author_hex));
                        ui.separator();
                        ui.label(RichText::new("Payload:").strong());
                        ui.monospace(truncate_text(&rec.data_json, 90));
                    });
                } else if node.leaf_index.is_none() {
                    ui.label(
                        RichText::new(
                            "Internal Merkle hash computed from BLAKE3(0x01 || Left Child || Right Child).",
                        )
                        .color(Color32::GRAY),
                    );
                }

                ui.add_space(6.0);

                // Action & Tree Navigation Buttons
                ui.horizontal_wrapped(|ui| {
                    if let Some(rec_id) = node.leaf_index {
                        let go_label = if leaf_detail
                            .as_ref()
                            .map(|r| r.is_correction)
                            .unwrap_or(false)
                        {
                            format!("Go to Change (#{rec_id})")
                        } else {
                            format!("Go to Record (#{rec_id})")
                        };
                        if ui
                            .button(RichText::new(go_label).color(Color32::LIGHT_GREEN).strong())
                            .clicked()
                        {
                            action = Some(MerkleAction::GoToRecord(rec_id));
                        }

                        if ui.button("View History").clicked() {
                            action = Some(MerkleAction::ViewHistory(rec_id));
                        }

                        if ui.button("Generate Proof").clicked() {
                            action = Some(MerkleAction::CreateProof(rec_id));
                        }

                        ui.separator();
                    }

                    if let Some(parent_idx) = parents[selected_idx] {
                        let label = if parent_idx == 0 {
                            "Go to Root".to_string()
                        } else {
                            "Go to Parent".to_string()
                        };
                        if ui.button(label).clicked() {
                            self.selected_node = Some(parent_idx);
                            self.scroll_to_node = Some(parent_idx);
                            self.copied_hash = None;
                        }
                    }

                    if let Some(left) = node.left {
                        let left_label = child_button_label("Left", left, &self.nodes, leaf_ranges);
                        if ui.button(left_label).clicked() {
                            self.selected_node = Some(left);
                            self.scroll_to_node = Some(left);
                            self.copied_hash = None;
                        }
                    }

                    if let Some(right) = node.right {
                        let right_label =
                            child_button_label("Right", right, &self.nodes, leaf_ranges);
                        if ui.button(right_label).clicked() {
                            self.selected_node = Some(right);
                            self.scroll_to_node = Some(right);
                            self.copied_hash = None;
                        }
                    }
                });
            });

        action
    }
}

fn child_button_label(
    side: &str,
    child_idx: usize,
    nodes: &[MerkleNodeInfo],
    leaf_ranges: &[Option<(u64, u64)>],
) -> String {
    if let Some(rec_id) = nodes.get(child_idx).and_then(|n| n.leaf_index) {
        format!("{side}: Record #{rec_id}")
    } else if let Some((min_id, max_id)) = leaf_ranges.get(child_idx).copied().flatten() {
        format!("{side}: #{min_id}–#{max_id}")
    } else {
        format!("{side} Child")
    }
}

fn truncate_text(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

/// Computed geometry layout for the tree.
#[derive(Debug, Clone)]
pub struct MerkleLayout {
    pub positions: Vec<Pos2>,
    pub max_depth: usize,
    pub width: f32,
    pub height: f32,
}

/// Merkle audit path details for an active node.
#[derive(Debug, Clone)]
pub struct AuditPathInfo {
    pub path_nodes: Vec<usize>,
    pub sibling_nodes: Vec<usize>,
    pub path_edges: Vec<(usize, usize)>,
}

/// Compute the inclusive `[min_leaf_id, max_leaf_id]` range covered by each node.
pub fn compute_leaf_ranges(nodes: &[MerkleNodeInfo]) -> Vec<Option<(u64, u64)>> {
    let mut ranges = vec![None; nodes.len()];
    fn visit(
        idx: usize,
        nodes: &[MerkleNodeInfo],
        ranges: &mut [Option<(u64, u64)>],
    ) -> Option<(u64, u64)> {
        if idx >= nodes.len() {
            return None;
        }
        if let Some(existing) = ranges[idx] {
            return Some(existing);
        }
        let node = &nodes[idx];
        let res = if let Some(leaf) = node.leaf_index {
            Some((leaf, leaf))
        } else {
            let l = node.left.and_then(|c| visit(c, nodes, ranges));
            let r = node.right.and_then(|c| visit(c, nodes, ranges));
            match (l, r) {
                (Some((lmin, lmax)), Some((rmin, rmax))) => Some((lmin.min(rmin), lmax.max(rmax))),
                (Some(x), None) | (None, Some(x)) => Some(x),
                (None, None) => None,
            }
        };
        ranges[idx] = res;
        res
    }

    if !nodes.is_empty() {
        visit(0, nodes, &mut ranges);
    }
    ranges
}

/// Compute parent indices for each node in the tree.
pub fn build_parents(nodes: &[MerkleNodeInfo]) -> Vec<Option<usize>> {
    let mut parents = vec![None; nodes.len()];
    for (idx, node) in nodes.iter().enumerate() {
        if let Some(left) = node.left {
            if left < parents.len() {
                parents[left] = Some(idx);
            }
        }
        if let Some(right) = node.right {
            if right < parents.len() {
                parents[right] = Some(idx);
            }
        }
    }
    parents
}

/// Compute the audit path from a chosen node to the root, identifying ancestor edges and siblings.
pub fn compute_audit_path(
    selected_node: usize,
    nodes: &[MerkleNodeInfo],
    parents: &[Option<usize>],
) -> AuditPathInfo {
    let mut path_nodes = Vec::new();
    let mut sibling_nodes = Vec::new();
    let mut path_edges = Vec::new();

    let mut curr = Some(selected_node);
    while let Some(idx) = curr {
        path_nodes.push(idx);
        if let Some(parent) = parents[idx] {
            path_edges.push((parent, idx));
            let parent_node = &nodes[parent];
            if parent_node.left == Some(idx) {
                if let Some(sibling) = parent_node.right {
                    sibling_nodes.push(sibling);
                }
            } else if parent_node.right == Some(idx) {
                if let Some(sibling) = parent_node.left {
                    sibling_nodes.push(sibling);
                }
            }
            curr = Some(parent);
        } else {
            curr = None;
        }
    }

    AuditPathInfo {
        path_nodes,
        sibling_nodes,
        path_edges,
    }
}

/// Compute 2D coordinates for all nodes in the tree.
pub fn compute_layout(
    nodes: &[MerkleNodeInfo],
    leaf_count: u64,
    align_leaves: bool,
) -> MerkleLayout {
    if nodes.is_empty() {
        return MerkleLayout {
            positions: Vec::new(),
            max_depth: 0,
            width: 420.0,
            height: 240.0,
        };
    }

    let mut positions = vec![Pos2::ZERO; nodes.len()];
    let mut max_depth = 0;

    let spacing_x = 112.0_f32;
    let spacing_y = 86.0_f32;

    let mut ctx = LayoutCtx {
        nodes,
        spacing_x,
        spacing_y,
        positions: &mut positions,
        max_depth: &mut max_depth,
    };

    place_nodes(&mut ctx, 0, 0, leaf_count.max(1), 0);

    if align_leaves && max_depth > 0 {
        let bottom_y = max_depth as f32 * spacing_y + 20.0;
        for (i, node) in nodes.iter().enumerate() {
            if node.leaf_index.is_some() {
                positions[i].y = bottom_y;
            }
        }
    }

    let width = (leaf_count.max(1) as f32 * spacing_x + 90.0).max(460.0);
    let height = (max_depth as f32 * spacing_y + 110.0).max(260.0);

    MerkleLayout {
        positions,
        max_depth,
        width,
        height,
    }
}

struct LayoutCtx<'a> {
    nodes: &'a [MerkleNodeInfo],
    spacing_x: f32,
    spacing_y: f32,
    positions: &'a mut [Pos2],
    max_depth: &'a mut usize,
}

fn place_nodes(
    ctx: &mut LayoutCtx<'_>,
    index: usize,
    start_leaf: u64,
    leaf_count: u64,
    depth: usize,
) -> f32 {
    if index >= ctx.nodes.len() {
        return 0.0;
    }
    *ctx.max_depth = (*ctx.max_depth).max(depth);
    let node = &ctx.nodes[index];
    let x = if let Some(leaf) = node.leaf_index {
        leaf as f32 * ctx.spacing_x + 48.0
    } else {
        let left_x = node
            .left
            .map(|child| place_nodes(ctx, child, start_leaf, leaf_count, depth + 1));
        let right_x = node
            .right
            .map(|child| place_nodes(ctx, child, start_leaf, leaf_count, depth + 1));
        match (left_x, right_x) {
            (Some(left), Some(right)) => (left + right) / 2.0,
            (Some(x), None) | (None, Some(x)) => x,
            (None, None) => {
                start_leaf as f32 * ctx.spacing_x + leaf_count as f32 * (ctx.spacing_x / 2.0)
            }
        }
    };
    ctx.positions[index] = Pos2::new(x, depth as f32 * ctx.spacing_y + 20.0);
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_node(
        leaf_index: Option<u64>,
        left: Option<usize>,
        right: Option<usize>,
    ) -> MerkleNodeInfo {
        MerkleNodeInfo {
            hash: [leaf_index.unwrap_or(0) as u8; 32],
            left,
            right,
            leaf_index,
        }
    }

    #[test]
    fn test_merkle_view_initial_state() {
        let view = MerkleView::default();
        assert!(!view.loaded);
        assert_eq!(view.zoom, 1.0);
        assert!(view.align_leaves);
        assert!(view.selected_node.is_none());
    }

    #[test]
    fn test_merkle_parents_and_audit_path() {
        let nodes = vec![
            dummy_node(None, Some(1), Some(2)),
            dummy_node(None, Some(3), Some(4)),
            dummy_node(None, Some(5), Some(6)),
            dummy_node(Some(0), None, None),
            dummy_node(Some(1), None, None),
            dummy_node(Some(2), None, None),
            dummy_node(Some(3), None, None),
        ];

        let parents = build_parents(&nodes);
        assert_eq!(parents[0], None);
        assert_eq!(parents[1], Some(0));
        assert_eq!(parents[2], Some(0));
        assert_eq!(parents[3], Some(1));
        assert_eq!(parents[4], Some(1));

        let audit = compute_audit_path(3, &nodes, &parents);
        assert_eq!(audit.path_nodes, vec![3, 1, 0]);
        assert_eq!(audit.sibling_nodes, vec![4, 2]);
        assert_eq!(audit.path_edges, vec![(1, 3), (0, 1)]);

        let ranges = compute_leaf_ranges(&nodes);
        assert_eq!(ranges[0], Some((0, 3)));
        assert_eq!(ranges[1], Some((0, 1)));
        assert_eq!(ranges[2], Some((2, 3)));
        assert_eq!(ranges[3], Some((0, 0)));
    }

    #[test]
    fn test_merkle_layout_aligned_leaves() {
        let nodes = vec![
            dummy_node(None, Some(1), Some(2)),
            dummy_node(None, Some(3), Some(4)),
            dummy_node(Some(2), None, None),
            dummy_node(Some(0), None, None),
            dummy_node(Some(1), None, None),
        ];

        let layout_aligned = compute_layout(&nodes, 3, true);
        assert_eq!(layout_aligned.max_depth, 2);
        let leaf2_y = layout_aligned.positions[2].y;
        let leaf0_y = layout_aligned.positions[3].y;
        let leaf1_y = layout_aligned.positions[4].y;
        assert_eq!(leaf2_y, leaf0_y);
        assert_eq!(leaf0_y, leaf1_y);

        let layout_natural = compute_layout(&nodes, 3, false);
        assert!(layout_natural.positions[2].y < layout_natural.positions[3].y);
    }
}
