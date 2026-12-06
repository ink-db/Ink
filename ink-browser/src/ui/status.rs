//! Database and session status view for Ink Browser.

use crate::backend::{Backend, ClusterStatus};
use eframe::egui::{self, Color32, Ui};

/// State and renderer for database health, tree head, and session metadata.
#[derive(Default)]
pub struct StatusView {
    status: Option<ClusterStatus>,
    error: Option<String>,
    loaded: bool,
    copied_head: bool,
}

impl StatusView {
    /// Render database metrics, session identity, and replication summary.
    pub fn show(&mut self, ui: &mut Ui, backend: &dyn Backend) {
        ui.horizontal(|ui| {
            ui.heading("Database & Session Status");
            if ui.button("Refresh").clicked() || !self.loaded {
                self.reload(backend);
            }
        });
        ui.label("Live overview of the connected database, Merkle tree head, and active session.");

        if let Some(err) = &self.error {
            ui.add_space(8.0);
            ui.colored_label(Color32::RED, err);
            return;
        }

        let session = backend.session_info();

        ui.add_space(12.0);
        egui::Frame::group(ui.style())
            .inner_margin(12.0)
            .show(ui, |ui| {
                ui.strong("Session Identity");
                ui.add_space(6.0);
                egui::Grid::new("status_session_grid")
                    .num_columns(2)
                    .spacing([16.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Connection Mode:");
                        ui.monospace(session.mode.to_string());
                        ui.end_row();

                        ui.label("Database ID:");
                        ui.monospace(&session.database_id);
                        ui.end_row();

                        ui.label("Author Public Key:");
                        ui.monospace(&session.public_key_hex);
                        ui.end_row();

                        ui.label("Granted Roles:");
                        let roles = if session.roles.is_empty() {
                            "None (Anonymous)".to_string()
                        } else {
                            session
                                .roles
                                .iter()
                                .map(|r| r.to_string().to_uppercase())
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        ui.label(roles);
                        ui.end_row();

                        ui.label("Table Scopes:");
                        let scopes = if session.table_scopes.is_empty() {
                            "None".to_string()
                        } else {
                            session.table_scopes.join(", ")
                        };
                        ui.monospace(scopes);
                        ui.end_row();
                    });
            });

        if let Some(status) = &self.status {
            ui.add_space(12.0);
            egui::Frame::group(ui.style())
                .inner_margin(12.0)
                .show(ui, |ui| {
                    ui.strong("Database & Replication Metrics");
                    ui.add_space(6.0);
                    egui::Grid::new("status_cluster_grid")
                        .num_columns(2)
                        .spacing([16.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Total Committed Records:");
                            ui.strong(status.record_count.to_string());
                            ui.end_row();

                            ui.label("Total Tables:");
                            ui.strong(status.table_count.to_string());
                            ui.end_row();

                            ui.label("Merkle Tree Head:");
                            ui.horizontal(|ui| {
                                ui.monospace(&status.tree_head);
                                if ui.button("Copy").clicked() {
                                    ui.ctx().copy_text(status.tree_head.clone());
                                    self.copied_head = true;
                                }
                                if self.copied_head {
                                    ui.colored_label(Color32::GREEN, "Copied");
                                }
                            });
                            ui.end_row();

                            ui.label("Replication Peers:");
                            if status.peers.is_empty() {
                                ui.colored_label(Color32::GRAY, "Standalone (no configured peers)");
                            } else {
                                ui.monospace(status.peers.join(", "));
                            }
                            ui.end_row();

                            ui.label("Quorum:");
                            ui.label(status.quorum.to_string());
                            ui.end_row();
                        });
                });
        }
    }

    /// Reload database status from the backend.
    pub fn reload(&mut self, backend: &dyn Backend) {
        self.loaded = true;
        self.copied_head = false;
        match backend.get_status() {
            Ok(status) => {
                self.status = Some(status);
                self.error = None;
            }
            Err(e) => {
                self.status = None;
                self.error = Some(format!("Could not fetch status: {e}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LocalBackend;
    use ink_core::{Keypair, Store};
    use tempfile::tempdir;

    #[test]
    fn test_status_view_reload() {
        let dir = tempdir().expect("tempdir");
        let admin_kp = Keypair::generate();
        let (_store, _) = Store::init_with_admin(dir.path(), Some(admin_kp.clone())).expect("init");
        let backend = LocalBackend::open(dir.path(), admin_kp).expect("open");

        let mut view = StatusView::default();
        assert!(!view.loaded);
        view.reload(&backend);
        assert!(view.loaded);
        assert!(view.error.is_none());
        let st = view.status.as_ref().expect("status");
        assert_eq!(st.record_count, 1);
        assert_eq!(st.table_count, 1);
    }
}
