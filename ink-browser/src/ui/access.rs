//! Access control registry and grant management view for Ink Browser.

use super::browse::format_timestamp;
use crate::backend::{AccessGrantInfo, Backend};
use eframe::egui::{self, Color32, RichText, Ui};
use ink_core::auth::Role;

/// State and renderer for inspecting and managing `_ink_access` grants.
pub struct AccessView {
    grants: Vec<AccessGrantInfo>,
    loaded: bool,
    error: Option<String>,
    status: Option<String>,
    // Grant form fields (Admin only)
    subject_key_input: String,
    label_input: String,
    role_input: Role,
    tables_input: String,
    // Revoke modal state
    revoke_target: Option<AccessGrantInfo>,
    revoke_reason: String,
}

impl Default for AccessView {
    fn default() -> Self {
        Self {
            grants: Vec::new(),
            loaded: false,
            error: None,
            status: None,
            subject_key_input: String::new(),
            label_input: String::new(),
            role_input: Role::Reader,
            tables_input: "*".to_string(),
            revoke_target: None,
            revoke_reason: String::new(),
        }
    }
}

impl AccessView {
    /// Render the access registry table and (for admins) grant/revoke controls.
    pub fn show(&mut self, ui: &mut Ui, backend: &dyn Backend) {
        let is_admin = backend.session_info().is_admin();

        ui.horizontal(|ui| {
            ui.heading("Access Control Registry");
            if ui.button("Refresh").clicked() || !self.loaded {
                self.reload(backend);
            }
        });
        ui.label(
            "Signed role grants and revocations recorded in the immutable `_ink_access` table.",
        );

        if let Some(err) = &self.error {
            ui.add_space(6.0);
            ui.colored_label(Color32::RED, err);
        }
        if let Some(msg) = &self.status {
            ui.add_space(6.0);
            ui.colored_label(Color32::LIGHT_GREEN, msg);
        }

        ui.add_space(10.0);

        if is_admin {
            self.render_grant_form(ui, backend);
            ui.add_space(12.0);
        }

        self.render_grants_table(ui, backend, is_admin);
        self.render_revoke_modal(ui, backend);
    }

    /// Reload access grants from the backend.
    pub fn reload(&mut self, backend: &dyn Backend) {
        self.loaded = true;
        match backend.list_access() {
            Ok(grants) => {
                self.grants = grants;
                self.error = None;
            }
            Err(e) => {
                self.grants.clear();
                self.error = Some(format!("Could not load access grants: {e}"));
            }
        }
    }

    fn render_grant_form(&mut self, ui: &mut Ui, backend: &dyn Backend) {
        egui::CollapsingHeader::new(RichText::new("Grant New Access").strong())
            .default_open(false)
            .show(ui, |ui| {
                egui::Grid::new("grant_access_grid")
                    .num_columns(2)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Subject Public Key (64 hex):");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.subject_key_input)
                                .desired_width(460.0)
                                .hint_text("64-character Ed25519 public key hex"),
                        );
                        ui.end_row();

                        ui.label("Label:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.label_input)
                                .desired_width(220.0)
                                .hint_text("e.g. alice"),
                        );
                        ui.end_row();

                        ui.label("Role:");
                        egui::ComboBox::from_id_salt("grant_role_combo")
                            .selected_text(self.role_input.to_string())
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.role_input, Role::Reader, "reader");
                                ui.selectable_value(&mut self.role_input, Role::Writer, "writer");
                                ui.selectable_value(&mut self.role_input, Role::Auditor, "auditor");
                                ui.selectable_value(&mut self.role_input, Role::Admin, "admin");
                            });
                        ui.end_row();

                        ui.label("Tables (comma-separated or *):");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.tables_input)
                                .desired_width(260.0)
                                .hint_text("* or orders,customers"),
                        );
                        ui.end_row();
                    });

                ui.add_space(6.0);
                if ui.button("Issue Signed Grant").clicked() {
                    self.submit_grant(backend);
                }
            });
    }

    fn submit_grant(&mut self, backend: &dyn Backend) {
        let Some(pubkey) = parse_pubkey_hex(&self.subject_key_input) else {
            self.error = Some("Enter a valid 64-character hex Ed25519 public key.".to_string());
            self.status = None;
            return;
        };

        let label = if self.label_input.trim().is_empty() {
            "user".to_string()
        } else {
            self.label_input.trim().to_string()
        };

        let tables: Vec<String> = self
            .tables_input
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let tables = if tables.is_empty() {
            vec!["*".to_string()]
        } else {
            tables
        };

        match backend.grant(pubkey, &label, self.role_input, tables, None) {
            Ok(summary) => {
                self.error = None;
                self.status = Some(format!(
                    "Granted '{}' to '{}' (Record #{})",
                    self.role_input, label, summary.id
                ));
                self.subject_key_input.clear();
                self.label_input.clear();
                self.reload(backend);
            }
            Err(e) => {
                self.status = None;
                self.error = Some(format!("Grant failed: {e}"));
            }
        }
    }

    fn render_grants_table(&mut self, ui: &mut Ui, backend: &dyn Backend, is_admin: bool) {
        if self.grants.is_empty() {
            ui.label("No access grants found.");
            return;
        }

        let mut revoke_clicked: Option<AccessGrantInfo> = None;

        egui::ScrollArea::both().show(ui, |ui| {
            egui::Grid::new("access_grants_table")
                .striped(true)
                .spacing([14.0, 6.0])
                .show(ui, |ui| {
                    ui.strong("Record");
                    ui.strong("Label");
                    ui.strong("Role");
                    ui.strong("Tables");
                    ui.strong("Subject Key");
                    ui.strong("Status");
                    ui.strong("Expires");
                    if is_admin {
                        ui.strong("Actions");
                    }
                    ui.end_row();

                    for grant in &self.grants {
                        ui.monospace(format!("#{}", grant.record_id));
                        ui.label(&grant.subject_label);

                        let role_color = match grant.role {
                            Role::Admin => Color32::from_rgb(235, 100, 100),
                            Role::Writer => Color32::from_rgb(100, 210, 120),
                            Role::Reader => Color32::from_rgb(100, 175, 245),
                            Role::Auditor => Color32::from_rgb(190, 130, 245),
                        };
                        ui.colored_label(role_color, grant.role.to_string().to_uppercase());

                        ui.monospace(grant.tables.join(", "));

                        let key_hex = hex::encode(grant.subject_key);
                        let short_key = format!("{}…{}", &key_hex[..8], &key_hex[56..]);
                        if ui
                            .button(RichText::new(&short_key).monospace())
                            .on_hover_text(format!("Click to copy full key:\n{key_hex}"))
                            .clicked()
                        {
                            ui.ctx().copy_text(key_hex);
                            self.status = Some(format!("Copied public key {short_key}"));
                        }

                        if grant.is_expired {
                            ui.colored_label(Color32::GRAY, "EXPIRED");
                        } else {
                            ui.colored_label(Color32::LIGHT_GREEN, "ACTIVE");
                        }

                        let exp_text = grant
                            .expires_at
                            .map(format_timestamp)
                            .unwrap_or_else(|| "Never".to_string());
                        ui.label(exp_text);

                        if is_admin && ui.button("Revoke").clicked() {
                            revoke_clicked = Some(grant.clone());
                        }
                        ui.end_row();
                    }
                });
        });

        if let Some(target) = revoke_clicked {
            self.revoke_target = Some(target);
            self.revoke_reason.clear();
        }
        let _ = backend;
    }

    fn render_revoke_modal(&mut self, ui: &mut Ui, backend: &dyn Backend) {
        let Some(target) = self.revoke_target.clone() else {
            return;
        };

        let mut close_modal = false;
        egui::Window::new("Revoke Access Grant")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ui.ctx(), |ui| {
                ui.label(format!(
                    "Revoke '{}' on [{}] from '{}'?",
                    target.role,
                    target.tables.join(", "),
                    target.subject_label
                ));
                ui.add_space(6.0);
                ui.label("Reason (permanently recorded in `_ink_access`):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.revoke_reason)
                        .desired_width(340.0)
                        .hint_text("e.g. role rotation"),
                );
                ui.add_space(10.0);

                ui.horizontal(|ui| {
                    if ui.button("Cancel").clicked() {
                        close_modal = true;
                    }
                    if ui
                        .button(RichText::new("Confirm Revoke").color(Color32::RED))
                        .clicked()
                    {
                        let reason = if self.revoke_reason.trim().is_empty() {
                            "Revoked via Ink Browser".to_string()
                        } else {
                            self.revoke_reason.trim().to_string()
                        };
                        match backend.revoke(
                            target.subject_key,
                            Some(target.role),
                            target.tables.clone(),
                            &reason,
                        ) {
                            Ok(summary) => {
                                self.error = None;
                                self.status = Some(format!(
                                    "Revoked '{}' from '{}' (Record #{})",
                                    target.role, target.subject_label, summary.id
                                ));
                                close_modal = true;
                                self.reload(backend);
                            }
                            Err(e) => {
                                self.error = Some(format!("Revoke failed: {e}"));
                                close_modal = true;
                            }
                        }
                    }
                });
            });

        if close_modal {
            self.revoke_target = None;
        }
    }
}

fn parse_pubkey_hex(input: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(input.trim()).ok()?;
    bytes.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LocalBackend;
    use ink_core::{Keypair, Store};
    use tempfile::tempdir;

    #[test]
    fn test_parse_pubkey_hex() {
        assert!(parse_pubkey_hex("not-hex").is_none());
        assert!(parse_pubkey_hex("abcd").is_none());
        let valid = "11".repeat(32);
        let parsed = parse_pubkey_hex(&valid).expect("valid 32-byte hex");
        assert_eq!(parsed, [0x11; 32]);
    }

    #[test]
    fn test_access_view_reload_and_grant() {
        let dir = tempdir().expect("tempdir");
        let admin_kp = Keypair::generate();
        let bob_kp = Keypair::generate();
        let (_store, _) = Store::init_with_admin(dir.path(), Some(admin_kp.clone())).expect("init");
        let backend = LocalBackend::open(dir.path(), admin_kp).expect("open");

        let mut view = AccessView::default();
        view.reload(&backend);
        assert!(view.error.is_none());
        assert_eq!(view.grants.len(), 1);

        view.subject_key_input = bob_kp.public_key_hex();
        view.label_input = "bob".to_string();
        view.role_input = Role::Writer;
        view.tables_input = "orders".to_string();
        view.submit_grant(&backend);

        assert!(view.error.is_none());
        assert_eq!(view.grants.len(), 2);
    }
}
