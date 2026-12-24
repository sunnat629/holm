//! The Settings page: automatic lock, clipboard, lock on sleep, the master password,
//! backup, import and export, and the categories. And the page that changes the master
//! password.
//!
//! A stricter setting is saved as soon as it is picked. A weaker one first asks for the
//! master password, which the core checks on the worker
//! ([`Settings::is_weaker_than`]). There is no "Never" for either time.

use core::fmt;
use std::time::Duration;

use eframe::egui;
use egui::TextBuffer as _;
use holm_core::category::CategoryId;
use holm_core::error::CoreError;
use holm_core::settings::Settings;
use holm_core::strength::{self, StrengthReport};
use holm_core::text::Text;
use holm_core::throttle::ThrottleStatus;
use holm_crypto::MasterPassword;

use super::FieldIo;
use super::login_form::{CANCEL_LABEL, LineBuf, SAVE_LABEL, line_field};
use crate::fonts::display;
use crate::messages;
use crate::secret_input::{MASTER_CAP, SecretInput};
use crate::widgets::strength_meter::strength_meter;
use crate::worker::{Job, JobKind};

/// Label of the auto-lock picker.
pub(crate) const AUTO_LOCK_LABEL: &str = "Lock when I'm away for";
/// Label of the clipboard picker.
pub(crate) const CLIPBOARD_LABEL: &str = "Clear a copied password after";
/// Label of the lock on sleep box.
pub(crate) const SLEEP_LABEL: &str = "Lock when the computer sleeps";
/// Label of the password field that confirms a weaker setting.
pub(crate) const CONFIRM_PASSWORD_LABEL: &str = "Master password to confirm";
/// Label of the button that confirms a weaker setting.
pub(crate) const CONFIRM_LABEL: &str = "Change this setting";
/// Label of the button that opens the change password page.
pub(crate) const CHANGE_PASSWORD_LABEL: &str = "Change master password\u{2026}";
/// Label of the import button.
pub(crate) const IMPORT_OPEN_LABEL: &str = "Import...";
/// Label of the export button.
pub(crate) const EXPORT_OPEN_LABEL: &str = "Export...";
/// Label of the new category field.
pub(crate) const NEW_CATEGORY_LABEL: &str = "New category";
/// Label of the button that adds the typed category.
pub(crate) const ADD_CATEGORY_LABEL: &str = "Add category";
/// Label of a category's rename button.
pub(crate) const RENAME_LABEL: &str = "Rename";
/// Label of the field that holds a category's new name.
pub(crate) const RENAME_FIELD_LABEL: &str = "New name";
/// Label of a category's delete button.
pub(crate) const DELETE_CATEGORY_LABEL: &str = "Delete\u{2026}";
/// Labels of the change password page.
pub(crate) const CURRENT_LABEL: &str = "Current master password";
pub(crate) const NEW_LABEL: &str = "New master password";
pub(crate) const REPEAT_LABEL: &str = "New master password again";
pub(crate) const SUBMIT_LABEL: &str = "Change master password";
/// Label of the button that leaves the change password page.
pub(crate) const BACK_LABEL: &str = "Back to Settings";

/// The auto-lock times to pick from, in seconds. The core's range is 60 to 3600.
const AUTO_LOCK_CHOICES: [u32; 7] = [60, 120, 300, 600, 900, 1800, 3600];
/// The clipboard times to pick from, in seconds. The core's range is 5 to 90.
const CLIPBOARD_CHOICES: [u32; 6] = [5, 10, 20, 30, 60, 90];

/// What the Settings page asks the vault view to do.
pub(crate) enum SettingsAction {
    /// Start a worker job.
    Job(Job),
    /// Open the backup form.
    Backup,
    /// Open the import form.
    Import,
    /// Open the export form.
    Export,
    /// Open the change password page.
    ChangePassword,
    /// Ask before this category is deleted.
    DeleteCategory(CategoryId),
}

/// The Settings page. Its password field wipes itself on drop.
pub(crate) struct SettingsPage {
    /// The settings as picked. Differs from `saved` only while a weaker one waits for the
    /// master password.
    picked: Settings,
    /// The vault's settings.
    saved: Settings,
    /// The master password for a weaker setting.
    password: SecretInput,
    /// The name of a category to add.
    new_category: LineBuf,
    /// The category being renamed, and its new name.
    renaming: Option<(CategoryId, LineBuf)>,
    /// The fixed line under the page's heading, after a change.
    note: Option<&'static str>,
}

impl fmt::Debug for SettingsPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsPage")
            .field("saved", &self.saved)
            .field("password", &self.password)
            .finish_non_exhaustive()
    }
}

impl SettingsPage {
    /// The page showing `saved`.
    pub(crate) fn new(saved: Settings) -> SettingsPage {
        SettingsPage {
            picked: saved.clone(),
            saved,
            password: SecretInput::with_capacity(MASTER_CAP),
            new_category: LineBuf::new(),
            renaming: None,
            note: None,
        }
    }

    /// Whether the password field is empty.
    pub(crate) fn buffers_empty(&self) -> bool {
        self.password.is_empty()
    }

    /// Characters typed into the password field.
    pub(crate) fn secret_char_count(&self) -> usize {
        self.password.char_count()
    }

    /// Takes the worker's answer. `now` is the vault's settings after the job; `applied`
    /// says whether the change is in the open vault (saved, or waiting for a retry). A
    /// refused weaker setting stays picked, so the password can be typed again.
    pub(crate) fn on_done(
        &mut self,
        kind: JobKind,
        result: &Result<(), CoreError>,
        applied: bool,
        now: Option<&Settings>,
    ) {
        self.note = match (kind, result) {
            (JobKind::Settings, Ok(())) => Some(messages::SETTINGS_SAVED),
            // The save banner says what happened.
            (_, Err(_)) if applied => None,
            (JobKind::Settings, Err(e)) => Some(messages::settings_error(e)),
            (JobKind::Category, Err(e)) => Some(messages::category_error(e)),
            _ => None,
        };
        if let Some(now) = now {
            self.saved = now.clone();
        }
        let retry = matches!(
            result,
            Err(CoreError::WrongPassword | CoreError::Throttled { .. })
        );
        if kind == JobKind::Settings && !retry {
            self.picked = self.saved.clone();
        }
        if kind == JobKind::Category && (result.is_ok() || applied) {
            self.new_category = LineBuf::new();
            self.renaming = None;
        }
    }

    /// Draws the page and returns what the user asked for.
    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        categories: &[(CategoryId, Text)],
        throttle: &ThrottleStatus,
        io: &mut FieldIo<'_>,
    ) -> Option<SettingsAction> {
        ui.heading(messages::SETTINGS_LABEL);
        if let Some(note) = self.note {
            ui.label(note);
        }
        ui.add_space(8.0);
        let mut action = self.show_security(ui, throttle, io);

        section(ui, "Master password");
        if ui.button(CHANGE_PASSWORD_LABEL).clicked() {
            action = Some(SettingsAction::ChangePassword);
        }

        section(ui, "Backup and moving");
        if ui.button(messages::BACKUP_BUTTON).clicked() {
            action = Some(SettingsAction::Backup);
        }
        ui.label(messages::BACKUP_HINT);
        ui.add_space(4.0);
        if ui.button(IMPORT_OPEN_LABEL).clicked() {
            action = Some(SettingsAction::Import);
        }
        ui.label(messages::IMPORT_HINT);
        ui.add_space(4.0);
        if ui.button(EXPORT_OPEN_LABEL).clicked() {
            action = Some(SettingsAction::Export);
        }
        ui.label(messages::EXPORT_HINT);

        section(ui, "Categories");
        self.show_categories(ui, categories, io).or(action)
    }

    /// The three security settings, and the password field while a weaker one waits.
    fn show_security(
        &mut self,
        ui: &mut egui::Ui,
        throttle: &ThrottleStatus,
        io: &mut FieldIo<'_>,
    ) -> Option<SettingsAction> {
        ui.strong("Keeping your vault safe");
        ui.add_space(4.0);
        let before = self.picked.clone();
        seconds_picker(
            ui,
            AUTO_LOCK_LABEL,
            &AUTO_LOCK_CHOICES,
            &mut self.picked.auto_lock_secs,
        );
        seconds_picker(
            ui,
            CLIPBOARD_LABEL,
            &CLIPBOARD_CHOICES,
            &mut self.picked.clipboard_clear_secs,
        );
        ui.checkbox(&mut self.picked.lock_on_sleep, SLEEP_LABEL);
        if self.picked != before {
            self.note = None;
        }
        if self.picked == self.saved {
            self.password.clear();
            return None;
        }
        if !self.picked.is_weaker_than(&self.saved) {
            return Some(SettingsAction::Job(Job::UpdateSettings {
                settings: self.picked.clone(),
                password: None,
            }));
        }
        ui.add_space(4.0);
        ui.label(messages::SETTING_WEAKER);
        let mut refused = None;
        let field = io.secret_field(
            ui,
            "settings-password",
            CONFIRM_PASSWORD_LABEL,
            &mut self.password,
            &mut refused,
        );
        if field.changed {
            self.note = None;
        }
        if refused.is_some() {
            self.note = refused;
        }
        if let Some(line) = messages::throttle_line(throttle) {
            ui.label(line);
        }
        let ready = !self.password.is_empty() && throttle.retry_after.is_none();
        let mut go = false;
        ui.horizontal(|ui| {
            go = ui
                .add_enabled(ready, crate::theme::primary(ui, CONFIRM_LABEL))
                .clicked();
            if ui.button(CANCEL_LABEL).clicked() {
                self.picked = self.saved.clone();
                self.password.clear();
            }
        });
        ((go || field.submitted) && ready).then(|| {
            SettingsAction::Job(Job::UpdateSettings {
                settings: self.picked.clone(),
                password: Some(self.password.take_master_password()),
            })
        })
    }

    /// The categories, each with Rename and Delete, and the field for a new one.
    fn show_categories(
        &mut self,
        ui: &mut egui::Ui,
        categories: &[(CategoryId, Text)],
        io: &mut FieldIo<'_>,
    ) -> Option<SettingsAction> {
        let mut action = None;
        for (id, name) in categories {
            ui.push_id(("category", *id), |ui| {
                if let Some((renaming, buf)) = &mut self.renaming
                    && renaming == id
                {
                    line_field(ui, io, RENAME_FIELD_LABEL, buf);
                    let mut cancel = false;
                    ui.horizontal(|ui| {
                        if ui.button(SAVE_LABEL).clicked() {
                            action =
                                Some(SettingsAction::Job(Job::RenameCategory(*id, buf.to_text())));
                        }
                        cancel = ui.button(CANCEL_LABEL).clicked();
                    });
                    if cancel {
                        self.renaming = None;
                    }
                    return;
                }
                ui.horizontal(|ui| {
                    ui.label(&*display(name.as_str()));
                    if ui.button(RENAME_LABEL).clicked() {
                        self.renaming = LineBuf::from_text(name.as_str()).map(|buf| (*id, buf));
                    }
                    if ui.button(DELETE_CATEGORY_LABEL).clicked() {
                        action = Some(SettingsAction::DeleteCategory(*id));
                    }
                });
            });
        }
        ui.add_space(4.0);
        line_field(ui, io, NEW_CATEGORY_LABEL, &mut self.new_category);
        let ready = !self.new_category.as_str().trim().is_empty();
        if ui
            .add_enabled(ready, egui::Button::new(ADD_CATEGORY_LABEL))
            .clicked()
        {
            action = Some(SettingsAction::Job(Job::AddCategory(
                self.new_category.to_text(),
            )));
        }
        action
    }
}

/// A section heading with a line above it.
fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(8.0);
    ui.separator();
    ui.strong(title);
    ui.add_space(4.0);
}

/// A picker of times in plain words. A stored value that is not one of `choices` is
/// listed too, so it never changes unless the user picks another.
fn seconds_picker(ui: &mut egui::Ui, label: &str, choices: &[u32], secs: &mut u32) {
    let words = |s: u32| messages::in_words(Duration::from_secs(u64::from(s)));
    let current = *secs;
    egui::ComboBox::from_label(label)
        .selected_text(words(current))
        .show_ui(ui, |ui| {
            if !choices.contains(&current) {
                ui.selectable_value(secs, current, words(current));
            }
            for &choice in choices {
                ui.selectable_value(secs, choice, words(choice));
            }
        });
}

/// What the change password page asks the vault view to do.
pub(crate) enum PasswordAction {
    /// Change the password from the first to the second.
    Change(MasterPassword, MasterPassword),
    /// Open the backup form.
    Backup,
    /// Go back to Settings.
    Back,
}

/// The page that changes the master password. Every buffer wipes itself on drop.
pub(crate) struct PasswordPage {
    current: SecretInput,
    new: SecretInput,
    repeat: SecretInput,
    /// Core's verdict on `new`, recomputed only when it changes. `None` while empty.
    report: Option<StrengthReport>,
    /// The fixed line after a refused or failed change.
    error: Option<&'static str>,
    /// Whether the password was changed.
    done: bool,
}

impl fmt::Debug for PasswordPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordPage")
            .field("done", &self.done)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl PasswordPage {
    /// The empty page.
    pub(crate) fn new() -> PasswordPage {
        PasswordPage {
            current: SecretInput::with_capacity(MASTER_CAP),
            new: SecretInput::with_capacity(MASTER_CAP),
            repeat: SecretInput::with_capacity(MASTER_CAP),
            report: None,
            error: None,
            done: false,
        }
    }

    /// Whether every buffer is empty.
    pub(crate) fn buffers_empty(&self) -> bool {
        self.secret_char_count() == 0
    }

    /// Characters typed into the three fields.
    pub(crate) fn secret_char_count(&self) -> usize {
        self.current.char_count() + self.new.char_count() + self.repeat.char_count()
    }

    /// Takes the worker's answer.
    pub(crate) fn on_done(&mut self, result: &Result<(), CoreError>) {
        self.done = result.is_ok();
        self.error = result.as_ref().err().map(messages::change_password_error);
    }

    /// Why a submit would be refused now, in the order the user should fix it.
    fn refusal(&self) -> Option<&'static str> {
        if !self.report.as_ref().is_some_and(|r| r.verdict.acceptable) {
            Some(messages::WEAK_PASSWORD)
        } else if !self.new.eq_secret(&self.repeat) {
            Some(messages::PASSWORDS_DIFFER)
        } else {
            None
        }
    }

    /// Draws the page and returns what the user asked for.
    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        throttle: &ThrottleStatus,
        io: &mut FieldIo<'_>,
    ) -> Option<PasswordAction> {
        ui.heading(SUBMIT_LABEL);
        if self.done {
            ui.label(messages::PASSWORD_CHANGED);
            ui.add_space(8.0);
            let mut action = None;
            ui.horizontal(|ui| {
                if ui.button(messages::BACKUP_BUTTON).clicked() {
                    action = Some(PasswordAction::Backup);
                }
                if ui.button(BACK_LABEL).clicked() {
                    action = Some(PasswordAction::Back);
                }
            });
            return action;
        }
        ui.label(messages::CHANGE_PASSWORD_INTRO);
        ui.add_space(8.0);
        let mut refused = None;
        let current = io.secret_field(
            ui,
            "change-current",
            CURRENT_LABEL,
            &mut self.current,
            &mut refused,
        );
        ui.add_space(4.0);
        let new = io.secret_field(ui, "change-new", NEW_LABEL, &mut self.new, &mut refused);
        if new.changed {
            // A wiping copy, dropped at the end of this statement.
            self.report =
                (!self.new.is_empty()).then(|| strength::check(&self.new.to_master_password()));
        }
        if let Some(report) = &self.report {
            strength_meter(ui, report);
        }
        ui.add_space(4.0);
        let repeat = io.secret_field(
            ui,
            "change-repeat",
            REPEAT_LABEL,
            &mut self.repeat,
            &mut refused,
        );
        if current.changed || new.changed || repeat.changed {
            self.error = None;
        }
        if refused.is_some() {
            self.error = refused;
        }
        ui.add_space(8.0);
        let ready = !self.current.is_empty() && throttle.retry_after.is_none();
        let mut submit = repeat.submitted;
        let mut action = None;
        ui.horizontal(|ui| {
            submit |= ui
                .add_enabled(ready, crate::theme::primary(ui, SUBMIT_LABEL))
                .clicked();
            if ui.button(BACK_LABEL).clicked() {
                action = Some(PasswordAction::Back);
            }
        });
        if submit && ready {
            self.error = self.refusal();
            if self.error.is_none() {
                self.repeat.clear();
                self.report = None;
                action = Some(PasswordAction::Change(
                    self.current.take_master_password(),
                    self.new.take_master_password(),
                ));
            }
        }
        if let Some(line) = messages::throttle_line(throttle) {
            ui.label(line);
        }
        if let Some(error) = self.error {
            ui.label(error);
        }
        action
    }
}
