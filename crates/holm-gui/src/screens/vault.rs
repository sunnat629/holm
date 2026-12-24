//! The open vault, in three columns: where to look (all items, favourites, one kind,
//! Trash, the password generator, Settings, Lock), the item list, and the detail pane
//! (the selected item, the form, or one of the pages).
//!
//! The rows are built once from the session and owned here, so a frame never walks the
//! vault. All vault work (add, update, save) leaves as a [`Job`] for the worker thread,
//! and a lock request leaves as a [`VaultAction`] for the app. Locking drops this view,
//! so its rows, any open form (whose secret buffers wipe on drop) and the item view
//! (its reveal state, phrase gate and revealed phrase) all go with it.
//!
//! Every way out of the detail pane goes through [`VaultView::go`]. While the form holds
//! typed changes it asks first, so a click elsewhere never loses them.

use core::fmt;
use std::time::Duration;

use eframe::egui;
use egui::TextBuffer as _;
use holm_core::category::{Category, CategoryId};
use holm_core::envelope::VaultError;
use holm_core::error::CoreError;
use holm_core::fields::{CalendarDate, from_unix_secs};
use holm_core::item::{ItemId, ItemType, Timestamp};
use holm_core::search::{CategoryFilter, ItemSummary, Query, View};
use holm_core::session::Session;
use holm_core::settings::Settings;
use holm_core::text::{SecretText, Text};
use holm_core::throttle::ThrottleStatus;
use holm_crypto::MasterPassword;
use holm_platform::fs_store::FsStore;
use zeroize::Zeroizing;

use super::FieldIo;
use super::backup_prompt::{BackupChoice, show_backup_prompt};
use super::generator::GeneratorPage;
use super::item_view::{ItemAction, ItemView, show_item};
use super::login_form::{FormAction, LineBuf, LoginForm, NewKind, line_field_inner};
use super::settings::{PasswordAction, PasswordPage, SettingsAction, SettingsPage};
use super::transfer::{CHOOSING_FILE, Transfer, TransferAction};
use crate::file_dialog::DialogKind;
use crate::fonts::display;
use crate::messages;
use crate::rows::{ItemRow, build_rows};
use crate::widgets::avatar::{avatar, avatar_colour, avatar_letter, chip_dot};
use crate::worker::{Job, JobKind, Returned, TransferResult, waits_in_memory};
use holm_platform::transfer::TransferError;

/// Width of the menu on the left, in points.
const MENU_WIDTH: f32 = 176.0;
/// Label of the new-item menu.
pub(crate) const NEW_LABEL: &str = "New";
/// The new-item menu's entries.
const NEW_ENTRIES: [(&str, NewKind); 4] = [
    ("Login", NewKind::Login),
    ("Crypto address", NewKind::CryptoAddress),
    ("Recovery phrase", NewKind::RecoveryPhrase),
    ("Secure note", NewKind::SecureNote),
];
/// Label of the retry-save button.
pub(crate) const RETRY_LABEL: &str = "Try again";
/// Label of the lock button.
pub(crate) const LOCK_LABEL: &str = "Lock";
/// Label of the lock dialog's save button.
pub(crate) const SAVE_AND_LOCK_LABEL: &str = "Save and lock";
/// Label of the lock dialog's discard button.
pub(crate) const LOCK_ANYWAY_LABEL: &str = "Lock anyway";
/// Label of the lock dialog's cancel button.
pub(crate) const LOCK_CANCEL_LABEL: &str = "Cancel";
/// Label of the search box.
pub(crate) const SEARCH_LABEL: &str = "Search";
/// Label of the chip that shows every category.
pub(crate) const CHIP_ALL: &str = "All";
/// Label of the chip that shows items with no category.
pub(crate) const CHIP_NONE: &str = "No category";
/// The places in the menu that pick what the list shows, in order.
const SECTIONS: [(&str, Section); 7] = [
    ("All items", Section::All),
    ("Favourites", Section::Favourites),
    ("Logins", Section::Kind(ItemType::Login)),
    ("Crypto addresses", Section::Kind(ItemType::CryptoAddress)),
    ("Recovery phrases", Section::Kind(ItemType::RecoveryPhrase)),
    ("Secure notes", Section::Kind(ItemType::SecureNote)),
    ("Trash", Section::Trash),
];
/// Label of the button that saves the form before leaving it.
pub(crate) const SAVE_CHANGES_LABEL: &str = "Save changes";
/// Label of the button that leaves the form without saving.
pub(crate) const DISCARD_CHANGES_LABEL: &str = "Discard changes";
/// Label of the button that stays in the form.
pub(crate) const KEEP_EDITING_LABEL: &str = "Keep editing";
/// Label of the button that takes an item back out of Trash right away.
pub(crate) const UNDO_LABEL: &str = "Undo";
/// Label of the button that asks before Trash is emptied.
pub(crate) const EMPTY_TRASH_LABEL: &str = "Empty Trash\u{2026}";
/// Labels of the confirm dialogs' buttons. Each names what it does.
pub(crate) const DELETE_FOREVER_LABEL: &str = "Delete forever";
pub(crate) const DELETE_ALL_LABEL: &str = "Delete all forever";
pub(crate) const DELETE_CATEGORY_LABEL: &str = "Delete category";
/// Label of the empty vault's button for a first login.
pub(crate) const ADD_FIRST_LABEL: &str = "Add a login";
/// Label of the empty vault's import button.
pub(crate) const IMPORT_FIRST_LABEL: &str = "Import passwords";

/// What the list shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Section {
    /// Every item that is not in Trash.
    All,
    /// The favourites.
    Favourites,
    /// One kind of item.
    Kind(ItemType),
    /// The items in Trash.
    Trash,
}

/// Where the user wants the detail pane to go. Holds no secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Go {
    /// Show another part of the vault in the list.
    Section(Section),
    /// Show an item.
    Item(ItemId),
    /// Open the form for the selected item.
    Edit,
    /// Open a blank form.
    New(NewKind),
    /// Close the form.
    Close,
    /// Open the password generator.
    Generator,
    /// Open Settings.
    Settings,
    /// Open the change password page.
    ChangePassword,
    /// Open the import form.
    Import,
    /// Open the export form.
    Export,
    /// Open the backup form.
    Backup,
    /// Lock the vault.
    Lock,
}

/// A step that cannot be undone, waiting for the user's yes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Confirm {
    /// Delete this trashed item.
    DeleteForever(ItemId),
    /// Delete everything in Trash.
    EmptyTrash,
    /// Delete this category.
    DeleteCategory(CategoryId),
}

/// What the open vault asks the app to do.
pub(crate) enum VaultAction {
    /// Vault work for the worker.
    Job(Job),
    /// The Lock button: lock, or ask first when there are unsaved changes.
    Lock,
    /// The lock dialog's "Save and lock".
    SaveAndLock,
    /// The lock dialog's "Lock anyway": lock and discard unsaved changes.
    LockAnyway,
    /// The backup prompt's "Ask me later": hide it until the next unlock.
    DismissBackupPrompt,
    /// Open the native file dialog now: the placeholder frame has been painted.
    ChooseFile(DialogKind),
    /// Change the master password from the first to the second.
    ChangePassword(MasterPassword, MasterPassword),
}

/// What the right-hand side shows.
enum DetailMode {
    /// Nothing selected.
    Empty,
    /// The selected item, read-only.
    View,
    /// The form.
    Edit(Box<LoginForm>),
    /// The password generator.
    Generator(Box<GeneratorPage>),
    /// The Settings page.
    Settings(Box<SettingsPage>),
    /// The change password page.
    Password(Box<PasswordPage>),
}

/// The open vault's screen state.
pub(crate) struct VaultView {
    /// The list rows.
    rows: Vec<ItemRow>,
    /// Whether `rows` must be rebuilt from the session before the next draw.
    rows_stale: bool,
    /// Logins and other items in the whole active vault, whatever the search says.
    totals: (usize, usize),
    /// The selected item.
    selected: Option<ItemId>,
    /// The right-hand side.
    mode: DetailMode,
    /// The selected item's reveal state. Replaced (and so wiped) on every selection,
    /// on Edit and on New login.
    item: ItemView,
    /// The fixed line shown above the detail, if any.
    status: Option<&'static str>,
    /// Whether the last write failed and left changes unsaved in memory.
    save_failed: bool,
    /// The fixed line for that failed write. Kept apart from `status` so navigation and
    /// other messages never hide it while the session is dirty.
    save_error: Option<&'static str>,
    /// The fixed line for a failed delete of the migration backup copy.
    backup_error: Option<&'static str>,
    /// Whether the unsaved-changes dialog of a manual lock is open.
    lock_dialog: bool,
    /// Where the user wanted to go when the form's typed changes stopped them. The
    /// dialog that asks about them is open while this is set.
    leaving: Option<Go>,
    /// Where to go once the running save of the form is done.
    after_save: Option<Go>,
    /// Set when a save that was to be followed by a lock is done.
    lock_now: bool,
    /// The UI clock at the last [`tick`](VaultView::tick).
    clock: Duration,
    /// Whether the next frame puts the cursor in the search box.
    focus_search: bool,
    /// Whether a master password change may not be on disk yet.
    password_unsure: bool,
    /// How a master password change went, until the user has gone on after it.
    password_news: Option<&'static str>,
    /// The step that cannot be undone, while its dialog is open.
    confirm: Option<Confirm>,
    /// The item just moved to Trash, while Undo is offered.
    undo: Option<ItemId>,
    /// The part of the vault the list shows. Reset to All when the view drops on lock.
    section: Section,
    /// The section the rows were built with.
    searched_section: Section,
    /// The search box. Wiped when the view drops on lock.
    search: LineBuf,
    /// The search text the rows were built with.
    searched: Zeroizing<String>,
    /// The selected category chip. Reset to All when the view drops on lock.
    chip: CategoryFilter,
    /// The chip the rows were built with.
    searched_chip: CategoryFilter,
    /// The Expiring chip. Kept apart from `chip`, so it combines with a category chip
    /// instead of replacing it. Reset to off when the view drops on lock.
    expiring: bool,
    /// The Expiring chip the rows were built with.
    searched_expiring: bool,
    /// Today's UTC day, set by the app each frame from its clock. `None` when the
    /// clock is outside years 1 through 9999.
    today: Option<CalendarDate>,
    /// Wall time, set by the app each frame, for the cards' updated time. Display only.
    now: Timestamp,
    /// The Mac's zone offset from UTC in seconds, set with `now`. Display only.
    utc_offset_secs: i32,
    /// The UTC day the row badges were counted from. A new day rebuilds the rows.
    built_day: Option<CalendarDate>,
    /// The category chips, after All and No category. Collected when rows are rebuilt.
    chips: Vec<(CategoryId, Text)>,
    /// The open import or export screen, if any.
    transfer: Option<Transfer>,
    /// Whether the session had unsaved changes when the running job started. A dirty
    /// session after an import only means rows went in if it was clean before.
    dirty_before_job: bool,
}

/// After a failed "delete the old copy" job: true when the copy was removed and only
/// the save after it failed. The session then holds the note as done (no prompt) and is
/// dirty. If the copy could not be removed, the prompt is still up.
fn delete_failure_was_the_save(
    prompt: Option<holm_core::index::BackupPrompt>,
    dirty: bool,
) -> bool {
    prompt.is_none() && dirty
}

/// Whether a failed import left nothing added: the vault was too big to save, or the
/// batch had too many items.
fn import_rolled_back(e: &CoreError) -> bool {
    matches!(
        e,
        CoreError::Vault(VaultError::TooLargeToSave) | CoreError::TooManyItems
    )
}

impl fmt::Debug for VaultView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultView")
            .field("rows", &self.rows.len())
            .field("revealed", &self.item.is_revealed())
            .finish_non_exhaustive()
    }
}

impl VaultView {
    /// A view whose rows are built on the first draw.
    pub(crate) fn new() -> VaultView {
        VaultView {
            rows: Vec::new(),
            rows_stale: true,
            totals: (0, 0),
            selected: None,
            mode: DetailMode::Empty,
            item: ItemView::new(),
            status: None,
            save_failed: false,
            save_error: None,
            backup_error: None,
            lock_dialog: false,
            leaving: None,
            after_save: None,
            lock_now: false,
            clock: Duration::ZERO,
            focus_search: false,
            password_unsure: false,
            password_news: None,
            confirm: None,
            undo: None,
            section: Section::All,
            searched_section: Section::All,
            search: LineBuf::new(),
            searched: Zeroizing::new(String::new()),
            chip: CategoryFilter::All,
            searched_chip: CategoryFilter::All,
            expiring: false,
            searched_expiring: false,
            today: None,
            now: Timestamp(0),
            utc_offset_secs: 0,
            built_day: None,
            chips: Vec::new(),
            transfer: None,
            dirty_before_job: false,
        }
    }

    /// Sets today's UTC day for the list badges. The app calls this before each
    /// [`show`](Self::show) with the day of its clock, the same wall time the session's
    /// search uses for the Expiring chip.
    pub(crate) fn set_today(&mut self, today: Option<CalendarDate>) {
        self.today = today;
    }

    /// Sets the wall time and the Mac's zone offset for the cards' updated time. Display
    /// only: nothing here decides anything from them.
    pub(crate) fn set_clock(&mut self, now: Timestamp, utc_offset_secs: i32) {
        self.now = now;
        self.utc_offset_secs = utc_offset_secs;
    }

    /// Remembers whether the session was dirty as a job started.
    pub(crate) fn note_job_start(&mut self, dirty: bool) {
        self.dirty_before_job = dirty;
    }

    /// Takes the answer of a transfer job. Called after `on_done`. `session` is the
    /// session the job gave back: a dirty one after a failed import means the rows went
    /// in and only the save failed.
    pub(crate) fn on_transfer_done(
        &mut self,
        kind: JobKind,
        result: Option<TransferResult>,
        session: &Session<FsStore>,
    ) {
        if !kind.is_transfer() {
            return;
        }
        // Dirty now but not before: this job put changes in memory.
        let dirty = session.is_dirty() && !self.dirty_before_job;
        if result.is_none() {
            // The worker came back without an answer: do not leave the screen busy.
            self.transfer = None;
            self.status = Some(messages::WORKER_LOST);
            return;
        }
        match &result {
            Some(TransferResult::Imported(_)) => self.rows_stale = true,
            Some(TransferResult::Failed(TransferError::Core(e)))
                if kind == JobKind::Import && dirty && !import_rolled_back(e) =>
            {
                // The rows are in memory: list them and show the failed-save banner.
                self.rows_stale = true;
                self.save_error = Some(messages::save_error(e));
                self.save_failed = true;
            }
            _ => {}
        }
        if let Some(result) = result
            && let Some(transfer) = &mut self.transfer
        {
            transfer.on_result(result, dirty);
        }
    }

    /// Opens the dialog that asks before a manual lock discards unsaved changes.
    pub(crate) fn ask_before_lock(&mut self) {
        self.lock_dialog = true;
    }

    /// The dialog's "Save and lock" failed: closes the dialog and shows the
    /// failed-save banner, with its retry button. The vault stays open.
    pub(crate) fn on_lock_save_failed(&mut self, e: &CoreError) {
        self.lock_dialog = false;
        self.save_error = Some(messages::save_error(e));
        self.save_failed = true;
    }

    /// Whether the form holds typed changes that are not saved.
    pub(crate) fn has_unsaved_form(&self) -> bool {
        matches!(&self.mode, DetailMode::Edit(form) if form.has_unsaved())
    }

    /// Whether a save asked for by "Save and lock" is done, so the app locks now.
    pub(crate) fn take_lock_now(&mut self) -> bool {
        core::mem::take(&mut self.lock_now)
    }

    /// The lock dialog's "Save and lock" while the form holds typed changes: the job that
    /// saves them, with the lock to follow. `None` when a field broke a rule; the form
    /// then stays open and says which.
    pub(crate) fn save_form_then_lock(&mut self) -> Option<Job> {
        self.lock_dialog = false;
        self.leaving = None;
        self.save_form(Some(Go::Lock))
    }

    /// Whether no buffer holds typed characters or a made password.
    pub(crate) fn buffers_empty(&self) -> bool {
        let page = match &self.mode {
            DetailMode::Edit(form) => form.buffers_empty(),
            DetailMode::Generator(page) => page.buffers_empty(),
            DetailMode::Settings(page) => page.buffers_empty(),
            DetailMode::Password(page) => page.buffers_empty(),
            DetailMode::Empty | DetailMode::View => true,
        };
        page && self.item.buffers_empty()
            && self.transfer.as_ref().is_none_or(Transfer::buffers_empty)
    }

    /// Characters typed into the open page's secret buffers.
    pub(crate) fn secret_char_count(&self) -> usize {
        let page = match &self.mode {
            DetailMode::Edit(form) => form.secret_char_count(),
            DetailMode::Settings(page) => page.secret_char_count(),
            DetailMode::Password(page) => page.secret_char_count(),
            DetailMode::Empty | DetailMode::View | DetailMode::Generator(_) => 0,
        };
        page + self.item.secret_char_count()
            + self
                .transfer
                .as_ref()
                .map_or(0, Transfer::secret_char_count)
    }

    /// Hides a revealed field when its time is up or the window lost focus.
    pub(crate) fn tick(&mut self, now: Duration, focused: bool) {
        self.clock = now;
        self.item.tick(now, focused);
        if let DetailMode::Generator(page) = &mut self.mode {
            page.tick(now, focused);
        }
        if let DetailMode::Edit(form) = &mut self.mode {
            form.tick(focused);
        }
    }

    /// Takes the worker's answer to a phrase check. The item view stays; `now` is the
    /// UI clock, for the phrase's timer.
    pub(crate) fn on_phrase_done(
        &mut self,
        result: &Result<(), CoreError>,
        phrase: Option<SecretText>,
        now: Duration,
    ) {
        self.item.on_phrase_done(result, phrase, now);
    }

    /// Takes the worker's answer for an item job.
    pub(crate) fn on_done(
        &mut self,
        kind: JobKind,
        result: &Result<(), CoreError>,
        added: Option<ItemId>,
        returned: Option<Returned>,
        session: &Session<FsStore>,
    ) {
        if kind == JobKind::RevealPhrase {
            return;
        }
        if kind == JobKind::DeleteBackup {
            // Only the prompt changes: a form or reveal in the detail pane stays.
            self.backup_error = None;
            if let Err(e) = result {
                if delete_failure_was_the_save(session.backup_prompt(), session.is_dirty()) {
                    // The copy is gone; only the save after it failed. Say so, and let
                    // the save banner retry. "It is still there" would be untrue.
                    self.save_error = Some(messages::save_error(e));
                    self.save_failed = true;
                } else {
                    self.backup_error = Some(messages::BACKUP_DELETE_FAILED);
                }
            }
            return;
        }
        self.rows_stale = true;
        self.item = ItemView::new();
        self.status = None;
        let next = self.after_save.take();
        let undo = self.undo.take();
        let settings = session.settings().ok();
        if let Err(e) = result
            && kind.is_small_change()
            && kind != JobKind::ChangePassword
            && waits_in_memory(e, session.is_dirty())
        {
            // As good as done, but only in memory: say so, with the retry button.
            self.save_error = Some(messages::save_error(e));
            self.save_failed = true;
        }
        let applied = match result {
            Ok(()) => true,
            Err(e) => waits_in_memory(e, session.is_dirty()),
        };
        match (kind, result) {
            (JobKind::Add | JobKind::Update, Ok(())) => {
                self.save_failed = false;
                self.save_error = None;
                if let Some(id) = added.or(self.selected) {
                    self.selected = Some(id);
                    self.mode = DetailMode::View;
                } else {
                    self.mode = DetailMode::Empty;
                }
                if let Some(go) = next {
                    self.perform(go, Some(session), self.clock);
                }
            }
            // An open form stays open: its typed changes are not part of these jobs.
            (JobKind::Trash | JobKind::Restore | JobKind::Delete, _)
                if applied && matches!(self.mode, DetailMode::Edit(_)) =>
            {
                self.status = Some(match kind {
                    JobKind::Trash => messages::MOVED_TO_TRASH,
                    JobKind::Restore => messages::RESTORED,
                    _ => messages::DELETED_FOREVER,
                });
            }
            (JobKind::Trash, _) if applied => {
                self.undo = self.selected.take();
                self.mode = DetailMode::Empty;
                self.status = Some(messages::MOVED_TO_TRASH);
            }
            (JobKind::Restore, _) if applied => {
                self.status = Some(messages::RESTORED);
                if undo.is_some() {
                    self.selected = undo;
                }
                if self.section == Section::Trash {
                    self.selected = None;
                }
                self.mode = match self.selected {
                    Some(_) => DetailMode::View,
                    None => DetailMode::Empty,
                };
            }
            (JobKind::Delete, _) if applied => {
                self.selected = None;
                self.mode = DetailMode::Empty;
                self.status = Some(messages::DELETED_FOREVER);
            }
            (JobKind::Trash | JobKind::Restore | JobKind::Delete | JobKind::Favourite, Err(e))
                if !applied =>
            {
                self.status = Some(match e {
                    CoreError::Vault(VaultError::TooLargeToSave) => messages::TOO_LARGE_TO_SAVE,
                    e => messages::item_error(e),
                });
            }
            (JobKind::Trash | JobKind::Restore | JobKind::Delete | JobKind::Favourite, _) => {}
            (JobKind::Settings | JobKind::Category, result) => {
                if let DetailMode::Settings(page) = &mut self.mode {
                    page.on_done(kind, result, applied, settings);
                }
            }
            (JobKind::ChangePassword, result) => {
                self.password_news = Some(match result {
                    Ok(()) => messages::PASSWORD_CHANGED,
                    // A reason such as a mistyped password means nothing on the next screen.
                    Err(_) => messages::PASSWORD_CHANGE_FAILED,
                });
                if let Err(CoreError::PasswordChangeUncertain(_)) = result {
                    // The new keys are in the open vault; the banner's retry saves them.
                    self.password_unsure = true;
                    self.save_failed = true;
                }
                if let DetailMode::Password(page) = &mut self.mode {
                    page.on_done(result);
                }
            }
            (JobKind::Save, Ok(())) => {
                self.save_failed = false;
                self.save_error = None;
            }
            // Nothing was changed, so the typed values go back into the form.
            (JobKind::Add | JobKind::Update, Err(e)) if !applied => {
                let error = messages::form_error(e);
                let id = match kind {
                    JobKind::Update => self.selected,
                    _ => None,
                };
                self.selected = id;
                let form =
                    returned.and_then(|input| LoginForm::from_input(id, &input, settings, error));
                self.mode = match (form, id) {
                    (Some(form), _) => DetailMode::Edit(Box::new(form)),
                    (None, id) => {
                        self.status = Some(error);
                        match id {
                            Some(_) => DetailMode::View,
                            None => DetailMode::Empty,
                        }
                    }
                };
            }
            (JobKind::Add | JobKind::Update | JobKind::Save, Err(e)) => {
                self.save_error = Some(messages::save_error(e));
                self.save_failed = true;
                match kind {
                    JobKind::Add => {
                        self.selected = None;
                        self.mode = DetailMode::Empty;
                    }
                    JobKind::Update if self.selected.is_some() => self.mode = DetailMode::View,
                    // A retry changes nothing on screen: an open form stays open.
                    _ => {}
                }
            }
            (
                JobKind::Create
                | JobKind::Unlock
                | JobKind::PreviewImport
                | JobKind::Import
                | JobKind::Export
                | JobKind::Backup
                | JobKind::DeleteBackup
                | JobKind::RevealPhrase,
                _,
            ) => {}
        }
    }

    /// Follows a master password change that may not be on disk. Called after every job.
    /// Until a save works, the banner says to keep both passwords, whatever failed last.
    pub(crate) fn settle_password(&mut self, session: &Session<FsStore>) {
        if !self.password_unsure {
            return;
        }
        if session.is_dirty() {
            if self.save_failed {
                self.save_error = Some(messages::PASSWORD_CHANGE_UNCERTAIN);
            }
            return;
        }
        self.password_unsure = false;
        self.password_news = Some(messages::PASSWORD_CHANGED);
        if let DetailMode::Password(page) = &mut self.mode {
            page.on_done(&Ok(()));
        } else {
            self.status = Some(messages::PASSWORD_CHANGED);
        }
    }

    /// What the unlock screen must say about a master password change, when the vault
    /// locks before the user could read it here, or before it is known to be saved.
    pub(crate) fn password_note(&self) -> Option<&'static str> {
        if self.password_unsure {
            Some(messages::PASSWORD_UNSURE_LOCKED)
        } else {
            self.password_news
        }
    }

    /// Draws the panels and returns what the user asked for. `idle_left` is the time
    /// until the idle lock when it is close enough to warn about.
    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        session: Option<&Session<FsStore>>,
        now: Duration,
        idle_left: Option<Duration>,
        throttle: &ThrottleStatus,
        io: &mut FieldIo<'_>,
    ) -> Option<VaultAction> {
        // Read, once the user does something after it. A frame alone proves nothing: the
        // vault may lock right after the first one.
        if ui.input(|i| {
            i.events.iter().any(|e| {
                matches!(
                    e,
                    egui::Event::PointerButton { pressed: true, .. }
                        | egui::Event::Key { pressed: true, .. }
                )
            })
        }) {
            self.password_news = None;
        }
        let today = self.today;
        let (stamp, offset) = (self.now, self.utc_offset_secs);
        if self.search.as_str() != self.searched.as_str()
            || self.chip != self.searched_chip
            || self.expiring != self.searched_expiring
            || self.section != self.searched_section
            || today != self.built_day
        {
            self.rows_stale = true;
        }
        if self.rows_stale
            && let Some(session) = session
        {
            self.searched = Zeroizing::new(self.search.as_str().to_owned());
            self.searched_chip = self.chip;
            self.searched_expiring = self.expiring;
            self.searched_section = self.section;
            self.built_day = today;
            let categories = session.categories().unwrap_or_default();
            self.chips = categories
                .iter()
                .map(|c| (c.id(), Text::new(c.name().to_owned())))
                .collect();
            // A deleted category cannot stay picked: nothing would match it.
            if let CategoryFilter::Only(id) = self.chip
                && !self.chips.iter().any(|(known, _)| *known == id)
            {
                self.chip = CategoryFilter::All;
                self.searched_chip = self.chip;
            }
            let query = Query {
                text: Zeroizing::new(self.searched.as_str().to_owned()),
                category: self.chip,
                expiring_only: self.expiring,
                favourites_only: self.section == Section::Favourites,
                item_type: match self.section {
                    Section::Kind(kind) => Some(kind),
                    _ => None,
                },
                view: match self.section {
                    Section::Trash => View::Trash,
                    _ => View::Active,
                },
                ..Query::default()
            };
            let mut totals = None;
            match session.search(&query) {
                Ok(found) => {
                    self.rows = rows_for(&found, categories, today, stamp, offset);
                    if self.searched.is_empty()
                        && self.chip == CategoryFilter::All
                        && !self.expiring
                        && self.section == Section::All
                    {
                        totals = Some(tally(&self.rows));
                    }
                }
                Err(_) => self.rows = Vec::new(),
            }
            // The footer counts the vault, whatever the search did. If this fails too,
            // the last good counts stay.
            if totals.is_none()
                && let Ok(all) = session.search(&Query::default())
            {
                totals = Some(tally(&rows_for(&all, &[], today, stamp, offset)));
            }
            if let Some(t) = totals {
                self.totals = t;
            }
            self.rows_stale = false;
        }
        let (mut go, saved) = self.shortcuts(ui.ctx());
        let mut action = saved.map(VaultAction::Job);
        egui::Panel::left("vault-menu")
            .resizable(false)
            .exact_size(MENU_WIDTH)
            .frame(side_frame(ui))
            .show(ui, |ui| go = self.show_menu(ui).or(go));
        let mut prompt_job = None;
        if let Some(prompt) = session.and_then(Session::backup_prompt) {
            egui::Panel::top("backup-prompt").show(ui, |ui| {
                match show_backup_prompt(ui, prompt, self.backup_error) {
                    Some(BackupChoice::Delete) => {
                        prompt_job = Some(VaultAction::Job(Job::DeleteMigrationBackup));
                    }
                    Some(BackupChoice::Later) => {
                        self.backup_error = None;
                        prompt_job = Some(VaultAction::DismissBackupPrompt);
                    }
                    None => {}
                }
            });
        }
        if let Some(left) = idle_left {
            egui::Panel::bottom("vault-status").show(ui, |ui| {
                let amber = ui.visuals().warn_fg_color;
                let line = if self.has_unsaved_form() {
                    messages::idle_warning_unsaved(left)
                } else {
                    messages::idle_warning(left)
                };
                ui.colored_label(amber, line);
            });
        }
        let choosing = self.transfer.as_ref().is_some_and(Transfer::is_choosing);
        egui::Panel::left("vault-list")
            .resizable(false)
            .exact_size(260.0)
            .frame(side_frame(ui))
            .show(ui, |ui| {
                if choosing {
                    ui.label(CHOOSING_FILE);
                } else {
                    go = self.show_list(ui, io).or(go);
                }
            });
        let (detail, detail_go) = egui::CentralPanel::default()
            .show(ui, |ui| {
                // Solid bar like the list. Lock clears all scroll state, so the pane
                // reopens at the top.
                ui.spacing_mut().scroll = egui::style::ScrollStyle::solid();
                let form_open = self.transfer.is_none();
                let footer = match &self.mode {
                    DetailMode::Edit(form) if form_open => form.footer_height(ui),
                    _ => 0.0,
                };
                let (mut detail, mut go) = egui::ScrollArea::vertical()
                    .id_salt("detail-pane")
                    .max_height((ui.available_height() - footer).max(0.0))
                    .auto_shrink([false, false])
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                    .show(ui, |ui| {
                        if choosing {
                            ui.label(CHOOSING_FILE);
                            (None, None)
                        } else if self.transfer.is_some() {
                            let retry = self.show_save_banner(ui, session);
                            let job = self.show_transfer(ui, throttle, io).or(retry);
                            (job.map(VaultAction::Job), None)
                        } else {
                            self.show_detail(ui, session, now, throttle, io)
                        }
                    })
                    .inner;
                if let DetailMode::Edit(form) = &mut self.mode
                    && form_open
                {
                    ui.separator();
                    match form.show_footer(ui) {
                        FormAction::None => {}
                        FormAction::Cancel => go = Some(Go::Close),
                        FormAction::Save => {
                            detail = self.save_form(None).map(VaultAction::Job).or(detail);
                        }
                    }
                }
                (detail, go)
            })
            .inner;
        // Clicks are taken before the dialogs, which only a later frame shows. The dialogs
        // cover the panels, so a frame never has both.
        // A save already took the form's values with it, so nothing may replace it: the
        // other click of the same frame is dropped.
        let saving = action.is_some() || detail.is_some();
        if let Some(go) = detail_go.or(go)
            && !saving
        {
            action = self.go(go, session, now);
        }
        if self.lock_dialog {
            action = self.show_lock_dialog(ui.ctx()).or(action);
        } else if let Some(go) = self.leaving {
            action = self
                .show_leave_dialog(ui.ctx(), go, session, now)
                .or(action);
        } else if let Some(confirm) = self.confirm {
            action = self
                .show_confirm_dialog(ui.ctx(), confirm)
                .map(VaultAction::Job)
                .or(action);
        }
        // The placeholder is on screen; a later frame opens the dialog.
        let dialog = self
            .transfer
            .as_ref()
            .and_then(|t| t.dialog_due(ui.ctx().cumulative_frame_nr()))
            .map(VaultAction::ChooseFile);
        action.or(detail).or(prompt_job).or(dialog)
    }

    /// Takes the file dialog's answer (`None` when cancelled).
    pub(crate) fn finish_choice(&mut self, path: Option<std::path::PathBuf>) {
        if let Some(transfer) = &mut self.transfer {
            transfer.finish_choice(path);
        }
    }

    /// The import or export screen in place of the detail pane.
    fn show_transfer(
        &mut self,
        ui: &mut egui::Ui,
        throttle: &ThrottleStatus,
        io: &mut FieldIo<'_>,
    ) -> Option<Job> {
        let transfer = self.transfer.as_mut()?;
        match transfer.show(ui, throttle, io)? {
            TransferAction::Job(job) => Some(job),
            TransferAction::Close => {
                self.transfer = None;
                None
            }
            TransferAction::Choose(_) => None,
        }
    }

    /// The dialog a manual lock opens when there are unsaved changes. Nothing is lost
    /// without a choice: "Save and lock", "Lock anyway" or "Cancel".
    fn show_lock_dialog(&mut self, ctx: &egui::Context) -> Option<VaultAction> {
        let mut action = None;
        let modal = egui::Modal::new(egui::Id::unique("vault-lock-dialog")).show(ctx, |ui| {
            ui.label(messages::UNSAVED_ON_LOCK);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button(SAVE_AND_LOCK_LABEL).clicked() {
                    action = Some(VaultAction::SaveAndLock);
                }
                if ui.button(LOCK_ANYWAY_LABEL).clicked() {
                    action = Some(VaultAction::LockAnyway);
                }
                if ui.button(LOCK_CANCEL_LABEL).clicked() {
                    self.lock_dialog = false;
                }
            });
        });
        // Escape and a click on the backdrop count as Cancel.
        if modal.should_close() {
            self.lock_dialog = false;
        }
        action
    }

    /// The keyboard shortcuts of the open vault: Cmd (Ctrl) with F for the search box, N
    /// for a new login, E to edit, S to save the form, G for the generator and the comma
    /// for Settings. Nothing happens behind a dialog or a transfer screen.
    fn shortcuts(&mut self, ctx: &egui::Context) -> (Option<Go>, Option<Job>) {
        let busy = self.lock_dialog
            || self.leaving.is_some()
            || self.confirm.is_some()
            || self.transfer.is_some();
        if busy {
            return (None, None);
        }
        let hit = |key| ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, key));
        if hit(egui::Key::F) {
            self.focus_search = true;
        }
        let editing = matches!(self.mode, DetailMode::Edit(_));
        let mut go = None;
        if hit(egui::Key::N) {
            go = Some(Go::New(NewKind::Login));
        } else if hit(egui::Key::E)
            && matches!(self.mode, DetailMode::View)
            && self.selected.is_some()
            && self.section != Section::Trash
        {
            go = Some(Go::Edit);
        } else if hit(egui::Key::G) {
            go = Some(Go::Generator);
        } else if hit(egui::Key::Comma) {
            go = Some(Go::Settings);
        }
        let save = hit(egui::Key::S) && editing;
        (go, if save { self.save_form(None) } else { None })
    }

    /// Leaves the detail pane for `go`, unless the form holds typed changes: then the
    /// dialog that asks about them opens instead, and nothing is lost.
    fn go(
        &mut self,
        go: Go,
        session: Option<&Session<FsStore>>,
        now: Duration,
    ) -> Option<VaultAction> {
        if go == Go::Lock {
            // The app asks about unsaved changes before it locks.
            return Some(VaultAction::Lock);
        }
        // Only the list changes; the form stays.
        let keeps_form = matches!(go, Go::Section(_));
        if self.has_unsaved_form() && !keeps_form {
            self.leaving = Some(go);
        } else {
            self.perform(go, session, now);
        }
        None
    }

    /// Goes to `go` now. Whatever the detail pane held is dropped, and so wiped.
    fn perform(&mut self, go: Go, session: Option<&Session<FsStore>>, now: Duration) {
        let settings = session.and_then(|s| s.settings().ok());
        if let Go::Section(section) = go {
            self.show_section(section);
            return;
        }
        self.item = ItemView::new();
        self.status = None;
        self.undo = None;
        self.transfer = None;
        match go {
            Go::Section(_) => {}
            Go::Item(id) => {
                self.selected = Some(id);
                self.mode = DetailMode::View;
            }
            Go::Edit => self.open_form(session, settings),
            Go::New(kind) => {
                self.selected = None;
                if self.section != Section::All && self.section != Section::Kind(kind.item_type()) {
                    // The new item would not show in this part of the list.
                    self.section = Section::All;
                }
                let category = match self.chip {
                    CategoryFilter::Only(id) => Some(id),
                    _ => None,
                };
                self.mode =
                    DetailMode::Edit(Box::new(LoginForm::new_blank(kind, category, settings)));
            }
            Go::Close => {
                self.mode = match self.selected {
                    Some(_) => DetailMode::View,
                    None => DetailMode::Empty,
                };
            }
            Go::Generator => {
                self.selected = None;
                self.mode = DetailMode::Generator(Box::new(GeneratorPage::new(settings, now)));
            }
            Go::Settings => {
                self.selected = None;
                self.mode = match settings {
                    Some(saved) => DetailMode::Settings(Box::new(SettingsPage::new(saved.clone()))),
                    None => DetailMode::Empty,
                };
            }
            Go::ChangePassword => {
                self.selected = None;
                self.mode = DetailMode::Password(Box::new(PasswordPage::new()));
            }
            Go::Import => self.transfer = Some(Transfer::import()),
            Go::Export => self.transfer = Some(Transfer::export()),
            Go::Backup => self.transfer = Some(Transfer::backup()),
            Go::Lock => self.lock_now = true,
        }
    }

    /// Shows another part of the vault in the list. An item that is not part of it closes,
    /// so the pane never offers Trash buttons next to the live list or the other way
    /// round. An open form stays.
    fn show_section(&mut self, section: Section) {
        self.section = section;
        self.rows_stale = true;
        self.transfer = None;
        if !matches!(self.mode, DetailMode::Edit(_)) {
            self.selected = None;
            self.item = ItemView::new();
            self.status = None;
            self.undo = None;
            self.mode = DetailMode::Empty;
        }
    }

    /// Opens the form for the selected item. The item opens once, for the form, and drops
    /// at the end of this call.
    fn open_form(&mut self, session: Option<&Session<FsStore>>, settings: Option<&Settings>) {
        let (Some(id), Some(session)) = (self.selected, session) else {
            return;
        };
        match session.open_item(id) {
            Ok(item) => match LoginForm::from_item(&item, settings) {
                Some(form) => self.mode = DetailMode::Edit(Box::new(form)),
                None => self.status = Some(messages::SECRET_TOO_LONG),
            },
            Err(e) => self.status = Some(messages::item_error(&e)),
        }
    }

    /// The dialog that asks about typed changes before they would be lost. Nothing is
    /// lost without a choice: save, discard, or stay in the form.
    fn show_leave_dialog(
        &mut self,
        ctx: &egui::Context,
        go: Go,
        session: Option<&Session<FsStore>>,
        now: Duration,
    ) -> Option<VaultAction> {
        let mut action = None;
        let modal = egui::Modal::new(egui::Id::unique("vault-leave-dialog")).show(ctx, |ui| {
            ui.label(messages::UNSAVED_ON_LEAVE);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .add(crate::theme::primary(ui, SAVE_CHANGES_LABEL))
                    .clicked()
                {
                    self.leaving = None;
                    action = self.save_form(Some(go)).map(VaultAction::Job);
                }
                if ui.button(DISCARD_CHANGES_LABEL).clicked() {
                    self.leaving = None;
                    self.perform(go, session, now);
                }
                if ui.button(KEEP_EDITING_LABEL).clicked() {
                    self.leaving = None;
                }
            });
        });
        // Escape and a click on the backdrop count as "Keep editing".
        if modal.should_close() {
            self.leaving = None;
        }
        action
    }

    /// The dialog in front of a step that cannot be undone. Cancel has the focus, and
    /// Enter never confirms, not even with the other button focused.
    fn show_confirm_dialog(&mut self, ctx: &egui::Context, confirm: Confirm) -> Option<Job> {
        let (question, limit, label) = match confirm {
            Confirm::DeleteForever(_) => (
                messages::DELETE_ONE_QUESTION,
                Some(messages::DELETE_LIMIT),
                DELETE_FOREVER_LABEL,
            ),
            Confirm::EmptyTrash => (
                messages::DELETE_ALL_QUESTION,
                Some(messages::DELETE_LIMIT),
                DELETE_ALL_LABEL,
            ),
            Confirm::DeleteCategory(_) => (
                messages::DELETE_CATEGORY_QUESTION,
                None,
                DELETE_CATEGORY_LABEL,
            ),
        };
        let mut job = None;
        let modal = egui::Modal::new(egui::Id::unique("vault-confirm-dialog")).show(ctx, |ui| {
            ui.label(question);
            if let Some(limit) = limit {
                ui.label(limit);
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let cancel = ui.button(LOCK_CANCEL_LABEL);
                let delete = ui.add(crate::theme::danger(ui, label));
                if !cancel.has_focus() && !delete.has_focus() {
                    cancel.request_focus();
                }
                let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                if delete.clicked() && !enter {
                    self.confirm = None;
                    job = Some(match confirm {
                        Confirm::DeleteForever(id) => Job::DeleteForever(id),
                        Confirm::EmptyTrash => Job::EmptyTrash,
                        Confirm::DeleteCategory(id) => Job::DeleteCategory(id),
                    });
                }
                if cancel.clicked() {
                    self.confirm = None;
                }
            });
        });
        // Escape and a click on the backdrop count as Cancel.
        if modal.should_close() {
            self.confirm = None;
        }
        job
    }

    /// The menu on the left: what the list shows, the two pages, and Lock at the bottom.
    fn show_menu(&mut self, ui: &mut egui::Ui) -> Option<Go> {
        let mut go = None;
        egui::Panel::bottom("vault-menu-lock")
            .frame(egui::Frame::NONE)
            .show_separator_line(false)
            .show(ui, |ui| {
                if ui.button(LOCK_LABEL).clicked() {
                    go = Some(Go::Lock);
                }
            });
        // Nothing here leaves the file dialog half open.
        ui.add_enabled_ui(
            !self.transfer.as_ref().is_some_and(Transfer::is_choosing),
            |ui| {
                // Every entry is as wide as the menu, so it is easy to hit.
                ui.set_min_width(ui.available_width());
                let entry = |ui: &mut egui::Ui, on: bool, label: &'static str| {
                    ui.with_layout(egui::Layout::top_down_justified(egui::Align::Min), |ui| {
                        ui.selectable_label(on, label).clicked()
                    })
                    .inner
                };
                let page = matches!(
                    self.mode,
                    DetailMode::Generator(_) | DetailMode::Settings(_) | DetailMode::Password(_)
                );
                for (label, section) in SECTIONS {
                    if section == Section::Trash {
                        ui.separator();
                    }
                    let on = self.section == section && !page;
                    if entry(ui, on, label) {
                        go = Some(Go::Section(section));
                    }
                }
                ui.separator();
                let on = matches!(self.mode, DetailMode::Generator(_));
                if entry(ui, on, messages::GENERATOR_LABEL) {
                    go = Some(Go::Generator);
                }
                let on = matches!(self.mode, DetailMode::Settings(_) | DetailMode::Password(_));
                if entry(ui, on, messages::SETTINGS_LABEL) {
                    go = Some(Go::Settings);
                }
            },
        );
        go
    }

    /// The "New" menu, which opens a blank form.
    fn show_new_menu(ui: &mut egui::Ui) -> Option<Go> {
        let mut go = None;
        let menu = ui.menu_button(NEW_LABEL, |ui| {
            for (label, kind) in NEW_ENTRIES {
                if ui.button(label).clicked() {
                    go = Some(Go::New(kind));
                    ui.close();
                }
            }
        });
        // A small down triangle: the bundled font has no arrow glyph.
        let rect = menu.response.rect;
        let c = egui::pos2(rect.right() + 8.0, rect.center().y);
        ui.painter().add(egui::Shape::convex_polygon(
            vec![
                egui::pos2(c.x - 3.0, c.y - 2.0),
                egui::pos2(c.x + 3.0, c.y - 2.0),
                egui::pos2(c.x, c.y + 2.0),
            ],
            ui.visuals().text_color(),
            egui::Stroke::NONE,
        ));
        go
    }

    /// The list column: New (or Empty Trash), the search box, the chips and the rows.
    fn show_list(&mut self, ui: &mut egui::Ui, io: &mut FieldIo<'_>) -> Option<Go> {
        let mut go = None;
        ui.add_space(2.0);
        if self.section == Section::Trash {
            let any = !self.rows.is_empty();
            if ui
                .add_enabled(any, egui::Button::new(EMPTY_TRASH_LABEL))
                .clicked()
            {
                self.confirm = Some(Confirm::EmptyTrash);
            }
        } else {
            go = Self::show_new_menu(ui);
        }
        let search = line_field_inner(ui, io, SEARCH_LABEL, None, &mut self.search);
        if core::mem::take(&mut self.focus_search) {
            search.request_focus();
        }
        if search.changed() {
            self.rows_stale = true;
        }
        let current = self.chip;
        let expiring = self.expiring;
        let mut pick = None;
        let mut toggle_expiring = false;
        ui.horizontal_wrapped(|ui| {
            let dark = ui.visuals().dark_mode;
            // A category chip passes its dot colour; the dot and label sit together.
            let mut chip = |filter: CategoryFilter, label: &str, dot: Option<egui::Color32>| {
                let clicked = match dot {
                    Some(colour) => {
                        // No nested `horizontal`: in a wrapping row it cannot wrap and
                        // would widen the panel. Start a new row when dot and label
                        // would not both fit, so they stay together.
                        let text = egui::WidgetText::from(label)
                            .into_galley(
                                ui,
                                Some(egui::TextWrapMode::Extend),
                                f32::INFINITY,
                                egui::TextStyle::Button,
                            )
                            .size()
                            .x;
                        let spacing = ui.spacing();
                        let need =
                            8.0 + spacing.item_spacing.x + text + 2.0 * spacing.button_padding.x;
                        if ui.available_size_before_wrap().x < need {
                            ui.end_row();
                        }
                        chip_dot(ui, colour);
                        ui.selectable_label(current == filter, label).clicked()
                    }
                    None => ui.selectable_label(current == filter, label).clicked(),
                };
                if clicked {
                    pick = Some(filter);
                }
            };
            chip(CategoryFilter::All, CHIP_ALL, None);
            chip(CategoryFilter::Uncategorised, CHIP_NONE, None);
            for (id, name) in &self.chips {
                let colour = avatar_colour(Some(id.colour_index()), dark);
                chip(CategoryFilter::Only(*id), name.as_str(), Some(colour));
            }
            // Its own toggle, not a category: it combines with the chip picked above.
            ui.separator();
            if ui
                .selectable_label(expiring, messages::CHIP_EXPIRING)
                .clicked()
            {
                toggle_expiring = true;
            }
        });
        if let Some(filter) = pick {
            self.chip = filter;
            self.rows_stale = true;
        }
        if toggle_expiring {
            self.expiring = !self.expiring;
            self.rows_stale = true;
        }
        ui.separator();
        // The footer sits below the list, outside the scroll area, so the area is
        // bounded by the panel and scrolls instead of growing with its rows.
        let filtering = !self.searched.is_empty()
            || self.chip != CategoryFilter::All
            || self.expiring
            || self.section != Section::All;
        let shown = filtering.then_some(self.rows.len());
        egui::Panel::bottom("vault-list-footer")
            .frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(0, 6)))
            .show_separator_line(true)
            .show(ui, |ui| {
                ui.label(count_line(self.totals.0, self.totals.1, shown));
            });
        let mut clicked = None;
        // Solid, not floating: the default style paints the bar fully transparent
        // until the pointer is over it. Scoped to this panel's ui.
        ui.spacing_mut().scroll = egui::style::ScrollStyle::solid();
        egui::ScrollArea::vertical()
            .id_salt("item-list")
            .auto_shrink([false, false])
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .show(ui, |ui| {
                if self.rows.is_empty() && filtering {
                    ui.label(if self.section == Section::Trash {
                        messages::TRASH_EMPTY
                    } else {
                        messages::NO_MATCH
                    });
                }
                for row in &self.rows {
                    let on = self.selected == Some(row.id);
                    let stroke = ui.visuals().widgets.noninteractive.bg_stroke;
                    let mut card = egui::Frame::new()
                        .stroke(egui::Stroke::new(1.0, stroke.color))
                        .corner_radius(4.0)
                        .inner_margin(egui::Margin::symmetric(6, 4));
                    if on {
                        card = card.fill(ui.visuals().selection.bg_fill);
                    }
                    let card = card.show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        // The text is part of the card: a click on it picks the item.
                        ui.style_mut().interaction.selectable_labels = false;
                        ui.horizontal(|ui| {
                            let colour = avatar_colour(row.category_slot, ui.visuals().dark_mode);
                            avatar(ui, avatar_letter(row.title.as_str()), colour);
                            // Title, subtitle and badge share one column beside the avatar.
                            ui.vertical(|ui| {
                                let title = egui::RichText::new(&*display(row.title.as_str()));
                                let title = egui::Button::selectable(on, title).frame(false);
                                if ui.add(title).clicked() {
                                    clicked = Some(row.id);
                                }
                                if !row.subtitle.as_str().is_empty() {
                                    ui.label(
                                        egui::RichText::new(&*display(row.subtitle.as_str()))
                                            .small()
                                            .weak(),
                                    );
                                }
                                // A day count only, never a field label or value.
                                if let Some(badge) = row.expiry_badge {
                                    ui.small(messages::expiry_badge_line(badge));
                                }
                                // A count only, never a code.
                                if let Some(left) = row.codes_low {
                                    ui.small(messages::codes_badge_line(left));
                                }
                            });
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        egui::RichText::new(row.updated.as_str()).small().weak(),
                                    );
                                    if let Some(name) = &row.category {
                                        ui.small(name.as_str());
                                    }
                                },
                            );
                        });
                    });
                    if card.response.interact(egui::Sense::click()).clicked() {
                        clicked = Some(row.id);
                    }
                    ui.add_space(5.0);
                }
            });
        // A click on the open item changes nothing; a click on it from a page or a transfer
        // screen brings it back.
        if let Some(id) = clicked
            && (self.selected != Some(id) || self.transfer.is_some())
        {
            go = Some(Go::Item(id));
        }
        go
    }

    /// The failed-save banner with its retry button, above whatever the central panel
    /// shows. Visible while the session is dirty, so no pane hides unsaved changes. Clears
    /// itself once the session is clean. While a job holds the session it stays as it is.
    fn show_save_banner(
        &mut self,
        ui: &mut egui::Ui,
        session: Option<&Session<FsStore>>,
    ) -> Option<Job> {
        let mut job = None;
        if self.save_failed
            && session.is_some_and(Session::is_dirty)
            && let Some(error) = self.save_error
        {
            ui.label(error);
            if ui.button(RETRY_LABEL).clicked() {
                job = Some(Job::Save);
            }
            ui.separator();
        } else if session.is_some_and(|s| !s.is_dirty()) {
            self.save_failed = false;
            self.save_error = None;
        }
        job
    }

    /// The detail pane: the banner and status lines, then the item, the form or a page.
    fn show_detail(
        &mut self,
        ui: &mut egui::Ui,
        session: Option<&Session<FsStore>>,
        now: Duration,
        throttle: &ThrottleStatus,
        io: &mut FieldIo<'_>,
    ) -> (Option<VaultAction>, Option<Go>) {
        let mut job = self.show_save_banner(ui, session);
        let mut change = None;
        let mut go = None;
        if let Some(status) = self.status {
            ui.horizontal_wrapped(|ui| {
                ui.label(status);
                if let Some(id) = self.undo
                    && ui.button(UNDO_LABEL).clicked()
                {
                    job = Some(Job::Restore(id));
                }
            });
            ui.separator();
        }
        match &mut self.mode {
            DetailMode::Empty => {
                if self.totals == (0, 0) && self.section == Section::All {
                    ui.label(messages::VAULT_IS_EMPTY);
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui.add(crate::theme::primary(ui, ADD_FIRST_LABEL)).clicked() {
                            go = Some(Go::New(NewKind::Login));
                        }
                        if ui.button(IMPORT_FIRST_LABEL).clicked() {
                            go = Some(Go::Import);
                        }
                    });
                } else {
                    ui.label(messages::SELECT_OR_ADD);
                }
            }
            DetailMode::Edit(form) => form.show(ui, &self.chips, io),
            DetailMode::View => {
                let (item_job, item_go) = self.show_item(ui, session, now, throttle, io);
                job = job.or(item_job);
                go = item_go;
            }
            DetailMode::Generator(page) => page.show(ui, now, io),
            DetailMode::Settings(page) => match page.show(ui, &self.chips, throttle, io) {
                None => {}
                Some(SettingsAction::Job(settings_job)) => job = Some(settings_job),
                Some(SettingsAction::Backup) => go = Some(Go::Backup),
                Some(SettingsAction::Import) => go = Some(Go::Import),
                Some(SettingsAction::Export) => go = Some(Go::Export),
                Some(SettingsAction::ChangePassword) => go = Some(Go::ChangePassword),
                Some(SettingsAction::DeleteCategory(id)) => {
                    self.confirm = Some(Confirm::DeleteCategory(id));
                }
            },
            DetailMode::Password(page) => match page.show(ui, throttle, io) {
                None => {}
                Some(PasswordAction::Change(current, new)) => {
                    change = Some(VaultAction::ChangePassword(current, new));
                }
                Some(PasswordAction::Backup) => go = Some(Go::Backup),
                Some(PasswordAction::Back) => go = Some(Go::Settings),
            },
        }
        (change.or(job.map(VaultAction::Job)), go)
    }

    /// Checks the form and turns it into an add or update job, with `then` to follow once
    /// it is saved. A failed check keeps the form as it is, with its message.
    fn save_form(&mut self, then: Option<Go>) -> Option<Job> {
        let DetailMode::Edit(form) = &mut self.mode else {
            return None;
        };
        let input = form.build()?;
        let id = form.id;
        self.after_save = then;
        // The values left in the job's own copy; the form wipes as it drops here.
        self.mode = DetailMode::Empty;
        Some(match id {
            Some(id) => Job::Update(id, input),
            None => Job::Add(input),
        })
    }

    /// Sets or clears the line under the Copy buttons (the app's clipboard clear
    /// reports through it).
    pub(crate) fn set_copy_note(&mut self, note: Option<String>) {
        if let DetailMode::Generator(page) = &mut self.mode {
            page.set_copy_note(note);
        } else {
            self.item.set_copy_note(note);
        }
    }

    /// The selected item, read-only (see [`show_item`]).
    fn show_item(
        &mut self,
        ui: &mut egui::Ui,
        session: Option<&Session<FsStore>>,
        now: Duration,
        throttle: &ThrottleStatus,
        io: &mut FieldIo<'_>,
    ) -> (Option<Job>, Option<Go>) {
        let entry = match (self.selected, session) {
            (Some(id), Some(session)) => session.entry(id).ok().map(|entry| (entry, session)),
            _ => None,
        };
        let Some((entry, session)) = entry else {
            ui.label(messages::SELECT_OR_ADD);
            return (None, None);
        };
        let id = entry.id();
        match show_item(ui, entry, session, &mut self.item, now, throttle, io) {
            ItemAction::None => (None, None),
            ItemAction::Job(job) => (Some(job), None),
            ItemAction::Edit => (None, Some(Go::Edit)),
            ItemAction::DeleteForever => {
                self.confirm = Some(Confirm::DeleteForever(id));
                (None, None)
            }
        }
    }
}

/// The frame of the menu and the list, a shade apart from the detail pane.
fn side_frame(ui: &egui::Ui) -> egui::Frame {
    egui::Frame::side_top_panel(ui.style()).fill(crate::theme::side_fill(ui))
}

/// The rows for `found`, with badges counted from `today`. Without a UTC day the rows
/// carry no badge, as the session's expiring filter then matches nothing either.
fn rows_for(
    found: &[ItemSummary<'_>],
    categories: &[Category],
    today: Option<CalendarDate>,
    now: Timestamp,
    utc_offset_secs: i32,
) -> Vec<ItemRow> {
    // The fallback day only lets the rows be built; its badges are dropped below.
    let Some(day) = today.or_else(|| from_unix_secs(0)) else {
        return Vec::new();
    };
    let mut rows = build_rows(found, categories, day, now, utc_offset_secs);
    if today.is_none() {
        for row in &mut rows {
            row.expiry_badge = None;
        }
    }
    rows
}

/// Logins and all other items among `rows`.
fn tally(rows: &[ItemRow]) -> (usize, usize) {
    let logins = rows.iter().filter(|r| r.kind == ItemType::Login).count();
    (logins, rows.len() - logins)
}

/// The list footer: `12 logins, 3 other items`, plus `, 4 shown` while a search is on.
/// The counts are the whole vault's; only `shown` follows the search.
#[must_use]
pub(crate) fn count_line(logins: usize, others: usize, shown: Option<usize>) -> String {
    let mut line = format!(
        "{}, {}",
        messages::login_count(logins),
        messages::other_count(others)
    );
    if let Some(n) = shown {
        line.push_str(&messages::shown_count(n));
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use holm_core::clock::SystemClock;

    #[test]
    fn count_line_plurals_and_shown() {
        assert_eq!(count_line(12, 3, None), "12 logins, 3 other items");
        assert_eq!(count_line(1, 1, None), "1 login, 1 other item");
        assert_eq!(
            count_line(0, 0, Some(0)),
            "0 logins, 0 other items, 0 shown"
        );
        assert_eq!(
            count_line(2, 2, Some(4)),
            "2 logins, 2 other items, 4 shown"
        );
    }

    #[test]
    fn delete_failure_is_the_save_only_when_the_prompt_is_gone_and_dirty() {
        use holm_core::index::BackupPrompt::{AfterPasswordChange, AfterUnlock};
        // Copy removed (note is Done in memory), save failed: dirty.
        assert!(delete_failure_was_the_save(None, true));
        // The copy could not be removed: the prompt is still up.
        assert!(!delete_failure_was_the_save(Some(AfterUnlock), true));
        assert!(!delete_failure_was_the_save(
            Some(AfterPasswordChange),
            false
        ));
        assert!(!delete_failure_was_the_save(None, false));
    }

    #[test]
    fn failed_delete_with_the_copy_still_there_shows_the_backup_error() {
        let session = locked_session();
        let mut view = VaultView::new();
        let err = Err(CoreError::Store(
            holm_core::store::StoreError::NotARegularFile,
        ));
        view.on_done(JobKind::DeleteBackup, &err, None, None, &session);
        assert_eq!(view.backup_error, Some(messages::BACKUP_DELETE_FAILED));
        assert!(!view.save_failed);
    }

    fn locked_session() -> Session<FsStore> {
        let dir = tempfile::tempdir().unwrap();
        Session::new(
            FsStore::new(dir.path().join("holm.vault")),
            Box::new(SystemClock::new()),
        )
    }

    fn typed() -> Returned {
        let input = holm_core::item::ItemInput {
            fields: Vec::new(),
            title: Text::new("Example Mail".to_owned()),
            category: None,
            favourite: false,
            data: holm_core::item::ItemData::Login {
                username: Text::new("ada@example.com".to_owned()),
                password: SecretText::new("EXAMPLE-new-pass".to_owned()),
                urls: Vec::new(),
                notes: SecretText::new(String::new()),
            },
        };
        Returned {
            input,
            phrase_dropped: false,
        }
    }

    fn too_large() -> Result<(), CoreError> {
        Err(CoreError::Vault(VaultError::TooLargeToSave))
    }

    #[test]
    fn too_large_add_keeps_the_typed_form_and_the_message() {
        let session = locked_session();
        let mut view = VaultView::new();
        view.on_done(JobKind::Add, &too_large(), None, Some(typed()), &session);
        assert!(!view.buffers_empty(), "typed values are back in the form");
        assert_eq!(view.secret_char_count(), "EXAMPLE-new-pass".chars().count());
        let DetailMode::Edit(form) = &view.mode else {
            panic!("the form is open");
        };
        assert_eq!(form.error, Some(messages::TOO_LARGE_TO_SAVE));
        assert_eq!(form.id, None);
        assert!(!view.save_failed, "nothing is dirty after an undone change");
    }

    #[test]
    fn too_large_update_keeps_the_typed_form_for_that_item() {
        let session = locked_session();
        let mut view = VaultView::new();
        let id = ItemId::random().unwrap();
        view.selected = Some(id);
        view.on_done(JobKind::Update, &too_large(), None, Some(typed()), &session);
        let DetailMode::Edit(form) = &view.mode else {
            panic!("the form is open");
        };
        assert_eq!(form.id, Some(id));
        assert_eq!(form.error, Some(messages::TOO_LARGE_TO_SAVE));
        assert_eq!(view.secret_char_count(), "EXAMPLE-new-pass".chars().count());
    }

    fn write_failed() -> Result<(), CoreError> {
        Err(CoreError::Store(holm_core::store::StoreError::Io(
            std::io::ErrorKind::StorageFull,
        )))
    }

    #[test]
    fn a_full_vault_gives_the_new_item_back() {
        let session = locked_session();
        let mut view = VaultView::new();
        let full = Err(CoreError::TooManyItems);
        view.on_done(JobKind::Add, &full, None, Some(typed()), &session);
        let DetailMode::Edit(form) = &view.mode else {
            panic!("the form is open");
        };
        assert_eq!(form.error, Some(messages::VAULT_FULL));
        assert_eq!(view.secret_char_count(), "EXAMPLE-new-pass".chars().count());
    }

    #[test]
    fn other_jobs_leave_an_open_form_alone() {
        let session = locked_session();
        for (kind, result) in [
            (JobKind::Save, write_failed()),
            (JobKind::Save, Ok(())),
            (JobKind::Trash, Ok(())),
            (JobKind::Restore, Ok(())),
            (JobKind::Delete, Ok(())),
        ] {
            let mut view = VaultView::new();
            view.on_done(JobKind::Add, &too_large(), None, Some(typed()), &session);
            view.on_done(kind, &result, None, None, &session);
            assert!(matches!(view.mode, DetailMode::Edit(_)), "{kind:?}");
            assert_eq!(view.secret_char_count(), "EXAMPLE-new-pass".chars().count());
        }
    }

    #[test]
    fn password_news_reaches_the_unlock_screen() {
        let session = locked_session();
        let mut view = VaultView::new();
        assert_eq!(view.password_note(), None);
        view.on_done(JobKind::ChangePassword, &Ok(()), None, None, &session);
        view.settle_password(&session);
        assert_eq!(view.password_note(), Some(messages::PASSWORD_CHANGED));

        // Not known to be on disk: that is what the unlock screen says. A later save
        // that works settles it.
        let unsure = Err(CoreError::PasswordChangeUncertain(
            holm_core::store::StoreError::Io(std::io::ErrorKind::Other),
        ));
        view.on_done(JobKind::ChangePassword, &unsure, None, None, &session);
        assert_eq!(view.password_note(), Some(messages::PASSWORD_UNSURE_LOCKED));
        view.settle_password(&session);
        assert!(!view.password_unsure, "nothing waits to be saved");
        assert_eq!(view.password_note(), Some(messages::PASSWORD_CHANGED));
    }
}
