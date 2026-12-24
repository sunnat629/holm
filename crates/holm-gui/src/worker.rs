//! The worker thread: runs Argon2 (create or unlock) off the UI thread.
//!
//! The session moves into one short-lived thread named `holm-work` and comes back in a
//! [`WorkDone`] over a channel, so it always has exactly one owner and no lock is
//! needed. The master password moves in too and is dropped (wiped) on the worker
//! before the answer is sent. If the thread dies without answering (a panic), the
//! sender drops with it, and the UI sees a disconnected channel.

use core::fmt;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::thread;

use holm_core::category::CategoryId;
use holm_core::envelope::VaultError;
use holm_core::error::CoreError;
use holm_core::fields::{CustomField, FieldValue, RecoveryCode, try_field};
use holm_core::import::{ImportBatch, ImportPreview, ImportReport};
use holm_core::item::{ItemData, ItemId, ItemInput};
use holm_core::rules::FieldError;
use holm_core::session::Session;
use holm_core::settings::Settings;
use holm_core::text::{GatedSecret, SecretText, Text};
use holm_crypto::MasterPassword;
use holm_crypto::kdf::KdfParams;
use holm_platform::fs_store::FsStore;
use holm_platform::transfer::{self, TransferError};

/// One piece of work for the worker. `Debug` names the kind only.
pub enum Job {
    /// Create a new vault with this password and these Argon2 costs.
    Create(MasterPassword, KdfParams),
    /// Unlock the vault with this password.
    Unlock(MasterPassword),
    /// Add this item and save. The input moves in and is wiped on the worker.
    Add(ItemInput),
    /// Replace this item's fields, custom fields included, and save.
    Update(ItemId, ItemInput),
    /// Add the item to the favorites or take it out, and save.
    SetFavourite {
        /// The item.
        id: ItemId,
        /// The new flag.
        on: bool,
    },
    /// Move this item to Trash, and save.
    Trash(ItemId),
    /// Take this item out of Trash, and save.
    Restore(ItemId),
    /// Delete this trashed item for good, and save.
    DeleteForever(ItemId),
    /// Delete every trashed item for good, and save.
    EmptyTrash,
    /// Replace the security settings, and save. A weaker setting needs the password,
    /// which is checked on the worker and wiped there.
    UpdateSettings {
        /// The new settings.
        settings: Settings,
        /// The master password, when a setting gets weaker.
        password: Option<MasterPassword>,
    },
    /// Change the master password. Both passwords are wiped on the worker.
    ChangePassword {
        /// The password that opens the vault now.
        current: MasterPassword,
        /// The new password.
        new: MasterPassword,
        /// Argon2 costs for the new keys.
        params: KdfParams,
    },
    /// Add a category with this name, and save.
    AddCategory(Text),
    /// Give a category a new name, and save.
    RenameCategory(CategoryId, Text),
    /// Delete a category, and save. Its items stay, with no category.
    DeleteCategory(CategoryId),
    /// Mark one recovery code used or unused, and save. Only the index changes; no
    /// secret is decrypted or copied.
    SetCodeUsed {
        /// The item.
        id: ItemId,
        /// The position of the recovery codes field.
        position: u8,
        /// The code's index in that field.
        index: u8,
        /// The new flag.
        used: bool,
    },
    /// Delete the migration backup copy after the owner said yes, and save the note.
    DeleteMigrationBackup,
    /// Write the unsaved changes to disk.
    Save,
    /// Read and parse the import file at this path, and preview it. Nothing is added.
    PreviewImport(PathBuf),
    /// Add the rows of a previewed batch and save.
    Import(Box<ImportBatch>),
    /// Check the password, then write the plaintext CSV to a new private file.
    Export {
        /// Where to write. It must not exist.
        path: PathBuf,
        /// The master password, checked on the worker and wiped there.
        password: MasterPassword,
    },
    /// Write an encrypted backup of the vault to a new file.
    Backup {
        /// Where to write. It must not exist.
        path: PathBuf,
    },
    /// Check the password, then hand back a copy of this recovery phrase.
    RevealPhrase {
        /// The recovery phrase item.
        id: ItemId,
        /// The master password, checked on the worker and wiped there.
        password: MasterPassword,
    },
}

impl Job {
    /// Which kind of work this is.
    #[must_use]
    pub fn kind(&self) -> JobKind {
        match self {
            Job::Create(..) => JobKind::Create,
            Job::Unlock(_) => JobKind::Unlock,
            Job::Add(_) => JobKind::Add,
            Job::Update(..) | Job::SetCodeUsed { .. } => JobKind::Update,
            Job::Save => JobKind::Save,
            Job::DeleteMigrationBackup => JobKind::DeleteBackup,
            Job::PreviewImport(_) => JobKind::PreviewImport,
            Job::Import(_) => JobKind::Import,
            Job::Export { .. } => JobKind::Export,
            Job::Backup { .. } => JobKind::Backup,
            Job::RevealPhrase { .. } => JobKind::RevealPhrase,
            Job::SetFavourite { .. } => JobKind::Favourite,
            Job::Trash(_) => JobKind::Trash,
            Job::Restore(_) => JobKind::Restore,
            Job::DeleteForever(_) | Job::EmptyTrash => JobKind::Delete,
            Job::UpdateSettings { .. } => JobKind::Settings,
            Job::ChangePassword { .. } => JobKind::ChangePassword,
            Job::AddCategory(_) | Job::RenameCategory(..) | Job::DeleteCategory(_) => {
                JobKind::Category
            }
        }
    }
}

impl fmt::Debug for Job {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Job::Create(..) | Job::Unlock(_) => {
                write!(f, "Job::{:?}(<password hidden>)", self.kind())
            }
            Job::Add(_) | Job::Update(..) => write!(f, "Job::{:?}(<item hidden>)", self.kind()),
            Job::SetCodeUsed { .. } => write!(f, "Job::SetCodeUsed(<item hidden>)"),
            Job::Save => write!(f, "Job::Save"),
            Job::DeleteMigrationBackup => write!(f, "Job::DeleteMigrationBackup"),
            Job::PreviewImport(_) | Job::Import(_) => {
                write!(f, "Job::{:?}(<file hidden>)", self.kind())
            }
            Job::Export { .. } => write!(f, "Job::Export(<path and password hidden>)"),
            Job::Backup { .. } => write!(f, "Job::Backup(<path hidden>)"),
            Job::RevealPhrase { .. } => write!(f, "Job::RevealPhrase(<password hidden>)"),
            Job::UpdateSettings { .. } | Job::ChangePassword { .. } => {
                write!(f, "Job::{:?}(<password hidden>)", self.kind())
            }
            Job::SetFavourite { .. }
            | Job::Trash(_)
            | Job::Restore(_)
            | Job::DeleteForever(_)
            | Job::EmptyTrash => write!(f, "Job::{:?}(<item hidden>)", self.kind()),
            Job::AddCategory(_) | Job::RenameCategory(..) | Job::DeleteCategory(_) => {
                write!(f, "Job::Category(<name hidden>)")
            }
        }
    }
}

/// The kind of a [`Job`], without its password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobKind {
    /// Creating a vault.
    Create,
    /// Unlocking a vault.
    Unlock,
    /// Adding an item.
    Add,
    /// Updating an item.
    Update,
    /// Saving unsaved changes.
    Save,
    /// Deleting the migration backup copy.
    DeleteBackup,
    /// Reading an import file.
    PreviewImport,
    /// Adding the rows of an import.
    Import,
    /// Writing the export file.
    Export,
    /// Writing the encrypted backup file.
    Backup,
    /// Checking the password to show a recovery phrase.
    RevealPhrase,
    /// Adding an item to the favorites, or taking it out.
    Favourite,
    /// Moving an item to Trash.
    Trash,
    /// Taking an item out of Trash.
    Restore,
    /// Deleting trashed items for good.
    Delete,
    /// Changing the security settings.
    Settings,
    /// Changing the master password.
    ChangePassword,
    /// Adding, renaming or deleting a category.
    Category,
}

impl JobKind {
    /// True for the jobs that change one thing in the open vault besides an item's own
    /// values. A failure there never closes the vault screen.
    #[must_use]
    pub fn is_small_change(self) -> bool {
        matches!(
            self,
            JobKind::Favourite
                | JobKind::Trash
                | JobKind::Restore
                | JobKind::Delete
                | JobKind::Settings
                | JobKind::ChangePassword
                | JobKind::Category
        )
    }

    /// True for the import and export jobs. A failure there is shown on the screen and
    /// never locks the vault.
    #[must_use]
    pub fn is_transfer(self) -> bool {
        matches!(
            self,
            JobKind::PreviewImport | JobKind::Import | JobKind::Export | JobKind::Backup
        )
    }
}

/// How an import or export went. `Debug` shows counts only.
pub enum TransferResult {
    /// The file was read. The batch waits for the user's go-ahead.
    Previewed(Box<ImportBatch>, ImportPreview),
    /// The rows were added.
    Imported(ImportReport),
    /// The export file was written.
    Exported,
    /// The encrypted backup file was written.
    BackedUp,
    /// It did not happen.
    Failed(TransferError),
}

impl fmt::Debug for TransferResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransferResult::Previewed(..) => write!(f, "Previewed"),
            TransferResult::Imported(r) => write!(f, "Imported({})", r.imported),
            TransferResult::Exported => write!(f, "Exported"),
            TransferResult::BackedUp => write!(f, "BackedUp"),
            TransferResult::Failed(e) => write!(f, "Failed({e:?})"),
        }
    }
}

/// The input of an add or update that changed nothing, handed back so the form can be
/// rebuilt. Wipes itself on drop.
pub struct Returned {
    /// The input. A recovery phrase comes back without its words.
    pub input: ItemInput,
    /// Whether the input had words that did not come back, so they must be typed again.
    pub phrase_dropped: bool,
}

/// The worker's answer: the session handed back, and how the work went.
pub struct WorkDone {
    /// The session, unlocked on success.
    pub session: Session<FsStore>,
    /// What the work was.
    pub kind: JobKind,
    /// How it went.
    pub result: Result<(), CoreError>,
    /// The id of the item an add made. Present for an add that returned an id.
    pub added: Option<ItemId>,
    /// The input of an add or update that failed and changed nothing. `None` when it
    /// worked, or when the change is in the open vault and only the save failed.
    pub returned: Option<Returned>,
    /// The outcome of an import or export job. `None` for every other kind.
    pub transfer: Option<TransferResult>,
    /// The recovery phrase a successful reveal hands back. Wipes itself on drop.
    /// `None` for every other kind and for a failed reveal. Never in `Debug`.
    pub phrase: Option<SecretText>,
}

impl fmt::Debug for WorkDone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkDone")
            .field("kind", &self.kind)
            .field("ok", &self.result.is_ok())
            .finish_non_exhaustive()
    }
}

/// How the app starts a job: [`spawn`] in the app, a fake in tests.
pub type Spawner = fn(Session<FsStore>, Job, Box<dyn Fn() + Send>) -> Receiver<WorkDone>;

/// Runs `job` on `session` in a new thread named `holm-work`, and returns the channel
/// its [`WorkDone`] arrives on.
///
/// The password is dropped (and so wiped) on the worker before the answer is sent.
/// `wake` is called after the send, and also when the thread unwinds from a panic, so
/// the UI repaints and sees the answer or the disconnected channel. If the thread
/// cannot be started, the job and the session are dropped and the channel is already
/// disconnected.
pub fn spawn(
    session: Session<FsStore>,
    job: Job,
    wake: impl Fn() + Send + 'static,
) -> Receiver<WorkDone> {
    let (tx, rx) = mpsc::channel();
    let started = thread::Builder::new()
        .name("holm-work".to_owned())
        .spawn(move || {
            // Declared first, so it drops last: `wake` runs after `tx` is gone, on
            // the normal path and when a panic unwinds this thread.
            let _wake = WakeOnDrop(wake);
            let tx = tx;
            let mut session = session;
            let kind = job.kind();
            let mut added = None;
            let mut returned = None;
            let mut transfer = None;
            let mut phrase = None;
            let result = match job {
                Job::Create(password, params) => {
                    let result = session.create(&password, &params);
                    drop(password);
                    result
                }
                Job::Unlock(password) => {
                    let result = session.unlock(&password);
                    drop(password);
                    result
                }
                Job::Add(input) => {
                    let backup = backup_input(&input);
                    let result = session.add_item(input).map(|id| added = Some(id));
                    hand_back(&result, session.is_dirty(), backup, &mut returned);
                    result
                }
                Job::Update(id, input) => {
                    let backup = backup_input(&input);
                    let result = session.update_item_and_fields(id, input);
                    hand_back(&result, session.is_dirty(), backup, &mut returned);
                    result
                }
                Job::SetFavourite { id, on } => session.set_favourite(id, on),
                Job::Trash(id) => session.trash(id),
                Job::Restore(id) => session.restore(id),
                Job::DeleteForever(id) => session.delete_forever(id),
                Job::EmptyTrash => session.empty_trash().map(|_| ()),
                Job::UpdateSettings { settings, password } => {
                    let result = session.update_settings(settings, password.as_ref());
                    drop(password);
                    result
                }
                Job::ChangePassword {
                    current,
                    new,
                    params,
                } => {
                    let result = session.change_password(&current, &new, &params);
                    drop(current);
                    drop(new);
                    result
                }
                Job::AddCategory(name) => session.add_category(name.as_str()).map(|_| ()),
                Job::RenameCategory(id, name) => session.rename_category(id, name.as_str()),
                Job::DeleteCategory(id) => session.delete_category(id).map(|_| ()),
                Job::SetCodeUsed {
                    id,
                    position,
                    index,
                    used,
                } => session.set_code_used(id, position, index, used),
                Job::Save => session.save(),
                Job::DeleteMigrationBackup => session.delete_migration_backup(),
                Job::PreviewImport(path) => {
                    transfer = Some(preview_file(&session, &path));
                    Ok(())
                }
                Job::Import(batch) => {
                    transfer = Some(match session.import(*batch) {
                        Ok(report) => TransferResult::Imported(report),
                        Err(e) => TransferResult::Failed(TransferError::Core(e)),
                    });
                    Ok(())
                }
                Job::Export { path, password } => {
                    transfer = Some(
                        match transfer::export_plain(&mut session, &password, &path) {
                            Ok(_) => TransferResult::Exported,
                            Err(e) => TransferResult::Failed(e),
                        },
                    );
                    drop(password);
                    Ok(())
                }
                Job::Backup { path } => {
                    transfer = Some(match transfer::export_backup(&mut session, &path) {
                        Ok(()) => TransferResult::BackedUp,
                        Err(e) => TransferResult::Failed(e),
                    });
                    Ok(())
                }
                Job::RevealPhrase { id, password } => {
                    // A wrong password counts toward the throttle inside the core.
                    let result = session
                        .reveal_phrase(id, &password)
                        .map(|words| phrase = Some(words));
                    drop(password);
                    result
                }
            };
            // A send fails only if the app is gone; the session then drops here,
            // which wipes an unlocked vault.
            let _ = tx.send(WorkDone {
                session,
                kind,
                result,
                added,
                returned,
                transfer,
                phrase,
            });
        });
    // On a spawn error the closure, and with it `tx`, is already dropped.
    drop(started);
    rx
}

/// Reads and parses the file through the shared flow, then previews it.
fn preview_file(session: &Session<FsStore>, path: &std::path::Path) -> TransferResult {
    let batch = match transfer::read_import(path, None) {
        Ok(b) => b,
        Err(e) => return TransferResult::Failed(e),
    };
    match session.preview_import(&batch) {
        Ok(preview) => TransferResult::Previewed(Box::new(batch), preview),
        Err(e) => TransferResult::Failed(TransferError::Core(e)),
    }
}

/// A zeroizing copy of an input, custom fields included, so it survives core consuming
/// the original. A recovery phrase comes back without its words, because core never hands
/// them out without the password; the rest of the form is kept. `None` when a custom
/// field breaks a field rule, which the form checks before it makes a job.
fn backup_input(input: &ItemInput) -> Option<Returned> {
    let copy = |secret: &SecretText| SecretText::new(secret.expose().to_owned());
    let data = match &input.data {
        ItemData::Login {
            username,
            password,
            urls,
            notes,
        } => ItemData::Login {
            username: username.clone(),
            password: copy(password),
            urls: urls.clone(),
            notes: copy(notes),
        },
        ItemData::CryptoAddress {
            chain,
            address,
            memo,
            notes,
        } => ItemData::CryptoAddress {
            chain: chain.clone(),
            address: copy(address),
            memo: copy(memo),
            notes: copy(notes),
        },
        ItemData::SecureNote { body } => ItemData::SecureNote { body: copy(body) },
        ItemData::RecoveryPhrase { notes, .. } => ItemData::RecoveryPhrase {
            phrase: GatedSecret::new(SecretText::new(String::new())),
            notes: copy(notes),
        },
    };
    let fields = input
        .fields
        .iter()
        .map(copy_field)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    Some(Returned {
        input: ItemInput {
            fields,
            title: input.title.clone(),
            category: input.category,
            favourite: input.favourite,
            data,
        },
        phrase_dropped: matches!(
            &input.data,
            ItemData::RecoveryPhrase { phrase, .. } if !phrase.is_empty()
        ),
    })
}

/// A wiping copy of one custom field. `CustomField` has no `Clone`, so the copy is
/// rebuilt through `try_field`; a secret goes straight into a new `SecretText`.
fn copy_field(field: &CustomField) -> Result<CustomField, FieldError> {
    let value = match field.value() {
        FieldValue::Text(text) => FieldValue::Text(text.clone()),
        FieldValue::Secret(secret) => {
            FieldValue::Secret(SecretText::new(secret.expose().to_owned()))
        }
        FieldValue::MultilineSecret(secret) => {
            FieldValue::MultilineSecret(SecretText::new(secret.expose().to_owned()))
        }
        FieldValue::Date(date) => FieldValue::Date(*date),
        FieldValue::RecoveryCodes(codes) => FieldValue::RecoveryCodes(
            codes
                .iter()
                .map(|code| {
                    RecoveryCode::new(
                        SecretText::new(code.code().expose().to_owned()),
                        code.used(),
                    )
                })
                .collect(),
        ),
    };
    try_field(Text::new(field.label().to_owned()), value, field.expiry())
}

/// Hands the backup back when the change failed and is not in the open vault. In every
/// other case it drops here, and so wipes.
fn hand_back(
    result: &Result<(), CoreError>,
    dirty: bool,
    backup: Option<Returned>,
    returned: &mut Option<Returned>,
) {
    if let Err(e) = result
        && !waits_in_memory(e, dirty)
    {
        *returned = backup;
    }
}

/// Whether a change that failed to save is still in the open vault, waiting for a retry.
/// The core takes a change back only when the vault has no room for it, and refuses a
/// wrong one before it changes anything.
pub(crate) fn waits_in_memory(e: &CoreError, dirty: bool) -> bool {
    dirty
        && match e {
            CoreError::PasswordChangeUncertain(_) => true,
            CoreError::Vault(VaultError::TooLargeToSave) => false,
            CoreError::Store(_)
            | CoreError::Vault(_)
            | CoreError::Body(_)
            | CoreError::MigrationFailed => true,
            _ => false,
        }
}

/// Calls the wake function when dropped.
struct WakeOnDrop<F: Fn()>(F);

impl<F: Fn()> Drop for WakeOnDrop<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use holm_core::clock::SystemClock;

    #[test]
    fn job_debug_hides_the_password() {
        let job = Job::Unlock(MasterPassword::new("EXAMPLE-pw".to_owned()));
        let shown = format!("{job:?}");
        assert_eq!(shown, "Job::Unlock(<password hidden>)");
        let job = Job::Create(
            MasterPassword::new("EXAMPLE-pw".to_owned()),
            KdfParams::FLOOR,
        );
        assert_eq!(format!("{job:?}"), "Job::Create(<password hidden>)");
        let job = Job::RevealPhrase {
            id: ItemId::random().unwrap(),
            password: MasterPassword::new("EXAMPLE-pw".to_owned()),
        };
        assert_eq!(format!("{job:?}"), "Job::RevealPhrase(<password hidden>)");
        assert!(!job.kind().is_transfer());
        let job = Job::ChangePassword {
            current: MasterPassword::new("EXAMPLE-pw".to_owned()),
            new: MasterPassword::new("EXAMPLE-new-pw".to_owned()),
            params: KdfParams::FLOOR,
        };
        assert_eq!(format!("{job:?}"), "Job::ChangePassword(<password hidden>)");
        let job = Job::UpdateSettings {
            settings: Settings::default(),
            password: Some(MasterPassword::new("EXAMPLE-pw".to_owned())),
        };
        assert_eq!(format!("{job:?}"), "Job::Settings(<password hidden>)");
        let job = Job::AddCategory(Text::new("EXAMPLE-name".to_owned()));
        assert_eq!(format!("{job:?}"), "Job::Category(<name hidden>)");
        let job = Job::Trash(ItemId::random().unwrap());
        assert_eq!(format!("{job:?}"), "Job::Trash(<item hidden>)");
    }

    #[test]
    fn worker_hands_the_session_back_and_wakes() {
        let dir = tempfile::tempdir().unwrap();
        let session = Session::new(
            FsStore::new(dir.path().join("holm.vault")),
            Box::new(SystemClock::new()),
        );
        let wakes = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&wakes);
        let rx = spawn(
            session,
            Job::Unlock(MasterPassword::new("EXAMPLE-pw".to_owned())),
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
            },
        );
        let done = rx.recv().unwrap();
        assert_eq!(done.kind, JobKind::Unlock);
        // No file: refused before any Argon2 work.
        assert_eq!(done.result, Err(CoreError::NoVault));
        assert!(!done.session.is_unlocked());
        assert_eq!(
            format!("{done:?}"),
            "WorkDone { kind: Unlock, ok: false, .. }"
        );
        // The thread is gone after the wake, so the channel disconnects.
        assert!(rx.recv().is_err());
        // The wake runs just after the sender drops, so give the thread a moment.
        for _ in 0..500 {
            if wakes.load(Ordering::SeqCst) == 1 {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
    }
    fn login(title: &str) -> ItemInput {
        use holm_core::item::ItemData;
        use holm_core::text::{SecretText, Text};
        ItemInput {
            fields: Vec::new(),
            title: Text::new(title.to_owned()),
            category: None,
            favourite: false,
            data: ItemData::Login {
                username: Text::new("ada@example.com".to_owned()),
                password: SecretText::new("EXAMPLE-pass".to_owned()),
                urls: Vec::new(),
                notes: SecretText::new(String::new()),
            },
        }
    }

    #[test]
    fn backup_input_keeps_custom_fields() {
        use holm_core::fields::{FieldValue, parse_date, try_field};
        use holm_core::text::{SecretText, Text};

        let mut input = login("With fields");
        input.fields = vec![
            try_field(
                Text::new("PIN".to_owned()),
                FieldValue::Secret(SecretText::new("EXAMPLE-field-secret".to_owned())),
                parse_date("2026-11-05"),
            )
            .unwrap(),
            try_field(
                Text::new("SSH private key".to_owned()),
                FieldValue::MultilineSecret(SecretText::new(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\nEXAMPLE\n".to_owned(),
                )),
                None,
            )
            .unwrap(),
            try_field(
                Text::new("Account".to_owned()),
                FieldValue::Text(Text::new("public-note-EXAMPLE".to_owned())),
                None,
            )
            .unwrap(),
            try_field(
                Text::new("Expiry".to_owned()),
                FieldValue::Date(parse_date("2027-01-31").unwrap()),
                None,
            )
            .unwrap(),
        ];

        let backup = backup_input(&input).expect("a login has a backup");
        assert_eq!(backup.input.fields.len(), input.fields.len());
        for (copy, original) in backup.input.fields.iter().zip(&input.fields) {
            assert_eq!(copy.label(), original.label());
            assert_eq!(copy.kind(), original.kind());
            assert_eq!(copy.expiry(), original.expiry());
            let same = match (copy.value(), original.value()) {
                (FieldValue::Text(a), FieldValue::Text(b)) => a.as_str() == b.as_str(),
                (FieldValue::Secret(a), FieldValue::Secret(b))
                | (FieldValue::MultilineSecret(a), FieldValue::MultilineSecret(b)) => {
                    a.expose() == b.expose()
                }
                (FieldValue::Date(a), FieldValue::Date(b)) => a == b,
                _ => false,
            };
            assert!(same, "field {} changed", copy.label());
        }
        assert!(!format!("{:?}", backup.input.fields).contains("EXAMPLE"));
    }

    fn run(session: Session<FsStore>, job: Job) -> WorkDone {
        spawn(session, job, || {}).recv().unwrap()
    }

    #[test]
    fn add_update_and_save_jobs_run_on_the_worker() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Holm").join("holm.vault");
        holm_platform::paths::ensure_vault_dir(&path).unwrap();
        let mut session = Session::new(FsStore::new(path), Box::new(SystemClock::new()));
        let password = MasterPassword::new("correct-Horse-battery-staple-EXAMPLE-9".to_owned());
        session.create(&password, &KdfParams::FLOOR).unwrap();

        let done = run(session, Job::Add(login("First")));
        assert_eq!(done.kind, JobKind::Add);
        assert_eq!(done.result, Ok(()));
        let id = done.added.expect("an add returns the new id");
        assert!(!done.session.is_dirty(), "an add saves");

        let done = run(done.session, Job::Update(id, login("Renamed")));
        assert_eq!(done.kind, JobKind::Update);
        assert_eq!(done.result, Ok(()));
        assert_eq!(done.added, None);
        assert_eq!(done.session.open_item(id).unwrap().title(), "Renamed");

        let done = run(done.session, Job::Save);
        assert_eq!(done.kind, JobKind::Save);
        assert_eq!(done.result, Ok(()));
        assert_eq!(
            format!("{:?}", Job::Add(login("Secret title"))),
            "Job::Add(<item hidden>)"
        );
    }

    #[test]
    fn update_job_keeps_and_sets_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Holm").join("holm.vault");
        holm_platform::paths::ensure_vault_dir(&path).unwrap();
        let mut session = Session::new(FsStore::new(path), Box::new(SystemClock::new()));
        let password = MasterPassword::new("correct-Horse-battery-staple-EXAMPLE-9".to_owned());
        session.create(&password, &KdfParams::FLOOR).unwrap();

        let done = run(session, Job::Add(login("Server")));
        let id = done.added.expect("an add returns the new id");

        // An update sets new custom fields.
        let mut input = login("Server");
        input.fields = vec![
            try_field(
                Text::new("PIN".to_owned()),
                FieldValue::Secret(SecretText::new("EXAMPLE-field-secret".to_owned())),
                None,
            )
            .unwrap(),
        ];
        let done = run(done.session, Job::Update(id, input));
        assert_eq!(done.kind, JobKind::Update);
        assert_eq!(done.result, Ok(()));
        assert!(done.returned.is_none());
        assert!(!done.session.is_dirty(), "the fields are saved");
        {
            let item = done.session.open_item(id).unwrap();
            assert_eq!(item.fields().len(), 1);
            assert_eq!(item.fields()[0].label(), "PIN");
            assert!(matches!(
                item.fields()[0].value(),
                FieldValue::Secret(s) if s.expose() == "EXAMPLE-field-secret"
            ));
        }

        // An edit that sends the stored fields back keeps them.
        let opened = done.session.open_item(id).unwrap();
        let kept = opened
            .fields()
            .iter()
            .map(|f| copy_field(f).unwrap())
            .collect::<Vec<_>>();
        let mut input = login("Renamed");
        input.fields = kept;
        let done = run(done.session, Job::Update(id, input));
        assert_eq!(done.result, Ok(()));
        assert!(!done.session.is_dirty());
        let item = done.session.open_item(id).unwrap();
        assert_eq!(item.title(), "Renamed");
        assert_eq!(item.fields().len(), 1, "an edit never drops a stored field");
        assert!(matches!(
            item.fields()[0].value(),
            FieldValue::Secret(s) if s.expose() == "EXAMPLE-field-secret"
        ));
    }
}
