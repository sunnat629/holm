//! The item form: adds or edits an item of any kind (login, crypto address, recovery
//! phrase, secure note).
//!
//! Title, username, web addresses and chain are plain text fields, held in a zeroizing,
//! fixed-size buffer ([`LineBuf`]) so the editor can never grow it (a growth would leave
//! an unwiped copy behind). Every secret, notes included, goes through the secret field
//! widget and a [`SecretInput`].
//!
//! A stored recovery phrase is never put in the form: the box starts empty, and leaving
//! it empty keeps the stored phrase.
//!
//! Custom fields live in a [`FieldEditor`]. An edit fills it from the stored fields, so
//! saving never drops one; a new item starts with an empty editor and its preset picker.
//!
//! Saving copies the form into an [`ItemInput`] and checks it first. A failed check leaves
//! every typed value where it was.

use core::fmt;
use core::ops::Range;

use eframe::egui;
use egui::text::CharIndex;
use holm_core::category::CategoryId;
use holm_core::item::{Item, ItemData, ItemId, ItemInput, ItemType};
use holm_core::rules::{MAX_LINE_BYTES, MAX_NOTE_BYTES, MAX_URLS};
use holm_core::settings::Settings;
use holm_core::text::{GatedSecret, SecretText, Text};
use zeroize::Zeroizing;

use super::FieldIo;
use super::fields::FieldEditor;
use super::generator::Maker;
use super::vault::CHIP_NONE;
use crate::fonts::display;
use crate::messages;
use crate::secret_input::{ITEM_SECRET_CAP, SecretInput};
use crate::worker::Returned;

/// Label of the title field.
pub(crate) const TITLE_LABEL: &str = "Title";
/// Label of the username field.
pub(crate) const USERNAME_LABEL: &str = "Username";
/// Label of the web address field.
pub(crate) const URL_LABEL: &str = "Web address";
/// Label of the password field.
pub(crate) const PASSWORD_LABEL: &str = "Password";
/// Label of the button that goes back to the saved phrase.
pub(crate) const KEEP_PHRASE_LABEL: &str = "Keep the saved phrase";
/// Label of the button that saves the form.
pub(crate) const SAVE_LABEL: &str = "Save";
/// Label of the cancel button.
pub(crate) const CANCEL_LABEL: &str = "Cancel";
/// Heading of the custom fields section.
pub(crate) const CUSTOM_FIELDS_LABEL: &str = "Custom fields";
/// Label of the category picker.
pub(crate) const CATEGORY_LABEL: &str = "Category";
/// Label of the favourite box.
pub(crate) const FAVOURITE_LABEL: &str = "Favourite";
/// Label of the notes field.
pub(crate) const NOTES_LABEL: &str = "Notes";
/// Label of the button that adds a web address row.
pub(crate) const ADD_URL_LABEL: &str = "Add another web address";
/// Label of the button that removes the web address row above it.
pub(crate) const REMOVE_URL_LABEL: &str = "Remove this web address";
/// Label of the button that fills an empty password field with a strong password.
pub(crate) const MAKE_PASSWORD_LABEL: &str = "Make a strong password";
/// The same button while the password field holds something.
pub(crate) const REPLACE_PASSWORD_LABEL: &str = "Replace with a strong password";
/// Heading of the password maker's choices.
const MAKER_CHOICES_LABEL: &str = "Password choices";
/// Label of the chain field.
pub(crate) const CHAIN_LABEL: &str = "Chain";
/// Hint shown in the empty chain field.
pub(crate) const CHAIN_HINT: &str = "e.g. Bitcoin";
/// Label of the crypto address field.
pub(crate) const ADDRESS_LABEL: &str = "Address";
/// Label of the memo field.
pub(crate) const MEMO_LABEL: &str = "Memo";
/// Label of the recovery phrase field.
pub(crate) const PHRASE_LABEL: &str = "Recovery phrase";
/// Label of the secure note field.
pub(crate) const NOTE_LABEL: &str = "Note";

/// A single-line text buffer that never reallocates and wipes itself on drop.
///
/// Its storage is allocated once at [`MAX_LINE_BYTES`]; input that would not fit is
/// cut off, and control characters are dropped. Because it never grows, no copy of a
/// typed value is left behind in freed memory.
pub(crate) struct LineBuf(Zeroizing<String>);

impl LineBuf {
    /// An empty buffer with its full capacity allocated.
    pub(crate) fn new() -> LineBuf {
        LineBuf(Zeroizing::new(String::with_capacity(MAX_LINE_BYTES)))
    }

    /// A buffer holding `text`, or `None` when it does not fit.
    pub(crate) fn from_text(text: &str) -> Option<LineBuf> {
        let mut buf = LineBuf::new();
        (text.len() <= MAX_LINE_BYTES).then(|| {
            buf.0.push_str(text);
            buf
        })
    }

    /// The content as [`Text`], in a new wiping copy. The buffer keeps its contents.
    pub(crate) fn to_text(&self) -> Text {
        Text::new((*self.0).clone())
    }

    /// Whether the buffer holds nothing.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Byte length of the content.
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// Byte offset of char index `i`, or the end.
    fn byte_at(&self, i: usize) -> usize {
        self.0
            .char_indices()
            .nth(i)
            .map_or(self.0.len(), |(b, _)| b)
    }
}

impl egui::TextBuffer for LineBuf {
    fn is_mutable(&self) -> bool {
        true
    }

    fn as_str(&self) -> &str {
        &self.0
    }

    fn insert_text(&mut self, text: &str, char_index: CharIndex) -> usize {
        let mut at = self.byte_at(char_index.0);
        let mut inserted = 0;
        for c in text.chars().filter(|c| !c.is_control()) {
            if self.0.len() + c.len_utf8() > MAX_LINE_BYTES {
                break;
            }
            self.0.insert(at, c);
            at += c.len_utf8();
            inserted += 1;
        }
        inserted
    }

    fn delete_char_range(&mut self, char_range: Range<CharIndex>) {
        let start = self.byte_at(char_range.start.0);
        let end = self.byte_at(char_range.end.0);
        if start < end {
            self.0.drain(start..end);
        }
    }

    fn type_id(&self) -> core::any::TypeId {
        core::any::TypeId::of::<Self>()
    }
}

/// What the user did with the form this frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FormAction {
    /// Nothing yet.
    None,
    /// Save was pressed.
    Save,
    /// Cancel was pressed.
    Cancel,
}

/// The kind of item a new form creates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NewKind {
    /// A login.
    Login,
    /// A crypto address.
    CryptoAddress,
    /// A recovery phrase.
    RecoveryPhrase,
    /// A secure note.
    SecureNote,
}

impl NewKind {
    /// The core's name for this kind.
    pub(crate) fn item_type(self) -> ItemType {
        match self {
            NewKind::Login => ItemType::Login,
            NewKind::CryptoAddress => ItemType::CryptoAddress,
            NewKind::RecoveryPhrase => ItemType::RecoveryPhrase,
            NewKind::SecureNote => ItemType::SecureNote,
        }
    }
}

/// The kind-specific buffers. Only the buffers of the form's kind exist.
enum Body {
    Login {
        username: LineBuf,
        /// At least one row, so the first web address field always shows.
        urls: Vec<LineBuf>,
        password: SecretInput,
        notes: SecretInput,
    },
    Crypto {
        chain: LineBuf,
        address: SecretInput,
        memo: SecretInput,
        notes: SecretInput,
    },
    Phrase {
        phrase: SecretInput,
        notes: SecretInput,
    },
    Note {
        body: SecretInput,
    },
}

/// An empty notes buffer.
fn blank_notes() -> SecretInput {
    SecretInput::with_multiline_capacity(MAX_NOTE_BYTES)
}

/// A notes buffer holding `text`, or `None` when it does not fit.
fn notes_from(text: &SecretText) -> Option<SecretInput> {
    SecretInput::from_multiline_secret(text.expose(), MAX_NOTE_BYTES)
}

impl Body {
    /// Whether this is a recovery phrase with no words typed.
    fn phrase_is_empty(&self) -> bool {
        matches!(self, Body::Phrase { phrase, .. } if phrase.is_empty())
    }

    fn blank(kind: NewKind) -> Body {
        match kind {
            NewKind::Login => Body::Login {
                username: LineBuf::new(),
                urls: vec![LineBuf::new()],
                password: SecretInput::with_capacity(ITEM_SECRET_CAP),
                notes: blank_notes(),
            },
            NewKind::CryptoAddress => Body::Crypto {
                chain: LineBuf::new(),
                address: SecretInput::with_capacity(MAX_LINE_BYTES),
                memo: SecretInput::with_capacity(MAX_LINE_BYTES),
                notes: blank_notes(),
            },
            NewKind::RecoveryPhrase => Body::Phrase {
                phrase: SecretInput::with_multiline_capacity(ITEM_SECRET_CAP),
                notes: blank_notes(),
            },
            NewKind::SecureNote => Body::Note {
                body: blank_notes(),
            },
        }
    }

    /// The buffers filled from stored or handed back values. `None` when a value does not
    /// fit its buffer. A recovery phrase is gated in the core, so its box starts empty.
    fn from_data(data: &ItemData) -> Option<Body> {
        Some(match data {
            ItemData::Login {
                username,
                password,
                urls,
                notes,
            } => {
                let mut rows = urls
                    .iter()
                    .map(|url| LineBuf::from_text(url.as_str()))
                    .collect::<Option<Vec<_>>>()?;
                if rows.is_empty() {
                    rows.push(LineBuf::new());
                }
                Body::Login {
                    username: LineBuf::from_text(username.as_str())?,
                    urls: rows,
                    password: SecretInput::from_secret(password.expose(), ITEM_SECRET_CAP)?,
                    notes: notes_from(notes)?,
                }
            }
            ItemData::CryptoAddress {
                chain,
                address,
                memo,
                notes,
            } => Body::Crypto {
                chain: LineBuf::from_text(chain.as_str())?,
                address: SecretInput::from_secret(address.expose(), MAX_LINE_BYTES)?,
                memo: SecretInput::from_secret(memo.expose(), MAX_LINE_BYTES)?,
                notes: notes_from(notes)?,
            },
            ItemData::RecoveryPhrase { notes, .. } => Body::Phrase {
                phrase: SecretInput::with_multiline_capacity(ITEM_SECRET_CAP),
                notes: notes_from(notes)?,
            },
            ItemData::SecureNote { body } => Body::Note {
                body: notes_from(body)?,
            },
        })
    }

    /// The values in new wiping copies. Blank web address rows are left out.
    fn to_data(&self) -> ItemData {
        match self {
            Body::Login {
                username,
                urls,
                password,
                notes,
            } => ItemData::Login {
                username: username.to_text(),
                password: password.to_secret_text(),
                urls: urls
                    .iter()
                    .filter(|url| !url.is_empty())
                    .map(LineBuf::to_text)
                    .collect(),
                notes: notes.to_secret_text(),
            },
            Body::Crypto {
                chain,
                address,
                memo,
                notes,
            } => ItemData::CryptoAddress {
                chain: chain.to_text(),
                address: address.to_secret_text(),
                memo: memo.to_secret_text(),
                notes: notes.to_secret_text(),
            },
            Body::Phrase { phrase, notes } => ItemData::RecoveryPhrase {
                phrase: GatedSecret::new(phrase.to_secret_text()),
                notes: notes.to_secret_text(),
            },
            Body::Note { body } => ItemData::SecureNote {
                body: body.to_secret_text(),
            },
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Body::Login {
                username,
                urls,
                password,
                notes,
            } => {
                username.is_empty()
                    && urls.iter().all(LineBuf::is_empty)
                    && password.is_empty()
                    && notes.is_empty()
            }
            Body::Crypto {
                chain,
                address,
                memo,
                notes,
            } => chain.is_empty() && address.is_empty() && memo.is_empty() && notes.is_empty(),
            Body::Phrase { phrase, notes } => phrase.is_empty() && notes.is_empty(),
            Body::Note { body } => body.is_empty(),
        }
    }

    fn secret_char_count(&self) -> usize {
        match self {
            Body::Login {
                password, notes, ..
            } => password.char_count() + notes.char_count(),
            Body::Crypto {
                address,
                memo,
                notes,
                ..
            } => address.char_count() + memo.char_count() + notes.char_count(),
            Body::Phrase { phrase, notes } => phrase.char_count() + notes.char_count(),
            Body::Note { body } => body.char_count(),
        }
    }
}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Body::Login {
                username,
                urls,
                password,
                notes,
            } => f
                .debug_struct("Login")
                .field("username_len", &username.len())
                .field("urls", &urls.len())
                .field("password", password)
                .field("notes", notes)
                .finish(),
            Body::Crypto {
                chain,
                address,
                memo,
                notes,
            } => f
                .debug_struct("Crypto")
                .field("chain_len", &chain.len())
                .field("address", address)
                .field("memo", memo)
                .field("notes", notes)
                .finish(),
            Body::Phrase { phrase, notes } => f
                .debug_struct("Phrase")
                .field("phrase", phrase)
                .field("notes", notes)
                .finish(),
            Body::Note { body } => f.debug_struct("Note").field("body", body).finish(),
        }
    }
}

/// The form. Every buffer wipes itself when the form drops.
pub(crate) struct LoginForm {
    /// The item being edited, or `None` for a new item.
    pub(crate) id: Option<ItemId>,
    /// The item's category.
    category: Option<CategoryId>,
    /// The item's favourite flag.
    favourite: bool,
    /// The custom fields.
    fields: FieldEditor,
    /// The title being typed.
    title: LineBuf,
    /// The buffers of the item's kind.
    body: Body,
    /// The choices for a made password.
    maker: Maker,
    /// Whether the user changed anything that is not saved yet.
    changed: bool,
    /// Whether the notes show as text while typing. Off in a new form, and off again when
    /// the window loses focus.
    show_notes: bool,
    /// Whether a typed phrase was lost in a failed save. The form then does not save
    /// until it is typed again, or the user picks the saved one.
    retype_phrase: bool,
    /// The fixed line for the last problem.
    pub(crate) error: Option<&'static str>,
}

impl fmt::Debug for LoginForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginForm")
            .field("editing", &self.id.is_some())
            .field("title_len", &self.title.len())
            .field("body", &self.body)
            .field("fields", &self.fields)
            .field("error", &self.error)
            .finish()
    }
}

impl LoginForm {
    /// An empty form for a new item of `kind`, already in `category`. The field editor is
    /// empty, so its preset picker shows.
    pub(crate) fn new_blank(
        kind: NewKind,
        category: Option<CategoryId>,
        settings: Option<&Settings>,
    ) -> LoginForm {
        LoginForm {
            id: None,
            category,
            favourite: false,
            fields: FieldEditor::new(),
            title: LineBuf::new(),
            body: Body::blank(kind),
            maker: Maker::new(settings),
            changed: false,
            show_notes: false,
            retype_phrase: false,
            error: None,
        }
    }

    /// A form filled from a stored item. `None` when one of its values (custom fields
    /// included) does not fit a buffer (the caller then shows the item read-only: nothing
    /// is cut off, and nothing changed is ever saved).
    pub(crate) fn from_item(item: &Item, settings: Option<&Settings>) -> Option<LoginForm> {
        Some(LoginForm {
            id: Some(item.id()),
            category: item.category(),
            favourite: item.favourite(),
            fields: FieldEditor::from_fields(item.fields())?,
            title: LineBuf::from_text(item.title())?,
            body: Body::from_data(item.data())?,
            maker: Maker::new(settings),
            changed: false,
            show_notes: false,
            retype_phrase: false,
            error: None,
        })
    }

    /// Refills a form from an input the worker handed back, and shows `error`. The typed
    /// values are still unsaved. `None` when a value does not fit; it came out of these
    /// same buffers, so that does not happen, and nothing is ever cut off or dropped
    /// quietly.
    pub(crate) fn from_input(
        id: Option<ItemId>,
        returned: &Returned,
        settings: Option<&Settings>,
        error: &'static str,
    ) -> Option<LoginForm> {
        let input = &returned.input;
        Some(LoginForm {
            id,
            show_notes: false,
            retype_phrase: returned.phrase_dropped,
            category: input.category,
            favourite: input.favourite,
            fields: FieldEditor::from_fields(&input.fields)?,
            title: LineBuf::from_text(input.title.as_str())?,
            body: Body::from_data(&input.data)?,
            maker: Maker::new(settings),
            changed: true,
            error: Some(error),
        })
    }

    /// The form as a checked [`ItemInput`], in new wiping copies. On a broken rule the
    /// form keeps every value and shows the rule's line, and nothing comes back.
    pub(crate) fn build(&mut self) -> Option<ItemInput> {
        // An empty phrase means "keep the saved one", which is not what was typed.
        if self.retype_phrase && self.body.phrase_is_empty() {
            self.error = Some(messages::PHRASE_RETYPE);
            return None;
        }
        // The field editor shows its own line for a broken rule.
        let fields = self.fields.build().ok()?;
        let input = ItemInput {
            fields,
            title: self.title.to_text(),
            category: self.category,
            favourite: self.favourite,
            data: self.body.to_data(),
        };
        let checked = if self.id.is_some() {
            input.validate_for_update()
        } else {
            input.validate()
        };
        match checked {
            Ok(()) => Some(input),
            Err(e) => {
                self.error = Some(messages::field_error(&e));
                None
            }
        }
    }

    /// Whether closing the form would lose something the user typed or picked. A new form
    /// that is empty again has nothing to lose.
    pub(crate) fn has_unsaved(&self) -> bool {
        self.changed && (self.id.is_some() || !self.buffers_empty())
    }

    /// Whether every buffer is empty, custom fields included.
    pub(crate) fn buffers_empty(&self) -> bool {
        self.title.is_empty() && self.body.is_empty() && self.fields.is_empty()
    }

    /// Characters held by the secret buffers and the custom secret values.
    pub(crate) fn secret_char_count(&self) -> usize {
        self.body.secret_char_count() + self.fields.secret_char_count()
    }

    /// The form's heading: what it adds or edits.
    fn heading(&self) -> &'static str {
        match (self.id.is_some(), &self.body) {
            (true, Body::Login { .. }) => "Edit login",
            (true, Body::Crypto { .. }) => "Edit crypto address",
            (true, Body::Phrase { .. }) => "Edit recovery phrase",
            (true, Body::Note { .. }) => "Edit secure note",
            (false, Body::Login { .. }) => "New login",
            (false, Body::Crypto { .. }) => "New crypto address",
            (false, Body::Phrase { .. }) => "New recovery phrase",
            (false, Body::Note { .. }) => "New secure note",
        }
    }

    /// Hides shown notes when the window loses focus. They stay hidden when it is back.
    pub(crate) fn tick(&mut self, focused: bool) {
        self.show_notes &= focused;
    }

    /// Draws the form's fields. `categories` fills the picker. Save and Cancel are in
    /// [`show_footer`](LoginForm::show_footer).
    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        categories: &[(CategoryId, Text)],
        io: &mut FieldIo<'_>,
    ) {
        ui.heading(self.heading());
        ui.add_space(8.0);
        let mut touched = false;
        let mut refused = None;
        touched |= line_field(ui, io, TITLE_LABEL, &mut self.title);
        let editing = self.id.is_some();
        match &mut self.body {
            Body::Login {
                username,
                urls,
                password,
                notes,
            } => {
                touched |= line_field(ui, io, USERNAME_LABEL, username);
                ui.add_space(4.0);
                touched |= io
                    .secret_field(ui, "login-password", PASSWORD_LABEL, password, &mut refused)
                    .changed;
                touched |= password_maker(ui, &mut self.maker, password, &mut refused);
                touched |= url_rows(ui, io, urls);
                touched |= notes_area(ui, io, notes, &mut self.show_notes, &mut refused);
            }
            Body::Crypto {
                chain,
                address,
                memo,
                notes,
            } => {
                touched |= line_field_hint(ui, io, CHAIN_LABEL, CHAIN_HINT, chain);
                touched |= io
                    .secret_field(ui, "crypto-address", ADDRESS_LABEL, address, &mut refused)
                    .changed;
                touched |= io
                    .secret_field(ui, "crypto-memo", MEMO_LABEL, memo, &mut refused)
                    .changed;
                touched |= notes_area(ui, io, notes, &mut self.show_notes, &mut refused);
            }
            Body::Phrase { phrase, notes } => {
                touched |= io
                    .secret_area(ui, "phrase-text", PHRASE_LABEL, phrase, &mut refused)
                    .changed;
                if self.retype_phrase && phrase.is_empty() {
                    ui.label(messages::PHRASE_RETYPE);
                    if editing && ui.button(KEEP_PHRASE_LABEL).clicked() {
                        self.retype_phrase = false;
                        touched = true;
                    }
                } else if editing {
                    ui.label(messages::PHRASE_KEPT);
                }
                touched |= notes_area(ui, io, notes, &mut self.show_notes, &mut refused);
            }
            Body::Note { body } => {
                touched |= io
                    .notes_area(
                        ui,
                        "note-body",
                        NOTE_LABEL,
                        body,
                        &mut self.show_notes,
                        &mut refused,
                    )
                    .changed;
            }
        }
        ui.add_space(4.0);
        touched |= category_picker(ui, categories, &mut self.category);
        touched |= ui.checkbox(&mut self.favourite, FAVOURITE_LABEL).changed();
        ui.add_space(8.0);
        ui.label(CUSTOM_FIELDS_LABEL);
        touched |= self.fields.show(ui, io);
        if touched {
            self.changed = true;
            self.error = None;
        }
        if refused.is_some() {
            self.error = refused;
        }
    }

    /// Draws what stays under the form while it scrolls, so it is always in sight: the
    /// fixed line for a field that breaks a rule, Save and Cancel.
    pub(crate) fn show_footer(&mut self, ui: &mut egui::Ui) -> FormAction {
        let mut action = FormAction::None;
        if let Some(error) = self.error {
            ui.colored_label(ui.visuals().error_fg_color, error);
        }
        ui.horizontal(|ui| {
            if ui.add(crate::theme::primary(ui, SAVE_LABEL)).clicked() {
                action = FormAction::Save;
            }
            if ui.button(CANCEL_LABEL).clicked() {
                action = FormAction::Cancel;
            }
        });
        action
    }

    /// The room [`show_footer`](LoginForm::show_footer) needs, in points.
    pub(crate) fn footer_height(&self, ui: &egui::Ui) -> f32 {
        let gap = ui.spacing().item_spacing.y;
        let row = ui.spacing().interact_size.y + gap;
        // The longest line can take two rows in a narrow pane.
        let error = match self.error {
            Some(_) => 2.0 * ui.text_style_height(&egui::TextStyle::Body) + gap,
            None => 0.0,
        };
        row + error + 3.0 * gap
    }
}

/// The button that fills `password` with a strong one, and the choices for it. Returns
/// whether the password changed.
fn password_maker(
    ui: &mut egui::Ui,
    maker: &mut Maker,
    password: &mut SecretInput,
    refused: &mut Option<&'static str>,
) -> bool {
    let mut changed = false;
    let label = if password.is_empty() {
        MAKE_PASSWORD_LABEL
    } else {
        REPLACE_PASSWORD_LABEL
    };
    if ui.button(label).clicked() {
        match maker.make() {
            // The longest made password is far below the buffer's cap.
            Ok(made) => match SecretInput::from_secret(made.expose(), ITEM_SECRET_CAP) {
                Some(filled) => {
                    *password = filled;
                    changed = true;
                }
                None => *refused = Some(messages::MAKER_FAILED),
            },
            Err(line) => *refused = Some(line),
        }
    }
    egui::CollapsingHeader::new(MAKER_CHOICES_LABEL)
        .id_salt("password-choices")
        .show(ui, |ui| maker.show(ui));
    changed
}

/// The web address rows, with a button to add one and, past the first, one to remove it.
/// Returns whether anything changed.
fn url_rows(ui: &mut egui::Ui, io: &mut FieldIo<'_>, urls: &mut Vec<LineBuf>) -> bool {
    let mut changed = false;
    let mut remove = None;
    for (i, url) in urls.iter_mut().enumerate() {
        ui.push_id(("web-address", i), |ui| {
            changed |= line_field(ui, io, URL_LABEL, url);
            if i > 0 && ui.button(REMOVE_URL_LABEL).clicked() {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        urls.remove(i);
        changed = true;
    }
    // Another row only once the last one is used, so blank rows never pile up.
    let room = urls.len() < MAX_URLS && urls.last().is_some_and(|url| !url.is_empty());
    if room && ui.button(ADD_URL_LABEL).clicked() {
        urls.push(LineBuf::new());
    }
    changed
}

/// The notes field. Returns whether the notes changed.
fn notes_area(
    ui: &mut egui::Ui,
    io: &mut FieldIo<'_>,
    notes: &mut SecretInput,
    show: &mut bool,
    refused: &mut Option<&'static str>,
) -> bool {
    io.notes_area(ui, "item-notes", NOTES_LABEL, notes, show, refused)
        .changed
}

/// The category picker. Returns whether the category changed.
fn category_picker(
    ui: &mut egui::Ui,
    categories: &[(CategoryId, Text)],
    picked: &mut Option<CategoryId>,
) -> bool {
    let before = *picked;
    let current = categories
        .iter()
        .find(|(id, _)| Some(*id) == before)
        .map_or(CHIP_NONE, |(_, name)| name.as_str());
    egui::ComboBox::from_label(CATEGORY_LABEL)
        .selected_text(&*display(current))
        .show_ui(ui, |ui| {
            ui.selectable_value(picked, None, CHIP_NONE);
            for (id, name) in categories {
                ui.selectable_value(picked, Some(*id), &*display(name.as_str()));
            }
        });
    *picked != before
}

/// One labelled single-line field. Notes its focus in `io` (a Cmd+V then pastes into it
/// through `HolmApp`'s `raw_input_hook`). Returns whether the text changed.
pub(crate) fn line_field(
    ui: &mut egui::Ui,
    io: &mut FieldIo<'_>,
    label: &'static str,
    buf: &mut LineBuf,
) -> bool {
    line_field_inner(ui, io, label, None, buf).changed()
}

/// Like [`line_field`], with `hint` shown while the field is empty.
pub(crate) fn line_field_hint(
    ui: &mut egui::Ui,
    io: &mut FieldIo<'_>,
    label: &'static str,
    hint: &'static str,
    buf: &mut LineBuf,
) -> bool {
    line_field_inner(ui, io, label, Some(hint), buf).changed()
}

/// Shared body of [`line_field`] and [`line_field_hint`]. The response is the box's.
pub(crate) fn line_field_inner(
    ui: &mut egui::Ui,
    io: &mut FieldIo<'_>,
    label: &'static str,
    hint: Option<&'static str>,
    buf: &mut LineBuf,
) -> egui::Response {
    let label_id = ui.label(label).id;
    let mut edit = egui::TextEdit::singleline(buf)
        .char_limit(MAX_LINE_BYTES / 4)
        .desired_width(320.0);
    if let Some(hint) = hint {
        edit = edit.hint_text(hint);
    }
    let response = ui.add(edit).labelled_by(label_id);
    io.note_plain(response.has_focus());
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::TextBuffer as _;
    use holm_core::clock::SystemClock;
    use holm_core::fields::{CustomField, FieldValue, try_field};
    use holm_core::session::Session;
    use holm_crypto::MasterPassword;
    use holm_crypto::kdf::KdfParams;
    use holm_platform::fs_store::FsStore;

    fn blank(kind: NewKind) -> LoginForm {
        LoginForm::new_blank(kind, None, None)
    }

    fn put(buf: &mut LineBuf, text: &str) {
        buf.insert_text(text, CharIndex(0));
    }

    /// A form of `kind` with every field of its body filled.
    fn filled(kind: NewKind) -> LoginForm {
        let mut form = blank(kind);
        put(&mut form.title, "Example Title");
        match &mut form.body {
            Body::Login {
                username,
                urls,
                password,
                notes,
            } => {
                put(username, "ada@example.com");
                put(&mut urls[0], "https://mail.example.com");
                password.push_str("EXAMPLE-zq9-pass");
                notes.push_str("EXAMPLE line 1\nline 2");
            }
            Body::Crypto {
                chain,
                address,
                memo,
                notes,
            } => {
                put(chain, "Bitcoin");
                address.push_str("EXAMPLE-addr");
                memo.push_str("42");
                notes.push_str("EXAMPLE wallet note");
            }
            Body::Phrase { phrase, notes } => {
                phrase.push_str("EXAMPLE one two");
                notes.push_str("EXAMPLE phrase note");
            }
            Body::Note { body } => body.push_str("EXAMPLE note body"),
        }
        form.changed = true;
        form
    }

    fn open_session() -> (tempfile::TempDir, Session<FsStore>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Holm").join("holm.vault");
        holm_platform::paths::ensure_vault_dir(&path).unwrap();
        let mut session = Session::new(FsStore::new(path), Box::new(SystemClock::new()));
        let password = MasterPassword::new("correct-Horse-battery-staple-EXAMPLE-9".to_owned());
        session.create(&password, &KdfParams::FLOOR).unwrap();
        (dir, session)
    }

    fn secret_field(label: &str, value: &str) -> CustomField {
        try_field(
            Text::new(label.to_owned()),
            FieldValue::Secret(SecretText::new(value.to_owned())),
            None,
        )
        .unwrap()
    }

    #[test]
    fn build_copies_a_login_and_keeps_the_form() {
        let mut form = filled(NewKind::Login);
        let Body::Login { urls, .. } = &mut form.body else {
            panic!("a login form");
        };
        urls.push(LineBuf::from_text("https://second.example.com").unwrap());
        urls.push(LineBuf::new());
        let before = form.secret_char_count();
        let input = form.build().expect("a valid login");
        assert_eq!(
            form.secret_char_count(),
            before,
            "the form keeps its values"
        );
        assert_eq!(input.title.as_str(), "Example Title");
        let ItemData::Login {
            username,
            password,
            urls,
            notes,
        } = input.data
        else {
            panic!("a login");
        };
        assert_eq!(username.as_str(), "ada@example.com");
        assert_eq!(password.expose(), "EXAMPLE-zq9-pass");
        let urls: Vec<&str> = urls.iter().map(Text::as_str).collect();
        assert_eq!(
            urls,
            ["https://mail.example.com", "https://second.example.com"],
            "blank rows are left out"
        );
        assert_eq!(notes.expose(), "EXAMPLE line 1\nline 2");
    }

    #[test]
    fn blank_url_means_no_url() {
        let mut form = blank(NewKind::Login);
        put(&mut form.title, "Example");
        let input = form.build().expect("only a title is needed");
        let ItemData::Login { urls, .. } = input.data else {
            panic!("a login");
        };
        assert!(urls.is_empty());
    }

    #[test]
    fn build_makes_every_other_kind() {
        let input = filled(NewKind::CryptoAddress).build().expect("valid");
        let ItemData::CryptoAddress {
            chain,
            address,
            memo,
            notes,
        } = &input.data
        else {
            panic!("a crypto address");
        };
        assert_eq!(chain.as_str(), "Bitcoin");
        assert_eq!(address.expose(), "EXAMPLE-addr");
        assert_eq!(memo.expose(), "42");
        assert_eq!(notes.expose(), "EXAMPLE wallet note");

        let input = filled(NewKind::RecoveryPhrase).build().expect("valid");
        let ItemData::RecoveryPhrase { phrase, notes } = &input.data else {
            panic!("a recovery phrase");
        };
        assert!(!phrase.is_empty());
        assert_eq!(notes.expose(), "EXAMPLE phrase note");

        let input = filled(NewKind::SecureNote).build().expect("valid");
        let ItemData::SecureNote { body } = &input.data else {
            panic!("a secure note");
        };
        assert_eq!(body.expose(), "EXAMPLE note body");
    }

    #[test]
    fn a_failed_check_loses_nothing_typed() {
        for kind in [
            NewKind::Login,
            NewKind::CryptoAddress,
            NewKind::RecoveryPhrase,
            NewKind::SecureNote,
        ] {
            let mut form = filled(kind);
            form.title = LineBuf::new();
            let before = form.secret_char_count();
            assert!(before > 0);
            assert!(form.build().is_none(), "{kind:?} needs a title");
            assert_eq!(form.error, Some(messages::TITLE_EMPTY));
            assert_eq!(form.secret_char_count(), before, "{kind:?}");
            assert!(form.has_unsaved());
        }
    }

    #[test]
    fn an_empty_phrase_is_refused_for_a_new_item_only() {
        let mut form = blank(NewKind::RecoveryPhrase);
        put(&mut form.title, "Example");
        assert!(form.build().is_none());
        assert_eq!(form.error, Some(messages::FIELD_EMPTY));
        form.id = Some(ItemId::random().unwrap());
        assert!(form.build().is_some(), "an edit keeps the stored phrase");
    }

    #[test]
    fn only_real_changes_count_as_unsaved() {
        let mut form = blank(NewKind::Login);
        assert!(!form.has_unsaved());
        form.changed = true;
        assert!(!form.has_unsaved(), "typed, then deleted again");
        put(&mut form.title, "Example");
        assert!(form.has_unsaved());
        form.changed = false;
        assert!(!form.has_unsaved(), "filled from the vault");
    }

    #[test]
    fn line_buf_never_grows_past_its_cap() {
        let mut buf = LineBuf::new();
        let before = buf.0.as_ptr();
        let long = "a".repeat(MAX_LINE_BYTES + 50);
        let n = buf.insert_text(&long, CharIndex(0));
        assert_eq!(n, MAX_LINE_BYTES);
        assert_eq!(buf.len(), MAX_LINE_BYTES);
        assert_eq!(buf.0.as_ptr(), before, "no reallocation");
        assert_eq!(buf.insert_text("é", CharIndex(0)), 0, "full");
    }

    #[test]
    fn line_buf_drops_control_chars_and_edits_by_char() {
        let mut buf = LineBuf::new();
        assert_eq!(buf.insert_text("a\nb\tc", CharIndex(0)), 3);
        assert_eq!(buf.as_str(), "abc");
        buf.insert_text("é", CharIndex(1));
        assert_eq!(buf.as_str(), "aébc");
        buf.delete_char_range(CharIndex(1)..CharIndex(3));
        assert_eq!(buf.as_str(), "ac");
    }

    #[test]
    fn debug_shows_lengths_only() {
        for kind in [
            NewKind::Login,
            NewKind::CryptoAddress,
            NewKind::RecoveryPhrase,
            NewKind::SecureNote,
        ] {
            let shown = format!("{:?}", filled(kind));
            for typed in [
                "Example Title",
                "ada@",
                "mail.example",
                "EXAMPLE",
                "Bitcoin",
            ] {
                assert!(!shown.contains(typed), "{shown}");
            }
            assert!(shown.contains("title_len"));
        }
    }

    fn returned(input: ItemInput, phrase_dropped: bool) -> Returned {
        Returned {
            input,
            phrase_dropped,
        }
    }

    #[test]
    fn from_input_restores_every_kind_with_its_error() {
        for kind in [NewKind::Login, NewKind::CryptoAddress, NewKind::SecureNote] {
            let mut form = filled(kind);
            let input = form.build().expect("valid");
            let back = LoginForm::from_input(None, &returned(input, false), None, "Add a title.")
                .expect("fits");
            assert_eq!(back.title.as_str(), "Example Title");
            assert_eq!(back.error, Some("Add a title."));
            assert_eq!(back.secret_char_count(), form.secret_char_count());
            assert!(back.has_unsaved(), "still not saved");
        }
        // The phrase never comes back out of the core; its notes do.
        let input = filled(NewKind::RecoveryPhrase).build().expect("valid");
        let id = Some(ItemId::random().unwrap());
        let mut back = LoginForm::from_input(id, &returned(input, true), None, "x").expect("fits");
        // An empty box would mean "keep the saved phrase", so it does not save.
        assert!(back.build().is_none());
        assert_eq!(back.error, Some(messages::PHRASE_RETYPE));
        let Body::Phrase { phrase, notes } = &back.body else {
            panic!("the kind is kept");
        };
        assert!(phrase.is_empty());
        assert_eq!(notes.char_count(), "EXAMPLE phrase note".chars().count());
    }

    #[test]
    fn an_edit_keeps_everything_it_does_not_change() {
        let (_dir, mut session) = open_session();
        let category = session.add_category("Example").unwrap();
        for kind in [
            NewKind::Login,
            NewKind::CryptoAddress,
            NewKind::RecoveryPhrase,
            NewKind::SecureNote,
        ] {
            let mut form = filled(kind);
            form.category = Some(category);
            form.favourite = true;
            let id = session.add_item(form.build().expect("valid")).unwrap();
            session
                .set_custom_fields(id, vec![secret_field("PIN", "EXAMPLE-s\u{e9}cret 42!")])
                .unwrap();

            let mut form =
                LoginForm::from_item(&session.open_item(id).unwrap(), None).expect("fits");
            assert!(!form.has_unsaved(), "nothing typed yet");
            assert!(!format!("{form:?}").contains("EXAMPLE"));
            let mut input = form.build().expect("a stored item is valid");
            assert_eq!(input.fields.len(), 1, "an edit never drops a stored field");
            let fields = core::mem::take(&mut input.fields);
            session.update_item(id, input).unwrap();
            session.set_custom_fields(id, fields).unwrap();

            let item = session.open_item(id).unwrap();
            assert_eq!(item.title(), "Example Title");
            assert!(item.favourite());
            assert_eq!(item.category(), Some(category));
            assert!(matches!(
                item.fields()[0].value(),
                FieldValue::Secret(s) if s.expose() == "EXAMPLE-s\u{e9}cret 42!"
            ));
            match item.data() {
                ItemData::Login { notes, urls, .. } => {
                    assert_eq!(notes.expose(), "EXAMPLE line 1\nline 2");
                    assert_eq!(urls.len(), 1);
                }
                ItemData::CryptoAddress { address, .. } => {
                    assert_eq!(address.expose(), "EXAMPLE-addr");
                }
                ItemData::RecoveryPhrase { .. } => {
                    let password =
                        MasterPassword::new("correct-Horse-battery-staple-EXAMPLE-9".to_owned());
                    let words = session.reveal_phrase(id, &password).unwrap();
                    assert_eq!(words.expose(), "EXAMPLE one two", "the phrase is kept");
                }
                ItemData::SecureNote { body } => assert_eq!(body.expose(), "EXAMPLE note body"),
            }
        }
    }

    #[test]
    fn new_item_shows_preset() {
        let form = blank(NewKind::Login);
        assert!(form.fields.is_empty());
        assert!(form.fields.shows_preset());
        assert!(form.buffers_empty());
        assert_eq!(form.secret_char_count(), 0);
    }
}
