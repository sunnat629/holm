#![cfg(target_os = "macos")]
//! The everyday paths of the open vault: typed changes that are never lost, Trash and
//! its two ways out, editing every kind of item, the password generator, Settings, the
//! master password and the categories. Driven headless through the whole app. Every
//! secret here is fake and contains `EXAMPLE`; no other text on screen does.

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::Duration;

use common::{
    FakeClipboard, FakeWindow, OTHER_PASSWORD, PASSWORD, TestClock, harness, harness_with_window,
    make_vault, run_until, test_app, test_app_with_clipboard, vault_path,
};
use eframe::egui::{Event, Key, Modifiers, PointerButton, Shape, accesskit::Role};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use holm_core::clock::SystemClock;
use holm_core::error::CoreError;
use holm_core::item::{Item, ItemData, ItemInput};
use holm_core::search::{Query, View};
use holm_core::session::Session;
use holm_core::text::{GatedSecret, SecretText, Text};
use holm_crypto::MasterPassword;
use holm_gui::app::{HolmApp, ScreenKind};
use holm_gui::messages;
use holm_gui::worker::{self, Job, WorkDone};
use holm_platform::fs_store::FsStore;

const WAIT: Duration = Duration::from_secs(30);
const LOGIN: &str = "Example Mail";
const WALLET: &str = "Example Wallet";
const PHRASE: &str = "Example Phrase";
const NOTE: &str = "Example Note";
const WORDS: &str = "EXAMPLE alpha bravo";
const NOTES: &str = "EXAMPLE-notes";
/// A longer auto-lock time than a new vault has: a weaker setting.
const LONGER: &str = "30 minutes";
/// A shorter one: a stricter setting.
const SHORTER: &str = "2 minutes";

type App = Harness<'static, HolmApp>;

fn secret(s: &str) -> SecretText {
    SecretText::new(s.to_owned())
}

fn text(s: &str) -> Text {
    Text::new(s.to_owned())
}

/// The vault under `dir`, opened through the core with `password`.
fn session(dir: &Path, password: &str) -> Result<Session<FsStore>, CoreError> {
    let mut session = Session::new(FsStore::new(vault_path(dir)), Box::new(SystemClock::new()));
    session.unlock(&MasterPassword::new(password.to_owned()))?;
    Ok(session)
}

/// A vault in `dir` with one item of each kind.
fn seed(dir: &Path) {
    make_vault(dir, PASSWORD);
    let mut session = session(dir, PASSWORD).unwrap();
    let items = [
        (
            LOGIN,
            ItemData::Login {
                username: text("ada"),
                password: secret("EXAMPLE-pass"),
                urls: vec![text("https://one.test"), text("https://two.test")],
                notes: secret(NOTES),
            },
        ),
        (
            WALLET,
            ItemData::CryptoAddress {
                chain: text("Test chain"),
                address: secret("EXAMPLE-addr"),
                memo: secret("EXAMPLE-memo"),
                notes: secret(NOTES),
            },
        ),
        (
            PHRASE,
            ItemData::RecoveryPhrase {
                phrase: GatedSecret::new(secret(WORDS)),
                notes: secret(NOTES),
            },
        ),
        (
            NOTE,
            ItemData::SecureNote {
                body: secret("EXAMPLE-body"),
            },
        ),
    ];
    for (title, data) in items {
        session
            .add_item(ItemInput {
                title: text(title),
                category: None,
                favourite: false,
                data,
                fields: Vec::new(),
            })
            .unwrap();
    }
}

fn vault_screen(app: &HolmApp) -> bool {
    app.screen_kind() == ScreenKind::Vault
}

fn type_into(harness: &mut App, label: &str, value: &str) {
    harness.get_by_label(label).scroll_to_me();
    harness.run();
    harness.get_by_label(label).click();
    harness.run();
    harness.event(Event::Text(value.to_owned()));
    harness.run();
}

fn unlock(dir: &Path) -> (App, TestClock, FakeClipboard) {
    let fake = FakeClipboard::default();
    let (app, clock) = test_app_with_clipboard(dir, Box::new(fake.clone()));
    let mut harness = harness(app);
    harness.run();
    type_into(&mut harness, "Master password", PASSWORD);
    harness.key_press(Key::Enter);
    settle(&mut harness);
    (harness, clock, fake)
}

/// The seeded vault, unlocked.
fn open(dir: &Path) -> (App, TestClock, FakeClipboard) {
    seed(dir);
    unlock(dir)
}

/// Waits for a job, if one runs, and draws the vault again.
fn settle(harness: &mut App) {
    harness.step();
    run_until(harness, vault_screen, WAIT);
    harness.run();
}

fn click(harness: &mut App, label: &str) {
    harness.get_all_by_label(label).next().unwrap().click();
    settle(harness);
}

fn count(harness: &App, label: &str) -> usize {
    harness.query_all_by_label(label).count()
}

fn shows(harness: &App, label: &str) -> bool {
    count(harness, label) > 0
}

/// Whether any accessibility node carries `needle`.
fn in_nodes(harness: &App, needle: &str) -> bool {
    harness.root().children_recursive().any(|node| {
        let access = node.accesskit_node();
        [access.label(), access.value(), access.description()]
            .iter()
            .flatten()
            .any(|t| t.contains(needle))
    })
}

fn painted(harness: &App, needle: &str) -> bool {
    fn has(shape: &Shape, needle: &str) -> bool {
        match shape {
            Shape::Text(t) => t.galley.text().contains(needle),
            Shape::Vec(shapes) => shapes.iter().any(|s| has(s, needle)),
            _ => false,
        }
    }
    harness
        .output()
        .shapes
        .iter()
        .any(|c| has(&c.shape, needle))
}

/// The item titled `title` on disk, Trash included.
fn on_disk(dir: &Path, title: &str) -> Option<Item> {
    let session = session(dir, PASSWORD).unwrap();
    let id = [View::Active, View::Trash]
        .into_iter()
        .flat_map(|view| {
            let query = Query {
                view,
                ..Query::default()
            };
            session.search(&query).unwrap()
        })
        .find(|found| found.title == title)?
        .id;
    Some(session.open_item(id).unwrap())
}

/// Opens the form for `title` and adds "!" to the end of its title.
fn change_title(harness: &mut App, title: &str) {
    click(harness, title);
    click(harness, "Edit");
    type_into(harness, "Title", "!");
}

// ---- typed changes are never lost ----

#[test]
fn clicking_another_item_asks_before_it_drops_changes() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    change_title(&mut harness, LOGIN);

    click(&mut harness, NOTE);
    assert!(shows(&harness, messages::UNSAVED_ON_LEAVE));
    click(&mut harness, "Keep editing");
    assert!(!shows(&harness, messages::UNSAVED_ON_LEAVE));
    assert!(shows(&harness, "Edit login"), "the form is still open");

    click(&mut harness, NOTE);
    click(&mut harness, "Discard changes");
    assert!(shows(&harness, "Reveal note"), "the other item shows");
    assert!(on_disk(dir.path(), LOGIN).is_some(), "nothing was changed");
}

#[test]
fn save_changes_saves_then_goes_on() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    change_title(&mut harness, LOGIN);
    click(&mut harness, NOTE);
    click(&mut harness, "Save changes");
    assert!(shows(&harness, "Reveal note"), "the other item shows");
    assert!(harness.state().secret_buffers_empty());
    assert!(on_disk(dir.path(), "Example Mail!").is_some());
}

#[test]
fn every_way_out_of_the_form_asks() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    change_title(&mut harness, LOGIN);
    for label in ["Cancel", "Settings", "Password generator"] {
        click(&mut harness, label);
        assert!(shows(&harness, messages::UNSAVED_ON_LEAVE), "{label}");
        click(&mut harness, "Keep editing");
    }
    for key in [Key::N, Key::G, Key::Comma] {
        harness.key_press_modifiers(Modifiers::COMMAND, key);
        harness.run();
        assert!(shows(&harness, messages::UNSAVED_ON_LEAVE), "{key:?}");
        click(&mut harness, "Keep editing");
    }
    // The list may change; the form stays.
    click(&mut harness, "Logins");
    assert!(shows(&harness, "Edit login"));
    assert!(!shows(&harness, NOTE), "the list shows only logins");
}

#[test]
fn an_untouched_form_closes_without_a_question() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    click(&mut harness, LOGIN);
    click(&mut harness, "Edit");
    click(&mut harness, NOTE);
    assert!(!shows(&harness, messages::UNSAVED_ON_LEAVE));
    assert!(shows(&harness, "Reveal note"));
}

#[test]
fn save_and_lock_saves_the_open_form() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    change_title(&mut harness, LOGIN);
    harness.key_press_modifiers(Modifiers::COMMAND, Key::L);
    harness.run();
    harness.get_by_label("Save and lock").click();
    harness.step();
    run_until(
        &mut harness,
        |app| app.screen_kind() == ScreenKind::Unlock,
        WAIT,
    );
    assert!(harness.state().secret_buffers_empty());
    assert!(on_disk(dir.path(), "Example Mail!").is_some());
}

#[test]
fn save_and_lock_with_a_bad_field_stays_open() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    common::new_login(&mut harness);
    harness.run();
    type_into(&mut harness, "Username", "ada");
    harness.key_press_modifiers(Modifiers::COMMAND, Key::L);
    harness.run();
    click(&mut harness, "Save and lock");
    assert_eq!(harness.state().screen_kind(), ScreenKind::Vault);
    assert!(shows(&harness, messages::TITLE_EMPTY));
}

#[test]
fn idle_lock_says_typed_changes_were_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, clock, _fake) = open(dir.path());
    change_title(&mut harness, LOGIN);
    clock.advance(Duration::from_secs(280));
    harness.run();
    assert!(in_nodes(
        &harness,
        "Changes you have not saved will be lost"
    ));
    clock.advance(Duration::from_secs(60));
    harness.run();
    assert_eq!(harness.state().screen_kind(), ScreenKind::Unlock);
    assert!(in_nodes(&harness, "Unsaved changes were discarded."));
}

#[test]
fn cmd_s_saves_and_cmd_e_edits() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    click(&mut harness, LOGIN);
    harness.key_press_modifiers(Modifiers::COMMAND, Key::E);
    harness.run();
    type_into(&mut harness, "Title", "!");
    harness.key_press_modifiers(Modifiers::COMMAND, Key::S);
    settle(&mut harness);
    assert!(!shows(&harness, "Edit login"));
    assert!(on_disk(dir.path(), "Example Mail!").is_some());
}

// ---- notes on screen while typing ----

fn set_focused(harness: &mut App, focused: bool) {
    let input = harness.input_mut();
    input.focused = focused;
    input
        .viewports
        .entry(input.viewport_id)
        .or_default()
        .focused = Some(focused);
    harness.step();
}

#[test]
fn notes_show_while_typing_only_when_asked() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    click(&mut harness, LOGIN);
    click(&mut harness, "Edit");
    assert!(!painted(&harness, NOTES), "dots to begin with");
    harness.get_by_label("Show while typing").scroll_to_me();
    harness.run();
    click(&mut harness, "Show while typing");
    assert!(painted(&harness, NOTES));
    assert!(!painted(&harness, "EXAMPLE-pass"), "only the notes");

    // The cursor is already in the notes.
    harness.event(Event::Text(" more".to_owned()));
    harness.run();
    assert!(painted(&harness, "EXAMPLE-notes more"));
    assert!(!in_nodes(&harness, "EXAMPLE"), "never for screen readers");

    // Another window hides them, and coming back does not show them again.
    set_focused(&mut harness, false);
    assert!(!painted(&harness, NOTES));
    set_focused(&mut harness, true);
    harness.run();
    assert!(!painted(&harness, NOTES));

    click(&mut harness, "Show while typing");
    click(&mut harness, "Hide while typing");
    assert!(!painted(&harness, NOTES));
    click(&mut harness, "Show while typing");
    click(&mut harness, "Save");
    let item = on_disk(dir.path(), LOGIN).unwrap();
    let ItemData::Login { notes, .. } = item.data() else {
        panic!("a login");
    };
    assert_eq!(notes.expose(), "EXAMPLE-notes more");

    // The next form starts hidden.
    click(&mut harness, NOTE);
    click(&mut harness, "Edit");
    assert!(!painted(&harness, "EXAMPLE-body"));
    click(&mut harness, "Show while typing");
    assert!(painted(&harness, "EXAMPLE-body"));
}

// ---- Trash ----

#[test]
fn trash_then_undo() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    click(&mut harness, LOGIN);
    click(&mut harness, "Move to Trash");
    assert!(shows(&harness, messages::MOVED_TO_TRASH));
    assert!(!shows(&harness, LOGIN));
    assert!(on_disk(dir.path(), LOGIN).unwrap().trashed().is_some());
    click(&mut harness, "Undo");
    assert_eq!(count(&harness, LOGIN), 2, "the row, and the open item");
    assert!(!shows(&harness, "Undo"));
    assert!(on_disk(dir.path(), LOGIN).unwrap().trashed().is_none());
}

#[test]
fn a_trashed_item_shows_no_value_and_restores() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    click(&mut harness, LOGIN);
    click(&mut harness, "Move to Trash");
    click(&mut harness, "Trash");
    click(&mut harness, LOGIN);
    assert!(shows(&harness, messages::IN_TRASH));
    for label in ["Reveal", "Copy", "Edit", "Move to Trash"] {
        assert!(!shows(&harness, label), "{label}");
    }
    harness.key_press_modifiers(Modifiers::COMMAND, Key::E);
    harness.run();
    assert!(!shows(&harness, "Edit login"), "Cmd+E does nothing here");
    click(&mut harness, "Restore item");
    assert!(shows(&harness, messages::RESTORED));
    click(&mut harness, "All items");
    assert!(shows(&harness, LOGIN));
}

#[test]
fn delete_forever_asks_and_enter_never_confirms() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    click(&mut harness, LOGIN);
    click(&mut harness, "Move to Trash");
    click(&mut harness, "Trash");
    click(&mut harness, LOGIN);

    // Enter lands on Cancel, which has the focus.
    click(&mut harness, "Delete forever\u{2026}");
    assert!(shows(&harness, messages::DELETE_ONE_QUESTION));
    assert!(shows(&harness, messages::DELETE_LIMIT));
    harness.key_press(Key::Enter);
    settle(&mut harness);
    assert!(!shows(&harness, messages::DELETE_ONE_QUESTION));
    assert!(on_disk(dir.path(), LOGIN).is_some());

    // Even with the delete button focused, Enter does not press it.
    click(&mut harness, "Delete forever\u{2026}");
    harness.get_by_label("Delete forever").focus();
    harness.run();
    harness.key_press(Key::Enter);
    settle(&mut harness);
    assert!(on_disk(dir.path(), LOGIN).is_some());
    assert!(shows(&harness, messages::DELETE_ONE_QUESTION));

    click(&mut harness, "Delete forever");
    assert!(on_disk(dir.path(), LOGIN).is_none());
    assert!(on_disk(dir.path(), NOTE).is_some());
}

#[test]
fn empty_trash_deletes_only_trashed_items() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    for title in [LOGIN, WALLET] {
        click(&mut harness, title);
        click(&mut harness, "Move to Trash");
    }
    click(&mut harness, "Trash");
    click(&mut harness, "Empty Trash\u{2026}");
    assert!(shows(&harness, messages::DELETE_ALL_QUESTION));
    click(&mut harness, "Cancel");
    assert!(on_disk(dir.path(), LOGIN).is_some());
    click(&mut harness, "Empty Trash\u{2026}");
    click(&mut harness, "Delete all forever");
    assert!(shows(&harness, messages::TRASH_EMPTY));
    for title in [LOGIN, WALLET] {
        assert!(on_disk(dir.path(), title).is_none());
    }
    assert!(on_disk(dir.path(), NOTE).is_some());
}

// ---- editing and favourites ----

#[test]
fn an_edit_of_any_kind_keeps_what_was_not_touched() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    for title in [LOGIN, WALLET, PHRASE, NOTE] {
        change_title(&mut harness, title);
        assert!(!in_nodes(&harness, "EXAMPLE"), "{title}: a secret leaked");
        click(&mut harness, "Save");
        let item = on_disk(dir.path(), &format!("{title}!")).expect(title);
        match item.data() {
            ItemData::Login {
                username,
                password,
                urls,
                notes,
            } => {
                assert_eq!(username.as_str(), "ada");
                assert_eq!(password.expose(), "EXAMPLE-pass");
                assert_eq!(urls.len(), 2, "every web address stays");
                assert_eq!(notes.expose(), NOTES);
            }
            ItemData::CryptoAddress {
                chain,
                address,
                memo,
                notes,
            } => {
                assert_eq!(chain.as_str(), "Test chain");
                assert_eq!(address.expose(), "EXAMPLE-addr");
                assert_eq!(memo.expose(), "EXAMPLE-memo");
                assert_eq!(notes.expose(), NOTES);
            }
            ItemData::RecoveryPhrase { notes, .. } => assert_eq!(notes.expose(), NOTES),
            ItemData::SecureNote { body } => assert_eq!(body.expose(), "EXAMPLE-body"),
        }
    }
    // The phrase was never opened for the edit, and is still the same.
    click(&mut harness, "Example Phrase!");
    click(&mut harness, "Reveal\u{2026}");
    type_into(&mut harness, messages::PHRASE_PASSWORD_LABEL, PASSWORD);
    harness.key_press(Key::Enter);
    settle(&mut harness);
    assert!(painted(&harness, WORDS));
}

#[test]
fn favourites_can_be_added_listed_and_removed() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    click(&mut harness, NOTE);
    click(&mut harness, "Add to favourites");
    assert!(shows(&harness, "Remove from favourites"));
    click(&mut harness, "Favourites");
    assert!(shows(&harness, NOTE));
    assert!(!shows(&harness, LOGIN));
    assert!(on_disk(dir.path(), NOTE).unwrap().favourite());
    click(&mut harness, NOTE);
    click(&mut harness, "Remove from favourites");
    assert!(!on_disk(dir.path(), NOTE).unwrap().favourite());
}

#[test]
fn copy_username_and_web_address() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, fake) = open(dir.path());
    click(&mut harness, LOGIN);
    click(&mut harness, "Copy username");
    assert_eq!(fake.0.borrow().contents.as_deref(), Some("ada"));
    click(&mut harness, "Copy web address");
    assert_eq!(
        fake.0.borrow().contents.as_deref(),
        Some("https://one.test")
    );
}

// ---- the generator ----

#[test]
fn the_generator_page_makes_copies_and_forgets() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, clock, fake) = open(dir.path());
    click(&mut harness, "Password generator");
    click(&mut harness, "Copy");
    let made = fake.0.borrow().contents.clone().expect("a copy");
    assert!(made.chars().count() >= 12);
    assert!(painted(&harness, &made));
    assert!(
        !in_nodes(&harness, &made),
        "never in the accessibility tree"
    );
    click(&mut harness, "Make another");
    assert!(!painted(&harness, &made));
    click(&mut harness, "Copy");
    let second = fake.0.borrow().contents.clone().expect("a copy");
    assert_ne!(made, second);
    clock.advance(Duration::from_secs(31));
    harness.run();
    assert!(!painted(&harness, &second), "hidden after 30 s");
    click(&mut harness, "All items");
    assert!(harness.state().secret_buffers_empty());
}

#[test]
fn a_new_login_takes_a_made_password() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    common::new_login(&mut harness);
    harness.run();
    type_into(&mut harness, "Title", "Fresh");
    click(&mut harness, "Make a strong password");
    assert!(harness.state().secret_char_count() >= 12);
    click(&mut harness, "Save");
    let item = on_disk(dir.path(), "Fresh").unwrap();
    let ItemData::Login { password, .. } = item.data() else {
        panic!("a login");
    };
    assert!(password.expose().chars().count() >= 12);
}

// ---- Settings ----

/// Opens the picker that shows `now` and picks `then`.
fn pick(harness: &mut App, now: &str, then: &str) {
    harness
        .get_all_by_role(Role::ComboBox)
        .find(|n| n.accesskit_node().value().as_deref() == Some(now))
        .unwrap_or_else(|| panic!("no picker shows {now}"))
        .click();
    harness.run();
    click(harness, then);
}

fn auto_lock(dir: &Path) -> u32 {
    session(dir, PASSWORD)
        .unwrap()
        .settings()
        .unwrap()
        .auto_lock_secs
}

#[test]
fn a_stricter_setting_saves_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    common::open_settings(&mut harness);
    pick(&mut harness, "5 minutes", SHORTER);
    assert!(shows(&harness, messages::SETTINGS_SAVED));
    assert_eq!(auto_lock(dir.path()), 120);
}

#[test]
fn a_weaker_setting_needs_the_master_password() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    common::open_settings(&mut harness);
    pick(&mut harness, "5 minutes", LONGER);
    assert!(shows(&harness, messages::SETTING_WEAKER));
    assert_eq!(auto_lock(dir.path()), 300, "nothing changed yet");

    type_into(&mut harness, "Master password to confirm", OTHER_PASSWORD);
    click(&mut harness, "Change this setting");
    assert!(shows(&harness, messages::NOT_THE_MASTER));
    assert!(harness.state().secret_buffers_empty());
    assert_eq!(auto_lock(dir.path()), 300);

    type_into(&mut harness, "Master password to confirm", PASSWORD);
    click(&mut harness, "Change this setting");
    assert!(shows(&harness, messages::SETTINGS_SAVED));
    assert_eq!(auto_lock(dir.path()), 1800);
}

#[test]
fn cancel_leaves_a_weaker_setting_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    common::open_settings(&mut harness);
    click(&mut harness, "Lock when the computer sleeps");
    type_into(&mut harness, "Master password to confirm", PASSWORD);
    click(&mut harness, "Cancel");
    assert!(!shows(&harness, messages::SETTING_WEAKER));
    assert!(harness.state().secret_buffers_empty());
    assert!(
        session(dir.path(), PASSWORD)
            .unwrap()
            .settings()
            .unwrap()
            .lock_on_sleep
    );
}

#[test]
fn change_the_master_password() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    common::open_settings(&mut harness);
    click(&mut harness, "Change master password\u{2026}");
    let fill = |harness: &mut App, current: &str, new: &str, again: &str| {
        type_into(harness, "Current master password", current);
        type_into(harness, "New master password", new);
        type_into(harness, "New master password again", again);
        harness
            .get_by_role_and_label(Role::Button, "Change master password")
            .click();
        settle(harness);
    };
    fill(&mut harness, PASSWORD, OTHER_PASSWORD, "EXAMPLE-other");
    assert!(shows(&harness, messages::PASSWORDS_DIFFER));
    assert!(session(dir.path(), PASSWORD).is_ok());
    click(&mut harness, "Back to Settings");
    assert!(harness.state().secret_buffers_empty());

    click(&mut harness, "Change master password\u{2026}");
    fill(&mut harness, OTHER_PASSWORD, OTHER_PASSWORD, OTHER_PASSWORD);
    assert!(shows(&harness, messages::NOT_THE_MASTER));
    assert!(session(dir.path(), PASSWORD).is_ok());

    fill(&mut harness, PASSWORD, OTHER_PASSWORD, OTHER_PASSWORD);
    assert!(shows(&harness, messages::PASSWORD_CHANGED));
    assert!(harness.state().secret_buffers_empty());
    assert!(session(dir.path(), PASSWORD).is_err(), "the old one is out");
    let opened = session(dir.path(), OTHER_PASSWORD).unwrap();
    assert_eq!(opened.active_entries().unwrap().count(), 4);
}

#[test]
fn categories_can_be_added_renamed_and_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    let names = || -> Vec<String> {
        let session = session(dir.path(), PASSWORD).unwrap();
        let all = session.categories().unwrap();
        all.iter().map(|c| c.name().to_owned()).collect()
    };
    let before = names();
    common::open_settings(&mut harness);
    type_into(&mut harness, "New category", "Garden");
    click(&mut harness, "Add category");
    assert!(names().contains(&"Garden".to_owned()));

    type_into(&mut harness, "New category", "Garden");
    click(&mut harness, "Add category");
    assert!(shows(&harness, messages::CATEGORY_TAKEN));

    harness.get_all_by_label("Rename").last().unwrap().click();
    harness.run();
    type_into(&mut harness, "New name", "er");
    click(&mut harness, "Save");
    assert!(names().contains(&"Gardener".to_owned()));

    harness
        .get_all_by_label("Delete\u{2026}")
        .last()
        .unwrap()
        .click();
    harness.run();
    assert!(shows(&harness, messages::DELETE_CATEGORY_QUESTION));
    click(&mut harness, "Delete category");
    assert_eq!(names(), before);
}

// ---- a save that fails ----

/// Makes every write of the vault fail (a folder open to other users is refused), or
/// lets it work again.
fn let_saves_fail(dir: &Path, fail: bool) {
    let vault = vault_path(dir);
    let mode = if fail { 0o777 } else { 0o700 };
    let folder = vault.parent().unwrap();
    std::fs::set_permissions(folder, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn a_failed_save_after_trash_says_so_and_can_be_retried() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    click(&mut harness, LOGIN);
    let_saves_fail(dir.path(), true);
    click(&mut harness, "Move to Trash");
    assert!(shows(&harness, messages::DIR_PERMISSIONS));
    assert!(!shows(&harness, LOGIN), "in Trash in memory");
    let_saves_fail(dir.path(), false);
    assert!(on_disk(dir.path(), LOGIN).unwrap().trashed().is_none());
    click(&mut harness, "Try again");
    assert!(!shows(&harness, "Try again"));
    assert!(on_disk(dir.path(), LOGIN).unwrap().trashed().is_some());
}

#[test]
fn a_failed_save_never_loses_the_way_in() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    common::open_settings(&mut harness);
    click(&mut harness, "Change master password\u{2026}");
    type_into(&mut harness, "Current master password", PASSWORD);
    type_into(&mut harness, "New master password", OTHER_PASSWORD);
    type_into(&mut harness, "New master password again", OTHER_PASSWORD);
    let_saves_fail(dir.path(), true);
    harness
        .get_by_role_and_label(Role::Button, "Change master password")
        .click();
    settle(&mut harness);
    assert!(!shows(&harness, messages::PASSWORD_CHANGED));
    assert!(shows(&harness, messages::PASSWORD_CHANGE_FAILED));
    let_saves_fail(dir.path(), false);
    assert!(session(dir.path(), PASSWORD).is_ok(), "the old one works");
}

#[test]
fn a_retry_never_touches_an_open_form() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    click(&mut harness, LOGIN);
    let_saves_fail(dir.path(), true);
    click(&mut harness, "Move to Trash");
    change_title(&mut harness, NOTE);
    click(&mut harness, "Try again");
    assert!(shows(&harness, "Edit secure note"), "still failing");
    let_saves_fail(dir.path(), false);
    click(&mut harness, "Try again");
    assert!(shows(&harness, "Edit secure note"), "and once it works");
    click(&mut harness, "Save");
    assert!(on_disk(dir.path(), "Example Note!").is_some());
}

#[test]
fn a_click_in_the_same_frame_never_replaces_a_save() {
    let dir = tempfile::tempdir().unwrap();
    let (mut harness, _clock, _fake) = open(dir.path());
    change_title(&mut harness, LOGIN);
    // The click ends in the very frame that reads the shortcut.
    let at = harness.get_by_label(WALLET).rect().center();
    let button = |pressed| Event::PointerButton {
        pos: at,
        button: PointerButton::Primary,
        pressed,
        modifiers: Modifiers::NONE,
    };
    let events = &mut harness.input_mut().events;
    events.extend([Event::PointerMoved(at), button(true)]);
    harness.step();
    let save = Event::Key {
        key: Key::S,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::COMMAND,
    };
    let events = &mut harness.input_mut().events;
    events.extend([save, button(false)]);
    harness.step();
    settle(&mut harness);
    assert!(on_disk(dir.path(), "Example Mail!").is_some());
}

/// Fills in the master password page and starts the change.
fn start_password_change(harness: &mut App) {
    common::open_settings(harness);
    click(harness, "Change master password\u{2026}");
    type_into(harness, "Current master password", PASSWORD);
    type_into(harness, "New master password", OTHER_PASSWORD);
    type_into(harness, "New master password again", OTHER_PASSWORD);
    harness
        .get_by_role_and_label(Role::Button, "Change master password")
        .click();
    harness.step();
}

#[test]
fn a_lock_as_the_password_changes_still_says_it_changed() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path());
    let (app, _clock) = test_app(dir.path());
    let window = FakeWindow::default();
    let mut harness = harness_with_window(app, window.clone());
    harness.run();
    type_into(&mut harness, "Master password", PASSWORD);
    harness.key_press(Key::Enter);
    settle(&mut harness);
    start_password_change(&mut harness);
    window.set_minimised(true);
    let locked = |app: &HolmApp| app.screen_kind() == ScreenKind::Unlock;
    run_until(&mut harness, locked, WAIT);
    harness.run();
    assert!(in_nodes(&harness, messages::PASSWORD_CHANGED));
    assert!(session(dir.path(), OTHER_PASSWORD).is_ok());
}

/// The real worker, but a master password change never answers.
fn password_change_goes_missing(
    session: Session<FsStore>,
    job: Job,
    wake: Box<dyn Fn() + Send>,
) -> std::sync::mpsc::Receiver<WorkDone> {
    if matches!(job, Job::ChangePassword { .. }) {
        return std::sync::mpsc::channel().1;
    }
    worker::spawn(session, job, wake)
}

#[test]
fn a_lost_password_change_says_to_keep_both() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path());
    let (app, _clock) = test_app(dir.path());
    let mut harness = harness(app.with_spawner(password_change_goes_missing));
    harness.run();
    type_into(&mut harness, "Master password", PASSWORD);
    harness.key_press(Key::Enter);
    settle(&mut harness);
    start_password_change(&mut harness);
    harness.run();
    assert!(shows(&harness, messages::WORKER_LOST_PASSWORD));
}
