use super::super::Session;
use super::super::tests::{
    PW, WRONG, created, created_locked, failures, open_file, pw, secs, stored,
};
use super::open_at;
use crate::envelope::VaultError;
use crate::error::CoreError;
use crate::fields::{CustomField, FieldValue, try_field};
use crate::item::{Item, ItemData, ItemId, ItemInput, Timestamp};
use crate::rules::{Field, FieldError, MAX_CUSTOM_FIELDS, MAX_ITEMS, MAX_MULTILINE_SECRET_BYTES};
use crate::settings::{Settings, SettingsError};
use crate::store::{MemStore, StoreError};
use crate::text::{GatedSecret, SecretText, Text};
use crate::throttle::FREE_FAILURES;
use std::io::ErrorKind;

type S = Session<MemStore>;

fn t(s: &str) -> Text {
    Text::new(s.to_owned())
}

fn st(s: &str) -> SecretText {
    SecretText::new(s.to_owned())
}

fn login(title: &str, password: &str) -> ItemInput {
    ItemInput {
        fields: Vec::new(),
        title: t(title),
        category: None,
        favourite: false,
        data: ItemData::Login {
            username: t("user"),
            password: st(password),
            urls: vec![t("https://example.com")],
            notes: st("n"),
        },
    }
}

fn big_login(title: &str) -> ItemInput {
    let mut i = login(title, "pw");
    if let ItemData::Login { notes, .. } = &mut i.data {
        *notes = st(&"a".repeat(65_536));
    }
    i
}

fn phrase(title: &str, words: &str) -> ItemInput {
    ItemInput {
        fields: Vec::new(),
        title: t(title),
        category: None,
        favourite: false,
        data: ItemData::RecoveryPhrase {
            phrase: GatedSecret::new(st(words)),
            notes: st("pn"),
        },
    }
}

fn note(title: &str, body: &str) -> ItemInput {
    ItemInput {
        fields: Vec::new(),
        title: t(title),
        category: None,
        favourite: false,
        data: ItemData::SecureNote { body: st(body) },
    }
}

fn crypto(title: &str) -> ItemInput {
    ItemInput {
        fields: Vec::new(),
        title: t(title),
        category: None,
        favourite: true,
        data: ItemData::CryptoAddress {
            chain: t("chain-x"),
            address: st("addr-EXAMPLE"),
            memo: st("memo-1"),
            notes: st("cn"),
        },
    }
}

fn seed_item(input: ItemInput) -> Item {
    Item {
        fields: Vec::new(),
        id: ItemId::random().unwrap(),
        title: input.title,
        category: input.category,
        favourite: input.favourite,
        created: Timestamp(1),
        updated: Timestamp(1),
        trashed: None,
        data: input.data,
    }
}

fn count(s: &S) -> usize {
    s.stored_count()
}

fn plain_field(label: &str) -> CustomField {
    try_field(t(label), FieldValue::Text(Text::new(String::new())), None).unwrap()
}

fn max_multiline_fields() -> Vec<CustomField> {
    (0..MAX_CUSTOM_FIELDS)
        .map(|i| {
            try_field(
                t(&format!("f{i}")),
                FieldValue::MultilineSecret(SecretText::new(
                    "a".repeat(MAX_MULTILINE_SECRET_BYTES),
                )),
                None,
            )
            .unwrap()
        })
        .collect()
}

fn login_password(s: &S, id: ItemId) -> String {
    match s.item(id).unwrap().data() {
        ItemData::Login { password, .. } => password.expose().to_owned(),
        _ => panic!("not a login"),
    }
}

#[test]
fn every_type_survives_save_and_reopen() {
    let (mut s, _) = created();
    let cat = s.add_category("Misc").unwrap();
    let mut li = login("Login", "p@ss");
    li.category = Some(cat);
    li.favourite = true;
    let l = s.add_item(li).unwrap();
    let c = s.add_item(crypto("Crypto")).unwrap();
    let p = s.add_item(phrase("Phrase", "one two three")).unwrap();
    let n = s.add_item(note("Note", "secret body")).unwrap();
    s.lock();
    s.unlock(&pw(PW)).unwrap();

    let i = s.item(l).unwrap();
    assert_eq!(i.title(), "Login");
    assert_eq!(i.category(), Some(cat));
    assert!(i.favourite());
    assert_eq!(i.created(), i.updated());
    assert_eq!(i.trashed(), None);
    match i.data() {
        ItemData::Login {
            username,
            password,
            urls,
            notes,
        } => {
            assert_eq!(username.as_str(), "user");
            assert_eq!(password.expose(), "p@ss");
            assert_eq!(urls.len(), 1);
            assert_eq!(urls[0].as_str(), "https://example.com");
            assert_eq!(notes.expose(), "n");
        }
        _ => panic!("type changed"),
    }
    match s.item(c).unwrap().data() {
        ItemData::CryptoAddress {
            chain,
            address,
            memo,
            notes,
        } => {
            assert_eq!(chain.as_str(), "chain-x");
            assert_eq!(address.expose(), "addr-EXAMPLE");
            assert_eq!(memo.expose(), "memo-1");
            assert_eq!(notes.expose(), "cn");
        }
        _ => panic!("type changed"),
    }
    assert!(s.item(c).unwrap().favourite());
    match s.item(n).unwrap().data() {
        ItemData::SecureNote { body } => assert_eq!(body.expose(), "secret body"),
        _ => panic!("type changed"),
    }
    match s.item(p).unwrap().data() {
        ItemData::RecoveryPhrase { phrase, notes } => {
            assert!(!phrase.is_empty());
            assert_eq!(notes.expose(), "pn");
        }
        _ => panic!("type changed"),
    }
    assert_eq!(
        s.reveal_phrase(p, &pw(PW)).unwrap().expose(),
        "one two three"
    );
}

#[test]
fn password_is_stored_byte_exact() {
    let odd = " pa\u{301}ss\tword ";
    let (mut s, _) = created();
    let id = s.add_item(login("odd", odd)).unwrap();
    s.lock();
    s.unlock(&pw(PW)).unwrap();
    assert_eq!(login_password(&s, id).as_bytes(), odd.as_bytes());
}

#[test]
fn add_rejects_invalid_input() {
    let (mut s, _) = created();
    assert_eq!(
        s.add_item(login("  ", "x")),
        Err(CoreError::Field(FieldError::Empty(Field::Title)))
    );
    assert_eq!(count(&s), 0);
    assert!(!s.is_dirty());
    assert!(matches!(
        s.add_item(phrase("p", "")),
        Err(CoreError::Field(_))
    ));
}

#[test]
fn update_rules() {
    let (mut s, _) = created();
    let l = s.add_item(login("a", "x")).unwrap();
    assert_eq!(s.update_item(l, note("a", "b")), Err(CoreError::TypeChange));
    let missing = ItemId::random().unwrap();
    assert_eq!(
        s.update_item(missing, login("a", "y")),
        Err(CoreError::NotFound)
    );
    s.trash(l).unwrap();
    assert_eq!(s.update_item(l, login("a", "y")), Err(CoreError::InTrash));
    s.restore(l).unwrap();
    s.update_item(l, login("renamed", "y")).unwrap();
    assert_eq!(s.item(l).unwrap().title(), "renamed");
    assert_eq!(login_password(&s, l), "y");
    assert!(matches!(
        s.update_item(l, login(" ", "y")),
        Err(CoreError::Field(_))
    ));
    assert_eq!(s.item(l).unwrap().title(), "renamed");
}

#[test]
fn update_keeps_custom_fields() {
    use crate::fields::{FieldValue, try_field};
    let (mut s, _) = created();
    let mut input = login("a", "x");
    input.fields =
        vec![try_field(t("API key"), FieldValue::Secret(st("EXAMPLE-k")), None).unwrap()];
    let l = s.add_item(input).unwrap();
    s.update_item(l, login("renamed", "y")).unwrap();
    assert_eq!(s.item(l).unwrap().fields().len(), 1);
    assert_eq!(s.item(l).unwrap().fields()[0].label(), "API key");
    // A failed save rolls back with the fields still on the item.
    assert!(matches!(
        s.update_item(l, login(" ", "y")),
        Err(CoreError::Field(_))
    ));
    assert_eq!(s.item(l).unwrap().fields().len(), 1);
}

#[test]
fn empty_phrase_on_update_keeps_phrase() {
    let (mut s, _) = created();
    let p = s.add_item(phrase("p", "alpha beta")).unwrap();
    s.update_item(p, phrase("p2", "")).unwrap();
    assert_eq!(s.item(p).unwrap().title(), "p2");
    assert_eq!(s.reveal_phrase(p, &pw(PW)).unwrap().expose(), "alpha beta");
    s.update_item(p, phrase("p2", "gamma")).unwrap();
    assert_eq!(s.reveal_phrase(p, &pw(PW)).unwrap().expose(), "gamma");
    s.lock();
    s.unlock(&pw(PW)).unwrap();
    assert_eq!(s.reveal_phrase(p, &pw(PW)).unwrap().expose(), "gamma");
}

#[test]
fn update_sets_updated_not_created() {
    let (mut s, clock) = created();
    let id = s.add_item(login("a", "x")).unwrap();
    let created_at = s.item(id).unwrap().created();
    clock.set_unix(1_700_000_010);
    s.update_item(id, login("b", "y")).unwrap();
    let i = s.item(id).unwrap();
    assert_eq!(i.created(), created_at);
    assert_eq!(i.updated(), Timestamp(created_at.0 + 10));
    assert_eq!(i.trashed(), None);
}

#[test]
fn favourite_toggles_without_touching_updated() {
    let (mut s, clock) = created();
    let id = s.add_item(login("a", "x")).unwrap();
    let before = s.item(id).unwrap().updated();
    clock.set_unix(1_700_000_005);
    s.set_favourite(id, true).unwrap();
    assert!(s.item(id).unwrap().favourite());
    assert_eq!(s.item(id).unwrap().updated(), before);
    assert_eq!(
        s.set_favourite(ItemId::random().unwrap(), true),
        Err(CoreError::NotFound)
    );
}

#[test]
fn trash_restore_delete_forever_flow() {
    let (mut s, clock) = created();
    let id = s.add_item(login("a", "x")).unwrap();
    clock.set_unix(1_700_000_003);
    s.trash(id).unwrap();
    let at = s.item(id).unwrap().trashed().unwrap();
    assert_eq!(at, Timestamp(1_700_000_003));
    assert_eq!(s.trash(id), Err(CoreError::InTrash));
    s.restore(id).unwrap();
    assert_eq!(s.item(id).unwrap().trashed(), None);
    s.trash(id).unwrap();
    s.delete_forever(id).unwrap();
    assert_eq!(s.item(id).err(), Some(CoreError::NotFound));
    assert_eq!(s.trash(id), Err(CoreError::NotFound));
    assert!(!s.is_dirty());
}

#[test]
fn active_items_skips_trash_in_stored_order() {
    let (mut s, _) = created();
    s.add_item(login("A", "x")).unwrap();
    let b = s.add_item(login("B", "x")).unwrap();
    s.add_item(login("C", "x")).unwrap();
    s.trash(b).unwrap();
    let items: Vec<Item> = s.active_items().unwrap().collect();
    let titles: Vec<&str> = items.iter().map(Item::title).collect();
    assert_eq!(titles, ["A", "C"]);
    s.lock();
    assert_eq!(s.active_items().err(), Some(CoreError::Locked));
}

#[test]
fn delete_forever_requires_trash() {
    let (mut s, _) = created();
    let id = s.add_item(login("a", "x")).unwrap();
    assert_eq!(s.delete_forever(id), Err(CoreError::NotInTrash));
    assert_eq!(s.restore(id), Err(CoreError::NotInTrash));
    assert_eq!(
        s.delete_forever(ItemId::random().unwrap()),
        Err(CoreError::NotFound)
    );
    assert_eq!(count(&s), 1);
}

#[test]
fn empty_trash_counts() {
    let (mut s, _) = created();
    assert_eq!(s.empty_trash().unwrap(), 0);
    let a = s.add_item(login("a", "x")).unwrap();
    let b = s.add_item(login("b", "x")).unwrap();
    let keep = s.add_item(login("keep", "x")).unwrap();
    s.trash(a).unwrap();
    s.trash(b).unwrap();
    assert_eq!(s.empty_trash().unwrap(), 2);
    assert_eq!(count(&s), 1);
    assert!(s.item(keep).is_ok());
    assert_eq!(s.empty_trash().unwrap(), 0);
    s.lock();
    s.unlock(&pw(PW)).unwrap();
    assert_eq!(count(&s), 1);
}

#[test]
fn deleted_forever_secret_absent_from_new_file() {
    let needle = b"EXAMPLE-zq9-unique";
    let (mut s, _) = created();
    let id = s.add_item(login("a", "EXAMPLE-zq9-unique")).unwrap();
    let state = open_file(&stored(&s), PW);
    let secret = open_at(&state, 0).unwrap();
    assert!(
        matches!(secret.data(), ItemData::Login { password, .. } if password.expose().as_bytes() == needle)
    );
    drop(state);
    s.trash(id).unwrap();
    s.delete_forever(id).unwrap();
    let state = open_file(&stored(&s), PW);
    assert!(state.index.entries.is_empty() && state.records.is_empty());
    assert!(!stored(&s).windows(needle.len()).any(|w| w == needle));
}

#[test]
fn item_limit() {
    let (mut s, _) = created();
    for _ in 0..MAX_ITEMS {
        s.seed(seed_item(note("n", "b")));
    }
    assert_eq!(
        s.add_item(note("one more", "b")),
        Err(CoreError::TooManyItems)
    );
    assert_eq!(count(&s), MAX_ITEMS);
    assert!(!s.is_dirty());
}

/// Seeds big logins until fewer than one more fits. Returns the sealed size of one
/// big login and the ids of the seeded items.
fn fill_to_the_brim(s: &mut S) -> (usize, Vec<ItemId>) {
    s.seed_to_the_brim(|i| seed_item(big_login(&format!("big {i}"))))
}

#[test]
fn oversize_change_rolled_back() {
    let (mut s, _) = created();
    let (_, _) = fill_to_the_brim(&mut s);
    let before_count = count(&s);
    let before_bytes = stored(&s);
    assert_eq!(
        s.add_item(big_login("too much")),
        Err(CoreError::Vault(VaultError::TooLargeToSave))
    );
    assert_eq!(count(&s), before_count);
    assert!(!s.is_dirty());
    assert_eq!(stored(&s), before_bytes);
}

#[test]
fn undo_keeps_earlier_unsaved_edit() {
    let (mut s, _) = created();
    let (_, ids) = fill_to_the_brim(&mut s);
    let first = ids[0];
    s.store.fail_next_write = Some(StoreError::Io(ErrorKind::StorageFull));
    assert_eq!(
        s.set_favourite(first, true),
        Err(CoreError::Store(StoreError::Io(ErrorKind::StorageFull)))
    );
    assert!(s.is_dirty());
    let before_count = count(&s);
    assert_eq!(
        s.add_item(big_login("too much")),
        Err(CoreError::Vault(VaultError::TooLargeToSave))
    );
    assert_eq!(count(&s), before_count);
    assert!(s.item(first).unwrap().favourite());
    assert!(s.is_dirty());
    assert!(s.lock().discarded_unsaved);
}

#[test]
fn weakening_settings_needs_password() {
    let (mut s, _) = created();
    let mut weaker = s.settings().unwrap().clone();
    weaker.auto_lock_secs = 600;
    assert_eq!(
        s.update_settings(weaker.clone(), None),
        Err(CoreError::PasswordRequired)
    );
    assert_eq!(s.settings().unwrap().auto_lock_secs, 300);
    assert_eq!(
        s.update_settings(weaker.clone(), Some(&pw(WRONG))),
        Err(CoreError::WrongPassword)
    );
    assert_eq!(failures(&s), 1);
    assert_eq!(s.settings().unwrap().auto_lock_secs, 300);
    s.update_settings(weaker, Some(&pw(PW))).unwrap();
    assert_eq!(s.settings().unwrap().auto_lock_secs, 600);
    s.lock();
    s.unlock(&pw(PW)).unwrap();
    assert_eq!(s.settings().unwrap().auto_lock_secs, 600);
}

#[test]
fn strengthening_needs_no_password() {
    let (mut s, _) = created();
    let mut stronger: Settings = s.settings().unwrap().clone();
    stronger.auto_lock_secs = 120;
    stronger.clipboard_clear_secs = 10;
    s.update_settings(stronger, None).unwrap();
    assert_eq!(s.settings().unwrap().auto_lock_secs, 120);
    assert_eq!(s.settings().unwrap().clipboard_clear_secs, 10);
    assert!(!s.is_dirty());
}

#[test]
fn invalid_settings_rejected() {
    let (mut s, _) = created();
    let mut bad = s.settings().unwrap().clone();
    bad.auto_lock_secs = 10;
    assert_eq!(
        s.update_settings(bad, None),
        Err(CoreError::Settings(SettingsError::AutoLockOutOfRange))
    );
    assert_eq!(s.settings().unwrap().auto_lock_secs, 300);
}

#[test]
fn reveal_phrase_is_gated_and_throttled() {
    let (mut s, clock) = created();
    let p = s.add_item(phrase("p", "alpha beta")).unwrap();
    for _ in 0..FREE_FAILURES {
        assert_eq!(
            s.reveal_phrase(p, &pw(WRONG)).unwrap_err(),
            CoreError::WrongPassword
        );
    }
    assert!(matches!(
        s.reveal_phrase(p, &pw(PW)),
        Err(CoreError::Throttled { .. })
    ));
    clock.advance(secs(2));
    assert_eq!(s.reveal_phrase(p, &pw(PW)).unwrap().expose(), "alpha beta");
}

#[test]
fn reveal_on_login_is_not_a_phrase() {
    let (mut s, _) = created();
    let l = s.add_item(login("a", "x")).unwrap();
    assert_eq!(
        s.reveal_phrase(l, &pw(WRONG)).unwrap_err(),
        CoreError::NotAPhrase
    );
    assert_eq!(failures(&s), 0);
    assert_eq!(
        s.reveal_phrase(ItemId::random().unwrap(), &pw(PW))
            .unwrap_err(),
        CoreError::NotFound
    );
}

#[test]
fn mutations_when_locked_return_locked() {
    let (mut s, _) = created_locked();
    let id = ItemId::random().unwrap();
    assert_eq!(s.add_item(login("a", "x")), Err(CoreError::Locked));
    assert_eq!(s.update_item(id, login("a", "x")), Err(CoreError::Locked));
    assert_eq!(s.set_custom_fields(id, Vec::new()), Err(CoreError::Locked));
    assert_eq!(s.set_favourite(id, true), Err(CoreError::Locked));
    assert_eq!(s.trash(id), Err(CoreError::Locked));
    assert_eq!(s.restore(id), Err(CoreError::Locked));
    assert_eq!(s.delete_forever(id), Err(CoreError::Locked));
    assert_eq!(s.empty_trash(), Err(CoreError::Locked));
    assert_eq!(s.item(id).err(), Some(CoreError::Locked));
    assert_eq!(s.settings().err(), Some(CoreError::Locked));
    assert_eq!(
        s.update_settings(Settings::default(), None),
        Err(CoreError::Locked)
    );
    assert_eq!(s.reveal_phrase(id, &pw(PW)).unwrap_err(), CoreError::Locked);
}

#[test]
fn set_fields_bumps_updated_and_undoes() {
    let (mut s, clock) = created();
    let id = s.add_item(note("n", "b")).unwrap();
    let created_updated = s.item(id).unwrap().updated();
    clock.set_unix(created_updated.0 + 40);
    s.set_custom_fields(id, vec![plain_field("label")]).unwrap();
    let item = s.item(id).unwrap();
    assert_eq!(item.updated(), Timestamp(created_updated.0 + 40));
    assert_eq!(item.fields().len(), 1);
    assert_eq!(item.fields()[0].label(), "label");

    let (mut s, _) = created();
    let (_, ids) = fill_to_the_brim(&mut s);
    let id = ids[0];
    let old_updated = s.item(id).unwrap().updated();
    assert!(s.item(id).unwrap().fields().is_empty());
    assert_eq!(
        s.set_custom_fields(id, max_multiline_fields()),
        Err(CoreError::Vault(VaultError::TooLargeToSave))
    );
    assert!(s.item(id).unwrap().fields().is_empty());
    assert_eq!(s.item(id).unwrap().updated(), old_updated);
    assert!(!s.is_dirty());
}

#[test]
fn update_with_fields_is_one_change() {
    // Replaced together, and an empty list clears them.
    let (mut s, _) = created();
    let id = s.add_item(note("n", "b")).unwrap();
    let mut input = note("m", "c");
    input.fields = vec![plain_field("one")];
    s.update_item_and_fields(id, input).unwrap();
    let item = s.item(id).unwrap();
    assert_eq!(item.title(), "m");
    assert_eq!(item.fields().len(), 1);
    s.update_item_and_fields(id, note("m", "c")).unwrap();
    assert!(s.item(id).unwrap().fields().is_empty());

    // A failed write keeps the whole change in memory, for the retry.
    s.store.fail_next_write = Some(StoreError::Io(ErrorKind::StorageFull));
    let mut input = note("k", "c");
    input.fields = vec![plain_field("two")];
    assert!(matches!(
        s.update_item_and_fields(id, input),
        Err(CoreError::Store(_))
    ));
    assert!(s.is_dirty());
    let item = s.item(id).unwrap();
    assert_eq!((item.title(), item.fields().len()), ("k", 1));

    // No room for the fields: the title goes back too.
    let (mut s, _) = created();
    let (_, ids) = fill_to_the_brim(&mut s);
    let id = ids[0];
    let title = s.item(id).unwrap().title().to_owned();
    let mut input = big_login("other");
    input.fields = max_multiline_fields();
    assert_eq!(
        s.update_item_and_fields(id, input),
        Err(CoreError::Vault(VaultError::TooLargeToSave))
    );
    assert_eq!(s.item(id).unwrap().title(), title);
    assert!(!s.is_dirty());
}

#[test]
fn set_fields_refuses_trash() {
    let (mut s, _) = created();
    let id = s.add_item(note("n", "b")).unwrap();
    s.trash(id).unwrap();
    assert_eq!(
        s.set_custom_fields(id, vec![plain_field("label")]),
        Err(CoreError::InTrash)
    );
    assert!(s.item(id).unwrap().fields().is_empty());
}

fn secret_field(label: &str, v: &str) -> CustomField {
    try_field(t(label), FieldValue::Secret(st(v)), None).unwrap()
}

fn codes_field(codes: &[&str]) -> CustomField {
    use crate::fields::RecoveryCode;
    let codes = codes
        .iter()
        .map(|c| RecoveryCode::new(st(c), false))
        .collect();
    try_field(t("codes"), FieldValue::RecoveryCodes(codes), None).unwrap()
}

#[test]
fn reveal_each_slot() {
    use crate::item::SecretSlot;
    let (mut s, _) = created();
    let login_id = s.add_item(login("L", "pw-1")).unwrap();
    s.set_custom_fields(
        login_id,
        vec![
            plain_field("plain"),
            secret_field("tok", "tok-1"),
            codes_field(&["c0", "c1"]),
        ],
    )
    .unwrap();
    let addr = s.add_item(crypto("C")).unwrap();
    let body = s.add_item(note("N", "body-1")).unwrap();
    let get = |s: &S, id, slot| s.reveal(id, slot).map(|v| v.expose().to_owned());
    assert_eq!(get(&s, login_id, SecretSlot::Password).unwrap(), "pw-1");
    assert_eq!(get(&s, login_id, SecretSlot::Notes).unwrap(), "n");
    assert_eq!(
        get(&s, login_id, SecretSlot::Field { position: 1 }).unwrap(),
        "tok-1"
    );
    assert_eq!(
        get(
            &s,
            login_id,
            SecretSlot::Code {
                position: 2,
                index: 1
            }
        )
        .unwrap(),
        "c1"
    );
    assert_eq!(get(&s, addr, SecretSlot::Address).unwrap(), "addr-EXAMPLE");
    assert_eq!(get(&s, addr, SecretSlot::Memo).unwrap(), "memo-1");
    assert_eq!(get(&s, body, SecretSlot::Body).unwrap(), "body-1");
    // Wrong slot for the kind, plain field, out of range, code index past end.
    assert_eq!(
        get(&s, body, SecretSlot::Password),
        Err(CoreError::NoSuchSecret)
    );
    assert_eq!(
        get(&s, login_id, SecretSlot::Field { position: 0 }),
        Err(CoreError::NoSuchSecret)
    );
    assert_eq!(
        get(&s, login_id, SecretSlot::Field { position: 9 }),
        Err(CoreError::NoSuchSecret)
    );
    assert_eq!(
        get(
            &s,
            login_id,
            SecretSlot::Code {
                position: 2,
                index: 2
            }
        ),
        Err(CoreError::NoSuchSecret)
    );
    s.lock();
    assert_eq!(
        get(&s, login_id, SecretSlot::Password),
        Err(CoreError::Locked)
    );
}

#[test]
fn reveal_phrase_slot_refused() {
    use crate::item::SecretSlot;
    let (mut s, _) = created();
    let id = s.add_item(phrase("P", "abandon ability")).unwrap();
    // Notes of a phrase item are a normal slot; the phrase has no slot at all.
    assert_eq!(s.reveal(id, SecretSlot::Notes).unwrap().expose(), "pn");
    for slot in [
        SecretSlot::Password,
        SecretSlot::Body,
        SecretSlot::Address,
        SecretSlot::Memo,
    ] {
        assert_eq!(s.reveal(id, slot).err(), Some(CoreError::NoSuchSecret));
    }
}

#[test]
fn open_item_equals_stored() {
    let (mut s, _) = created();
    let id = s.add_item(login("L", "pw-1")).unwrap();
    s.set_custom_fields(id, vec![secret_field("tok", "tok-1"), codes_field(&["c0"])])
        .unwrap();
    let copy = s.open_item(id).unwrap();
    let stored = s.item(id).unwrap();
    assert_eq!(copy.id(), stored.id());
    assert_eq!(copy.title(), stored.title());
    assert_eq!(copy.updated(), stored.updated());
    assert_eq!(copy.fields().len(), 2);
    assert_eq!(login_password_of(&copy), "pw-1");
    s.lock();
    assert_eq!(s.open_item(id).err(), Some(CoreError::Locked));
    assert_eq!(s.entry(id).err(), Some(CoreError::Locked));
}

fn login_password_of(item: &Item) -> String {
    match item.data() {
        ItemData::Login { password, .. } => password.expose().to_owned(),
        _ => panic!("not a login"),
    }
}

#[test]
fn entry_views_follow_stored_order_and_trash() {
    let (mut s, _) = created();
    let a = s.add_item(login("A", "x")).unwrap();
    let b = s.add_item(crypto("B")).unwrap();
    s.trash(b).unwrap();
    let e = s.entry(a).unwrap();
    assert_eq!(e.title(), "A");
    assert!(e.trashed().is_none());
    assert!(s.entry(b).unwrap().trashed().is_some());
    let titles: Vec<String> = s
        .active_entries()
        .unwrap()
        .map(|e| e.title().to_owned())
        .collect();
    assert_eq!(titles, ["A"]);
}

#[test]
fn set_code_used_saves() {
    let (mut s, _) = created();
    let id = s.add_item(login("L", "x")).unwrap();
    s.set_custom_fields(id, vec![codes_field(&["c0", "c1"])])
        .unwrap();
    s.set_code_used(id, 0, 1, true).unwrap();
    assert!(!s.is_dirty());
    let codes = |s: &S| match s.item(id).unwrap().fields()[0].value() {
        FieldValue::RecoveryCodes(c) => c.iter().map(|c| c.used()).collect::<Vec<_>>(),
        _ => panic!("not codes"),
    };
    assert_eq!(codes(&s), [false, true]);
    s.set_code_used(id, 0, 1, false).unwrap();
    assert_eq!(codes(&s), [false, false]);
    s.trash(id).unwrap();
    assert_eq!(s.set_code_used(id, 0, 0, true), Err(CoreError::InTrash));
}

#[test]
fn set_code_used_out_of_range() {
    let (mut s, _) = created();
    let id = s.add_item(login("L", "x")).unwrap();
    s.set_custom_fields(id, vec![plain_field("p"), codes_field(&["c0"])])
        .unwrap();
    let before = s.item(id).unwrap().updated();
    assert_eq!(
        s.set_code_used(id, 1, 1, true),
        Err(CoreError::NoSuchSecret)
    );
    assert_eq!(
        s.set_code_used(id, 0, 0, true),
        Err(CoreError::NoSuchSecret)
    );
    assert_eq!(
        s.set_code_used(id, 7, 0, true),
        Err(CoreError::NoSuchSecret)
    );
    assert_eq!(s.item(id).unwrap().updated(), before);
    s.lock();
    assert_eq!(s.set_code_used(id, 1, 0, true), Err(CoreError::Locked));
}
