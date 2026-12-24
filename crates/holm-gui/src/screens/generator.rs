//! The password maker: strong random passwords, or a few random words that are easier to
//! type. The choices ([`Maker`]) are shared by the Generator page and the login form, so a
//! login can get a strong password without leaving the form.
//!
//! The made value is painted, never put in a widget, so it is in no text edit and no
//! accessibility node. It hides after [`REHIDE_PASSWORD_SECS`], when the window loses
//! focus and on lock, like every other shown password.

use core::fmt;
use std::time::Duration;

use eframe::egui;
use holm_core::generator::{
    GeneratorError, MAX_PASSPHRASE_WORDS, MAX_PASSWORD_LEN, MIN_PASSPHRASE_WORDS, MIN_PASSWORD_LEN,
    PassphraseSpec, PasswordSpec, generate_passphrase, generate_password,
};
use holm_core::settings::{REHIDE_PASSWORD_SECS, Settings};
use holm_core::text::SecretText;

use super::FieldIo;
use super::item_view::{COPY_LABEL, DOTS, HIDE_LABEL, copy, countdown};
use crate::messages;
use crate::widgets::secret_field::paint_secret;

/// Label of the button that makes a new password on the Generator page.
pub(crate) const MAKE_ANOTHER_LABEL: &str = "Make another";
/// Label of the button that shows the made password again.
pub(crate) const SHOW_LABEL: &str = "Show";
/// Label of the choice for random characters.
const CHARACTERS_LABEL: &str = "Random characters";
/// Label of the choice for random words.
const WORDS_LABEL: &str = "Words, easier to type";

/// What kind of password to make, and how.
#[derive(Clone, Debug)]
pub(crate) struct Maker {
    /// Words instead of characters.
    words: bool,
    password: PasswordSpec,
    passphrase: PassphraseSpec,
}

impl Maker {
    /// The vault's saved choices, or Holm's defaults while no settings are readable.
    pub(crate) fn new(settings: Option<&Settings>) -> Maker {
        Maker {
            words: false,
            password: settings.map_or(PasswordSpec::DEFAULT, |s| s.password),
            passphrase: settings.map_or(PassphraseSpec::DEFAULT, |s| s.passphrase),
        }
    }

    /// One new password. A failure is a fixed line that says what to change.
    pub(crate) fn make(&self) -> Result<SecretText, &'static str> {
        let made = if self.words {
            generate_passphrase(&self.passphrase)
        } else {
            generate_password(&self.password)
        };
        made.map_err(|e| match e {
            GeneratorError::NoCharacterSets => messages::MAKER_NOTHING_ON,
            GeneratorError::BelowEntropyFloor => messages::MAKER_TOO_EASY,
            _ => messages::MAKER_FAILED,
        })
    }

    /// Draws the choices. Returns whether one changed.
    pub(crate) fn show(&mut self, ui: &mut egui::Ui) -> bool {
        let mut changed = false;
        changed |= ui
            .radio_value(&mut self.words, false, CHARACTERS_LABEL)
            .changed();
        changed |= ui.radio_value(&mut self.words, true, WORDS_LABEL).changed();
        ui.add_space(4.0);
        if self.words {
            let range = MIN_PASSPHRASE_WORDS..=MAX_PASSPHRASE_WORDS;
            let slider = egui::Slider::new(&mut self.passphrase.words, range).text("words");
            changed |= ui.add(slider).changed();
            changed |= ui
                .checkbox(&mut self.passphrase.capitalise, "Capital first letters")
                .changed();
            changed |= ui
                .checkbox(&mut self.passphrase.add_number, "Add a number")
                .changed();
        } else {
            let spec = &mut self.password;
            let range = MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN;
            let slider = egui::Slider::new(&mut spec.length, range).text("characters");
            changed |= ui.add(slider).changed();
            changed |= ui
                .checkbox(&mut spec.lowercase, "Small letters (a to z)")
                .changed();
            changed |= ui
                .checkbox(&mut spec.uppercase, "Capital letters (A to Z)")
                .changed();
            if ui.checkbox(&mut spec.digits, "Numbers (0 to 9)").changed() {
                // A minimum for a set that is off is refused, so they move together.
                spec.min_digits = u8::from(spec.digits);
                changed = true;
            }
            if ui
                .checkbox(&mut spec.symbols, "Symbols (! # $ %)")
                .changed()
            {
                spec.min_symbols = u8::from(spec.symbols);
                changed = true;
            }
            changed |= ui
                .checkbox(
                    &mut spec.avoid_lookalikes,
                    "Leave out letters that look alike (0 and O, 1 and l)",
                )
                .changed();
        }
        changed
    }
}

/// The Generator page. Holds the last made password in a wiping buffer.
pub(crate) struct GeneratorPage {
    maker: Maker,
    /// The made password. Wipes on drop and when replaced.
    made: Option<SecretText>,
    /// When the shown password hides (UI clock). `None` while it is hidden.
    until: Option<Duration>,
    /// The line after a Copy, or from the app's clipboard clear.
    copy_note: Option<String>,
    /// The fixed line when nothing could be made.
    error: Option<&'static str>,
}

impl fmt::Debug for GeneratorPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratorPage")
            .field("made", &self.made.is_some())
            .field("shown", &self.until.is_some())
            .finish_non_exhaustive()
    }
}

impl GeneratorPage {
    /// The page with one password already made and shown.
    pub(crate) fn new(settings: Option<&Settings>, now: Duration) -> GeneratorPage {
        let mut page = GeneratorPage {
            maker: Maker::new(settings),
            made: None,
            until: None,
            copy_note: None,
            error: None,
        };
        page.make(now);
        page
    }

    /// Replaces the password with a new one and shows it.
    fn make(&mut self, now: Duration) {
        self.copy_note = None;
        match self.maker.make() {
            Ok(text) => {
                self.made = Some(text);
                self.error = None;
                self.until = Some(shown_until(now));
            }
            Err(line) => {
                self.made = None;
                self.until = None;
                self.error = Some(line);
            }
        }
    }

    /// Hides the password when its time is up or the window lost focus.
    pub(crate) fn tick(&mut self, now: Duration, focused: bool) {
        if self.until.is_some_and(|until| now >= until || !focused) {
            self.until = None;
        }
    }

    /// Whether the page holds no password.
    pub(crate) fn buffers_empty(&self) -> bool {
        self.made.is_none()
    }

    /// Whether the password shows.
    #[cfg(test)]
    pub(crate) fn is_shown(&self) -> bool {
        self.until.is_some()
    }

    /// Sets or clears the line under the Copy button.
    pub(crate) fn set_copy_note(&mut self, note: Option<String>) {
        self.copy_note = note;
    }

    /// Draws the page. `now` is the UI clock.
    pub(crate) fn show(&mut self, ui: &mut egui::Ui, now: Duration, io: &mut FieldIo<'_>) {
        ui.heading(messages::GENERATOR_LABEL);
        ui.label(messages::GENERATOR_INTRO);
        ui.add_space(8.0);
        if let Some(until) = self.until {
            if let Some(made) = &self.made {
                paint_secret(ui, made.expose());
            }
            countdown(ui, until, now);
        } else if self.made.is_some() {
            ui.label(DOTS);
        }
        let mut again = false;
        ui.horizontal(|ui| {
            if let Some(made) = &self.made {
                if ui.button(COPY_LABEL).clicked() {
                    copy(io, made.expose(), &mut self.copy_note);
                }
                if self.until.is_some() {
                    if ui.button(HIDE_LABEL).clicked() {
                        self.until = None;
                    }
                } else if ui.button(SHOW_LABEL).clicked() {
                    self.until = Some(shown_until(now));
                }
            }
            again = ui.button(MAKE_ANOTHER_LABEL).clicked();
        });
        if let Some(note) = &self.copy_note {
            ui.label(note.as_str());
        }
        if let Some(error) = self.error {
            ui.label(error);
        }
        ui.add_space(8.0);
        ui.separator();
        again |= self.maker.show(ui);
        if again {
            self.make(now);
        }
    }
}

/// When a password shown at `now` hides.
fn shown_until(now: Duration) -> Duration {
    now + Duration::from_secs(u64::from(REHIDE_PASSWORD_SECS))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn makes_passwords_and_words() {
        let mut maker = Maker::new(None);
        let made = maker.make().expect("the defaults are valid");
        assert_eq!(
            made.expose().chars().count(),
            usize::from(PasswordSpec::DEFAULT.length)
        );
        maker.words = true;
        let made = maker.make().expect("the defaults are valid");
        assert_eq!(
            made.expose().split('-').count(),
            usize::from(PassphraseSpec::DEFAULT.words)
        );
    }

    #[test]
    fn a_choice_that_is_too_easy_makes_nothing() {
        let mut maker = Maker::new(None);
        maker.password = PasswordSpec {
            length: 12,
            lowercase: false,
            uppercase: false,
            symbols: false,
            min_symbols: 0,
            ..PasswordSpec::DEFAULT
        };
        assert_eq!(maker.make().err(), Some(messages::MAKER_TOO_EASY));
        maker.password.digits = false;
        maker.password.min_digits = 0;
        assert_eq!(maker.make().err(), Some(messages::MAKER_NOTHING_ON));
    }

    #[test]
    fn page_hides_on_time_and_on_blur() {
        let mut page = GeneratorPage::new(None, Duration::ZERO);
        assert!(page.is_shown());
        page.tick(Duration::from_secs(29), true);
        assert!(page.is_shown());
        page.tick(Duration::from_secs(30), true);
        assert!(!page.is_shown());
        page.make(Duration::ZERO);
        page.tick(Duration::ZERO, false);
        assert!(!page.is_shown());
        assert!(!page.buffers_empty(), "hidden, not forgotten");
        assert_eq!(
            format!("{page:?}"),
            "GeneratorPage { made: true, shown: false, .. }"
        );
    }
}
