//! Common helpers for CLI binaries.

use age_core::secrecy::{ExposeSecret, SecretString};
use pinentry::{ConfirmationDialog, PassphraseInput};
use rand::{
    CryptoRng,
    distr::{Distribution, Uniform},
    rand_core::UnwrapErr,
    rngs::SysRng,
};
use rpassword::prompt_password;

use std::io;
use subtle::ConstantTimeEq;

use crate::{Callbacks, fl};

mod error;
pub use error::ReadError;

pub mod file_io;

mod identities;
pub use identities::read_identities;

mod recipients;
pub use recipients::read_recipients;

const BIP39_WORDLIST: &str = include_str!("../assets/bip39-english.txt");

/// `GPG_ERR_UNKNOWN_COMMAND` from `libgpg-error`.
///
/// Assuan servers return this when they do not implement a command. `SETTIMEOUT`
/// and `SETREPEAT` are optional pinentry commands: pinentry 0.8.1 implements
/// neither, and several later pinentry builds still omit `SETTIMEOUT`.
const GPG_ERR_UNKNOWN_COMMAND: u16 = 275;

fn is_unknown_command(err: &pinentry::Error) -> bool {
    match err {
        pinentry::Error::Gpg(gpg) => gpg.code() == GPG_ERR_UNKNOWN_COMMAND,
        _ => false,
    }
}

/// Runs a pinentry dialog, then retries it once without `SETTIMEOUT` when the
/// binary reports that it does not understand a command.
///
/// `dialog(true)` enables the timeout. The retry exists because pinentry replies
/// to an unimplemented `SETTIMEOUT` before showing a prompt, which would
/// otherwise abort passphrase entry.
fn with_optional_timeout<T>(
    dialog: impl Fn(bool) -> Option<pinentry::Result<T>>,
) -> Option<pinentry::Result<T>> {
    let result = dialog(true)?;
    if result.as_ref().is_err_and(is_unknown_command) {
        Some(dialog(false).unwrap_or(result))
    } else {
        Some(result)
    }
}

fn open_passphrase_input<'a>() -> Option<PassphraseInput<'a>> {
    // Check for the pinentry environment variable. If it's not present try to use the default
    // binary.
    match std::env::var("PINENTRY_PROGRAM") {
        Ok(pinentry) => PassphraseInput::with_binary(pinentry),
        Err(_) => PassphraseInput::with_default_binary(),
    }
}

/// A guard that helps to ensure that standard input is only used once.
pub struct StdinGuard {
    stdin_used: bool,
}

impl StdinGuard {
    /// Constructs a new `StdinGuard`.
    ///
    /// `input_is_stdin` should be set to `true` if standard input is being used for
    /// plaintext input during encryption, or ciphertext input during decryption.
    pub fn new(input_is_stdin: bool) -> Self {
        Self {
            stdin_used: input_is_stdin,
        }
    }

    fn open(&mut self, filename: String) -> Result<file_io::InputReader, ReadError> {
        let input = file_io::InputReader::new(Some(filename))?;
        if matches!(input, file_io::InputReader::Stdin(_)) {
            if self.stdin_used {
                return Err(ReadError::MultipleStdin);
            }
            self.stdin_used = true;
        }
        Ok(input)
    }
}

fn confirm(query: &str, ok: &str, cancel: Option<&str>) -> pinentry::Result<bool> {
    let pinentry_result = with_optional_timeout(|with_timeout| {
        // pinentry binary is available!
        let mut input = ConfirmationDialog::with_default_binary()?;
        input.with_ok(ok);
        if let Some(cancel) = cancel {
            input.with_cancel(cancel);
        }
        if with_timeout {
            input.with_timeout(30);
        }
        Some(input.confirm(query))
    });
    match pinentry_result {
        // The binary does not implement the dialog (for example, it rejected
        // SETTIMEOUT and the retry still failed). Ask on the terminal instead.
        Some(Err(e)) if is_unknown_command(&e) => {}
        Some(result) => return result,
        None => {}
    }

    // Fall back to CLI interface.
    let term = console::Term::stderr();
    let initial = format!("{query}: (y/n) ");
    loop {
        term.write_str(&initial)?;
        let response = term.read_line()?.to_lowercase();
        if ["y", "yes"].contains(&response.as_str()) {
            break Ok(true);
        } else if ["n", "no"].contains(&response.as_str()) {
            break Ok(false);
        }
    }
}

/// Requests a secret from the user.
///
/// If a `pinentry` binary is available on the system, it is used to request the secret.
/// If not, we fall back to requesting directly in the CLI via a TTY.
///
/// This API does not take the secret directly from stdin, because it is specifically
/// intended to take the secret from a human.
///
/// # Parameters
///
/// - `description` is the primary information provided to the user about the secret
///   being requested. It is printed in all cases.
/// - `prompt` is a short phrase such as "Passphrase" or "PIN". It is printed in front of
///   the input field when `pinentry` is used.
/// - `confirm` is an optional short phrase such as "Confirm passphrase". Setting it
///   enables input confirmation.
/// - If `confirm.is_some()` then an empty secret is allowed.
pub fn read_secret(
    description: &str,
    prompt: &str,
    confirm: Option<&str>,
) -> pinentry::Result<SecretString> {
    let mismatch_error = fl!("cli-secret-input-mismatch");
    let empty_error = fl!("cli-secret-input-required");
    let pinentry_result = with_optional_timeout(|with_timeout| {
        // User-set or default pinentry binary is available!
        let mut input = open_passphrase_input()?;
        input.with_description(description).with_prompt(prompt);
        if with_timeout {
            input.with_timeout(30);
        }
        if let Some(confirm_prompt) = confirm {
            input.with_confirmation(confirm_prompt, &mismatch_error);
        } else {
            input.required(&empty_error);
        }
        Some(input.interact())
    });
    match pinentry_result {
        // pinentry 0.8.1 rejects SETREPEAT, which is how passphrase confirmation
        // is requested. Keep the confirmation by asking on the terminal.
        Some(Err(e)) if is_unknown_command(&e) => {}
        Some(result) => return result,
        None => {}
    }

    // Fall back to CLI interface.
    let passphrase = prompt_password(format!("{description}: ")).map(SecretString::from)?;
    if let Some(confirm_prompt) = confirm {
        let confirm_passphrase =
            prompt_password(format!("{confirm_prompt}: ")).map(SecretString::from)?;

        if !bool::from(
            passphrase
                .expose_secret()
                .as_bytes()
                .ct_eq(confirm_passphrase.expose_secret().as_bytes()),
        ) {
            return Err(pinentry::Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                fl!("cli-secret-input-mismatch"),
            )));
        }
    } else if passphrase.expose_secret().is_empty() {
        return Err(pinentry::Error::Cancelled);
    }

    Ok(passphrase)
}

/// Implementation of age callbacks that makes requests to the user via the UI.
#[derive(Clone, Copy)]
pub struct UiCallbacks;

impl Callbacks for UiCallbacks {
    fn display_message(&self, message: &str) {
        eprintln!("{message}");
    }

    fn confirm(&self, message: &str, yes_string: &str, no_string: Option<&str>) -> Option<bool> {
        confirm(message, yes_string, no_string).ok()
    }

    fn request_public_string(&self, description: &str) -> Option<String> {
        let term = console::Term::stderr();
        term.write_str(description).ok()?;
        term.read_line().ok().filter(|s| !s.is_empty())
    }

    fn request_passphrase(&self, description: &str) -> Option<SecretString> {
        read_secret(description, &fl!("cli-passphrase-prompt"), None).ok()
    }
}

/// A passphrase.
pub enum Passphrase {
    /// Typed by the user.
    Typed(SecretString),
    /// Generated.
    Generated(SecretString),
}

impl Passphrase {
    /// Generates a secure passphrase.
    pub fn random<R: CryptoRng>(mut rng: R) -> Self {
        let between = Uniform::try_from(0..2048).expect("valid");
        let new_passphrase = (0..10)
            .map(|_| {
                BIP39_WORDLIST
                    .lines()
                    .nth(between.sample(&mut rng))
                    .expect("index is in range")
            })
            .fold(String::new(), |acc, s| {
                if acc.is_empty() {
                    acc + s
                } else {
                    acc + "-" + s
                }
            });
        Passphrase::Generated(SecretString::from(new_passphrase))
    }
}

/// Reads a passphrase from stdin, or generates a secure one if none is provided.
pub fn read_or_generate_passphrase() -> pinentry::Result<Passphrase> {
    let res = read_secret(
        &fl!("cli-passphrase-desc"),
        &fl!("cli-passphrase-prompt"),
        Some(&fl!("cli-passphrase-confirm")),
    )?;

    if res.expose_secret().is_empty() {
        Ok(Passphrase::random(UnwrapErr(SysRng)))
    } else {
        Ok(Passphrase::Typed(res))
    }
}
