use std::{cell::Cell, collections::HashSet, env, io};

use age::Recipient;
use age_core::format::{FileKey, Stanza};

/// The set of known non-PQ stanzas.
const CLASSIC_TAGS: &[&str] = &[
    // Native age stanza kinds
    "X25519",
    "p256tag",
    "p256tagv2",
    "ssh-rsa",
    "ssh-ed25519",
    // The original age-plugin-yubikey stanza
    "piv-p256",
    // age-plugin-tpm stanza
    "tpm-ecc",
    // age-plugin-tlock stanza
    "tlock",
    // age-plugin-ledger stanza
    "ledger-k256",
    // age-plugin-gpg stanza
    "gpg-v1",
    // age-plugin-resign stanza
    "resign-pkesk-v1",
];

/// Returns the first known non-PQ stanza tag, if the header can be inspected.
fn classic_stanza<R>(decryptor: &age::Decryptor<R>) -> Option<&'static str> {
    CLASSIC_TAGS
        .iter()
        .copied()
        .find(|tag| matches!(decryptor.has_recipient_stanza_tag(tag), Some(true)))
}

/// A policy for one encryption or decryption operation. A warning is only emitted when
/// the caller reports that the header was encrypted or decrypted (or, for a mount, that
/// the archive was opened), never while wrapping a key or in Drop.
pub(super) struct PqcPolicy {
    enforcement: Enforcement,
    warnings: Warnings,
    pending: Cell<Option<Classic>>,
}

impl PqcPolicy {
    pub(super) fn from_env() -> Result<Self, InvalidSetting> {
        let enforcement = Enforcement::from_env().map_err(|()| InvalidSetting::Required)?;
        let warnings = Warnings::from_env().map_err(|()| InvalidSetting::Warnings)?;
        Ok(Self {
            enforcement,
            warnings,
            pending: Cell::new(None),
        })
    }

    /// Checks the header before decryption or a passphrase prompt, and remembers a
    /// known classic stanza so that it can be reported once the header is decrypted.
    pub(super) fn check_decrypt<R>(
        &self,
        decryptor: &age::Decryptor<R>,
    ) -> Result<(), &'static str> {
        if let Some(tag) = classic_stanza(decryptor) {
            if self.enforcement.require_decrypt() {
                return Err(tag);
            }
            self.pending.set(Some(Classic::Decrypt(tag)));
        }
        Ok(())
    }

    pub(super) fn completed(&self) {
        if let Some(classic) = self.pending.take() {
            if self.warnings == Warnings::Silence {
                return;
            }
            eprintln!(
                "{}",
                crate::fl!(
                    "warning-msg",
                    warning = crate::fl!(
                        "warn-pqc-classic",
                        url = "https://age-encryption.org/pq-warning"
                    )
                )
            );
            if self.warnings == Warnings::Verbose {
                match classic {
                    Classic::Encrypt => eprintln!("{}", crate::fl!("warn-pqc-enc-verbose")),
                    Classic::Decrypt(tag) => {
                        eprintln!("{}", crate::fl!("warn-pqc-dec-verbose", stanza = tag))
                    }
                }
            }
        }
    }

    /// Reports that the header was successfully encrypted and written, emitting any
    /// pending warning before the payload is encrypted.
    pub(super) fn header_encrypted(&self) {
        self.completed();
    }

    /// Reports that the header was successfully decrypted, emitting any pending warning
    /// before the plaintext is written.
    pub(super) fn header_decrypted(&self) {
        self.completed();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Enforcement {
    AllowInsecure,
    AllowOnlyDecrypt,
    Required,
}

impl Enforcement {
    fn from_env() -> Result<Self, ()> {
        match env::var("AGE_PQC_REQUIRED") {
            Err(env::VarError::NotPresent) => Ok(Self::AllowInsecure),
            Ok(value) => match value.as_str() {
                "YES" => Ok(Self::Required),
                "ALLOW_ONLY_DECRYPT" => Ok(Self::AllowOnlyDecrypt),
                "" | "ALLOW_INSECURE" => Ok(Self::AllowInsecure),
                _ => Err(()),
            },
            Err(env::VarError::NotUnicode(_)) => Err(()),
        }
    }

    fn require_encrypt(self) -> bool {
        self != Self::AllowInsecure
    }

    fn require_decrypt(self) -> bool {
        self == Self::Required
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Warnings {
    Default,
    Verbose,
    Silence,
}

impl Warnings {
    fn from_env() -> Result<Self, ()> {
        match env::var("AGE_PQC_WARNINGS") {
            Err(env::VarError::NotPresent) => Ok(Self::Default),
            Ok(value) => match value.as_str() {
                "" => Ok(Self::Default),
                "VERBOSE" => Ok(Self::Verbose),
                "SILENCE_I_KNOW_ITS_NOT_SAFE" => Ok(Self::Silence),
                _ => Err(()),
            },
            Err(env::VarError::NotUnicode(_)) => Err(()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InvalidSetting {
    Required,
    Warnings,
}

#[derive(Clone, Copy)]
enum Classic {
    Encrypt,
    Decrypt(&'static str),
}

/// Checks the label produced by each actual recipient, including recipients backed by
/// plugins or identity files. The encryptor still calls wrap_file_key exactly once.
pub(super) struct EncryptPolicy<'a> {
    policy: &'a PqcPolicy,
    recipient: &'a dyn Recipient,
}

impl<'a> EncryptPolicy<'a> {
    pub(super) fn new(policy: &'a PqcPolicy, recipient: &'a dyn Recipient) -> Self {
        Self { policy, recipient }
    }
}

impl Recipient for EncryptPolicy<'_> {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
        let (stanzas, labels) = self.recipient.wrap_file_key(file_key)?;
        if !labels.contains("postquantum") {
            if self.policy.enforcement.require_encrypt() {
                return Err(age::EncryptError::Io(io::Error::other(crate::fl!(
                    "err-enc-pqc-required"
                ))));
            }
            self.policy.pending.set(Some(Classic::Encrypt));
        }
        Ok((stanzas, labels))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_are_exact() {
        assert!(Enforcement::Required.require_encrypt());
        assert!(Enforcement::AllowOnlyDecrypt.require_encrypt());
        assert!(!Enforcement::AllowInsecure.require_encrypt());
        assert!(Enforcement::Required.require_decrypt());
        assert!(!Enforcement::AllowOnlyDecrypt.require_decrypt());
        assert!(!Enforcement::AllowInsecure.require_decrypt());
    }

    #[test]
    fn scrypt_passes_the_postquantum_check_and_retains_a_fresh_label() {
        let mut recipient =
            age::scrypt::Recipient::new(age::secrecy::SecretString::from("passphrase".to_owned()));
        recipient.set_work_factor(1);
        let file_key = FileKey::new(Box::new([0; age_core::format::FILE_KEY_BYTES]));
        let policy = PqcPolicy {
            enforcement: Enforcement::Required,
            warnings: Warnings::Default,
            pending: Cell::new(None),
        };
        let required = EncryptPolicy::new(&policy, &recipient);

        let (_, first) = required.wrap_file_key(&file_key).unwrap();
        let (_, second) = required.wrap_file_key(&file_key).unwrap();
        assert!(first.contains("postquantum") && second.contains("postquantum"));
        assert_eq!(first.len(), 2);
        assert_eq!(second.len(), 2);
        assert_ne!(first, second);
        assert!(policy.pending.get().is_none());
    }
}
