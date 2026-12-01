use std::fmt;
use std::io;

use crate::{DecryptError, wfl};

/// Errors that can occur while reading recipients or identities.
#[derive(Debug)]
#[non_exhaustive]
pub enum ReadError {
    /// An error occured while decrypting passphrase-encrypted identities.
    EncryptedIdentities(DecryptError),
    /// An age identity was encrypted without a passphrase.
    IdentityEncryptedWithoutPassphrase(String),
    /// The given identity file could not be found.
    IdentityNotFound(String),
    /// The given recipient string is invalid.
    InvalidRecipient(String),
    /// A recipient encoding is invalid.
    InvalidRecipientEncoding {
        /// The given recipient string.
        recipient: String,
        /// The reason that the recipient string could not be parsed.
        reason: &'static str,
    },
    /// The recipient requires legacy encryption, which is disabled in this build.
    LegacyEncryptionDisabled,
    /// A recipients file contains non-recipient data.
    InvalidRecipientsFile {
        /// The given recipients file.
        filename: String,
        /// The first line containing non-recipient data.
        line_number: usize,
    },
    /// An I/O error occurred while reading.
    Io(io::Error),
    /// The given recipients file could not be found.
    MissingRecipientsFile(String),
    /// Standard input was used by multiple files.
    MultipleStdin,
    /// Errors from resolving a plugin.
    #[cfg(feature = "plugin")]
    #[cfg_attr(docsrs, doc(cfg(feature = "plugin")))]
    PluginResolve(crate::plugin::ResolveError),
    /// A recipient is an `ssh-rsa` public key with a modulus larger than we support.
    #[cfg(all(feature = "legacy-decrypt", feature = "ssh"))]
    #[cfg_attr(docsrs, doc(cfg(all(feature = "legacy-decrypt", feature = "ssh"))))]
    RsaModulusTooLarge,
    /// A recipient is a weak `ssh-rsa` public key with a modulus smaller than 2048 bits.
    #[cfg(all(feature = "legacy-decrypt", feature = "ssh"))]
    #[cfg_attr(docsrs, doc(cfg(all(feature = "legacy-decrypt", feature = "ssh"))))]
    RsaModulusTooSmall,
    /// The given identity file contains an SSH key that we know how to parse, but that we
    /// do not support.
    #[cfg(all(feature = "legacy-decrypt", feature = "ssh"))]
    #[cfg_attr(docsrs, doc(cfg(all(feature = "legacy-decrypt", feature = "ssh"))))]
    UnsupportedKey(String, crate::ssh::UnsupportedKey),
}

impl From<io::Error> for ReadError {
    fn from(e: io::Error) -> Self {
        ReadError::Io(e)
    }
}

/// Shortens a recipient string for display in an error message.
///
/// Post-quantum recipient encodings are around 2000 characters long, which would bury
/// the rest of the error message. Enough of each end is kept to identify the recipient.
fn abbreviate_recipient(recipient: &str) -> String {
    const HEAD: usize = 40;
    const TAIL: usize = 10;
    const ELLIPSIS: &str = "[...]";

    let len = recipient.chars().count();
    if len <= HEAD + ELLIPSIS.len() + TAIL {
        recipient.to_owned()
    } else {
        recipient
            .chars()
            .take(HEAD)
            .chain(ELLIPSIS.chars())
            .chain(recipient.chars().skip(len - TAIL))
            .collect()
    }
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::EncryptedIdentities(e) => e.fmt(f),
            ReadError::IdentityEncryptedWithoutPassphrase(filename) => {
                wfl!(
                    f,
                    "err-read-identity-encrypted-without-passphrase",
                    filename = filename.as_str(),
                )
            }
            ReadError::IdentityNotFound(filename) => wfl!(
                f,
                "err-read-identity-not-found",
                filename = filename.as_str(),
            ),
            ReadError::InvalidRecipient(recipient) => wfl!(
                f,
                "err-read-invalid-recipient",
                recipient = abbreviate_recipient(recipient),
            ),
            ReadError::InvalidRecipientEncoding { recipient, reason } => wfl!(
                f,
                "err-read-invalid-recipient-encoding",
                recipient = abbreviate_recipient(recipient),
                reason = reason.to_string(),
            ),
            ReadError::LegacyEncryptionDisabled => wfl!(f, "err-read-legacy-encryption-disabled"),
            ReadError::InvalidRecipientsFile {
                filename,
                line_number,
            } => wfl!(
                f,
                "err-read-invalid-recipients-file",
                filename = filename.as_str(),
                line_number = line_number,
            ),
            ReadError::Io(e) => write!(f, "{e}"),
            ReadError::MissingRecipientsFile(filename) => wfl!(
                f,
                "err-read-missing-recipients-file",
                filename = filename.as_str(),
            ),
            ReadError::MultipleStdin => wfl!(f, "err-read-multiple-stdin"),
            #[cfg(feature = "plugin")]
            ReadError::PluginResolve(e) => write!(f, "{e}"),
            #[cfg(all(feature = "legacy-decrypt", feature = "ssh"))]
            ReadError::RsaModulusTooLarge => {
                wfl!(f, "err-read-rsa-modulus-too-large", max_size = 4096)
            }
            #[cfg(all(feature = "legacy-decrypt", feature = "ssh"))]
            ReadError::RsaModulusTooSmall => {
                wfl!(f, "err-read-rsa-modulus-too-small")
            }
            #[cfg(all(feature = "legacy-decrypt", feature = "ssh"))]
            ReadError::UnsupportedKey(filename, k) => k.display(f, Some(filename.as_str())),
        }
    }
}

impl std::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(inner) => Some(inner),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ReadError, abbreviate_recipient};

    #[test]
    fn short_recipients_are_displayed_in_full() {
        for recipient in ["", "foobar", &"a".repeat(55), "ключ"] {
            assert_eq!(abbreviate_recipient(recipient), recipient);
        }
    }

    #[test]
    fn long_recipients_are_abbreviated_on_character_boundaries() {
        let recipient = format!("{}{}{}", "a".repeat(40), "é".repeat(100), "z".repeat(10));
        assert_eq!(
            abbreviate_recipient(&recipient),
            format!("{}[...]{}", "a".repeat(40), "z".repeat(10)),
        );
        assert_eq!(
            abbreviate_recipient(&"é".repeat(56)),
            format!("{}[...]{}", "é".repeat(40), "é".repeat(10)),
        );
    }

    #[test]
    fn invalid_recipient_encoding_names_the_recipient_and_reason() {
        let recipient = format!("age1pq1{}", "q".repeat(1953));
        let message = ReadError::InvalidRecipientEncoding {
            recipient: recipient.clone(),
            reason: "invalid Bech32 encoding",
        }
        .to_string();
        assert!(message.contains(&recipient[..40]), "{message}");
        assert!(message.contains("invalid Bech32 encoding"), "{message}");
        assert!(message.len() < 200, "{message}");
    }
}
