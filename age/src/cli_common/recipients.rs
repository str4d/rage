use std::io::{self, BufReader};

use super::StdinGuard;
use super::{ReadError, identities::parse_identity_files};
use crate::{Recipient, identity::RecipientsAccumulator, native, util::LimitedReader};

#[cfg(feature = "plugin")]
use crate::{cli_common::UiCallbacks, plugin};

#[cfg(all(feature = "legacy", feature = "ssh"))]
use crate::ssh;

#[cfg(feature = "plugin")]
use crate::EncryptError;

const RECIPIENT_FILE_SIZE_LIMIT: usize = 1 << 24; // 16 MiB

/// Handles error mapping for the given SSH recipient parser.
///
/// Returns `Ok(None)` if the parser finds a parseable value that should be ignored. This
/// case is for handling SSH recipient types that may occur in files we want to be able to
/// parse, but that we do not directly support.
#[cfg(all(feature = "legacy", feature = "ssh"))]
#[allow(deprecated)] // Keep parsing existing SSH recipients.
fn parse_ssh_recipient<F, G>(
    parser: F,
    invalid: G,
    filename: &str,
) -> Result<Option<Box<dyn Recipient + Send>>, ReadError>
where
    F: FnOnce() -> Result<ssh::Recipient, ssh::ParseRecipientKeyError>,
    G: FnOnce() -> Result<Option<Box<dyn Recipient + Send>>, ReadError>,
{
    use ssh::{ParseRecipientKeyError, UnsupportedKey};

    match parser() {
        Ok(pk) => Ok(Some(Box::new(pk))),
        Err(e) => match e {
            ParseRecipientKeyError::Ignore => Ok(None),
            ParseRecipientKeyError::Invalid(_) => invalid(),
            ParseRecipientKeyError::RsaModulusTooLarge => Err(ReadError::RsaModulusTooLarge),
            ParseRecipientKeyError::RsaModulusTooSmall => Err(ReadError::RsaModulusTooSmall),
            ParseRecipientKeyError::Unsupported(key_type) => Err(ReadError::UnsupportedKey(
                filename.to_string(),
                UnsupportedKey::from_key_type(key_type),
            )),
        },
    }
}

/// Parses a native age recipient using its Bech32 prefix to select the recipient type.
///
/// Returns `None` if the prefix does not identify a native recipient type. If the
/// prefix is recognized but the recipient is invalid or its type is disabled,
/// returns `Some(Err(_))`. Callers must not try a plugin in that case.
#[allow(deprecated)] // Parse existing classic recipients when legacy encryption is enabled.
fn parse_native_recipient(s: &str) -> Option<Result<Box<dyn Recipient + Send>, ReadError>> {
    fn parse<R: Recipient + Send + std::str::FromStr<Err = &'static str> + 'static>(
        s: &str,
    ) -> Result<Box<dyn Recipient + Send>, ReadError> {
        s.parse::<R>().map(|r| Box::new(r) as _).map_err(|reason| {
            ReadError::InvalidRecipientEncoding {
                recipient: s.to_owned(),
                reason,
            }
        })
    }

    // The last `1` separates the HRP from the data. Plugin names can themselves contain `1`.
    let (prefix, _) = s.rsplit_once('1')?;
    Some(match bech32::Hrp::parse(prefix).ok()? {
        hrp if hrp == native::PQ_RECIPIENT_PREFIX => parse::<native::pq::Recipient>(s),
        hrp if hrp == native::TAGPQ_RECIPIENT_PREFIX => parse::<native::tagpq::Recipient>(s),
        #[cfg(feature = "legacy")]
        hrp if hrp == native::X25519_RECIPIENT_PREFIX => parse::<native::x25519::Recipient>(s),
        #[cfg(feature = "legacy")]
        hrp if hrp == native::TAG_RECIPIENT_PREFIX => parse::<native::tag::Recipient>(s),
        #[cfg(not(feature = "legacy"))]
        hrp if hrp == native::X25519_RECIPIENT_PREFIX || hrp == native::TAG_RECIPIENT_PREFIX => {
            Err(ReadError::LegacyEncryptionDisabled)
        }
        _ => return None,
    })
}

/// Parses a recipient from a string.
#[allow(deprecated)] // Accept classic and SSH recipients in existing recipient files.
fn parse_recipient(
    _filename: &str,
    s: String,
    recipients: &mut RecipientsAccumulator,
) -> Result<(), ReadError> {
    if let Some(native) = parse_native_recipient(&s) {
        recipients.push(native?);
        return Ok(());
    }
    #[cfg(all(feature = "legacy", feature = "ssh"))]
    if let Some(pk) = parse_ssh_recipient(|| s.parse::<ssh::Recipient>(), || Ok(None), _filename)? {
        recipients.push(pk);
        return Ok(());
    }
    #[cfg(feature = "plugin")]
    {
        let pk = match s.parse::<plugin::Recipient>() {
            Ok(pk) => pk,
            Err(reason) => {
                return Err(ReadError::InvalidRecipientEncoding {
                    recipient: s,
                    reason,
                });
            }
        };
        recipients.push_plugin(pk);
        Ok(())
    }
    #[cfg(not(feature = "plugin"))]
    Err(ReadError::InvalidRecipient(s))
}

/// Reads file contents as a list of recipients
fn read_recipients_list<R: io::BufRead>(
    filename: &str,
    buf: R,
    recipients: &mut RecipientsAccumulator,
) -> Result<(), ReadError> {
    for (line_number, line) in buf.lines().enumerate() {
        let line = line?;

        // Skip empty lines and comments
        if line.is_empty() || line.find('#') == Some(0) {
            continue;
        } else if let Err(_e) = parse_recipient(filename, line, recipients) {
            #[cfg(all(feature = "legacy", feature = "ssh"))]
            match _e {
                ReadError::RsaModulusTooLarge
                | ReadError::RsaModulusTooSmall
                | ReadError::UnsupportedKey(_, _) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, _e.to_string()).into());
                }
                _ => (),
            }

            // Return a line number in place of the line, so we don't leak the file
            // contents in error messages.
            return Err(ReadError::InvalidRecipientsFile {
                filename: filename.to_owned(),
                line_number: line_number + 1,
            });
        }
    }

    Ok(())
}

fn add_identity_file<C: crate::Callbacks>(
    recipients: &mut RecipientsAccumulator,
    identity_file: crate::IdentityFile<C>,
) -> Result<(), ReadError> {
    #[cfg(all(feature = "legacy-decrypt", not(feature = "legacy")))]
    if identity_file.contains_classic_identity() {
        return Err(ReadError::LegacyEncryptionDisabled);
    }
    recipients.with_identities(identity_file);
    Ok(())
}

#[cfg(feature = "armor")]
fn add_encrypted_identity<R: io::Read, C: crate::Callbacks>(
    recipients: &mut RecipientsAccumulator,
    filename: String,
    encrypted: crate::encrypted::EncryptedIdentity<R, C>,
) -> Result<(), ReadError> {
    let file = encrypted
        .decrypt(Some(&filename))
        .map_err(ReadError::EncryptedIdentities)?;
    add_identity_file(recipients, file)
}

/// Reads recipients from the provided arguments.
///
/// `recipients_file_strings` and `identity_strings` may collectively contain at most one
/// entry of `"-"`, which will be interpreted as reading from standard input. An error
/// will be returned if `stdin_guard` is guarding an existing usage of standard input.
///
/// Each file in `recipients_file_strings` and `identity_strings` may be at most 16 MiB.
pub fn read_recipients(
    recipient_strings: Vec<String>,
    recipients_file_strings: Vec<String>,
    identity_strings: Vec<String>,
    max_work_factor: Option<u8>,
    stdin_guard: &mut StdinGuard,
) -> Result<Vec<Box<dyn Recipient + Send>>, ReadError> {
    let mut recipients = RecipientsAccumulator::new();

    for arg in recipient_strings {
        parse_recipient("", arg, &mut recipients)?;
    }

    for arg in recipients_file_strings {
        let f = stdin_guard.open(arg.clone()).map_err(|e| match e {
            ReadError::Io(e) if matches!(e.kind(), io::ErrorKind::NotFound) => {
                ReadError::MissingRecipientsFile(arg.clone())
            }
            _ => e,
        })?;
        let buf = LimitedReader::new(BufReader::new(f), RECIPIENT_FILE_SIZE_LIMIT);
        read_recipients_list(&arg, buf, &mut recipients)?;
    }

    parse_identity_files::<_, ReadError>(
        identity_strings,
        max_work_factor,
        stdin_guard,
        &mut recipients,
        #[cfg(feature = "armor")]
        add_encrypted_identity,
        #[cfg(all(feature = "legacy-decrypt", feature = "ssh"))]
        |recipients, filename, identity| {
            #[cfg(not(feature = "legacy"))]
            {
                let _ = (recipients, identity);
                return Err(ReadError::InvalidRecipient(filename.to_owned()));
            }
            #[cfg(feature = "legacy")]
            {
                #[allow(deprecated)] // Derive a recipient from an existing SSH identity.
                let recipient = parse_ssh_recipient(
                    || ssh::Recipient::try_from(identity),
                    || Err(ReadError::InvalidRecipient(filename.to_owned())),
                    filename,
                )?
                .expect("unsupported identities were already handled");
                recipients.push(recipient);
                Ok(())
            }
        },
        add_identity_file,
    )?;

    recipients
        .build(
            #[cfg(feature = "plugin")]
            UiCallbacks,
        )
        .map_err(|_e| {
            // Only one error can occur here.
            #[cfg(feature = "plugin")]
            {
                match _e {
                    EncryptError::PluginResolve(e) => ReadError::PluginResolve(e),
                    _ => {
                        unreachable!()
                    }
                }
            }

            #[cfg(not(feature = "plugin"))]
            unreachable!()
        })
}

#[cfg(test)]
mod tests {
    use super::read_recipients;
    use crate::cli_common::StdinGuard;

    #[cfg(all(feature = "armor", feature = "legacy-decrypt"))]
    #[test]
    fn encrypted_classic_identity_requires_legacy_encryption() {
        let result = super::add_encrypted_identity(
            &mut super::RecipientsAccumulator::new(),
            "key.age".into(),
            crate::encrypted::tests::encrypted_classic_identity(),
        );
        #[cfg(feature = "legacy")]
        result.unwrap();
        #[cfg(not(feature = "legacy"))]
        assert!(matches!(
            result,
            Err(super::ReadError::LegacyEncryptionDisabled)
        ));
    }

    #[test]
    fn malformed_native_recipients_never_fall_back_to_plugins() {
        for hrp in ["age1pq", "age1tag", "age1tagpq"] {
            // Valid Bech32 (and valid as an opaque plugin recipient), but not a public key.
            let encoded =
                age_core::primitives::bech32_encode(bech32::Hrp::parse(hrp).unwrap(), &[]);
            let mut recipients = super::RecipientsAccumulator::new();
            let error = super::parse_recipient("", encoded.clone(), &mut recipients).unwrap_err();
            if hrp == "age1tag" && !cfg!(feature = "legacy") {
                assert!(matches!(error, super::ReadError::LegacyEncryptionDisabled));
            } else {
                assert!(matches!(
                    error,
                    super::ReadError::InvalidRecipientEncoding { recipient, .. }
                        if recipient == encoded
                ));
            }
            assert!(matches!(
                super::read_recipients_list("keys.txt", format!("# comment\n{encoded}\n").as_bytes(), &mut recipients),
                Err(super::ReadError::InvalidRecipientsFile { filename, line_number: 2 }) if filename == "keys.txt"
            ));
        }
    }

    #[test]
    fn unrecognized_recipient_reports_the_last_parser_error() {
        let input = "not a Bech32 recipient";
        let error =
            super::parse_recipient("", input.into(), &mut super::RecipientsAccumulator::new())
                .unwrap_err();
        #[cfg(feature = "plugin")]
        assert!(matches!(
            error,
            super::ReadError::InvalidRecipientEncoding {
                recipient,
                reason: "invalid Bech32 encoding",
            } if recipient == input
        ));
        #[cfg(not(feature = "plugin"))]
        assert!(matches!(error, super::ReadError::InvalidRecipient(s) if s == input));
    }

    #[cfg(feature = "plugin")]
    #[test]
    fn similarly_named_external_recipients_still_reach_plugins() {
        for hrp in ["age1example", "age1pq1device", "age1tagpq2"] {
            let encoded =
                age_core::primitives::bech32_encode(bech32::Hrp::parse(hrp).unwrap(), &[]);
            super::parse_recipient("", encoded, &mut super::RecipientsAccumulator::new()).unwrap();
        }
    }

    #[test]
    fn classic_recipients_require_legacy() {
        for input in [
            "age1t7rxyev2z3rw82stdlrrepyc39nvn86l5078zqkf5uasdy86jp6svpy7pa",
            "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e",
        ] {
            let parsed = read_recipients(
                vec![input.into()],
                vec![],
                vec![],
                None,
                &mut StdinGuard::new(false),
            );
            #[cfg(feature = "legacy")]
            assert_eq!(parsed.unwrap().len(), 1);
            #[cfg(not(feature = "legacy"))]
            assert!(matches!(
                parsed,
                Err(super::ReadError::LegacyEncryptionDisabled)
            ));
        }
    }
}
