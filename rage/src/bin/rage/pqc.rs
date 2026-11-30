use std::{collections::HashSet, env, io};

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
pub(super) fn classic_stanza<R>(decryptor: &age::Decryptor<R>) -> Option<&'static str> {
    CLASSIC_TAGS
        .iter()
        .copied()
        .find(|tag| matches!(decryptor.has_recipient_stanza_tag(tag), Some(true)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PqcPolicy {
    AllowInsecure,
    AllowOnlyDecrypt,
    Required,
}

impl PqcPolicy {
    pub(super) fn from_env() -> Result<Self, ()> {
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

    pub(super) fn require_encrypt(self) -> bool {
        self != Self::AllowInsecure
    }

    pub(super) fn require_decrypt(self) -> bool {
        self == Self::Required
    }
}

/// Checks the label produced by each actual recipient, including recipients backed by
/// plugins or identity files. The encryptor still calls wrap_file_key exactly once.
pub(super) struct EncryptPolicy<'a> {
    policy: PqcPolicy,
    recipient: &'a dyn Recipient,
}

impl<'a> EncryptPolicy<'a> {
    pub(super) fn new(policy: PqcPolicy, recipient: &'a dyn Recipient) -> Self {
        Self { policy, recipient }
    }
}

impl Recipient for EncryptPolicy<'_> {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
        let (stanzas, labels) = self.recipient.wrap_file_key(file_key)?;
        if self.policy.require_encrypt() && !labels.contains("postquantum") {
            return Err(age::EncryptError::Io(io::Error::other(crate::fl!(
                "err-enc-pqc-required"
            ))));
        }
        Ok((stanzas, labels))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_are_exact() {
        assert!(PqcPolicy::Required.require_encrypt());
        assert!(PqcPolicy::AllowOnlyDecrypt.require_encrypt());
        assert!(!PqcPolicy::AllowInsecure.require_encrypt());
        assert!(PqcPolicy::Required.require_decrypt());
        assert!(!PqcPolicy::AllowOnlyDecrypt.require_decrypt());
        assert!(!PqcPolicy::AllowInsecure.require_decrypt());
    }

    #[test]
    fn scrypt_recipient_fails_the_real_postquantum_label_check() {
        crate::i18n::load_languages(&["en-US".parse().unwrap()]);
        let mut recipient =
            age::scrypt::Recipient::new(age::secrecy::SecretString::from("passphrase".to_owned()));
        recipient.set_work_factor(1);
        let file_key = FileKey::new(Box::new([0; age_core::format::FILE_KEY_BYTES]));
        let required = EncryptPolicy::new(PqcPolicy::Required, &recipient);

        let err = required.wrap_file_key(&file_key).err().unwrap().to_string();
        assert!(err.contains("AGE_PQC_REQUIRED"), "{err}");
        assert!(!err.contains("{$recipient}"), "{err}");
        assert!(!err.contains("passphrase"), "{err}");

        let allowed = EncryptPolicy::new(PqcPolicy::AllowInsecure, &recipient);
        let (_, labels) = allowed.wrap_file_key(&file_key).unwrap();
        assert!(!labels.contains("postquantum"));
    }
}
