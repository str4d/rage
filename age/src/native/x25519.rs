//! The classic recipient type, native to age.

// This module implements the deprecated classic recipient for existing keys.
#![allow(deprecated)]

use std::fmt;

#[cfg(feature = "legacy")]
use std::collections::HashSet;

use age_core::{
    format::{FILE_KEY_BYTES, FileKey, Stanza},
    primitives::{aead_decrypt, bech32_decode, bech32_encode, bech32_encode_to_fmt, hkdf_into},
    secrecy::{ExposeSecret, SecretString},
};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

#[cfg(feature = "legacy")]
use {
    age_core::primitives::aead_encrypt,
    base64::{Engine, prelude::BASE64_STANDARD_NO_PAD},
    rand::{rand_core::UnwrapErr, rngs::SysRng},
    x25519_dalek::EphemeralSecret,
};

use crate::{error::DecryptError, util::read::base64_arg};

#[cfg(feature = "legacy")]
use crate::error::EncryptError;

use super::X25519_RECIPIENT_PREFIX as PUBLIC_KEY_PREFIX;

const SECRET_KEY_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("AGE-SECRET-KEY-");

pub(super) const X25519_RECIPIENT_TAG: &str = "X25519";
const X25519_RECIPIENT_KEY_LABEL: &[u8] = b"age-encryption.org/v1/X25519";

pub(crate) const EPK_LEN_BYTES: usize = 32;
pub(crate) const ENCRYPTED_FILE_KEY_BYTES: usize = FILE_KEY_BYTES + 16;

/// The classic age identity type, which can decrypt files encrypted to the corresponding
/// [`Recipient`]. For post-quantum resistance, use [pq::Identity].
///
/// [pq::Identity]: crate::pq::Identity
#[derive(Clone)]
pub struct Identity(StaticSecret);

impl std::str::FromStr for Identity {
    type Err = &'static str;

    /// Parses an X25519 identity from a string.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        bech32_decode(
            s,
            |_| "invalid Bech32 encoding",
            |hrp| {
                (hrp.as_str() == SECRET_KEY_PREFIX.as_str())
                    .then_some(())
                    .ok_or("incorrect HRP")
            },
            |_, bytes| {
                let mut buf = bytes.collect::<Vec<_>>();
                let identity = TryInto::<[u8; 32]>::try_into(buf.as_slice())
                    .map_err(|_| "incorrect identity length")
                    .map(StaticSecret::from)
                    .map(Identity);

                // Clear intermediates
                buf.zeroize();

                identity
            },
        )
    }
}

impl Identity {
    /// Generates a new secret key.
    #[cfg(feature = "legacy")]
    #[deprecated(
        since = "0.13.0",
        note = "This identity is not safe against future cryptographically-relevant quantum computers. Use age::pq::Identity::generate() instead."
    )]
    pub fn generate() -> Self {
        let mut rng = UnwrapErr(SysRng);
        Identity(StaticSecret::random_from_rng(&mut rng))
    }

    /// Serializes this secret key as a string.
    pub fn to_string(&self) -> SecretString {
        let mut sk_bytes = self.0.to_bytes();
        let mut encoded = bech32_encode(SECRET_KEY_PREFIX, &sk_bytes);
        let ret = SecretString::from(encoded.to_uppercase());

        // Clear intermediates
        sk_bytes.zeroize();
        encoded.zeroize();

        ret
    }

    /// Returns the classic recipient key for this secret key.
    ///
    /// This key cannot be converted into a post-quantum identity. Generate a new
    /// [`crate::pq::Identity`] instead for post-quantum encryption.
    pub fn to_public(&self) -> Recipient {
        Recipient((&self.0).into())
    }
}

impl crate::Identity for Identity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        if stanza.tag != X25519_RECIPIENT_TAG {
            return None;
        }

        // Enforce valid and canonical stanza format.
        // https://c2sp.org/age#x25519-recipient-stanza
        let ephemeral_share = match &stanza.args[..] {
            [arg] => match base64_arg::<_, EPK_LEN_BYTES, 33>(arg) {
                Some(ephemeral_share) => ephemeral_share,
                None => return Some(Err(DecryptError::InvalidHeader)),
            },
            _ => return Some(Err(DecryptError::InvalidHeader)),
        };
        if stanza.body.len() != ENCRYPTED_FILE_KEY_BYTES {
            return Some(Err(DecryptError::InvalidHeader));
        }

        let epk: PublicKey = ephemeral_share.into();
        let encrypted_file_key: [u8; ENCRYPTED_FILE_KEY_BYTES] = stanza.body[..]
            .try_into()
            .expect("Length should have been checked above");

        let pk: PublicKey = (&self.0).into();
        let shared_secret = self.0.diffie_hellman(&epk);
        // Replace with `SharedSecret::was_contributory` once x25519-dalek supports newer
        // zeroize (https://github.com/dalek-cryptography/x25519-dalek/issues/74#issuecomment-1159481280).
        if shared_secret
            .as_bytes()
            .iter()
            .fold(0, |acc, b| acc | b)
            .ct_eq(&0)
            .into()
        {
            return Some(Err(DecryptError::InvalidHeader));
        }

        let mut salt = [0; 64];
        salt[..32].copy_from_slice(epk.as_bytes());
        salt[32..].copy_from_slice(pk.as_bytes());

        let mut enc_key = Zeroizing::new([0; 32]);
        hkdf_into(
            &salt,
            X25519_RECIPIENT_KEY_LABEL,
            shared_secret.as_bytes(),
            &mut enc_key,
        );

        // A failure to decrypt is non-fatal (we try to decrypt the recipient
        // stanza with other X25519 keys), because we cannot tell which key
        // matches a particular stanza.
        aead_decrypt(&enc_key, FILE_KEY_BYTES, &encrypted_file_key)
            .ok()
            .map(|pt| {
                Ok(FileKey::init_with_mut(|file_key| {
                    file_key.copy_from_slice(pt.expose_secret())
                }))
            })
    }
}

/// The classic age recipient type. Files encrypted to this recipient can be decrypted
/// with the corresponding [`Identity`]. For post-quantum resistance, use [pq::Recipient].
///
/// This recipient type is anonymous, in the sense that an attacker can't tell from the
/// age-encrypted file alone if it is encrypted to a certain recipient.
///
/// [pq::Recipient]: crate::pq::Recipient
#[deprecated(
    since = "0.13.0",
    note = "Classic X25519 recipients are not safe against future cryptographically-relevant quantum computers. Use age::pq::Recipient for new recipients; keep existing recipients for compatibility."
)]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Recipient(PublicKey);

#[cfg(feature = "legacy")]
impl std::str::FromStr for Recipient {
    type Err = &'static str;

    /// Parses a recipient key from a string.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        bech32_decode(
            s,
            |_| "invalid Bech32 encoding",
            |hrp| {
                if hrp.as_str() == PUBLIC_KEY_PREFIX.as_str() {
                    Ok(())
                } else {
                    Err("incorrect HRP")
                }
            },
            |_, bytes| {
                TryInto::<[u8; 32]>::try_into(bytes.collect::<Vec<_>>())
                    .map_err(|_| "incorrect pubkey length")
                    .map(PublicKey::from)
                    .map(Recipient)
            },
        )
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        bech32_encode_to_fmt(f, PUBLIC_KEY_PREFIX, self.0.as_bytes())
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

#[cfg(feature = "legacy")]
impl crate::Recipient for Recipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), EncryptError> {
        let mut rng = UnwrapErr(SysRng);
        let esk = EphemeralSecret::random_from_rng(&mut rng);
        let epk: PublicKey = (&esk).into();
        let shared_secret = esk.diffie_hellman(&self.0);

        // It is vanishingly unlikely that we generate the all-zero esk, so if we do then
        // it is likely that the RNG is bad, and we should fail loudly.
        // Replace with `SharedSecret::was_contributory` once x25519-dalek supports
        // newer zeroize (https://github.com/dalek-cryptography/x25519-dalek/issues/74#issuecomment-1159481280).
        if bool::from(
            shared_secret
                .as_bytes()
                .iter()
                .fold(0, |acc, b| acc | b)
                .ct_eq(&0),
        ) {
            panic!("Generated the all-zero esk; OS RNG is likely failing!");
        }

        let mut salt = [0; 64];
        salt[..32].copy_from_slice(epk.as_bytes());
        salt[32..].copy_from_slice(self.0.as_bytes());

        let mut enc_key = Zeroizing::new([0; 32]);
        hkdf_into(
            &salt,
            X25519_RECIPIENT_KEY_LABEL,
            shared_secret.as_bytes(),
            &mut enc_key,
        );
        let encrypted_file_key = aead_encrypt(&enc_key, file_key.expose_secret());

        let encoded_epk = BASE64_STANDARD_NO_PAD.encode(epk.as_bytes());

        Ok((
            vec![Stanza {
                tag: X25519_RECIPIENT_TAG.to_owned(),
                args: vec![encoded_epk],
                body: encrypted_file_key,
            }],
            HashSet::new(),
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #[cfg(feature = "legacy")]
    use {
        age_core::{format::FileKey, secrecy::ExposeSecret},
        proptest::prelude::*,
        x25519_dalek::{PublicKey, StaticSecret},
    };

    use super::Identity;

    #[cfg(feature = "legacy")]
    use {
        super::Recipient,
        crate::{Identity as _, Recipient as _},
    };

    pub(crate) const TEST_SK: &str =
        "AGE-SECRET-KEY-1GQ9778VQXMMJVE8SK7J6VT8UJ4HDQAJUVSFCWCM02D8GEWQ72PVQ2Y5J33";
    pub(crate) const TEST_PK: &str =
        "age1t7rxyev2z3rw82stdlrrepyc39nvn86l5078zqkf5uasdy86jp6svpy7pa";

    #[test]
    fn pubkey_encoding() {
        #[cfg(feature = "legacy")]
        let pk: Recipient = TEST_PK.parse().unwrap();
        #[cfg(not(feature = "legacy"))]
        let pk = TEST_SK.parse::<Identity>().unwrap().to_public();
        assert_eq!(pk.to_string(), TEST_PK);
    }

    #[test]
    fn pubkey_from_secret_key() {
        let key = TEST_SK.parse::<Identity>().unwrap();
        assert_eq!(key.to_public().to_string(), TEST_PK);
    }

    #[test]
    fn native_key_hrp_case() {
        use age_core::secrecy::ExposeSecret;

        let key: Identity = TEST_SK.parse().unwrap();
        assert_eq!(key.to_string().expose_secret(), TEST_SK);
        assert!(matches!(
            TEST_SK.to_lowercase().parse::<Identity>(),
            Err("incorrect HRP")
        ));

        #[cfg(feature = "legacy")]
        {
            let recipient: Recipient = TEST_PK.parse().unwrap();
            assert_eq!(recipient.to_string(), TEST_PK);
            assert_eq!(
                TEST_PK.to_uppercase().parse::<Recipient>(),
                Err("incorrect HRP")
            );
        }
    }

    #[cfg(feature = "legacy")]
    proptest! {
        #[test]
        fn wrap_and_unwrap(sk_bytes in proptest::collection::vec(any::<u8>(), ..=32)) {
            let file_key = FileKey::new(Box::new([7; 16]));
            let sk = {
                let mut tmp = [0; 32];
                tmp[..sk_bytes.len()].copy_from_slice(&sk_bytes);
                StaticSecret::from(tmp)
            };

            let res = Recipient(PublicKey::from(&sk))
                .wrap_file_key(&file_key);
            prop_assert!(res.is_ok());
            let (stanzas, labels) = res.unwrap();
            prop_assert!(labels.is_empty());

            let res = Identity(sk).unwrap_stanzas(&stanzas);
            prop_assert!(res.is_some());
            let res = res.unwrap();
            prop_assert!(res.is_ok());
            let res = res.unwrap();

            prop_assert_eq!(res.expose_secret(), file_key.expose_secret());
        }
    }
}
