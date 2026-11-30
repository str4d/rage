//! The "tag" recipient type, native to age.

// This module implements the deprecated classic tagged recipient for existing keys.
#![allow(deprecated)]

use std::collections::HashSet;
use std::fmt;

use age_core::{
    format::{FileKey, Stanza},
    primitives::{bech32_decode, bech32_encode_to_fmt, hpke_seal},
    secrecy::ExposeSecret,
};
use base64::{Engine, prelude::BASE64_STANDARD_NO_PAD};
use hpke::{Deserializable, Serializable};
use p256::{
    PublicKey, Sec1Point,
    elliptic_curve::sec1::{FromSec1Point, ToSec1Point},
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};

use crate::EncryptError;

use super::TAG_RECIPIENT_PREFIX as RECIPIENT_PREFIX;

const P256TAG_RECIPIENT_TAG: &str = "p256tag";
const P256TAG_SALT: &str = "age-encryption.org/p256tag";

type Kem = hpke::kem::DhP256HkdfSha256;

/// The non-hybrid tagged age recipient type, designed for hardware keys where decryption
/// potentially requires user presence.
///
/// With knowledge of the recipient, it is possible to check if a stanza was addressed to
/// a specific recipient before attempting decryption. This offers less privacy than the
/// untagged recipient types.
///
/// Use [`crate::tagpq::Recipient`] for new tagged recipients; parse existing classic
/// tagged recipients when compatibility is required.
#[deprecated(
    since = "0.13.0",
    note = "Classic tagged recipients are not safe against future cryptographically-relevant quantum computers. Use age::tagpq::Recipient for new tagged recipients; keep existing recipients for compatibility."
)]
#[derive(Clone, PartialEq, Eq)]
pub struct Recipient {
    /// Compressed encoding of the recipient public key.
    compressed: Sec1Point,
    /// Cached in-memory representation, for HPKE.
    pk_recip: <Kem as hpke::Kem>::PublicKey,
}

impl std::str::FromStr for Recipient {
    type Err = &'static str;

    /// Parses a recipient key from a string.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = bech32_decode(
            s,
            |_| "invalid Bech32 encoding",
            |hrp| {
                (hrp.as_str() == RECIPIENT_PREFIX.as_str())
                    .then_some(())
                    .ok_or("incorrect HRP")
            },
            |_, bytes| Ok(bytes.collect::<Vec<_>>()),
        )?;

        let encoded = Sec1Point::from_bytes(bytes).map_err(|_| "invalid SEC-1 encoding")?;
        if !encoded.is_compressed() {
            return Err("not a compressed SEC-1 encoding");
        }

        let point = PublicKey::from_sec1_point(&encoded)
            .into_option()
            .ok_or("invalid P-256 point")?;

        let pk_recip =
            <Kem as hpke::Kem>::PublicKey::from_bytes(point.to_sec1_point(false).as_bytes())
                .expect("valid");

        Ok(Self {
            compressed: encoded,
            pk_recip,
        })
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        bech32_encode_to_fmt(f, RECIPIENT_PREFIX, self.compressed.as_bytes())
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl crate::Recipient for Recipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), EncryptError> {
        let (enc, ct) = hpke_seal::<Kem, _>(
            &self.pk_recip,
            P256TAG_SALT.as_bytes(),
            file_key.expose_secret(),
            &mut UnwrapErr(SysRng),
        );

        let ikm = enc
            .to_bytes()
            .into_iter()
            .chain(super::static_tag(self.compressed.as_bytes()))
            .collect::<Vec<u8>>();
        let tag = super::stanza_tag(&ikm, P256TAG_SALT);

        let encoded_tag = BASE64_STANDARD_NO_PAD.encode(tag);
        let encoded_enc = BASE64_STANDARD_NO_PAD.encode(enc.to_bytes());

        Ok((
            vec![Stanza {
                tag: P256TAG_RECIPIENT_TAG.to_owned(),
                args: vec![encoded_tag, encoded_enc],
                body: ct,
            }],
            HashSet::new(),
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashSet;

    use age_core::primitives::bech32_encode;
    use hpke::Serializable;
    use p256::{PublicKey, elliptic_curve::sec1::ToSec1Point};

    use super::{Kem, RECIPIENT_PREFIX, Recipient};
    use crate::native::tagged_tests::{self, Scheme};

    pub(crate) const TEST_RECIPIENT: &str =
        "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e";

    struct TestScheme;

    impl Scheme for TestScheme {
        type Kem = Kem;
        type Recipient = Recipient;

        const V1: (&'static str, &'static str) = ("p256tag", "age-encryption.org/p256tag");
        const ENC_BYTES: usize = 65;
        const UNRELATED_STANZA_TAG: &'static str = "X25519";

        fn recipient(pk: &<Kem as hpke::Kem>::PublicKey) -> Recipient {
            let compressed = PublicKey::from_sec1_bytes(&pk.to_bytes())
                .unwrap()
                .to_sec1_point(true);
            bech32_encode(RECIPIENT_PREFIX, compressed.as_bytes())
                .parse()
                .unwrap()
        }

        fn serialized(recipient: &Recipient) -> Vec<u8> {
            recipient.compressed.as_bytes().to_vec()
        }

        fn legacy_tag_input(serialized: &[u8]) -> &[u8] {
            serialized
        }

        fn labels() -> HashSet<String> {
            HashSet::new()
        }
    }

    #[test]
    fn recipient_encoding() {
        let recipient: Recipient = TEST_RECIPIENT.parse().unwrap();
        assert_eq!(recipient.to_string(), TEST_RECIPIENT);
    }

    #[test]
    fn v1_recipient_and_test_identity() {
        tagged_tests::v1_recipient_and_test_identity::<TestScheme>();
    }
}
