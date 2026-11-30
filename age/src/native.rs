use std::collections::HashSet;

use hkdf::Hkdf;
use sha2::{Digest, Sha256};

pub mod pq;
pub mod scrypt;
#[cfg(feature = "legacy")]
pub mod tag;
pub mod tagpq;
#[cfg(feature = "legacy-decrypt")]
pub mod x25519;

#[cfg(test)]
mod tagged_tests;

// Keep the HRPs available for CLI dispatch even when a recipient type is disabled.
#[cfg(any(feature = "legacy-decrypt", feature = "cli-common"))]
pub(crate) const X25519_RECIPIENT_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("age");
pub(crate) const PQ_RECIPIENT_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("age1pq");
#[cfg(any(feature = "legacy", feature = "cli-common"))]
pub(crate) const TAG_RECIPIENT_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("age1tag");
pub(crate) const TAGPQ_RECIPIENT_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("age1tagpq");

fn static_tag(pk: &[u8]) -> [u8; 4] {
    Sha256::digest(pk)[..4]
        .try_into()
        .expect("length is correct")
}

/// Derives a tag for the tagged age recipient formats.
fn stanza_tag(ikm: &[u8], salt: &str) -> [u8; 4] {
    let (tag, _) = Hkdf::<Sha256>::extract(Some(salt.as_bytes()), ikm);
    tag[..4].try_into().expect("correct length")
}

fn label_pq_only() -> HashSet<String> {
    ["postquantum".into()].into_iter().collect()
}
