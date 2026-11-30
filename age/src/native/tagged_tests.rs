//! Test helpers shared by the tagged recipient types.
//!
//! Tagged identities are not exposed by the age crate, so the tests for the tagged
//! recipients use the software identity defined here.

use std::{
    collections::HashSet,
    io::{Read, Write},
    iter,
};

use age_core::{
    format::{FileKey, Stanza},
    primitives::{hpke_open, hpke_seal},
    secrecy::ExposeSecret,
};
use base64::{Engine, prelude::BASE64_STANDARD_NO_PAD};
use cipher::KeyInit;
use hmac::{Hmac, Mac};
use hpke::{Deserializable, Kem as _, Serializable};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::{DecryptError, Decryptor, Encryptor, Identity as _, Recipient as _};

/// The version of a tagged stanza.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Version {
    V1,
    V2,
}

/// A tagged recipient type, described in enough detail to test it.
pub(super) trait Scheme {
    type Kem: hpke::Kem;
    type Recipient: crate::Recipient;

    /// The stanza tag and HPKE info string (which is also the tag salt) of the legacy
    /// stanza.
    const V1: (&'static str, &'static str);
    /// The stanza tag and HPKE info string (which is also the tag salt) of the v2 stanza.
    const V2: (&'static str, &'static str);
    /// The length of the encapsulated key.
    const ENC_BYTES: usize;
    /// A stanza tag that this recipient type does not handle.
    const UNRELATED_STANZA_TAG: &'static str;

    /// Builds the recipient for the given public key.
    fn recipient(pk: &<Self::Kem as hpke::Kem>::PublicKey) -> Self::Recipient;

    /// Returns the public key of the given recipient.
    fn public_key(recipient: &Self::Recipient) -> &<Self::Kem as hpke::Kem>::PublicKey;

    /// Returns the encoding of the recipient that is hashed into v2 tags.
    fn serialized(recipient: &Self::Recipient) -> Vec<u8>;

    /// Returns the part of [`Scheme::serialized`] that is hashed into legacy tags.
    fn legacy_tag_input(serialized: &[u8]) -> &[u8];

    /// The labels that the recipient is expected to return.
    fn labels() -> HashSet<String>;
}

fn names<S: Scheme>(version: Version) -> (&'static str, &'static str) {
    match version {
        Version::V1 => S::V1,
        Version::V2 => S::V2,
    }
}

fn decode_exact(arg: &str, len: usize) -> Option<Vec<u8>> {
    BASE64_STANDARD_NO_PAD
        .decode(arg)
        .ok()
        .filter(|bytes| bytes.len() == len)
}

fn decode_enc<S: Scheme>(stanza: &Stanza) -> Vec<u8> {
    decode_exact(&stanza.args[1], S::ENC_BYTES).unwrap()
}

fn copy_stanza(stanza: &Stanza) -> Stanza {
    Stanza {
        tag: stanza.tag.clone(),
        args: stanza.args.clone(),
        body: stanza.body.clone(),
    }
}

/// A software identity for a tagged recipient type, which accepts both stanza versions.
pub(super) struct TestIdentity<S: Scheme> {
    sk: <S::Kem as hpke::Kem>::PrivateKey,
    serialized_recipient: Vec<u8>,
}

impl<S: Scheme> TestIdentity<S> {
    pub(super) fn generate() -> (Self, S::Recipient) {
        let (sk, pk) = S::Kem::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
        let recipient = S::recipient(&pk);
        (
            Self {
                sk,
                serialized_recipient: S::serialized(&recipient),
            },
            recipient,
        )
    }

    // Calculate HKDF-Extract as HMAC, independently of the recipient's writer.
    fn expected_tag(&self, enc: &[u8], version: Version) -> [u8; 4] {
        let (_, salt) = names::<S>(version);
        let mut mac = Hmac::<Sha256>::new_from_slice(salt.as_bytes()).unwrap();
        mac.update(enc);
        match version {
            Version::V1 => {
                mac.update(&Sha256::digest(S::legacy_tag_input(&self.serialized_recipient))[..4])
            }
            Version::V2 => mac.update(&Sha256::digest(&self.serialized_recipient)),
        }
        mac.finalize().into_bytes()[..4].try_into().unwrap()
    }

    fn encoded_tag(&self, enc: &[u8], version: Version) -> String {
        BASE64_STANDARD_NO_PAD.encode(self.expected_tag(enc, version))
    }

    fn legacy_stanza(&self, recipient: &S::Recipient, file_key: &FileKey) -> Stanza {
        let (tag, salt) = S::V1;
        let (enc, body) = hpke_seal::<S::Kem, _>(
            S::public_key(recipient),
            salt.as_bytes(),
            file_key.expose_secret(),
            &mut UnwrapErr(SysRng),
        );
        let enc = enc.to_bytes();
        Stanza {
            tag: tag.into(),
            args: vec![
                self.encoded_tag(&enc, Version::V1),
                BASE64_STANDARD_NO_PAD.encode(enc),
            ],
            body,
        }
    }
}

impl<S: Scheme> crate::Identity for TestIdentity<S> {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        let version = match stanza.tag.as_str() {
            tag if tag == S::V1.0 => Version::V1,
            tag if tag == S::V2.0 => Version::V2,
            _ => return None,
        };
        let (_, salt) = names::<S>(version);
        let (tag, enc) = match &stanza.args[..] {
            [tag, enc] => match (decode_exact(tag, 4), decode_exact(enc, S::ENC_BYTES)) {
                (Some(tag), Some(enc)) => (tag, enc),
                _ => return Some(Err(DecryptError::InvalidHeader)),
            },
            _ => return Some(Err(DecryptError::InvalidHeader)),
        };
        if stanza.body.len() != 32 {
            return Some(Err(DecryptError::InvalidHeader));
        }
        if tag != self.expected_tag(&enc, version) {
            return None;
        }
        let enc = match <S::Kem as hpke::Kem>::EncappedKey::from_bytes(&enc) {
            Ok(enc) => enc,
            Err(_) => return Some(Err(DecryptError::InvalidHeader)),
        };
        match hpke_open::<S::Kem>(&enc, &self.sk, salt.as_bytes(), &stanza.body) {
            Err(hpke::HpkeError::DecapError) => Some(Err(DecryptError::InvalidHeader)),
            res => res.ok().map(|mut pt| {
                Ok(FileKey::init_with_mut(|file_key| {
                    file_key.copy_from_slice(&pt);
                    pt.zeroize();
                }))
            }),
        }
    }
}

pub(super) fn matching_tag_does_not_prevent_trying_later_stanzas<S: Scheme>() {
    let (identity, recipient) = TestIdentity::<S>::generate();
    let (_, other_recipient) = TestIdentity::<S>::generate();
    let file_key = FileKey::new(Box::new([42; 16]));
    let other_key = FileKey::new(Box::new([1; 16]));
    let (mut unrelated, _) = other_recipient.wrap_file_key(&other_key).unwrap();
    let mut collision = copy_stanza(&unrelated[0]);
    let enc = decode_enc::<S>(&collision);
    collision.args[0] = identity.encoded_tag(&enc, Version::V2);
    assert!(identity.unwrap_stanza(&collision).is_none());
    let (matching, _) = recipient.wrap_file_key(&file_key).unwrap();
    unrelated.push(collision);
    unrelated.extend(matching);
    assert_eq!(
        identity
            .unwrap_stanzas(&unrelated)
            .unwrap()
            .unwrap()
            .expose_secret(),
        file_key.expose_secret()
    );
}

pub(super) fn v1_and_v2_recipient_and_test_identity<S: Scheme>() {
    let (identity, recipient) = TestIdentity::<S>::generate();
    let file_key = FileKey::new(Box::new([42; 16]));
    let legacy = identity.legacy_stanza(&recipient, &file_key);
    assert_eq!(legacy.tag, S::V1.0);
    assert_eq!(legacy.args.len(), 2);
    assert_eq!(legacy.body.len(), 32);
    let legacy_enc = decode_enc::<S>(&legacy);
    assert_eq!(
        legacy.args[0],
        identity.encoded_tag(&legacy_enc, Version::V1)
    );
    assert_eq!(
        identity
            .unwrap_stanza(&legacy)
            .unwrap()
            .unwrap()
            .expose_secret(),
        file_key.expose_secret()
    );

    let (stanzas, labels) = recipient.wrap_file_key(&file_key).unwrap();
    assert_eq!(labels, S::labels());
    assert_eq!(stanzas.len(), 1);
    let stanza = &stanzas[0];
    assert_eq!(stanza.tag, S::V2.0);
    assert_eq!(stanza.args.len(), 2);
    assert_eq!(stanza.body.len(), 32);
    let enc = decode_enc::<S>(stanza);
    assert_eq!(stanza.args[0], identity.encoded_tag(&enc, Version::V2));
    assert_eq!(
        identity
            .unwrap_stanza(stanza)
            .unwrap()
            .unwrap()
            .expose_secret(),
        file_key.expose_secret()
    );

    // A stanza of one version is not accepted under the other version's name, with
    // either version's tag.
    let mut relabelled = copy_stanza(stanza);
    relabelled.tag = S::V1.0.into();
    assert!(identity.unwrap_stanza(&relabelled).is_none());
    relabelled.args[0] = identity.encoded_tag(&enc, Version::V1);
    assert!(identity.unwrap_stanza(&relabelled).is_none());
    relabelled = copy_stanza(&legacy);
    relabelled.tag = S::V2.0.into();
    assert!(identity.unwrap_stanza(&relabelled).is_none());
    relabelled.args[0] = identity.encoded_tag(&legacy_enc, Version::V2);
    assert!(identity.unwrap_stanza(&relabelled).is_none());

    let mut unrelated = copy_stanza(stanza);
    unrelated.tag = S::UNRELATED_STANZA_TAG.into();
    assert!(identity.unwrap_stanza(&unrelated).is_none());
    let mut wrong_tag = copy_stanza(stanza);
    let mut different_tag = identity.expected_tag(&enc, Version::V2);
    different_tag[0] ^= 1;
    wrong_tag.args[0] = BASE64_STANDARD_NO_PAD.encode(different_tag);
    assert!(identity.unwrap_stanza(&wrong_tag).is_none());
    wrong_tag.body.pop();
    assert!(matches!(
        identity.unwrap_stanza(&wrong_tag),
        Some(Err(DecryptError::InvalidHeader))
    ));
    let mut corrupt = copy_stanza(stanza);
    corrupt.body[0] ^= 1;
    assert!(identity.unwrap_stanza(&corrupt).is_none());
    assert_eq!(
        identity
            .unwrap_stanzas(&[corrupt, copy_stanza(stanza)])
            .unwrap()
            .unwrap()
            .expose_secret(),
        file_key.expose_secret()
    );

    let mut malformed = copy_stanza(stanza);
    malformed.args.pop();
    assert!(matches!(
        identity.unwrap_stanza(&malformed),
        Some(Err(DecryptError::InvalidHeader))
    ));
    malformed = copy_stanza(stanza);
    malformed.args[0] = "/////x".into(); // Noncanonical encoding of four 0xff bytes.
    assert!(matches!(
        identity.unwrap_stanza(&malformed),
        Some(Err(DecryptError::InvalidHeader))
    ));
    malformed = copy_stanza(stanza);
    malformed.args[1] = BASE64_STANDARD_NO_PAD.encode(vec![0; S::ENC_BYTES - 1]);
    assert!(matches!(
        identity.unwrap_stanza(&malformed),
        Some(Err(DecryptError::InvalidHeader))
    ));
    malformed = copy_stanza(stanza);
    malformed.args[1].pop();
    malformed.args[1].push('B'); // Noncanonical trailing bits for the encapsulated key.
    assert!(matches!(
        identity.unwrap_stanza(&malformed),
        Some(Err(DecryptError::InvalidHeader))
    ));
    malformed = copy_stanza(stanza);
    malformed.body.pop();
    assert!(matches!(
        identity.unwrap_stanza(&malformed),
        Some(Err(DecryptError::InvalidHeader))
    ));

    let message = b"tagged recipient round trip";
    let mut ciphertext = vec![];
    let encryptor =
        Encryptor::with_recipients(iter::once(&recipient as &dyn crate::Recipient)).unwrap();
    {
        let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
        writer.write_all(message).unwrap();
        writer.finish().unwrap();
    }
    let mut reader = Decryptor::new(&ciphertext[..])
        .unwrap()
        .decrypt(iter::once(&identity as &dyn crate::Identity))
        .unwrap();
    let mut plaintext = vec![];
    reader.read_to_end(&mut plaintext).unwrap();
    assert_eq!(plaintext, message);
}
