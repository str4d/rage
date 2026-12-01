//! Key structs and serialization.

use age_core::{
    format::FileKey,
    primitives::hkdf_into,
    secrecy::{ExposeSecret, SecretBox},
};
use rand::{Rng, rand_core::UnwrapErr, rngs::SysRng};

use crate::{
    error::DecryptError,
    format::HeaderV1,
    primitives::{HmacKey, stream::PayloadKey},
    protocol::Nonce,
};

const HEADER_KEY_LABEL: &[u8] = b"header";
const PAYLOAD_KEY_LABEL: &[u8] = b"payload";

pub(crate) fn new_file_key() -> FileKey {
    FileKey::init_with_mut(|file_key| UnwrapErr(SysRng).fill_bytes(file_key))
}

pub(crate) fn mac_key(file_key: &FileKey) -> HmacKey {
    HmacKey(SecretBox::<[u8; 32]>::init_with_mut(|mac_key| {
        hkdf_into(&[], HEADER_KEY_LABEL, file_key.expose_secret(), mac_key)
    }))
}

pub(crate) fn v1_payload_key(
    file_key: &FileKey,
    header: &HeaderV1,
    nonce: &Nonce,
) -> Result<PayloadKey, DecryptError> {
    // Verify the MAC
    header.verify_mac(mac_key(file_key))?;

    // Return the payload key
    let mut key = PayloadKey(Default::default());
    hkdf_into(
        nonce.as_ref(),
        PAYLOAD_KEY_LABEL,
        file_key.expose_secret(),
        key.0.as_mut(),
    );
    Ok(key)
}
