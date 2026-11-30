//! Key structs and serialization.

use age_core::{
    format::FileKey,
    primitives::hkdf,
    secrecy::{ExposeSecret, SecretBox},
};
use rand::{Rng, rand_core::UnwrapErr, rngs::SysRng};
use zeroize::Zeroizing;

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
    let key = Zeroizing::new(hkdf(&[], HEADER_KEY_LABEL, file_key.expose_secret()));
    HmacKey(SecretBox::<[u8; 32]>::init_with_mut(|mac_key| {
        mac_key.copy_from_slice(&*key)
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
    let key = Zeroizing::new(hkdf(
        nonce.as_ref(),
        PAYLOAD_KEY_LABEL,
        file_key.expose_secret(),
    ));
    Ok(PayloadKey((*key).into()))
}
