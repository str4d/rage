//! Primitive cryptographic operations used by `age`.

use age_core::secrecy::{ExposeSecret, SecretBox};
use hmac::{
    Hmac, KeyInit, Mac,
    digest::{CtOutput, MacError},
};
use scrypt::{Params as ScryptParams, errors::InvalidParams, scrypt as scrypt_inner};
use sha2::Sha256;
use std::io::{self, Write};

#[cfg(feature = "armor")]
#[cfg_attr(docsrs, doc(cfg(feature = "armor")))]
pub mod armor;

pub mod stream;

pub(crate) struct HmacKey(pub(crate) SecretBox<[u8; 32]>);

/// `HMAC[key](message)`
///
/// HMAC from [RFC 2104] with SHA-256.
///
/// [RFC 2104]: https://tools.ietf.org/html/rfc2104
pub(crate) struct HmacWriter {
    inner: Hmac<Sha256>,
}

impl HmacWriter {
    /// Constructs a new writer to process input data.
    pub(crate) fn new(key: HmacKey) -> Self {
        HmacWriter {
            inner: Hmac::new_from_slice(key.0.expose_secret()).expect("key is the correct length"),
        }
    }

    /// Checks if `mac` is correct for the processed input.
    pub(crate) fn finalize(self) -> CtOutput<Hmac<Sha256>> {
        self.inner.finalize()
    }

    /// Checks if `mac` is correct for the processed input.
    pub(crate) fn verify(self, mac: &[u8]) -> Result<(), MacError> {
        self.inner.verify_slice(mac)
    }
}

impl Write for HmacWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.inner.update(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `scrypt[salt, N](password)`
///
/// scrypt from [RFC 7914] with r = 8 and P = 1. N must be a power of 2.
///
/// [RFC 7914]: https://tools.ietf.org/html/rfc7914
pub(crate) fn scrypt(
    salt: &[u8],
    log_n: u8,
    password: &str,
) -> Result<SecretBox<[u8; 32]>, InvalidParams> {
    let params = ScryptParams::new(log_n, 8, 1)?;

    Ok(SecretBox::<[u8; 32]>::init_with_mut(|output| {
        scrypt_inner(password.as_bytes(), salt, &params, output)
            .expect("output is the correct length");
    }))
}

#[cfg(test)]
mod tests {
    use age_core::secrecy::ExposeSecret;

    use super::scrypt;

    #[test]
    fn scrypt_known_answer() {
        let key = scrypt(b"salt", 10, "password").unwrap();
        assert_eq!(
            hex::encode(key.expose_secret()),
            "16dbc8906763c7f048977a68f9d305f7710e068ca2cd95dab372125bb3f19608"
        );
    }
}
