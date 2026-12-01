//! Primitive cryptographic operations used across various `age` components.

use core::fmt;

use bech32::primitives::decode::CheckedHrpstring;
use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{self, Aead, AeadCore, AeadInOut, KeyInit, common::typenum::Unsigned},
};
use hkdf::Hkdf;
use secrecy::{ExposeSecretMut, SecretSlice};
use sha2::Sha256;

/// `encrypt[key](plaintext)` - encrypts a message with a one-time key.
///
/// ChaCha20-Poly1305 from [RFC 7539] with a zero nonce.
///
/// [RFC 7539]: https://tools.ietf.org/html/rfc7539
pub fn aead_encrypt(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let c = ChaCha20Poly1305::new(key.into());
    c.encrypt(&[0; 12].into(), plaintext)
        .expect("we won't overflow the ChaCha20 block counter")
}

/// `decrypt[key](ciphertext)` - decrypts a message of an expected fixed size.
///
/// ChaCha20-Poly1305 from [RFC 7539] with a zero nonce.
///
/// The message size is limited to mitigate multi-key attacks, where a ciphertext can be
/// crafted that decrypts successfully under multiple keys. Short ciphertexts can only
/// target two keys, which has limited impact.
///
/// [RFC 7539]: https://tools.ietf.org/html/rfc7539
pub fn aead_decrypt(
    key: &[u8; 32],
    size: usize,
    ciphertext: &[u8],
) -> Result<SecretSlice<u8>, aead::Error> {
    const TAG_LEN: usize = <ChaCha20Poly1305 as AeadCore>::TagSize::USIZE;
    let (encrypted, tag) = ciphertext
        .split_last_chunk::<TAG_LEN>()
        .ok_or(aead::Error)?;
    if encrypted.len() != size {
        return Err(aead::Error);
    }

    let mut plaintext = SecretSlice::from(encrypted.to_vec());
    let c = ChaCha20Poly1305::new(key.into());
    c.decrypt_inout_detached(
        &[0; 12].into(),
        &[],
        plaintext.expose_secret_mut().into(),
        tag.into(),
    )?;
    Ok(plaintext)
}

/// `HKDF[salt, label](key, 32)`
///
/// HKDF from [RFC 5869] with SHA-256. Use [`hkdf_into`] to derive the key directly
/// into storage that will be wiped on drop.
///
/// [RFC 5869]: https://tools.ietf.org/html/rfc5869
pub fn hkdf(salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut okm = [0; 32];
    hkdf_into(salt, label, ikm, &mut okm);
    okm
}

/// Derives the same 32-byte key as [`hkdf()`], writing directly into `out`.
pub fn hkdf_into(salt: &[u8], label: &[u8], ikm: &[u8], out: &mut [u8; 32]) {
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(label, out)
        .expect("out is the correct length");
}

/// The bech32 checksum algorithm, defined in [BIP-173].
///
/// This is identical to [`bech32::Bech32`] except it does not enforce the length
/// restriction, allowing for a reduction in error-correcting properties.
///
/// [BIP-173]: <https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki>
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Bech32Long {}
impl bech32::Checksum for Bech32Long {
    type MidstateRepr = u32;

    type CorrectionField = <bech32::Bech32 as bech32::Checksum>::CorrectionField;
    const ROOT_GENERATOR: Self::CorrectionField = bech32::Bech32::ROOT_GENERATOR;
    const ROOT_EXPONENTS: core::ops::RangeInclusive<usize> = bech32::Bech32::ROOT_EXPONENTS;

    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = bech32::Bech32::CHECKSUM_LENGTH;
    const GENERATOR_SH: [u32; 5] = bech32::Bech32::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = bech32::Bech32::TARGET_RESIDUE;
}

/// Encodes data as a Bech32-encoded string with the given HRP.
///
/// This implements Bech32 as defined in [BIP-173], except it does not enforce the length
/// restriction, allowing for a reduction in error-correcting properties.
///
/// [BIP-173]: https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki
pub fn bech32_encode(hrp: bech32::Hrp, data: &[u8]) -> String {
    bech32::encode_lower::<Bech32Long>(hrp, data).expect("we don't enforce the Bech32 length limit")
}

/// Encodes data to a format writer as a Bech32-encoded string with the given HRP.
///
/// This implements Bech32 as defined in [BIP-173], except it does not enforce the length
/// restriction, allowing for a reduction in error-correcting properties.
///
/// [BIP-173]: https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki
pub fn bech32_encode_to_fmt(f: &mut impl fmt::Write, hrp: bech32::Hrp, data: &[u8]) -> fmt::Result {
    bech32::encode_lower_to_fmt::<Bech32Long, _>(f, hrp, data).map_err(|e| match e {
        bech32::EncodeError::Fmt(error) => error,
        bech32::EncodeError::TooLong(_) => unreachable!("we don't enforce the Bech32 length limit"),
        _ => panic!("Unexpected error: {e}"),
    })
}

/// Decodes a Bech32-encoded string, checks its HRP, and returns its contained data.
///
/// This implements Bech32 as defined in [BIP-173], except it does not enforce the length
/// restriction, allowing for a reduction in error-correcting properties.
/// Decoded data must have canonical zero padding of at most four bits.
///
/// [BIP-173]: https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki
pub fn bech32_decode<E, F, G, H, T>(
    s: &str,
    parse_err: F,
    hrp_filter: G,
    data_parse: H,
) -> Result<T, E>
where
    F: FnOnce(bech32::primitives::decode::CheckedHrpstringError) -> E,
    G: FnOnce(bech32::Hrp) -> Result<(), E>,
    H: FnOnce(bech32::Hrp, bech32::primitives::decode::ByteIter) -> Result<T, E>,
{
    let parsed = CheckedHrpstring::new::<Bech32Long>(s)
        .and_then(|parsed| {
            // The checked checksum does not validate the zero padding discarded by byte_iter.
            // InvalidLength is the closest representable error in the existing callback type;
            // padding failure does not mean that the checksum itself failed.
            parsed.validate_segwit_padding().map_err(|_| {
                bech32::primitives::decode::CheckedHrpstringError::Checksum(
                    bech32::primitives::decode::ChecksumError::InvalidLength,
                )
            })?;
            Ok(parsed)
        })
        .map_err(parse_err)?;
    hrp_filter(parsed.hrp()).and_then(|()| data_parse(parsed.hrp(), parsed.byte_iter()))
}

/// `HPKE.SealBase(pk_recip, info, aad = "", plaintext)`
///
/// HPKE from [RFC 9180] with:
/// - KDF: HKDF-SHA256
/// - AEAD: ChaCha20Poly1305
/// - `aad = ""` (empty)
///
/// # Panics
///
/// Panics if the configured `Kem` produces an error. The native age recipient types that
/// use HPKE are configured with parameters that ensure errors either cannot occur or are
/// cryptographically negligible. If you are using this method for an age plugin, ensure
/// that you choose a KEM with equivalent properties.
///
/// [RFC 9180]: https://tools.ietf.org/html/rfc9180
pub fn hpke_seal<Kem: hpke::Kem, R: rand::CryptoRng>(
    pk_recip: &Kem::PublicKey,
    info: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> (Kem::EncappedKey, Vec<u8>) {
    hpke::single_shot_seal_with_rng::<hpke::aead::ChaCha20Poly1305, hpke::kdf::HkdfSha256, Kem>(
        &hpke::OpModeS::Base,
        pk_recip,
        info,
        plaintext,
        &[],
        rng,
    )
    .expect("no errors should occur with these HPKE parameters")
}

/// `HPKE.OpenBase(enc, sk_recip, info, aad = "", ciphertext)`
///
/// HPKE from [RFC 9180] with:
/// - KDF: HKDF-SHA256
/// - AEAD: ChaCha20Poly1305
/// - `aad = ""` (empty)
///
/// [RFC 9180]: https://tools.ietf.org/html/rfc9180
pub fn hpke_open<Kem: hpke::Kem>(
    encapped_key: &Kem::EncappedKey,
    sk_recip: &Kem::PrivateKey,
    info: &[u8],
    ciphertext: &[u8],
) -> Result<SecretSlice<u8>, hpke::HpkeError> {
    use hpke::{Deserializable, Serializable, aead::AeadTag};

    type A = hpke::aead::ChaCha20Poly1305;
    const TAG_LEN: usize = <AeadTag<A> as Serializable>::OutputSize::USIZE;
    let (encrypted, tag) = ciphertext
        .split_last_chunk::<TAG_LEN>()
        .ok_or(hpke::HpkeError::OpenError)?;
    let mut plaintext = SecretSlice::from(encrypted.to_vec());
    hpke::single_shot_open_inout_detached::<A, hpke::kdf::HkdfSha256, Kem>(
        &hpke::OpModeR::Base,
        sk_recip,
        encapped_key,
        info,
        plaintext.expose_secret_mut().into(),
        &[],
        &AeadTag::<A>::from_bytes(tag)?,
    )?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use hpke::Kem;
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use secrecy::ExposeSecret;

    use super::{aead_decrypt, aead_encrypt, bech32_decode, bech32_encode, hpke_open, hpke_seal};

    #[test]
    fn aead_round_trip() {
        let key = [14; 32];
        let plaintext = b"12345678";
        let mut encrypted = aead_encrypt(&key, plaintext);
        let decrypted = aead_decrypt(&key, plaintext.len(), &encrypted).unwrap();
        assert_eq!(decrypted.expose_secret(), plaintext);
        assert!(aead_decrypt(&key, plaintext.len() + 1, &encrypted).is_err());
        let tag = &encrypted[plaintext.len()..];
        assert!(aead_decrypt(&key, 0, &tag[1..]).is_err());
        *encrypted.last_mut().unwrap() ^= 1;
        assert!(aead_decrypt(&key, plaintext.len(), &encrypted).is_err());
    }

    #[test]
    fn hkdf_into_known_answer() {
        // First 32 output bytes of RFC 5869, Appendix A.1.
        let salt: [u8; 13] = core::array::from_fn(|i| i as u8);
        let info: [u8; 10] = core::array::from_fn(|i| 0xf0 + i as u8);
        let ikm = [0x0b; 22];
        let mut out = [0; 32];
        super::hkdf_into(&salt, &info, &ikm, &mut out);
        assert_eq!(
            out,
            [
                0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
                0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
                0xec, 0xc4, 0xc5, 0xbf,
            ]
        );
        assert_eq!(super::hkdf(&salt, &info, &ikm), out);
    }

    #[test]
    fn bech32_round_trip() {
        let hrp = bech32::Hrp::parse_unchecked("12345678");
        let data = [14; 32];
        let encoded = bech32_encode(hrp, &data);
        let decoded = bech32_decode(
            &encoded,
            |_| (),
            |parsed_hrp| (parsed_hrp == hrp).then_some(()).ok_or(()),
            |_, bytes| Ok(bytes.collect::<Vec<_>>()),
        )
        .unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn bech32_rejects_noncanonical_padding() {
        use bech32::{Fe32, Fe32IterExt};

        let hrp = bech32::Hrp::parse_unchecked("test");
        // Encode five-bit symbols directly so even the invalid padding has a valid checksum.
        let decode = |data: &str| {
            let encoded = data
                .chars()
                .map(|c| Fe32::from_char(c).unwrap())
                .with_checksum::<super::Bech32Long>(&hrp)
                .chars()
                .collect::<String>();
            bech32_decode(
                &encoded,
                |_| (),
                |_| Ok(()),
                |_, bytes| Ok(bytes.collect::<Vec<_>>()),
            )
        };

        // Nonzero padding, and five, six, or seven unused bits.
        for data in ["qqqqp", "q", "qqqqqq", "qqq"] {
            assert_eq!(decode(data), Err(()), "{data}");
        }
        // All legal padding lengths, plus an empty payload.
        for bytes in 0..=5 {
            assert_eq!(
                decode(&"q".repeat((bytes * 8usize).div_ceil(5))),
                Ok(vec![0; bytes])
            );
        }
    }

    #[test]
    fn hpke_round_trip() {
        type Kem = hpke::kem::DhP256HkdfSha256;
        let mut rng = UnwrapErr(SysRng);

        let (sk_recip, pk_recip) = Kem::gen_keypair_with_rng(&mut rng);

        let info = b"foobar";
        let plaintext = b"12345678";

        let (encapped_key, mut ciphertext) =
            hpke_seal::<Kem, _>(&pk_recip, info, plaintext, &mut rng);
        let decrypted = hpke_open::<Kem>(&encapped_key, &sk_recip, info, &ciphertext).unwrap();
        assert_eq!(decrypted.expose_secret(), plaintext);
        *ciphertext.last_mut().unwrap() ^= 1;
        let tag = &ciphertext[plaintext.len()..];
        for invalid in [&ciphertext[..], &tag[1..]] {
            assert!(matches!(
                hpke_open::<Kem>(&encapped_key, &sk_recip, info, invalid),
                Err(hpke::HpkeError::OpenError)
            ));
        }
    }
}
