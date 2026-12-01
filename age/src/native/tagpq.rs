//! The "tagpq" recipient type, native to age.

use std::collections::HashSet;
use std::fmt;

use age_core::{
    format::{FileKey, Stanza},
    primitives::{bech32_decode, bech32_encode_to_fmt, hpke_seal},
    secrecy::ExposeSecret,
};
use base64::{Engine, prelude::BASE64_STANDARD_NO_PAD};
use hpke::{Deserializable, Serializable};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sha2::{Digest, Sha256};

use crate::EncryptError;

use super::TAGPQ_RECIPIENT_PREFIX as RECIPIENT_PREFIX;

const MLKEM768P256TAGV2_RECIPIENT_TAG: &str = "mlkem768p256tagv2";
const MLKEM768P256TAGV2_SALT: &str = "age-encryption.org/mlkem768p256tagv2";

type Kem = hpke::kem::MlKem768P256;

/// The hybrid post-quantum tagged age recipient type, designed for hardware keys where
/// decryption potentially requires user presence.
///
/// With knowledge of the recipient, it is possible to check if a stanza was addressed to
/// a specific recipient before attempting decryption. This offers less privacy than the
/// untagged recipient types.
#[derive(Clone, PartialEq)]
pub struct Recipient(<Kem as hpke::Kem>::PublicKey);

impl std::str::FromStr for Recipient {
    type Err = &'static str;

    /// Parses a recipient key from a string.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        bech32_decode(
            s,
            |_| "invalid Bech32 encoding",
            |hrp| {
                (hrp.as_str() == RECIPIENT_PREFIX.as_str())
                    .then_some(())
                    .ok_or("incorrect HRP")
            },
            |_, bytes| {
                <Kem as hpke::Kem>::PublicKey::from_bytes(&bytes.collect::<Vec<_>>())
                    .map_err(|_| "invalid recipient")
                    .map(Self)
            },
        )
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        bech32_encode_to_fmt(f, RECIPIENT_PREFIX, &self.0.to_bytes())
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl Recipient {
    fn tag_v2(&self, enc: &[u8]) -> [u8; 4] {
        let ikm = enc
            .iter()
            .copied()
            .chain(Sha256::digest(self.0.to_bytes()))
            .collect::<Vec<u8>>();
        super::stanza_tag(&ikm, MLKEM768P256TAGV2_SALT)
    }
}

impl crate::Recipient for Recipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), EncryptError> {
        let (enc, ct) = hpke_seal::<Kem, _>(
            &self.0,
            MLKEM768P256TAGV2_SALT.as_bytes(),
            file_key.expose_secret(),
            &mut UnwrapErr(SysRng),
        );

        let tag = self.tag_v2(&enc.to_bytes());

        let encoded_tag = BASE64_STANDARD_NO_PAD.encode(tag);
        let encoded_enc = BASE64_STANDARD_NO_PAD.encode(enc.to_bytes());

        Ok((
            vec![Stanza {
                tag: MLKEM768P256TAGV2_RECIPIENT_TAG.to_owned(),
                args: vec![encoded_tag, encoded_enc],
                body: ct,
            }],
            super::label_pq_only(),
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashSet;

    use base64::{Engine, prelude::BASE64_STANDARD_NO_PAD};
    use hpke::Serializable;
    use sha2::{Digest, Sha256};

    use super::{Kem, Recipient};
    use crate::native::{
        label_pq_only,
        tagged_tests::{self, Scheme},
    };

    pub(crate) const TEST_RECIPIENT: &str = "age1tagpq1m3e4wvp6hzcrn9exhy0ae3xfx2sjymp594k3tg7j4dpmj922we65vtnmrt2pyallax8669zqkr2pmfchptr4n38kug2xmcmp3adk2lnjqu00x5kxz5pvhmrltvfh9wuq973pcx35cnq8syn9qd3tzpehgztl4xpzr3tpd67g8af9trnjpc05gh7wu536aq4qt2y8zhsm4tvrfpsfl36qs5fpzysnk3sp9w77qzeg49357xex40v4s2lvt620swyys7u8yxdcnu4rkkwxdmt55gsuc3h5c5swahnegjgqwc60hn085ec3sjztwm45l44y3j2at9t6v9zra4ek3kek6waecqm98yaxl37w0d2zra626nz63jdm5sg59w7lyptw83zm6fntd8d0x03a9z6h9prfgpygzar6zrxjcrt4cdctk2mhf95s4a6v4zklfd49xhpsaeujm57thx2x3e3hwzc86ftfhmq5mkxxz3d6r8ws24xj4qfn73eyezg2wy094e3why592pghz27ruq3vkyegrv80eftnw9wqzwgvnwyseaus0yt84fylzrpzp6x2fguxuqjmgudr8xd33qm30evdpxd3jvjg8qh4q60kyq80jgff369k7nrepdc38grd2dava520excqp0ey0x39khx8ry03yffcatgv84fsx5j49djpapedsy693zute5xv5g2ewzrlj5se7akvkc4g4vmzhputpq8eyj9wz5dz6qtn7g3cfpd95nahw4ytspan0feyye04dcylv24ege7zkaj004gjwcxqxfqu2quawa83sx452jqjn8t48czp0xspwgnmvjyhttzzy6nhq8xzkdwnvsfefkwva6asrqc93zjn4rly5gnlv93xy3uzmr39szvjnf63426qzyeyvguc4vdcquwgsxgq236afcpqz866ny4tn7ckc0umefj242rt5vtvwqzzrvfev2mpvqcufp9pqvefyv4ftyuhgausfzuaadsczeykmft5wv3frzgrcp9ztr93h478ke4t86spp2uhyjkj73mp9g92ddk2fpv7v3njzsqgwhq3789sqrgkskehn0zjscckhwftyq4vet7vrlx2hs5kd9cwnq6t0djffhh3zquh4j3p0yaj9z2rc9wykg0usqw7983rrgur9jg8rnnqypwcz2lyclnnc705fc5g3an93ps60q6mxqp85u0ewtxdjlqcks84yduft0a0g6e7naew3v9u2d08knarvajn8q3gq9pgxde3s7nx94lus48wwvw2xjm7k82tvylec2393jdsuvch2xpe77w8hpv9nvsxfsrs270njpmfvpmgyk2cffl9tjp3qqcc4dfkf5rme2dg0x7ew8g39www5smm705q5da4eqvnqwrkavtq6xje9ss38hnkglz4eddz8f5qruvqmq2ff9l22gwkv8h432rdkysy0grkul8e2fedvkyyapfxt760udcgu92m54wl9yavmj4ga3ph9r5n99cjrq6wj5v33x33fe5vkjvfwnnt40wuv2hyexc9f4ylyqv9ldqq9epd4yuv8vrsfx2qy2kqz08kqhnzspy6s0x8fa5c2xkg5y2q0rvz4vnk7rp0acg6eksc3t7cxnn8y7glkjsqja3p56uz6vvhcw55d3ysad0hvsqxpjnc7svenf2gc5xn5kyr0et2vvyruxlnpqcdpqh9pzplumy5yzjxftyzh9ujfw0jq7ee60zx2x23p0jzyh9dvmly8p9h9ysptlqu7kwnejd65dnr75a0np2fvke8xen38r57w6z3wz3mycjmmn267wwxndfh9jdps7uxtct2wwfgamkpa5ap8s96lhfjztpwcm6fguhphu38yunu2v4vz3syzrvgwtqpemkewzp766nyu6texxvjlaemnhyyqutkcy6a42vqfsz49rw5wr4gt70r4vdaasehqjg46fnyts4sthrxadfllha3avu49wsj2c4jx";

    struct TestScheme;

    impl Scheme for TestScheme {
        type Kem = Kem;
        type Recipient = Recipient;

        const V1: (&'static str, &'static str) =
            ("mlkem768p256tag", "age-encryption.org/mlkem768p256tag");
        const V2: (&'static str, &'static str) =
            ("mlkem768p256tagv2", "age-encryption.org/mlkem768p256tagv2");
        const ENC_BYTES: usize = 1153;
        const UNRELATED_STANZA_TAG: &'static str = "p256tag";

        fn recipient(pk: &<Kem as hpke::Kem>::PublicKey) -> Recipient {
            Recipient(pk.clone())
        }

        fn public_key(recipient: &Recipient) -> &<Kem as hpke::Kem>::PublicKey {
            &recipient.0
        }

        fn serialized(recipient: &Recipient) -> Vec<u8> {
            recipient.0.to_bytes().to_vec()
        }

        // The legacy hybrid tag is computed over just the uncompressed P-256 point.
        fn legacy_tag_input(serialized: &[u8]) -> &[u8] {
            &serialized[1184..]
        }

        fn labels() -> HashSet<String> {
            label_pq_only()
        }
    }

    #[test]
    fn recipient_encoding() {
        let recipient: Recipient = TEST_RECIPIENT.parse().unwrap();
        assert_eq!(recipient.to_string(), TEST_RECIPIENT);
        assert!(matches!(
            TEST_RECIPIENT.to_uppercase().parse::<Recipient>(),
            Err("incorrect HRP")
        ));
    }

    #[test]
    fn c2sp_tag_v2_vector() {
        // The mlkem768p256tagv2 example stanza from the age specification as updated by
        // https://github.com/C2SP/C2SP/pull/402 (also tested by Go age).
        let recipient: Recipient = TEST_RECIPIENT.parse().unwrap();
        let enc = BASE64_STANDARD_NO_PAD.decode(concat!(
            "T8P8TIsrzv33AhLYDRLkb81oaz/KM1exF3emno9CNRrH60TLj3sy8opqJyodBbLNajiKhqUDMFdcZmgFhL3Al+AmewknecoZPBoApOXw5dFX5EfdRsJ7PHJPU85hwJmmmHeroEpHNJfntOohcYa/Ae1vOJ/8QMa2AapryzYsvvExZFba/sMJ6und3XRoVFuZpnKCBXR33N3cC8pGDc5FHvDk5v89fjbZxDmF3FAmd2yBqOu8bXlI7/EJRSax2osycNtR3uk+2Abs2+E9HtmWqa1X0rZL9UTvI4YYKITau41sN7fHJGUUfU5lgMPjD+RhRp+Ux04JTBUcGB1Nw15SewY8OgrY8PGymBb/uQsbL8glvbZ9Mcbqw8tKnnC+NoBXiRS6w4fe2YQvIyhbjRS8G63ZQtmsELldMvoXoWq11GOv4h/w1QYV+rTGEFF9CUjImw5dyndRUudR3w2MYXvZf1r61dpPrS0pFYm7jbTS80FIvquvRp7F4njHcYVywsmjGEYabGqffHhj+WSIF+6VzwvA1K6ckpDeQ72XYln6kJOKDnv3VdMorUBGppC8Swkdk+w76vsSjirKZyQDZIbcPweTbOBIu41H/sPApIIMW+vL+IuW3VoF6U9rxC8b9Rdm9ITssUNxJMzfhSeIIK5IDSBgyCnllKmEiDSUp7ofNgufwtT0d5NQekPOfjSLzifzMUs9knxDaLRHGVxklthIX9zpEXcKZbS3iojjTjSY6MSCqICr7H30lVojDQAoQ/DotCDcS82SCRzkXQNfSGYkfgt8aiU9ix5VFzo4sz1ixJAB/yLO08grgLgQEaa89C++u2ScnN1HpUCmx3ovPNkOyMd92E3WRROPUQKtmlmwm+KHwAnYaCD3G4OlP6HTRdNYA037hrRzkYIH+DKV5sqhbFf3ayVChOUVZ1Vjh5Amu+6uoLwr3uT01KYNAX0+iwz4kS4VmVplFH+NbH5fRXdphRaZiGkCCHsZcUZAXzasQDvsVL7xm423ktD/nGbn7Ja9nEf2GPRqy2Nj/I/tzKDaxqM8YRTtDY9/oQmNIn1tcHoO9yn0UMLkBDIoZZLSnnm3MTKxKAftjW1zXIdkPeTSM7UYhG9Tnobe04dSO3Y+cC09QVslhQJkmysSsKOU3Skd1ZhHV0Y4ETivjhm8YYYOhnHpYX0xWHsnVMkErNRLKjRCYd58p6rugnVApVOZ3KTc5smj0JhXcvJujp/nBefyg4RVDD+Vcb63ukigo7RFvkiAWFPEn/cWaOWdIVdkLOhjp6R84woF08jBSld7yGnuVJrdPQHcaDR/lKCE+jjRoMsHbRr7bohFZQOLgGD3uqbH0V42TfkBBTafy2T9zMtLHkc6KwYyXILVZQ7hybEbGRiimA0O4wcyvlL3lOT4X7g7/ODvqv5n6CVnuh/GFiEDZ40qp4sxOlkFJ4Q0ZpqItTkEv45v+pE22yEy8fSm9nFva6B5lpiSSbEB7QKfyyH7EbCwnmLTLk5X860JKat2Hb+PqrB3Yp+EqT7z46RHdm4Q+Q"
        )).unwrap();
        assert_eq!(enc.len(), 1153);
        assert_eq!(
            BASE64_STANDARD_NO_PAD.encode(recipient.tag_v2(&enc)),
            "RVVMmQ"
        );
        let legacy_ikm = enc
            .iter()
            .copied()
            .chain(
                Sha256::digest(&recipient.0.to_bytes()[1184..])[..4]
                    .iter()
                    .copied(),
            )
            .collect::<Vec<_>>();
        assert_ne!(
            super::super::stanza_tag(&legacy_ikm, "age-encryption.org/mlkem768p256tag"),
            recipient.tag_v2(&enc)
        );
    }

    #[test]
    fn matching_tag_does_not_prevent_trying_later_stanzas() {
        tagged_tests::matching_tag_does_not_prevent_trying_later_stanzas::<TestScheme>();
    }

    #[test]
    fn v1_and_v2_recipient_and_test_identity() {
        tagged_tests::v1_and_v2_recipient_and_test_identity::<TestScheme>();
    }
}
