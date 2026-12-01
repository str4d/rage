use std::io;

#[cfg(all(any(feature = "armor", feature = "cli-common"), windows))]
pub(crate) const LINE_ENDING: &str = "\r\n";
#[cfg(all(any(feature = "armor", feature = "cli-common"), not(windows)))]
pub(crate) const LINE_ENDING: &str = "\n";

pub(crate) struct LimitedReader<R> {
    inner: R,
    n: usize,
    limit_exceeded: bool,
}
impl<R> LimitedReader<R> {
    pub(crate) fn new(reader: R, n: usize) -> Self {
        Self {
            inner: reader,
            n,
            limit_exceeded: false,
        }
    }

    fn limit_exceeded() -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, "reader exceeded size limit")
    }
}

impl<R: io::Read> io::Read for LimitedReader<R> {
    fn read(&mut self, mut buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        if self.limit_exceeded {
            return Err(Self::limit_exceeded());
        }

        if self.n == 0 {
            let mut probe = [0];
            if self.inner.read(&mut probe)? == 0 {
                Ok(0)
            } else {
                self.limit_exceeded = true;
                Err(Self::limit_exceeded())
            }
        } else {
            if buf.len() > self.n {
                buf = &mut buf[..self.n];
            }
            let read = self.inner.read(buf)?;
            self.n -= read;
            Ok(read)
        }
    }
}

impl<R: io::BufRead> io::BufRead for LimitedReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.limit_exceeded {
            return Err(Self::limit_exceeded());
        }

        if self.n == 0 {
            if self.inner.fill_buf()?.is_empty() {
                Ok(&[])
            } else {
                self.limit_exceeded = true;
                Err(Self::limit_exceeded())
            }
        } else {
            let buf = self.inner.fill_buf()?;
            Ok(&buf[..buf.len().min(self.n)])
        }
    }

    fn consume(&mut self, amount: usize) {
        self.n -= amount;
        self.inner.consume(amount);
    }
}

#[cfg(test)]
mod tests {
    use super::LimitedReader;
    use std::io::{self, BufRead, Cursor, Read};

    #[test]
    fn limited_reader_read() {
        for (input, limit) in [(&b"abc"[..], 4), (&b"abc"[..], 3)] {
            let mut output = vec![];
            LimitedReader::new(input, limit)
                .read_to_end(&mut output)
                .unwrap();
            assert_eq!(output, input);
        }

        let mut output = vec![];
        let mut reader = LimitedReader::new(&b"abcd"[..], 3);
        let err = reader.read_to_end(&mut output).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(output, b"abc");
        assert_eq!(
            reader.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn limited_reader_bufread() {
        for (input, limit) in [(&b"abc"[..], 4), (&b"abc"[..], 3)] {
            let mut output = vec![];
            LimitedReader::new(Cursor::new(input), limit)
                .read_until(b'\n', &mut output)
                .unwrap();
            assert_eq!(output, input);
        }

        let mut output = vec![];
        let mut reader = LimitedReader::new(Cursor::new(&b"abcd"[..]), 3);
        let err = reader.read_until(b'\n', &mut output).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(output, b"abc");
        assert_eq!(
            reader.fill_buf().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

pub(crate) mod read {
    use std::str::FromStr;

    use base64::{Engine, prelude::BASE64_STANDARD_NO_PAD};
    use nom::{ParseTo, Parser, character::complete::digit1, combinator::verify};

    #[cfg(all(feature = "legacy-decrypt", feature = "ssh"))]
    use {
        base64ct::{Base64, Encoding},
        nom::{IResult, combinator::map_res, multi::separated_list1},
        zeroize::Zeroizing,
    };

    #[cfg(all(feature = "legacy", feature = "ssh"))]
    #[cfg_attr(docsrs, doc(cfg(all(feature = "legacy", feature = "ssh"))))]
    pub(crate) fn encoded_str(
        count: usize,
        engine: impl base64::Engine,
    ) -> impl Fn(&str) -> IResult<&str, Vec<u8>> {
        use nom::{
            bytes::streaming::take,
            error::{ErrorKind, make_error},
        };

        // Unpadded encoded length
        let encoded_count = (4 * count).div_ceil(3);

        move |input: &str| {
            let (i, data) = take(encoded_count)(input)?;
            match engine.decode(data) {
                Ok(decoded) => Ok((i, decoded)),
                Err(_) => Err(nom::Err::Failure(make_error(input, ErrorKind::Eof))),
            }
        }
    }

    #[cfg(all(feature = "legacy", feature = "ssh"))]
    #[cfg_attr(docsrs, doc(cfg(all(feature = "legacy", feature = "ssh"))))]
    pub(crate) fn str_while_encoded(
        engine: impl base64::Engine,
    ) -> impl Fn(&str) -> IResult<&str, Vec<u8>> {
        use nom::bytes::complete::take_while1;

        move |input: &str| {
            map_res(
                take_while1(|c| {
                    let c = c as u8;
                    // Substitute the character in twice after AA, so that padding
                    // characters will also be detected as a valid if allowed.
                    engine.decode_slice([65, 65, c, c], &mut [0, 0, 0]).is_ok()
                }),
                |data| engine.decode(data),
            )
            .parse(input)
        }
    }

    #[cfg(all(feature = "legacy-decrypt", feature = "ssh"))]
    #[cfg_attr(docsrs, doc(cfg(all(feature = "legacy-decrypt", feature = "ssh"))))]
    pub(crate) fn wrapped_base64(input: &str) -> IResult<&str, Zeroizing<Vec<u8>>> {
        use nom::{bytes::streaming::take_while1, character::streaming::line_ending};

        map_res(
            // Find line boundaries and leave the footer for the caller. The decoder
            // validates the alphabet and padding after we remove the line endings.
            separated_list1(
                line_ending,
                take_while1(|c| !matches!(c, '\r' | '\n' | '-')),
            ),
            |chunks: Vec<&str>| {
                let data = Zeroizing::new(chunks.join(""));
                let mut decoded = Zeroizing::new(vec![0; data.len() / 4 * 3]);
                let len = Base64::decode(data.as_bytes(), decoded.as_mut_slice())?.len();
                decoded.truncate(len);
                Ok::<_, base64ct::Error>(decoded)
            },
        )
        .parse(input)
    }

    #[cfg(all(test, all(feature = "legacy-decrypt", feature = "ssh")))]
    mod tests {
        use super::wrapped_base64;

        #[test]
        fn wrapped_base64_accepts_irregular_wrapping() {
            let footer = "\n-----END OPENSSH PRIVATE KEY-----";
            let input = format!("Z\r\nm9v\nYg=\r\n={footer}");
            let (rest, decoded) = wrapped_base64(&input).unwrap();
            assert_eq!(rest, footer);
            assert_eq!(decoded.as_slice(), b"foob");
        }

        #[test]
        fn wrapped_base64_requires_canonical_encoding() {
            for input in ["Yg", "Yh==", "Yg=A", "Yg==AAAA", "Yg ==", "Yg!A"] {
                assert!(
                    wrapped_base64(&format!("{input}\n-----END RSA PRIVATE KEY-----")).is_err()
                );
            }
        }
    }

    pub(crate) fn base64_arg<A: AsRef<[u8]>, const N: usize, const B: usize>(
        arg: &A,
    ) -> Option<[u8; N]> {
        if N > B {
            return None;
        }

        let mut buf = [0; B];
        match BASE64_STANDARD_NO_PAD.decode_slice(arg, buf.as_mut()) {
            Ok(n) if n == N => Some(buf[..N].try_into().unwrap()),
            _ => None,
        }
    }

    /// Parses a decimal number composed only of digits with no leading zeros.
    pub(crate) fn decimal_digit_arg<T: FromStr>(arg: &str) -> Option<T> {
        verify::<_, _, (), _, _>(digit1, |n: &str| !n.starts_with('0'))
            .parse_complete(arg)
            .ok()
            .and_then(|(_, n)| n.parse_to())
    }
}

pub(crate) mod write {
    use base64::{Engine, prelude::BASE64_STANDARD_NO_PAD};
    use cookie_factory::{SerializeFn, combinator::string};
    use std::io::Write;

    pub(crate) fn encoded_data<W: Write>(data: &[u8]) -> impl SerializeFn<W> + use<W> {
        let encoded = BASE64_STANDARD_NO_PAD.encode(data);
        string(encoded)
    }
}
