// SPDX-License-Identifier: MPL-2.0
//! Canonical standard base64 (RFC 4648 alphabet, padded). Matches the Python verifier's
//! `_b64_canonical`: a string is accepted only if it is exactly the canonical encoding of the
//! bytes it decodes to, so stray characters, missing padding and non-zero trailing bits are refused.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn sym(v: u8) -> char {
    char::from(ALPHABET.get(usize::from(v & 63)).copied().unwrap_or(b'A'))
}

fn val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Standard padded base64 encoding.
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3).saturating_mul(4));
    for chunk in data.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(sym(b0 >> 2));
        out.push(sym(((b0 & 3) << 4) | (b1 >> 4)));
        out.push(if chunk.len() > 1 {
            sym(((b1 & 15) << 2) | (b2 >> 6))
        } else {
            '='
        });
        out.push(if chunk.len() > 2 { sym(b2 & 63) } else { '=' });
    }
    out
}

/// Decode `text` only if it is canonical padded base64; otherwise `None`.
pub fn decode_canonical(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() % 4 != 0 {
        return None;
    }
    let groups = text.len() / 4;
    let mut out = Vec::with_capacity(groups.saturating_mul(3));
    for (gi, g) in text.chunks_exact(4).enumerate() {
        let &[c0, c1, c2, c3] = g else {
            return None;
        };
        let last = gi + 1 == groups;
        let (v0, v1) = (val(c0)?, val(c1)?);
        out.push((v0 << 2) | (v1 >> 4));
        match (c2, c3) {
            (b'=', b'=') if last => {}
            (_, b'=') if last => {
                let v2 = val(c2)?;
                out.push(((v1 & 15) << 4) | (v2 >> 2));
            }
            _ => {
                let v2 = val(c2)?;
                let v3 = val(c3)?;
                out.push(((v1 & 15) << 4) | (v2 >> 2));
                out.push(((v2 & 3) << 6) | v3);
            }
        }
    }
    if encode(&out).as_bytes() != text {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_all_lengths() {
        let data: Vec<u8> = (0u8..=255).collect();
        for n in 0..70 {
            let e = encode(&data[..n]);
            assert_eq!(decode_canonical(e.as_bytes()).as_deref(), Some(&data[..n]));
        }
    }

    #[test]
    fn known_vectors() {
        for (raw, enc) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(raw), enc);
            assert_eq!(decode_canonical(enc.as_bytes()).as_deref(), Some(raw));
        }
    }

    #[test]
    fn rejects_non_canonical() {
        for bad in [
            "Zg", "Zg=", "Zh==", "Zm9=", "Zm8", "Zm9v\n", " Zm9v", "Zm9v====", "Z===", "====",
            "Zg==Zg==", "Zm-v", "Zm_v", "Zm9v=", "Zm=v",
        ] {
            assert_eq!(decode_canonical(bad.as_bytes()), None, "{bad:?}");
        }
    }
}
