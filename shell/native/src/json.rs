// SPDX-License-Identifier: MPL-2.0
//! Strict JSON reader that accepts exactly what the Python verifier accepts:
//! `json.loads(data.decode("utf-8"), object_pairs_hook=_no_dups, parse_float=_reject,
//! parse_constant=_reject)` followed by the lone-surrogate check.
//!
//! * whitespace is space, tab, LF and CR only; a leading U+FEFF (BOM) is refused;
//! * numbers are integers only (`-?(0|[1-9][0-9]*)`, ASCII digits); any fraction or exponent,
//!   and `NaN`/`Infinity`, is refused (Python routes them to `_reject`);
//! * strings refuse raw control characters (< U+0020) and unknown escapes; `\uXXXX` escapes are
//!   decoded, surrogate pairs combined, and a lone surrogate is refused;
//! * duplicate keys (compared after decoding) are refused at every depth;
//! * nesting deeper than [`MAX_DEPTH`] is refused. Python's limit is its recursion limit, but the
//!   manifest schema never allows more than three levels, so both reject every such document.
//!
//! Integers outside the `i64` range are kept as `Int(None)`: every schema range is far smaller,
//! so they are rejected later exactly where Python rejects them.

use std::collections::HashSet;

/// Maximum nesting depth of arrays and objects.
pub const MAX_DEPTH: usize = 32;

/// A parsed JSON value. Object members keep their order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// `null`
    Null,
    /// `true` / `false`
    Bool(bool),
    /// An integer; `None` when it does not fit in `i64`.
    Int(Option<i64>),
    /// A string (never holds a lone surrogate, by construction).
    Str(String),
    /// An array.
    Arr(Vec<Value>),
    /// An object (keys unique).
    Obj(Vec<(String, Value)>),
}

/// Parse a whole document. The error is a short static reason.
pub fn parse(text: &str) -> Result<Value, &'static str> {
    if text.starts_with('\u{feff}') {
        return Err("unexpected UTF-8 BOM");
    }
    let mut p = Parser {
        b: text.as_bytes(),
        i: 0,
    };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.i != p.b.len() {
        return Err("extra data after the JSON value");
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn bump(&mut self) {
        self.i = self.i.saturating_add(1);
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.bump();
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, &'static str> {
        match self.peek() {
            Some(b'{') => self.object(depth.saturating_add(1)),
            Some(b'[') => self.array(depth.saturating_add(1)),
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b't') => self.literal(b"true", Value::Bool(true)),
            Some(b'f') => self.literal(b"false", Value::Bool(false)),
            Some(b'n') => self.literal(b"null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err("expecting a value"),
        }
    }

    fn literal(&mut self, word: &[u8], v: Value) -> Result<Value, &'static str> {
        let end = self.i.saturating_add(word.len());
        if self.b.get(self.i..end) == Some(word) {
            self.i = end;
            Ok(v)
        } else {
            Err("expecting a value")
        }
    }

    fn number(&mut self) -> Result<Value, &'static str> {
        let neg = self.peek() == Some(b'-');
        if neg {
            self.bump();
        }
        let start = self.i;
        match self.peek() {
            Some(b'0') => self.bump(),
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.bump();
                }
            }
            _ => return Err("expecting a value"),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            // A valid fraction/exponent goes to parse_float (rejected); an invalid one leaves
            // junk after the integer (rejected). Either way the document is refused.
            return Err("non-integer number");
        }
        let digits = self.b.get(start..self.i).ok_or("expecting a value")?;
        let mut acc: Option<i64> = Some(0);
        for d in digits {
            acc = acc
                .and_then(|x| x.checked_mul(10))
                .and_then(|x| x.checked_add(i64::from(d.wrapping_sub(b'0'))));
        }
        if neg {
            acc = acc.and_then(i64::checked_neg);
        }
        Ok(Value::Int(acc))
    }

    fn hex4(&mut self) -> Result<u32, &'static str> {
        let end = self.i.saturating_add(4);
        let h = self.b.get(self.i..end).ok_or("invalid \\uXXXX escape")?;
        let mut v: u32 = 0;
        for &c in h {
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err("invalid \\uXXXX escape"),
            };
            v = (v << 4) | u32::from(d);
        }
        self.i = end;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, &'static str> {
        self.bump(); // opening quote
        let mut out = String::new();
        loop {
            let run = self.i;
            while let Some(c) = self.peek() {
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.bump();
            }
            let chunk = self.b.get(run..self.i).ok_or("unterminated string")?;
            // The input is valid UTF-8 and we only stop at ASCII bytes, so this cannot fail.
            out.push_str(std::str::from_utf8(chunk).map_err(|_| "invalid UTF-8")?);
            match self.peek() {
                Some(b'"') => {
                    self.bump();
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.bump();
                    let e = self.peek().ok_or("unterminated string")?;
                    self.bump();
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let c = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&c) {
                                let next = self.i.saturating_add(2);
                                if self.b.get(self.i..next) != Some(b"\\u") {
                                    return Err("lone surrogate in a string");
                                }
                                self.i = next;
                                let c2 = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&c2) {
                                    return Err("lone surrogate in a string");
                                }
                                0x10000 + ((c - 0xD800) << 10) + (c2 - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&c) {
                                return Err("lone surrogate in a string");
                            } else {
                                c
                            };
                            out.push(char::from_u32(cp).ok_or("invalid \\uXXXX escape")?);
                        }
                        _ => return Err("invalid escape"),
                    }
                }
                Some(_) => return Err("invalid control character in a string"),
                None => return Err("unterminated string"),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, &'static str> {
        if depth > MAX_DEPTH {
            return Err("nesting too deep");
        }
        self.bump();
        self.ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(Value::Arr(items));
        }
        loop {
            items.push(self.value(depth)?);
            self.ws();
            match self.peek() {
                Some(b',') => {
                    self.bump();
                    self.ws();
                }
                Some(b']') => {
                    self.bump();
                    return Ok(Value::Arr(items));
                }
                _ => return Err("expecting ',' or ']'"),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, &'static str> {
        if depth > MAX_DEPTH {
            return Err("nesting too deep");
        }
        self.bump();
        self.ws();
        let mut members = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(Value::Obj(members));
        }
        loop {
            if self.peek() != Some(b'"') {
                return Err("expecting a property name in double quotes");
            }
            let k = self.string()?;
            self.ws();
            if self.peek() != Some(b':') {
                return Err("expecting ':'");
            }
            self.bump();
            self.ws();
            let v = self.value(depth)?;
            if !seen.insert(k.clone()) {
                return Err("duplicate key");
            }
            members.push((k, v));
            self.ws();
            match self.peek() {
                Some(b',') => {
                    self.bump();
                    self.ws();
                }
                Some(b'}') => {
                    self.bump();
                    return Ok(Value::Obj(members));
                }
                _ => return Err("expecting ',' or '}'"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> Value {
        parse(s).unwrap()
    }

    #[test]
    fn accepts_what_python_accepts() {
        assert_eq!(ok(" \t\r\n{} \n"), Value::Obj(vec![]));
        assert_eq!(ok("-0"), Value::Int(Some(0)));
        assert_eq!(
            ok("[1,-2, 3 ]"),
            Value::Arr(vec![
                Value::Int(Some(1)),
                Value::Int(Some(-2)),
                Value::Int(Some(3))
            ])
        );
        assert_eq!(
            ok("\"\\u00e9\\ud83d\\ude00\\/\""),
            Value::Str("\u{e9}\u{1F600}/".into())
        );
        assert_eq!(ok("\"\u{7f}\u{e9}\""), Value::Str("\u{7f}\u{e9}".into()));
        assert_eq!(ok("99999999999999999999999"), Value::Int(None));
        assert_eq!(
            ok("{\"a\":{\"b\":[]}}"),
            Value::Obj(vec![(
                "a".into(),
                Value::Obj(vec![("b".into(), Value::Arr(vec![]))])
            )])
        );
    }

    #[test]
    fn rejects_what_python_rejects() {
        for bad in [
            "",
            " ",
            "\u{feff}{}",
            "{\"a\":1,\"a\":2}",
            "{\"a\":1,\"\\u0061\":2}",
            "1.0",
            "1e5",
            "1E5",
            "1.",
            "NaN",
            "Infinity",
            "-Infinity",
            "01",
            "-",
            "+1",
            "[1,]",
            "{\"a\":1,}",
            "{a:1}",
            "'x'",
            "\"\\x\"",
            "\"a\nb\"",
            "\"\\ud800\"",
            "\"\\udc00\"",
            "\"\\ud83dx\"",
            "\"\\ud83d\\u0041\"",
            "\"\\u12\"",
            "\"\\u12G4\"",
            "[1] x",
            "\u{a0}1",
            "tru",
            "nul",
            "\"abc",
            "{\"a\" 1}",
            "[1 2]",
            "\u{000b}1",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 1), "]".repeat(MAX_DEPTH + 1));
        assert!(parse(&deep).is_err());
        let ok_depth = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        assert!(parse(&ok_depth).is_ok());
    }
}
