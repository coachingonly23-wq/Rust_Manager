use crate::error::{Result, RvError};

/// Minimal JSON value (parser with a nesting-depth limit so hostile
/// input cannot overflow the stack).
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Number(raw) => raw
                .parse::<i64>()
                .ok()
                .or_else(|| raw.parse::<f64>().ok().map(|f| f as i64)),
            _ => None,
        }
    }
    pub fn null() -> Json {
        Json::Null
    }
    pub fn str(s: impl Into<String>) -> Json {
        Json::Str(s.into())
    }
    pub fn obj(pairs: Vec<(&str, Json)>) -> Json {
        Json::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }
}

struct Parser<'a> {
    chars: Vec<char>,
    pos: usize,
    src: &'a str,
}

const MAX_DEPTH: usize = 128;

impl<'a> Parser<'a> {
    fn err(&self, msg: impl Into<String>) -> RvError {
        RvError::parse(self.pos, msg.into())
    }
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(c) if c.is_whitespace()) {
            self.pos += 1;
        }
    }
    fn expect(&mut self, c: char) -> Result<()> {
        self.skip_ws();
        if self.bump() == Some(c) {
            Ok(())
        } else {
            Err(self.err(format!("expected '{c}'")))
        }
    }
    fn value(&mut self, depth: usize) -> Result<Json> {
        if depth > MAX_DEPTH {
            return Err(self.err("JSON nesting too deep"));
        }
        self.skip_ws();
        match self.peek() {
            Some('{') => {
                self.bump();
                let mut pairs = Vec::new();
                self.skip_ws();
                if self.peek() == Some('}') {
                    self.bump();
                    return Ok(Json::Object(pairs));
                }
                loop {
                    self.skip_ws();
                    let key = self.string()?;
                    self.expect(':')?;
                    let val = self.value(depth + 1)?;
                    pairs.push((key, val));
                    self.skip_ws();
                    match self.bump() {
                        Some(',') => continue,
                        Some('}') => break,
                        other => {
                            return Err(self
                                .err(format!("expected ',' or '}}' in object, found {other:?}")))
                        }
                    }
                }
                Ok(Json::Object(pairs))
            }
            Some('[') => {
                self.bump();
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(']') {
                    self.bump();
                    return Ok(Json::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.skip_ws();
                    match self.bump() {
                        Some(',') => continue,
                        Some(']') => break,
                        other => {
                            return Err(
                                self.err(format!("expected ',' or ']' in array, found {other:?}"))
                            )
                        }
                    }
                }
                Ok(Json::Array(items))
            }
            Some('"') => Ok(Json::Str(self.string()?)),
            Some('t') => self.literal("true", Json::Bool(true)),
            Some('f') => self.literal("false", Json::Bool(false)),
            Some('n') => self.literal("null", Json::Null),
            Some(c) if c == '-' || c.is_ascii_digit() => self.number(),
            other => Err(self.err(format!("unexpected character {other:?}"))),
        }
    }
    fn literal(&mut self, lit: &str, value: Json) -> Result<Json> {
        for expected in lit.chars() {
            if self.bump() != Some(expected) {
                return Err(self.err(format!("invalid literal, expected '{lit}'")));
            }
        }
        Ok(value)
    }
    fn number(&mut self) -> Result<Json> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.bump();
        }
        let mut seen_digit = false;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-') {
                if c.is_ascii_digit() {
                    seen_digit = true;
                }
                self.pos += 1;
            } else {
                break;
            }
        }
        if !seen_digit {
            return Err(self.err("invalid JSON number"));
        }
        let raw: String = self.chars[start..self.pos].iter().collect();
        // validate with Rust's parser over the raw token
        if raw.parse::<f64>().is_err() {
            return Err(self.err(format!("invalid JSON number '{raw}'")));
        }
        let _ = self.src;
        Ok(Json::Number(raw))
    }
    fn string(&mut self) -> Result<String> {
        self.skip_ws();
        if self.bump() != Some('"') {
            return Err(self.err("expected JSON string"));
        }
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return Err(self.err("unterminated JSON string")),
                Some('"') => break,
                Some('\\') => match self.bump() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('/') => out.push('/'),
                    Some('b') => out.push('\u{0008}'),
                    Some('f') => out.push('\u{000C}'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('u') => {
                        let cp = self.hex4()?;
                        if (0xD800..0xDC00).contains(&cp) {
                            // try surrogate pair
                            if self.peek() == Some('\\')
                                && self.chars.get(self.pos + 1) == Some(&'u')
                            {
                                self.bump();
                                self.bump();
                                let lo = self.hex4()?;
                                if (0xDC00..0xE000).contains(&lo) {
                                    let c = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                                    out.push(char::from_u32(c).unwrap_or('\u{FFFD}'));
                                } else {
                                    out.push('\u{FFFD}');
                                    out.push(char::from_u32(lo).unwrap_or('\u{FFFD}'));
                                }
                            } else {
                                out.push('\u{FFFD}');
                            }
                        } else {
                            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                        }
                    }
                    other => return Err(self.err(format!("invalid JSON escape {other:?}"))),
                },
                Some(c) => out.push(c),
            }
        }
        Ok(out)
    }
    fn hex4(&mut self) -> Result<u32> {
        let mut v: u32 = 0;
        for _ in 0..4 {
            match self.bump().and_then(|c| c.to_digit(16)) {
                Some(d) => v = v * 16 + d,
                None => return Err(self.err("bad \\u escape in JSON string")),
            }
        }
        Ok(v)
    }
}

pub fn parse_json(text: &str) -> Result<Json> {
    let mut p = Parser {
        chars: text.chars().collect(),
        pos: 0,
        src: text,
    };
    let v = p.value(0)?;
    p.skip_ws();
    if p.pos != p.chars.len() {
        return Err(p.err("trailing characters after JSON value"));
    }
    Ok(v)
}

pub fn stringify(value: &Json) -> String {
    let mut out = String::new();
    write_json(value, &mut out);
    out
}

fn write_json(value: &Json, out: &mut String) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Number(raw) => out.push_str(raw),
        Json::Str(s) => write_string(s, out),
        Json::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(item, out);
            }
            out.push(']');
        }
        Json::Object(pairs) => {
            out.push('{');
            for (i, (k, v)) in pairs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_json(v, out);
            }
            out.push('}');
        }
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[derive(Debug, Clone, PartialEq)]
pub struct RpcRequest {
    pub id: Option<Json>,
    pub method: String,
    pub params: Json,
}

pub fn parse_request(text: &str) -> Result<RpcRequest> {
    let value = parse_json(text)?;
    let method = value
        .get("method")
        .and_then(|m| m.as_str())
        .ok_or_else(|| RvError::invalid_data("JSON-RPC request without a string method"))?
        .to_string();
    let id = value.get("id").cloned();
    let params = value.get("params").cloned().unwrap_or(Json::Null);
    Ok(RpcRequest { id, method, params })
}

pub fn success_response(id: Option<Json>, result: Json) -> String {
    let id_json = id.unwrap_or(Json::Null);
    stringify(&Json::obj(vec![
        ("jsonrpc", Json::str("2.0")),
        ("id", id_json),
        ("result", result),
    ]))
}

pub fn error_response(id: Option<Json>, code: i64, message: &str) -> String {
    let id_json = id.unwrap_or(Json::Null);
    stringify(&Json::obj(vec![
        ("jsonrpc", Json::str("2.0")),
        ("id", id_json),
        (
            "error",
            Json::obj(vec![
                ("code", Json::Number(code.to_string())),
                ("message", Json::str(message.to_string())),
            ]),
        ),
    ]))
}

pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
pub const INTERNAL_ERROR: i64 = -32603;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_roundtrip() {
        let text = r#"{"a":[1,2.5,true,null,"héllo\n"],"b":{"c":"x\"y"}}"#;
        let v = parse_json(text).unwrap();
        let out = stringify(&v);
        let v2 = parse_json(&out).unwrap();
        assert_eq!(v, v2);
        assert_eq!(v.get("a").and_then(|a| a.as_i64()), None);
        if let Json::Array(items) = v.get("a").unwrap() {
            assert_eq!(items[0].as_i64(), Some(1));
            assert_eq!(items[4].as_str(), Some("héllo\n"));
        } else {
            panic!("expected array");
        }
    }

    #[test]
    fn json_malformed_errors() {
        for bad in [
            "",
            "{",
            "[1,]",
            "{\"a\":}",
            "\"unterminated",
            "tru",
            "{\"a\":1} trailing",
            "01x",
        ] {
            assert!(parse_json(bad).is_err(), "expected error for {bad:?}");
        }
        // deep nesting is rejected, not a stack overflow
        let deep = "[".repeat(500) + &"]".repeat(500);
        assert!(parse_json(&deep).is_err());
    }

    #[test]
    fn request_response_shapes() {
        let req = parse_request(r#"{"jsonrpc":"2.0","id":7,"method":"ping","params":{}}"#).unwrap();
        assert_eq!(req.id, Some(Json::Number("7".to_string())));
        assert_eq!(req.method, "ping");
        let resp = success_response(req.id.clone(), Json::obj(vec![]));
        let v = parse_json(&resp).unwrap();
        assert_eq!(v.get("result").cloned(), Some(Json::obj(vec![])));
        let err = error_response(None, METHOD_NOT_FOUND, "nope");
        let v = parse_json(&err).unwrap();
        assert_eq!(
            v.get("error")
                .and_then(|e| e.get("code"))
                .and_then(|c| c.as_i64()),
            Some(-32601)
        );
    }
}
