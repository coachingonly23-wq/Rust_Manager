use crate::error::{Result, RvError};

#[derive(Debug, Clone, PartialEq)]
pub enum Tok {
    /// Bare identifier / keyword, e.g. `move`, `public`, method names.
    Ident(String),
    /// `.directive` (dot included)
    Directive(String),
    /// Register raw text: `v12` or `p3`.
    Register(String),
    /// Decoded string literal contents (escapes resolved).
    Str(String),
    /// Raw numeric literal text (decimal, hex, float, with suffixes).
    Number(String),
    /// `:label` (colon excluded)
    Label(String),
    /// Type descriptor: `Ljava/lang/String;`, `[I`, `[[B` ...
    Type(String),
    Comma,
    LBrace,
    RBrace,
    LParen,
    RParen,
    Arrow,     // ->
    RangeDots, // ..
    EqSign,
    Colon, // ':' introducing a type descriptor (field syntax `name:Type`)
}

/// If a type descriptor starts at `start` in `chars`, return it and the
/// index just past it. Only `L...;`, `[...` array, or a single primitive
/// letter followed by a delimiter qualify (so `:cond_0` stays a label).
fn scan_type_at(chars: &[char], start: usize) -> Option<(String, usize)> {
    if start >= chars.len() {
        return None;
    }
    let c = chars[start];
    if c == 'L' {
        let mut t = String::from("L");
        let mut j = start + 1;
        while j < chars.len() {
            let ch = chars[j];
            if ch == ';' {
                t.push(';');
                return Some((t, j + 1));
            }
            if is_type_char(ch) {
                t.push(ch);
                j += 1;
            } else {
                return None;
            }
        }
        None
    } else if c == '[' {
        let mut t = String::new();
        let mut j = start;
        while j < chars.len() && chars[j] == '[' {
            t.push('[');
            j += 1;
        }
        if j < chars.len() && chars[j] == 'L' {
            let mut inner = String::from("L");
            let mut k = j + 1;
            while k < chars.len() && chars[k] != ';' {
                let ch = chars[k];
                if !is_type_char(ch) {
                    return None;
                }
                inner.push(ch);
                k += 1;
            }
            if k >= chars.len() {
                return None;
            }
            inner.push(';');
            t.push_str(&inner);
            Some((t, k + 1))
        } else if j < chars.len() && "VIJBSCFDZ".contains(chars[j]) {
            t.push(chars[j]);
            Some((t, j + 1))
        } else {
            None
        }
    } else if "VIJBSCFDZ".contains(c) {
        let next_ok = start + 1 >= chars.len()
            || matches!(
                chars[start + 1],
                ' ' | '\t' | '\r' | '\n' | ',' | '}' | '{' | '(' | ')' | '#'
            );
        if next_ok {
            Some((c.to_string(), start + 1))
        } else {
            None
        }
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub tok: Tok,
    pub line: usize, // 1-based
    pub col: usize,
}

/// Characters allowed inside a type descriptor (excluding the ';').
fn is_type_char(c: char) -> bool {
    !matches!(
        c,
        ' ' | '\t'
            | '\r'
            | '\n'
            | ','
            | '{'
            | '}'
            | '('
            | ')'
            | ':'
            | '#'
            | '"'
            | '\''
            | ';'
            | '<'
            | '>'
    )
}

fn is_ident_start(c: char) -> bool {
    // Unicode letters/marks are valid in (obfuscated) smali names.
    // '-' starts names like `-initializeany` (arrow `->` and negative
    // numbers are matched by earlier lexer arms).
    c.is_alphabetic() || c == '_' || c == '$' || c == '-' || (!c.is_ascii() && !c.is_whitespace())
}

fn is_ident_char(c: char) -> bool {
    // '/' included so mnemonics like `const/4` and `move/from16` lex whole.
    // Non-ASCII (unicode obfuscation) is allowed inside names.
    c.is_alphanumeric()
        || c == '_'
        || c == '$'
        || c == '-'
        || c == '/'
        || (!c.is_ascii() && !c.is_whitespace())
}

/// Tokenize smali source. Malformed input is an error, never a panic.
pub fn tokenize(src: &str) -> Result<Vec<Token>> {
    let chars: Vec<char> = src.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut line_start = 0usize; // char index of current line start
                                 // Inside `( ... )` of a method prototype, types are packed without
                                 // whitespace (e.g. `(ILjava/lang/Object;)V`), so primitive type
                                 // letters must lex as single-char Type tokens there.
    let mut proto_depth = 0usize;

    let col_of = |idx: usize, ls: usize| idx - ls + 1;

    while i < chars.len() {
        let c = chars[i];
        let col = col_of(i, line_start);
        match c {
            '\n' => {
                line += 1;
                i += 1;
                line_start = i;
            }
            ' ' | '\t' | '\r' => {
                i += 1;
            }
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            ',' => {
                toks.push(Token {
                    tok: Tok::Comma,
                    line,
                    col,
                });
                i += 1;
            }
            '{' => {
                toks.push(Token {
                    tok: Tok::LBrace,
                    line,
                    col,
                });
                i += 1;
            }
            '}' => {
                toks.push(Token {
                    tok: Tok::RBrace,
                    line,
                    col,
                });
                i += 1;
            }
            '(' => {
                proto_depth += 1;
                toks.push(Token {
                    tok: Tok::LParen,
                    line,
                    col,
                });
                i += 1;
            }
            ')' => {
                proto_depth = proto_depth.saturating_sub(1);
                toks.push(Token {
                    tok: Tok::RParen,
                    line,
                    col,
                });
                i += 1;
            }
            '=' => {
                toks.push(Token {
                    tok: Tok::EqSign,
                    line,
                    col,
                });
                i += 1;
            }
            '-' if i + 1 < chars.len() && chars[i + 1] == '>' => {
                toks.push(Token {
                    tok: Tok::Arrow,
                    line,
                    col,
                });
                i += 2;
            }
            '.' if i + 1 < chars.len() && chars[i + 1] == '.' => {
                toks.push(Token {
                    tok: Tok::RangeDots,
                    line,
                    col,
                });
                i += 2;
            }
            '.' => {
                // directive: .ident-with-dashes
                let start = i;
                i += 1;
                let mut name = String::from(".");
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == '-')
                {
                    name.push(chars[i]);
                    i += 1;
                }
                if name == "." {
                    return Err(RvError::parse(
                        col_of(start, line_start),
                        "lone '.' in smali source",
                    ));
                }
                let _ = start;
                toks.push(Token {
                    tok: Tok::Directive(name),
                    line,
                    col,
                });
            }
            ':' => {
                // Label `:name`, or type separator `:Type` (field syntax).
                match scan_type_at(&chars, i + 1) {
                    Some((ty, next)) => {
                        toks.push(Token {
                            tok: Tok::Colon,
                            line,
                            col,
                        });
                        toks.push(Token {
                            tok: Tok::Type(ty),
                            line,
                            col: col + 1,
                        });
                        i = next;
                    }
                    None => {
                        i += 1;
                        let mut name = String::new();
                        while i < chars.len()
                            && (chars[i].is_ascii_alphanumeric()
                                || chars[i] == '_'
                                || chars[i] == '$'
                                || chars[i] == '-')
                        {
                            name.push(chars[i]);
                            i += 1;
                        }
                        if name.is_empty() {
                            return Err(RvError::parse(line * 1000 + col, "empty label after ':'"));
                        }
                        toks.push(Token {
                            tok: Tok::Label(name),
                            line,
                            col,
                        });
                    }
                }
            }
            '"' => {
                i += 1;
                let mut s = String::new();
                loop {
                    if i >= chars.len() || chars[i] == '\n' {
                        return Err(RvError::parse(line, "unterminated string literal"));
                    }
                    let ch = chars[i];
                    if ch == '"' {
                        i += 1;
                        break;
                    }
                    if ch == '\\' {
                        i += 1;
                        if i >= chars.len() {
                            return Err(RvError::parse(line, "unterminated escape in string"));
                        }
                        let e = chars[i];
                        match e {
                            'n' => s.push('\n'),
                            'r' => s.push('\r'),
                            't' => s.push('\t'),
                            'b' => s.push('\u{0008}'),
                            'f' => s.push('\u{000C}'),
                            '"' => s.push('"'),
                            '\'' => s.push('\''),
                            '\\' => s.push('\\'),
                            'u' => {
                                // \uXXXX (also allow \u{...} no - smali uses \uXXXX)
                                let mut cp: u32 = 0;
                                for k in 0..4 {
                                    if i + 1 + k >= chars.len() {
                                        return Err(RvError::parse(line, "bad \\u escape"));
                                    }
                                    let h = chars[i + 1 + k];
                                    let d = h.to_digit(16).ok_or_else(|| {
                                        RvError::parse(line, "bad hex digit in \\u escape")
                                    })?;
                                    cp = cp * 16 + d;
                                }
                                // surrogate pair handling
                                if (0xD800..0xDC00).contains(&cp) {
                                    // look ahead for \uDC00..\uDFFF
                                    let mut paired: Option<u32> = None;
                                    if i + 6 < chars.len()
                                        && chars[i + 5] == '\\'
                                        && chars[i + 6] == 'u'
                                    {
                                        let mut lo: u32 = 0;
                                        let mut ok = true;
                                        for k in 0..4 {
                                            if i + 7 + k >= chars.len() {
                                                ok = false;
                                                break;
                                            }
                                            match chars[i + 7 + k].to_digit(16) {
                                                Some(d) => lo = lo * 16 + d,
                                                None => {
                                                    ok = false;
                                                    break;
                                                }
                                            }
                                        }
                                        if ok && (0xDC00..0xE000).contains(&lo) {
                                            paired = Some(lo);
                                        }
                                    }
                                    match paired {
                                        Some(lo) => {
                                            let c =
                                                0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                                            s.push(char::from_u32(c).unwrap_or('\u{FFFD}'));
                                            i += 6;
                                        }
                                        None => s.push('\u{FFFD}'),
                                    }
                                } else {
                                    s.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                                }
                                i += 4;
                            }
                            other => {
                                return Err(RvError::parse(
                                    line,
                                    format!("unknown escape \\{other} in string literal"),
                                ))
                            }
                        }
                        i += 1;
                    } else {
                        s.push(ch);
                        i += 1;
                    }
                }
                toks.push(Token {
                    tok: Tok::Str(s),
                    line,
                    col,
                });
            }
            '\'' => {
                // char literal -> emit as Number with a marker we decode in parser:
                // store raw inner as Number text quoted; simpler: emit Ident? Use Str.
                i += 1;
                if i >= chars.len() {
                    return Err(RvError::parse(line, "unterminated char literal"));
                }
                let ch = if chars[i] == '\\' {
                    i += 1;
                    if i >= chars.len() {
                        return Err(RvError::parse(line, "unterminated char escape"));
                    }
                    let e = chars[i];
                    let v = match e {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        'b' => '\u{0008}',
                        'f' => '\u{000C}',
                        '\\' => '\\',
                        '\'' => '\'',
                        '"' => '"',
                        'u' => {
                            let mut cp: u32 = 0;
                            for k in 0..4 {
                                if i + 1 + k >= chars.len() {
                                    return Err(RvError::parse(line, "bad \\u escape in char"));
                                }
                                let d = chars[i + 1 + k].to_digit(16).ok_or_else(|| {
                                    RvError::parse(line, "bad hex in char literal")
                                })?;
                                cp = cp * 16 + d;
                            }
                            i += 4;
                            char::from_u32(cp).unwrap_or('\u{FFFD}')
                        }
                        other => other,
                    };
                    i += 1;
                    v
                } else {
                    let v = chars[i];
                    i += 1;
                    v
                };
                if i >= chars.len() || chars[i] != '\'' {
                    return Err(RvError::parse(
                        line,
                        "char literal must contain exactly one character",
                    ));
                }
                i += 1;
                toks.push(Token {
                    tok: Tok::Number(format!("'{}'", ch.escape_default())),
                    line,
                    col,
                });
            }
            '<' => {
                // <init> / <clinit>
                let mut name = String::from("<");
                i += 1;
                while i < chars.len() && chars[i] != '>' && chars[i] != '\n' {
                    name.push(chars[i]);
                    i += 1;
                }
                if i >= chars.len() || chars[i] != '>' {
                    return Err(RvError::parse(line, "unterminated '<...>' name"));
                }
                name.push('>');
                i += 1;
                toks.push(Token {
                    tok: Tok::Ident(name),
                    line,
                    col,
                });
            }
            '[' => {
                // array type descriptor: one or more '[', then element type
                let mut t = String::new();
                while i < chars.len() && chars[i] == '[' {
                    t.push('[');
                    i += 1;
                }
                if i < chars.len() && chars[i] == 'L' {
                    while i < chars.len() && chars[i] != ';' && chars[i] != '\n' {
                        t.push(chars[i]);
                        i += 1;
                    }
                    if i >= chars.len() || chars[i] != ';' {
                        return Err(RvError::parse(line, "unterminated array type descriptor"));
                    }
                    t.push(';');
                    i += 1;
                } else if i < chars.len() && "VIJBSCFDZ".contains(chars[i]) {
                    t.push(chars[i]);
                    i += 1;
                } else {
                    return Err(RvError::parse(line, "malformed array type descriptor"));
                }
                toks.push(Token {
                    tok: Tok::Type(t),
                    line,
                    col,
                });
            }
            c if c.is_ascii_digit()
                || (c == '-' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit()) =>
            {
                let mut num = String::new();
                if c == '-' {
                    num.push('-');
                    i += 1;
                }
                while i < chars.len() {
                    let ch = chars[i];
                    if ch.is_ascii_alphanumeric()
                        || ch == '_'
                        || ch == '.'
                        || ((ch == '+' || ch == '-')
                            && !num.is_empty()
                            && matches!(num.chars().last(), Some('e' | 'E' | 'p' | 'P')))
                    {
                        num.push(ch);
                        i += 1;
                    } else {
                        break;
                    }
                }
                toks.push(Token {
                    tok: Tok::Number(num),
                    line,
                    col,
                });
            }
            c if is_ident_start(c) => {
                // In a prototype parameter list, primitive types are
                // single letters packed against following types.
                if proto_depth > 0 && "VZBSIJFDC".contains(c) {
                    toks.push(Token {
                        tok: Tok::Type(c.to_string()),
                        line,
                        col,
                    });
                    i += 1;
                    continue;
                }
                // Possibly a register v12/p3, a type L...;, or a plain identifier.
                let mut word = String::new();
                let mut j = i;
                while j < chars.len() && is_ident_char(chars[j]) {
                    // stop before ->
                    if chars[j] == '-' && j + 1 < chars.len() && chars[j + 1] == '>' {
                        break;
                    }
                    word.push(chars[j]);
                    j += 1;
                }
                // Index references like `call_site@12` / `method_handle@3`:
                // extend the word across '@' + digits.
                if j < chars.len()
                    && chars[j] == '@'
                    && j + 1 < chars.len()
                    && chars[j + 1].is_ascii_digit()
                {
                    word.push('@');
                    j += 1;
                    while j < chars.len() && chars[j].is_ascii_digit() {
                        word.push(chars[j]);
                        j += 1;
                    }
                }
                // register? v<digits> / p<digits> as whole token
                let is_reg = word.len() >= 2
                    && (word.starts_with('v') || word.starts_with('p'))
                    && word[1..].chars().all(|d| d.is_ascii_digit());
                if is_reg {
                    toks.push(Token {
                        tok: Tok::Register(word),
                        line,
                        col,
                    });
                    i = j;
                } else if word.starts_with('L') {
                    // type descriptor may continue with '/' segments until ';'
                    let mut t = word.clone();
                    let mut k = j;
                    let mut terminated = false;
                    while k < chars.len() && chars[k] != '\n' {
                        if chars[k] == ';' {
                            t.push(';');
                            k += 1;
                            terminated = true;
                            break;
                        }
                        if is_type_char(chars[k]) {
                            t.push(chars[k]);
                            k += 1;
                        } else {
                            break;
                        }
                    }
                    if terminated {
                        toks.push(Token {
                            tok: Tok::Type(t),
                            line,
                            col,
                        });
                        i = k;
                    } else {
                        toks.push(Token {
                            tok: Tok::Ident(word),
                            line,
                            col,
                        });
                        i = j;
                    }
                } else {
                    toks.push(Token {
                        tok: Tok::Ident(word),
                        line,
                        col,
                    });
                    i = j;
                }
            }
            other => {
                return Err(RvError::parse(
                    line,
                    format!("unexpected character '{other}' in smali source"),
                ));
            }
        }
    }
    Ok(toks)
}

/// Parse a numeric literal token into an i64 (integers/floats handled by
/// callers when the opcode implies float semantics; floats that are
/// integral-valued parse here too). Suffixes: L (long), f/F (float -
/// parsed via f32), d/D (double via f64), t/b/s/c type suffixes in
/// .array-data contexts are stripped by the caller.
pub fn parse_int_literal(raw: &str) -> Result<i64> {
    let mut s = raw.replace('_', "");
    // char literal form 'x' or '\n'
    if s.starts_with('\'') {
        // decode the single char (lexer stored escape_default form)
        let inner = s.trim_matches('\'');
        let ch: char = match inner {
            "\\n" => '\n',
            "\\r" => '\r',
            "\\t" => '\t',
            "\\0" => '\0',
            "\\'" => '\'',
            "\\\\" => '\\',
            _ => {
                if let Some(hex) = inner.strip_prefix("\\u") {
                    let cp = u32::from_str_radix(hex, 16).map_err(|_| {
                        RvError::invalid_data(format!("invalid char literal '{raw}'"))
                    })?;
                    char::from_u32(cp).ok_or_else(|| {
                        RvError::invalid_data(format!("invalid char literal '{raw}'"))
                    })?
                } else {
                    inner
                        .chars()
                        .next()
                        .ok_or_else(|| RvError::invalid_data("empty char literal"))?
                }
            }
        };
        return Ok(ch as i64);
    }
    let mut is_long = false;
    if let Some(stripped) = s.strip_suffix(['L', 'l']) {
        // careful: hex literal ending in L? hex digits don't include L, fine.
        // But "1L" decimal long; also float suffix handling below pre-empts.
        if !s.contains(['.', 'e', 'E']) || s.to_lowercase().starts_with("0x") {
            is_long = true;
            s = stripped.to_string();
        }
    }
    let _ = is_long;
    // float suffixes: parse as float then cast (used for const literals
    // where the smali text is e.g. 0x3f800000 is integer form; decimal
    // floats like 1.5f only occur in .array-data where caller handles).
    let lower = s.to_lowercase();
    let is_hex = lower.starts_with("0x") || lower.starts_with("-0x");
    if !is_hex {
        if let Some(stripped) = s.strip_suffix(['f', 'F']) {
            let v: f32 = stripped
                .parse()
                .map_err(|_| RvError::invalid_data(format!("invalid float literal '{raw}'")))?;
            return Ok(v.to_bits() as i64);
        }
    }
    if let Some(stripped) = s.strip_suffix(['d', 'D']) {
        if !is_hex {
            let v: f64 = stripped
                .parse()
                .map_err(|_| RvError::invalid_data(format!("invalid double literal '{raw}'")))?;
            return Ok(v.to_bits() as i64);
        }
    }
    let neg = s.starts_with('-');
    let body = if neg { &s[1..] } else { &s[..] };
    if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        let v = u64::from_str_radix(hex, 16)
            .map_err(|_| RvError::invalid_data(format!("invalid hex literal '{raw}'")))?;
        let v = v as i64;
        return Ok(if neg { v.wrapping_neg() } else { v });
    }
    if let Some(float) = parse_decimal_float(body) {
        let _ = float;
        // decimal float without suffix in int context -> error is clearer
        return Err(RvError::invalid_data(format!(
            "floating literal '{raw}' used where an integer literal is required"
        )));
    }
    let v: i64 = s
        .parse()
        .map_err(|_| RvError::invalid_data(format!("invalid integer literal '{raw}'")))?;
    Ok(v)
}

fn parse_decimal_float(body: &str) -> Option<f64> {
    if body.contains('.') || body.contains('e') || body.contains('E') {
        body.parse::<f64>().ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(src: &str) -> Vec<String> {
        tokenize(src)
            .unwrap()
            .iter()
            .map(|t| format!("{:?}", t.tok))
            .collect()
    }

    #[test]
    fn basic_instruction_tokens() {
        let t = texts("move-result-object v0\n");
        assert!(t.iter().any(|x| x.contains("move-result-object")), "{t:?}");
        assert!(t.iter().any(|x| x.contains("Register(\"v0\")")), "{t:?}");
    }

    #[test]
    fn refs_and_types() {
        let t = texts("invoke-virtual {v0, v1}, Ljava/lang/String;->length()I\n");
        assert!(t.iter().any(|x| x.contains("Ljava/lang/String;")), "{t:?}");
        assert!(t.iter().any(|x| x.contains("Arrow")), "{t:?}");
        assert!(t.iter().any(|x| x.contains("Ident(\"length\")")), "{t:?}");
    }

    #[test]
    fn strings_labels_comments() {
        let t = texts("# comment\n:cond_0\nconst-string v0, \"a\\n\\u0041\"\n");
        assert!(t.iter().any(|x| x.contains("Label(\"cond_0\")")), "{t:?}");
        assert!(t.iter().any(|x| x.contains("Str(\"a\\nA\")")), "{t:?}");
    }

    #[test]
    fn numbers_and_ranges() {
        let t = texts("invokevirtual {v0 .. v3}, Lm;->n()V");
        assert!(t.iter().any(|x| x.contains("RangeDots")), "{t:?}");
        assert_eq!(parse_int_literal("0x1234").unwrap(), 0x1234);
        assert_eq!(parse_int_literal("-5").unwrap(), -5);
        assert_eq!(parse_int_literal("42L").unwrap(), 42);
        assert_eq!(parse_int_literal("0xFF").unwrap(), 255);
        assert!(parse_int_literal("1.5").is_err());
        assert!(parse_int_literal("zz").is_err());
    }

    #[test]
    fn dash_leading_names() {
        let t =
            texts(".method public static final -initializeany(Lk7/l;)Lcom/google/protobuf/Any;\n");
        assert!(t.iter().any(|x| x.contains("-initializeany")), "{t:?}");
        // arrow and negative numbers still lex as themselves
        let t2 = texts("iget v0, v1, LA;->-field:I\nconst/4 v0, -3\n");
        assert!(t2.iter().any(|x| x.contains("-field")), "{t2:?}");
        assert!(t2.iter().any(|x| x.contains("Arrow")), "{t2:?}");
    }

    #[test]
    fn malformed_inputs_error() {
        assert!(tokenize("\"unterminated").is_err());
        assert!(tokenize("move v0, \"bad\\q\"").is_err());
        assert!(tokenize("[Q").is_err());
        assert!(tokenize(":").is_err());
        assert!(tokenize("'ab'").is_err());
        assert!(tokenize("<init").is_err());
    }

    #[test]
    fn truncations_never_panic() {
        let full = "const-string v0, \"héllo\", :lbl_1 # c\ninvoke-direct {p0}, LTest;-><init>()V";
        for cut in 0..=full.len() {
            if full.is_char_boundary(cut) {
                let _ = tokenize(&full[..cut]);
            }
        }
    }
}
