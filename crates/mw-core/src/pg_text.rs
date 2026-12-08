//! The text Postgres gets: the client's statement, rebuilt from its tokens.
//!
//! The firewall judges sqlparser's reading of a statement, and sqlparser ends
//! some strings and comments elsewhere than Postgres does. Forwarding the
//! client's text would let code hide in the difference, so it is never
//! forwarded: comments are dropped and every literal is written out again in
//! one unambiguous form. What is left between literals holds nothing that
//! could start a string or a comment ([`is_plain_code`]), so Postgres can only
//! split the text where the firewall did.

use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::tokenizer::{Token, TokenWithLocation, Tokenizer, Whitespace, Word};

/// Rebuild `sql`, or say why it can't be done without changing its meaning.
/// Check and forward the result, never `sql`.
pub fn canonical(sql: &str) -> Result<String, &'static str> {
    let tokens = Tokenizer::new(&PostgreSqlDialect {}, sql)
        .tokenize_with_location()
        .map_err(|_| "statement not supported")?;
    let starts = byte_offsets(sql, &tokens);
    let raw = |i: usize| &sql[starts[i]..starts[i + 1]];

    let mut out = Rebuilt::default();
    // Whether the last token other than whitespace was a string.
    let mut after_string = false;
    let mut i = 0;
    while i < tokens.len() {
        let src = raw(i);
        let string = match &tokens[i].token {
            Token::Whitespace(ws) => {
                check_whitespace(ws, src)?;
                out.gap = true;
                i += 1;
                continue;
            }
            Token::SingleQuotedString(s) => Some(quote(s)?),
            // A vertical tab since Postgres 17, the letter v before.
            Token::EscapedStringLiteral(_) if has_escape(src, 'v') => {
                return Err("\\v in a string not supported");
            }
            Token::EscapedStringLiteral(s) => Some(quote(s)?),
            Token::UnicodeStringLiteral(s) => {
                let next = tokens[i + 1..]
                    .iter()
                    .find(|t| !matches!(t.token, Token::Whitespace(_)));
                if matches!(next, Some(t) if is_word(&t.token, "uescape")) {
                    return Err("UESCAPE not supported");
                }
                Some(quote(s)?)
            }
            Token::DollarQuotedString(d) => {
                if let Some(tag) = &d.tag {
                    // Postgres reads `$1$` as a parameter, and ends the string
                    // at the first delimiter, which sqlparser can miss.
                    if tag.starts_with(|c: char| c.is_ascii_digit())
                        || d.value.contains(&format!("${tag}$"))
                    {
                        return Err("ambiguous dollar-quoted string not allowed");
                    }
                }
                Some(quote(&d.value)?)
            }
            // sqlparser's value has lost the backslashes Postgres would keep.
            Token::NationalStringLiteral(_) => return Err("N'...' string not supported"),
            Token::HexStringLiteral(_) => {
                let digits = src
                    .strip_prefix(['x', 'X'])
                    .and_then(|s| s.strip_prefix('\'')?.strip_suffix('\''));
                match digits {
                    Some(d) if d.bytes().all(|b| b.is_ascii_hexdigit()) => Some(src.to_string()),
                    _ => return Err("hexadecimal literal not supported"),
                }
            }
            // B'101': two tokens to sqlparser, one to Postgres.
            t if is_word(t, "b")
                && matches!(
                    tokens.get(i + 1),
                    Some(TokenWithLocation {
                        token: Token::SingleQuotedString(_),
                        ..
                    })
                ) =>
            {
                i += 1;
                let bits = raw(i);
                let digits = bits.strip_prefix('\'').and_then(|s| s.strip_suffix('\''));
                if !digits.is_some_and(|d| d.bytes().all(|b| matches!(b, b'0' | b'1'))) {
                    return Err("bit string not supported");
                }
                Some(format!("{src}{bits}"))
            }
            Token::Word(Word {
                value,
                quote_style: Some(_),
                ..
            }) => {
                if i >= 2
                    && matches!(tokens[i - 1].token, Token::Ampersand)
                    && is_word(&tokens[i - 2].token, "u")
                {
                    return Err("U&\"...\" identifier not supported");
                }
                out.literal(&format!("\"{}\"", value.replace('"', "\"\"")))?;
                after_string = false;
                i += 1;
                continue;
            }
            // L is sqlparser's; to Postgres it starts the next word.
            Token::Number(_, true) => return Err("statement not supported"),
            Token::Neq if src == "!=" => None,
            // sqlparser drops the character after a `?` operator, so that
            // `?nextval(..)` was judged as a call to `extval`.
            Token::Question => match src {
                "?" | "? " | "?\t" | "?\n" | "?\r" => {
                    out.code("?");
                    out.gap = true;
                    after_string = false;
                    i += 1;
                    continue;
                }
                _ => return Err("put a space after the ? operator"),
            },
            // What is sent must be what was judged, to the character.
            t if t.to_string() != src => return Err("statement not supported"),
            _ => None,
        };
        match string {
            // Postgres joins strings with a newline between them.
            Some(_) if after_string => return Err("adjacent string literals not supported"),
            Some(s) => {
                out.literal(&s)?;
                after_string = true;
            }
            None => {
                out.code(src);
                after_string = false;
            }
        }
        i += 1;
    }
    out.finish()
}

#[derive(Default)]
struct Rebuilt {
    sql: String,
    /// Where the code after the last literal starts.
    code_from: usize,
    /// A space is due before the next token.
    gap: bool,
}

impl Rebuilt {
    fn space_if_due(&mut self) {
        if std::mem::take(&mut self.gap) && !self.sql.is_empty() {
            self.sql.push(' ');
        }
    }

    fn code(&mut self, src: &str) {
        self.space_if_due();
        self.sql.push_str(src);
    }

    /// With a space on both sides: nothing can become its prefix or suffix.
    fn literal(&mut self, text: &str) -> Result<(), &'static str> {
        self.end_code()?;
        self.gap = true;
        self.space_if_due();
        self.sql.push_str(text);
        self.code_from = self.sql.len();
        self.gap = true;
        Ok(())
    }

    fn end_code(&self) -> Result<(), &'static str> {
        if is_plain_code(&self.sql[self.code_from..]) {
            Ok(())
        } else {
            Err("quote or comment start inside an operator not allowed")
        }
    }

    fn finish(self) -> Result<String, &'static str> {
        self.end_code()?;
        Ok(self.sql)
    }
}

/// Whether Postgres finds no string, quoted identifier or comment in `code`:
/// its scanner enters one only at `'`, `"`, `--`, `/*` or `$tag$`. A `$` is
/// fine inside an identifier and in a parameter (`$1`).
fn is_plain_code(code: &str) -> bool {
    let b = code.as_bytes();
    let ident_start = |c: u8| c.is_ascii_alphabetic() || c == b'_' || c >= 0x80;
    let ident_part = |c: u8| ident_start(c) || c.is_ascii_digit() || c == b'$';
    let mut i = 0;
    while i < b.len() {
        let next = b.get(i + 1).copied();
        match b[i] {
            b'\'' | b'"' => return false,
            b'-' if next == Some(b'-') => return false,
            b'/' if next == Some(b'*') => return false,
            b'$' => {
                let digits = b[i + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
                i += 1 + digits;
                if digits == 0 || b.get(i).is_some_and(|c| ident_part(*c)) {
                    return false;
                }
            }
            c if ident_start(c) => {
                i += b[i..].iter().take_while(|c| ident_part(**c)).count();
            }
            _ => i += 1,
        }
    }
    true
}

/// Dropping a comment is safe only if Postgres ends it at the same place.
fn check_whitespace(ws: &Whitespace, src: &str) -> Result<(), &'static str> {
    match ws {
        Whitespace::SingleLineComment { .. } => {
            let line = src.strip_suffix('\n').unwrap_or(src);
            if line.strip_suffix('\r').unwrap_or(line).contains('\r') {
                return Err("carriage return inside a comment not allowed");
            }
        }
        Whitespace::MultiLineComment(c) if c.contains("/*") => {
            return Err("nested comment not allowed");
        }
        Whitespace::MultiLineComment(_) => {}
        // Postgres takes other Unicode spaces for identifier characters.
        _ if !matches!(src, " " | "\t" | "\n" | "\r" | "\r\n" | "\x0c") => {
            return Err("unusual whitespace character not allowed");
        }
        _ => {}
    }
    Ok(())
}

fn is_word(t: &Token, word: &str) -> bool {
    matches!(t, Token::Word(w) if w.quote_style.is_none() && w.value.eq_ignore_ascii_case(word))
}

/// Whether the E'...' literal `src` has the escape `\` + `c`.
fn has_escape(src: &str, c: char) -> bool {
    let mut chars = src.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.next() == Some(c) {
            return true;
        }
    }
    false
}

/// E'...' when there is a backslash: it reads the same whatever
/// standard_conforming_strings is.
fn quote(value: &str) -> Result<String, &'static str> {
    if value.contains('\0') {
        return Err("null character not allowed");
    }
    let doubled = value.replace('\'', "''");
    Ok(if value.contains('\\') {
        format!("E'{}'", doubled.replace('\\', "\\\\"))
    } else {
        format!("'{doubled}'")
    })
}

/// Where each token starts in `sql`, plus its end. sqlparser gives a line and
/// a column, both counted in characters from 1.
fn byte_offsets(sql: &str, tokens: &[TokenWithLocation]) -> Vec<usize> {
    let mut starts = Vec::with_capacity(tokens.len() + 1);
    let (mut line, mut column) = (1, 1);
    let mut chars = sql.char_indices();
    let mut at = 0;
    for t in tokens {
        while (line, column) != (t.location.line, t.location.column) {
            match chars.next() {
                Some((_, '\n')) => (line, column) = (line + 1, 1),
                Some(_) => column += 1,
                None => break,
            }
            at = chars.offset();
        }
        starts.push(at);
    }
    starts.push(sql.len());
    starts
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, Rng, SeedableRng};

    #[test]
    fn rebuilds_in_one_form() {
        for (sql, want) in [
            ("SELECT  1\r\n-- note\r\nFROM t", "SELECT 1 FROM t"),
            ("SELECT/* a */1", "SELECT 1"),
            (
                "SELECT 'it''s', E'it\\'s', $$it's$$",
                "SELECT 'it''s' , 'it''s' , 'it''s'",
            ),
            (r"SELECT 'a\b' LIKE E'\\'", r"SELECT E'a\\b' LIKE E'\\'"),
            ("SELECT U&'\\0041', $x$a$1b$x$", "SELECT 'A' , 'a$1b'"),
            ("SELECT a.\"x\"\"y\"::text", "SELECT a. \"x\"\"y\" ::text"),
            ("SELECT date'2020-01-01'", "SELECT date '2020-01-01'"),
            ("SELECT B'101',x'1F', b''", "SELECT B'101' , x'1F' , b''"),
            ("SELECT u & \"x\"", "SELECT u & \"x\""),
            (
                "SELECT a->>'k', b#>>'{a}', c!=$1",
                "SELECT a->> 'k' , b#>> '{a}' , c!=$1",
            ),
            (r"SELECT E'\\v'", r"SELECT E'\\v'"),
            (
                "SELECT j ? 'k', j ?| a, j @? p",
                "SELECT j ? 'k' , j ?| a, j @? p",
            ),
            ("SELECT foo$1, 'é', é", "SELECT foo$1, 'é' , é"),
            ("-- only a comment", ""),
        ] {
            assert_eq!(canonical(sql).as_deref(), Ok(want), "{sql}");
        }
    }

    #[test]
    fn refuses_what_postgres_reads_differently() {
        for sql in [
            "SELECT 1 --\r; DELETE FROM t",
            "DELETE FROM t -- note\rWHERE id = 1",
            "SELECT 1 /* /* */* */ ; DELETE FROM t -- */",
            r"SELECT N'\'; DELETE FROM t --'",
            "SELECT $a$x$$a$; DELETE FROM t --$a$",
            "SELECT $1$x$1$",
            r#"SELECT U&"set\005fconfig"('a','b',false)"#,
            "SELECT E''\n'\\''; DELETE FROM t --'",
            "SELECT E''/*\n*/'\\''; DELETE FROM t --'",
            "SELECT 4 <--'\n 2; DELETE FROM t --'",
            "SELECT 4 </*'\n*/ 2; DELETE FROM t --'",
            "SELECT 4 -/*'\n*/ 2; DELETE FROM t --'",
            "SELECT U&'!0041' UESCAPE '!'",
            "SELECT U&'\\0000'",
            "SELECT a\u{a0}b",
            "SELECT 0x1F",
            r"SELECT X'\1'",
            "SELECT B'12'",
            r"SELECT E'a\vb'",
            "SELECT '{}'::jsonb ?nextval('s')::text",
            "SELECT '{}'::jsonb ?$1",
            "SELECT 1Lo_import('x')",
            "SELECT $1a",
            "SELECT 'open",
        ] {
            assert!(canonical(sql).is_err(), "{sql:?} -> {:?}", canonical(sql));
        }
    }

    /// Any text either fails or rebuilds to something that rebuilds to itself.
    #[test]
    fn random_text_rebuilds_to_a_fixed_point() {
        const PARTS: &[&str] = &[
            "'", "''", "\"", "\\", "$", "$$", "$a$", "$1", "--", "-", "/*", "*/", "/", "*", "\n",
            "\r", " ", "E", "e", "N", "U&", "u", "&", "X", "B", "0", "1", "a", "a1", "<", "=", "|",
            "(", ")", ",", ".", ";", "?", "\u{a0}", "é", "SELECT", "'x'", "E'\\''", "\"y\"",
        ];
        let mut rng = StdRng::seed_from_u64(64);
        let mut rebuilt = 0;
        for _ in 0..200_000 {
            let n = rng.gen_range(1..12);
            let sql: String = (0..n)
                .map(|_| PARTS[rng.gen_range(0..PARTS.len())])
                .collect();
            if let Ok(once) = canonical(&sql) {
                assert_eq!(canonical(&once).as_deref(), Ok(&*once), "{sql:?}");
                rebuilt += 1;
            }
        }
        assert!(rebuilt > 20_000, "only {rebuilt} rebuilt");
    }
}
