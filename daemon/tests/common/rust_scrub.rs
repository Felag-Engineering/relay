//! The lexer shared by the daemon's source-scanning guards: blank every comment and literal
//! so a pattern matched against Rust source cannot match inside one, and the offset helpers
//! those guards read scrubbed text with. One copy, so the guards cannot disagree on what is
//! code.
//!
//! Malformed input panics. A guard that silently mis-lexes a file scans less than it claims.
//!
//! Mounted with `#[path]`, as `source_walk.rs` is, so Cargo does not build it as a test crate
//! of its own. Each guard uses only part of it.
#![allow(dead_code)]

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Index just past the closing `"` of a (non-raw) string whose content starts
/// at `start`. Each backslash escape is consumed as a pair.
fn skip_string(b: &[u8], start: usize) -> usize {
    let mut k = start;
    while k < b.len() {
        match b[k] {
            b'\\' => k += 2,
            b'"' => return k + 1,
            _ => k += 1,
        }
    }
    panic!("rust_scrub: unterminated string literal");
}

/// Index just past the closing `'` of a char literal whose opening quote is at
/// `q`, or `None` when it is not one (a lifetime or loop label).
fn char_literal_end(src: &str, q: usize) -> Option<usize> {
    let b = src.as_bytes();
    match b.get(q + 1)? {
        b'\\' => {
            // Escaped: consume the escaped char, then run to the closing quote.
            // This covers `'\''`, `'\\'`, `'\n'`, `'\x7f'` and `'\u{7B}'`.
            let mut k = q + 3;
            while k < b.len() && b[k] != b'\'' && b[k] != b'\n' {
                k += 1;
            }
            if b.get(k) != Some(&b'\'') {
                panic!("rust_scrub: unterminated escaped char literal");
            }
            Some(k + 1)
        }
        b'\'' => None,
        _ => {
            let ch = src[q + 1..].chars().next()?;
            let close = q + 1 + ch.len_utf8();
            (b.get(close) == Some(&b'\'')).then_some(close + 1)
        }
    }
}

/// Blank the contents of comments and literals with spaces, keeping
/// delimiters, newlines and byte length, so offsets and line numbers survive.
pub fn scrub(src: &str) -> String {
    let b = src.as_bytes();
    let n = b.len();
    let mut out = b.to_vec();
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for byte in &mut out[from..to] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    };
    let mut i = 0;
    while i < n {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            let s = i;
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            blank(&mut out, s, i);
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            let s = i;
            let mut depth = 1;
            i += 2;
            while i < n && depth > 0 {
                if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            blank(&mut out, s, i);
        } else if c == b'"' {
            let end = skip_string(b, i + 1);
            blank(&mut out, i + 1, end - 1);
            i = end;
        } else if c == b'\'' {
            match char_literal_end(src, i) {
                Some(end) => {
                    blank(&mut out, i + 1, end - 1);
                    i = end;
                }
                None => i += 1, // lifetime or loop label: code
            }
        } else if is_ident(c) && (i == 0 || !is_ident(b[i - 1])) {
            let mut j = i;
            while j < n && is_ident(b[j]) {
                j += 1;
            }
            let word = &src[i..j];
            match word {
                "r" | "br" | "cr" => {
                    let hashes = b[j..].iter().take_while(|&&h| h == b'#').count();
                    if b.get(j + hashes) == Some(&b'"') {
                        let open = j + hashes;
                        let mut k = open + 1;
                        let end = loop {
                            if k >= n {
                                panic!("rust_scrub: unterminated raw string");
                            }
                            if b[k] == b'"'
                                && b[k + 1..].iter().take_while(|&&h| h == b'#').count() >= hashes
                            {
                                break k;
                            }
                            k += 1;
                        };
                        blank(&mut out, open + 1, end);
                        i = end + 1 + hashes;
                        continue;
                    }
                    // A raw identifier such as `r#type`: code.
                }
                "b" | "c" if b.get(j) == Some(&b'"') => {
                    let end = skip_string(b, j + 1);
                    blank(&mut out, j + 1, end - 1);
                    i = end;
                    continue;
                }
                "b" if b.get(j) == Some(&b'\'') => {
                    let Some(end) = char_literal_end(src, j) else {
                        panic!("rust_scrub: malformed byte literal");
                    };
                    blank(&mut out, j + 1, end - 1);
                    i = end;
                    continue;
                }
                _ => {}
            }
            i = j;
        } else {
            i += 1;
        }
    }
    String::from_utf8(out).expect("scrub only writes ASCII spaces over whole literals")
}

/// Index just past the delimiter matching the opener at `open`, counting `()`, `[]` and `{}`
/// alike, or `None` when it is never closed.
pub fn matching_close(s: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (k, c) in s.bytes().enumerate().skip(open) {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(k + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// The 1-based line of byte `offset` in `text`.
pub fn line_of(text: &str, offset: usize) -> usize {
    text[..offset].bytes().filter(|&c| c == b'\n').count() + 1
}
