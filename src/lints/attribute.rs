//! Recognize one suppression attribute within the supplied byte range.
//! Only a literal reason on this expect can classify it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Token<'a> {
    Word(&'a str),
    Literal(&'a str),
    Mark(char),
}

fn literal<'a>(s: &mut &'a str) -> Option<&'a str> {
    if let Some(raw) = s.strip_prefix('r') {
        let hashes = raw.bytes().take_while(|&b| b == b'#').count();
        if hashes > 255 {
            return None;
        }
        let (prefix, rest) = raw.split_at(hashes);
        let (body, tail) = rest.strip_prefix('"')?.split_once(&format!("\"{prefix}"))?;
        *s = tail;
        return Some(body);
    }
    let rest = s.strip_prefix('"')?;
    let mut chars = rest.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next()?;
            }
            '"' => {
                *s = chars.as_str();
                return rest.get(..i);
            }
            _ => (),
        }
    }
    None
}

fn comment(mut s: &str) -> Option<&str> {
    let mut depth = 1usize;
    while depth > 0 {
        if let Some(tail) = s.strip_prefix("/*") {
            s = tail;
            depth += 1;
        } else if let Some(tail) = s.strip_prefix("*/") {
            s = tail;
            depth -= 1;
        } else {
            s = s.get(s.chars().next()?.len_utf8()..)?;
        }
    }
    Some(s)
}

fn tokens(mut s: &str) -> Option<Vec<Token<'_>>> {
    let mut out = Vec::new();
    let mut stack = Vec::new();
    while !s.is_empty() {
        s = s.trim_start();
        if let Some(line) = s.strip_prefix("//") {
            s = line.split_once('\n')?.1;
        } else if let Some(block) = s.strip_prefix("/*") {
            s = comment(block)?;
        } else if s.starts_with('"') || s.starts_with("r#") || s.starts_with("r\"") {
            out.push(Token::Literal(literal(&mut s)?));
        } else {
            let n = s
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if n > 0 {
                let (word, rest) = s.split_at(n);
                out.push(Token::Word(word));
                s = rest;
                continue;
            }
            let c = s.chars().next()?;
            match c {
                '[' => stack.push(']'),
                '(' => stack.push(')'),
                '{' => stack.push('}'),
                ')' | ']' | '}' if stack.pop()? != c => return None,
                ')' | ']' | '}' | '=' | '!' | '#' | ':' | ',' => (),
                _ => return None,
            }
            out.push(Token::Mark(c));
            s = s.get(c.len_utf8()..)?;
            if stack.is_empty() && c == ']' && !s.is_empty() {
                return None;
            }
        }
    }
    stack.is_empty().then_some(out)
}

fn arguments<'a, 's>(tokens: &'a [Token<'s>]) -> Option<Vec<&'a [Token<'s>]>> {
    let mut depth = 0usize;
    let mut start = 0;
    let mut args = Vec::new();
    for (i, &token) in tokens.iter().enumerate() {
        match token {
            Token::Mark('(' | '[' | '{') => depth += 1,
            Token::Mark(')' | ']' | '}') => depth = depth.checked_sub(1)?,
            Token::Mark(',') if depth == 0 => {
                if start == i {
                    return None;
                }
                args.push(tokens.get(start..i)?);
                start = i + 1;
            }
            _ => (),
        }
    }
    if start < tokens.len() {
        args.push(tokens.get(start..)?);
    }
    (depth == 0).then_some(args)
}

/// An absent or empty reason on a valid attribute has no class prefix.
pub(super) fn reason(source: &str) -> Option<&str> {
    use Token::{Literal, Mark, Word};
    let all = tokens(source)?;
    let ([Mark('#'), Mark('['), meta @ .., Mark(']')]
    | [Mark('#'), Mark('!'), Mark('['), meta @ .., Mark(']')]) = all.as_slice()
    else {
        return None;
    };
    let meta = if let [Word("cfg_attr"), Mark('('), args @ .., Mark(')')] = meta {
        let args = arguments(args)?;
        let [_, expect] = args.as_slice() else {
            return None;
        };
        *expect
    } else {
        meta
    };
    let [Word("expect"), Mark('('), args @ .., Mark(')')] = meta else {
        return None;
    };
    let mut args = arguments(args)?;
    let reason = match args.last().copied() {
        Some([Word("reason"), Mark('='), Literal(text)]) => {
            args.pop();
            *text
        }
        _ => "",
    };
    if args.is_empty()
        || !args
            .iter()
            .all(|arg| matches!(*arg, [Word(_)] | [Word(_), Mark(':'), Mark(':'), Word(_)]))
    {
        return None;
    }
    Some(reason)
}

#[cfg(test)]
mod tests {
    use super::reason;
    #[test]
    fn one_attribute_one_literal_reason() {
        for s in [
            r#"#[expect(a, reason="J-TEST: ),]")]"#,
            r##"#![expect(clippy::a, /* ], /* ) */ */ b, reason=r#"J-TEST: ),]"#,)]"##,
            "#[cfg_attr(all(unix, feature = \"test\"), expect(a, // ]\n reason = \"J-TEST: ),]\"))]",
        ] {
            assert_eq!(reason(s), Some("J-TEST: ),]"), "{s}");
        }
        assert_eq!(
            reason(r#"#[expect(a /* , reason="J-TEST: spoof" */)]"#),
            Some("")
        );
        for s in [
            r#"#[expect(a)] #[expect(b, reason="J-TEST: wrong")]"#,
            r#"#[expect(a, reason="first",reason="second")]"#,
            r#"#[cfg_attr(test, expect(a), expect(b, reason="wrong"))]"#,
            "#[expect(a)] extra",
            "#[expect(a])",
            "#[expect(a, /*)]",
        ] {
            assert_eq!(reason(s), None, "{s}");
        }
    }
}
