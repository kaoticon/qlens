// Breadcrumb: crates/qlens-frontend-common/src/literals.rs — Shared integer literal parser for language frontends.
//! Shared integer literal parsing with digit separators, legacy octal, and checked overflow.

/// Source-language syntax rules for integer literals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntSyntax {
    /// Go integer literal syntax (`0755` legacy octal, `0o755`, `0x_ff`, `0b_101`, `1_000`).
    Go,
    /// Python 3 integer literal syntax (`0o755`, `0x_ff`, `0b_101`, `1_000`; rejects `0755`).
    Python,
}

/// Parses an unsigned integer literal according to `syntax`, returning `None` on invalid syntax or `i128` overflow.
#[must_use]
pub fn parse_int_literal(raw: &str, syntax: IntSyntax) -> Option<i128> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(rest) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        let digits = strip_digit_separators(rest, true)?;
        return i128::from_str_radix(&digits, 16).ok();
    }
    if let Some(rest) = trimmed
        .strip_prefix("0o")
        .or_else(|| trimmed.strip_prefix("0O"))
    {
        let digits = strip_digit_separators(rest, true)?;
        return i128::from_str_radix(&digits, 8).ok();
    }
    if let Some(rest) = trimmed
        .strip_prefix("0b")
        .or_else(|| trimmed.strip_prefix("0B"))
    {
        let digits = strip_digit_separators(rest, true)?;
        return i128::from_str_radix(&digits, 2).ok();
    }

    let digits = strip_digit_separators(trimmed, false)?;
    if digits.len() > 1 && digits.starts_with('0') {
        return match syntax {
            IntSyntax::Go => i128::from_str_radix(&digits, 8).ok(),
            IntSyntax::Python => digits.bytes().all(|b| b == b'0').then_some(0),
        };
    }

    digits.parse::<i128>().ok()
}

/// Removes valid `_` digit separators, rejecting empty digit sequences, trailing `_`, and `__`.
fn strip_digit_separators(raw: &str, allow_leading_underscore: bool) -> Option<String> {
    if raw.is_empty() || raw.ends_with('_') {
        return None;
    }
    if !allow_leading_underscore && raw.starts_with('_') {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for ch in raw.chars() {
        if ch == '_' {
            if prev_underscore {
                return None;
            }
            prev_underscore = true;
        } else {
            prev_underscore = false;
            out.push(ch);
        }
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::{parse_int_literal, IntSyntax};

    #[test]
    fn parses_go_and_python_radix_and_separator_literals() {
        assert_eq!(parse_int_literal("0755", IntSyntax::Go), Some(0o755));
        assert_eq!(parse_int_literal("0_755", IntSyntax::Go), Some(0o755));
        assert_eq!(parse_int_literal("0755", IntSyntax::Python), None);
        assert_eq!(parse_int_literal("0o755", IntSyntax::Go), Some(0o755));
        assert_eq!(parse_int_literal("0o755", IntSyntax::Python), Some(0o755));
        assert_eq!(parse_int_literal("1_000", IntSyntax::Go), Some(1000));
        assert_eq!(parse_int_literal("1_000", IntSyntax::Python), Some(1000));
        assert_eq!(parse_int_literal("0x_ff", IntSyntax::Go), Some(0xff));
        assert_eq!(parse_int_literal("0x_ff", IntSyntax::Python), Some(0xff));
        assert_eq!(parse_int_literal("0b_1010", IntSyntax::Go), Some(0b1010));
        assert_eq!(
            parse_int_literal("0b_1010", IntSyntax::Python),
            Some(0b1010)
        );
        assert_eq!(parse_int_literal("0", IntSyntax::Go), Some(0));
        assert_eq!(parse_int_literal("0", IntSyntax::Python), Some(0));
        assert_eq!(parse_int_literal("00", IntSyntax::Python), Some(0));
    }

    #[test]
    fn rejects_invalid_separators_digits_and_overflow() {
        let overflow = "170141183460469231731687303715884105728"; // i128::MAX + 1
        assert_eq!(parse_int_literal(overflow, IntSyntax::Go), None);
        assert_eq!(parse_int_literal(overflow, IntSyntax::Python), None);
        assert_eq!(parse_int_literal("0789", IntSyntax::Go), None);
        assert_eq!(parse_int_literal("1__000", IntSyntax::Go), None);
        assert_eq!(parse_int_literal("1_000_", IntSyntax::Python), None);
        assert_eq!(parse_int_literal("_100", IntSyntax::Python), None);
        assert_eq!(parse_int_literal("", IntSyntax::Go), None);
        assert_eq!(parse_int_literal("0x_", IntSyntax::Go), None);
    }
}
