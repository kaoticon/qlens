// Breadcrumb: crates/qlens-core/src/redact.rs — Shared excerpt and prompt secret redactor for QLG excerpts and LLM prompts.
//! Shared secret redactor for QLG source/config excerpts and LLM prompts.

use std::sync::LazyLock;

use regex::{Regex, RegexSetBuilder};

/// Replacement token for known literal keys and passwords.
pub const REDACTED_KEY_MARKER: &str = "«redacted:key»";

/// Replacement token for inline or multiline PEM blocks.
pub const REDACTED_PEM_MARKER: &str = "[REDACTED:PEM]";

/// Replacement token for contiguous hexadecimal secrets of 32 or more characters.
pub const REDACTED_HEX_MARKER: &str = "[REDACTED:HEX]";

/// Replacement token for high-entropy Base64 or JWT secret tokens.
pub const REDACTED_BASE64_MARKER: &str = "[REDACTED:BASE64]";

const PROTECTED_MARKERS: &[&str] = &[
    REDACTED_KEY_MARKER,
    REDACTED_PEM_MARKER,
    REDACTED_HEX_MARKER,
    REDACTED_BASE64_MARKER,
];

/// Compiled alternation matching any already-inserted protected redaction marker.
static PROTECTED_MARKER_RE: LazyLock<Regex> = LazyLock::new(|| {
    let pattern = PROTECTED_MARKERS
        .iter()
        .map(|marker| regex::escape(marker))
        .collect::<Vec<_>>()
        .join("|");
    Regex::new(&pattern).expect("static protected marker regex must compile")
});

/// Compiled regular expression matching multiline or inline PEM blocks.
pub static PEM_BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----|-----BEGIN [A-Z0-9 ]+-----[A-Za-z0-9+/=\s]+")
        .expect("static PEM regex must compile")
});

/// Compiled regular expression matching contiguous hexadecimal literals of 32 or more characters.
pub static HEX_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[0-9a-fA-F]{32,}\b").expect("static hex secret regex must compile")
});

/// Compiled regular expression matching candidate Base64 / URL-safe Base64 / JWT token literals of 24+ characters.
pub static BASE64_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9+/_-]{24,}={0,2}").expect("static base64 token regex must compile")
});

/// The shared excerpt redactor for QLG excerpts and prompts.
///
/// Redacts every occurrence of `known_literals` (inside `'...'`, `"..."`, and `` `...` `` string
/// literals as well as raw appearances), PEM blocks, contiguous hex runs of 32+ characters, and
/// high-entropy Base64 tokens of 24+ characters.
#[must_use]
pub fn redact_excerpt(text: &str, known_literals: &[&str]) -> String {
    let normalized_literals = normalize_known_literals(known_literals);
    let mut segments = split_preserving_markers(text);

    // 1. Redact PEM blocks (`-----BEGIN ...-----`).
    segments = apply_redactions(segments, |seg, spans| {
        if !seg.contains("-----BEGIN ") {
            return;
        }
        for m in PEM_BLOCK_RE.find_iter(seg) {
            spans.push((m.start(), m.end(), REDACTED_PEM_MARKER));
        }
    });

    // 2. Redact every non-empty literal in `known_literals` that appears in remaining text.
    let present_literals = filter_present_literals(&normalized_literals, &segments);
    for lit in present_literals {
        segments = apply_redactions(segments, |seg, spans| {
            if !seg.contains(lit) {
                return;
            }
            for (start, _) in seg.match_indices(lit) {
                spans.push((start, start + lit.len(), REDACTED_KEY_MARKER));
            }
        });
    }

    // 3. Redact contiguous hex strings >= 32 chars.
    segments = apply_redactions(segments, |seg, spans| {
        for m in HEX_SECRET_RE.find_iter(seg) {
            spans.push((m.start(), m.end(), REDACTED_HEX_MARKER));
        }
    });

    // 4. Redact high-entropy Base64 / JWT secret tokens while preserving normal code symbols/paths.
    segments = apply_redactions(segments, |seg, spans| {
        for m in BASE64_TOKEN_RE.find_iter(seg) {
            if is_high_entropy_secret_token(m.as_str()) {
                spans.push((m.start(), m.end(), REDACTED_BASE64_MARKER));
            }
        }
    });

    let total_len: usize = segments
        .iter()
        .map(|seg| match seg {
            Segment::Unredacted(s) | Segment::Protected(s) => s.len(),
        })
        .sum();
    let mut out = String::with_capacity(total_len);
    for seg in segments {
        match seg {
            Segment::Unredacted(s) | Segment::Protected(s) => out.push_str(s),
        }
    }
    out
}

/// Returns `true` when `text` contains any protected redaction marker emitted by
/// [`redact_excerpt`].
#[must_use]
pub fn contains_redaction_marker(text: &str) -> bool {
    PROTECTED_MARKER_RE.is_match(text)
}

/// Returns true when `text` contains a PEM block, a 32+ char hex string or a high-entropy
/// base64 token: the same patterns [`redact_excerpt`] removes.
#[must_use]
pub fn contains_secret(text: &str) -> bool {
    if (text.contains("-----BEGIN ") && PEM_BLOCK_RE.is_match(text)) || HEX_SECRET_RE.is_match(text)
    {
        return true;
    }
    for m in BASE64_TOKEN_RE.find_iter(text) {
        if is_high_entropy_secret_token(m.as_str()) {
            return true;
        }
    }
    false
}

/// Heuristic detector distinguishing high-entropy Base64 secrets/keys from normal code identifiers.
///
/// Recognizes structured PascalCase, camelCase, snake_case, and kebab-case code identifiers
/// without Base64 punctuation (`+`, `/`, `=`)—including trailing or mid-token version/parameter
/// digits, short uppercase acronyms, single-letter prefixes, and `_<digits><word>` segments—so they
/// are not redacted as `[REDACTED:BASE64]`, while keeping detection active for Base64, JWT, and
/// random mixed-alphanumeric secrets.
#[must_use]
pub fn is_high_entropy_secret_token(token: &str) -> bool {
    let has_upper = token.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = token.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    let has_b64_punct = token.contains('+') || token.contains('/') || token.ends_with('=');

    // Must contain digits (or base64 `+`/`/`/`=`) plus mixed case to avoid matching camelCase or snake_case symbol names.
    if !(has_upper && has_lower && (has_digit || has_b64_punct)) {
        return false;
    }

    if !has_b64_punct && is_structured_code_identifier(token) {
        return false;
    }
    if has_b64_punct && is_slash_separated_path(token) {
        return false;
    }

    // Compute Shannon entropy in bits per character.
    let mut counts = [0u32; 256];
    let len = token.len();
    for &b in token.as_bytes() {
        counts[usize::from(b)] += 1;
    }
    let len_f64 = len as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len_f64;
            entropy -= p * p.log2();
        }
    }

    entropy >= 3.6 || (has_b64_punct && entropy >= 3.3)
}

/// Tokenized slice of a candidate code identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdentAtom<'a> {
    Alpha(&'a str),
    Digits(&'a str),
}

/// Aggregate structural metrics computed across an identifier's atoms.
#[derive(Debug, Default)]
struct IdentStats {
    alpha_count: usize,
    digit_count: usize,
    alpha_chars: usize,
    words3_count: usize,
    words3_chars: usize,
    vowel_words3_count: usize,
    vowel_words3_chars: usize,
    max_vowel_word_len: usize,
    vowelless3_count: usize,
    cons4_count: usize,
    bad_short_count: usize,
    single_alpha_count: usize,
    acronym_count: usize,
    acronym_chars: usize,
    max_acronym_len: usize,
    non_acronym_upper: usize,
    d2l_count: usize,
    single_upper_before_word: usize,
}

/// Splits an ASCII `[A-Za-z0-9_-]` identifier into camelCase/PascalCase words, acronyms, and digit runs.
///
/// Returns `None` for non-ASCII inputs, tokens containing Base64 punctuation (`+`, `/`, `=`),
/// leading/trailing/repeated separators (`_`, `-`), or separator-digit-short-mix tails typical of
/// prefixed secrets such as `sk_live_51H7x...` while permitting readable words such as `Aes_128Gcm_Cipher`.
fn split_identifier_atoms(token: &str) -> Option<Vec<IdentAtom<'_>>> {
    let bytes = token.as_bytes();
    let n = bytes.len();
    if !token.is_ascii() || n < 4 || !bytes[0].is_ascii_alphabetic() {
        return None;
    }

    let mut atoms = Vec::new();
    let mut i = 0;
    while i < n {
        let b = bytes[i];
        if b == b'_' || b == b'-' {
            if i == 0 || i + 1 == n || matches!(bytes[i - 1], b'_' | b'-') {
                return None;
            }
            if bytes[i + 1].is_ascii_digit() {
                let mut k = i + 1;
                while k < n && bytes[k].is_ascii_digit() {
                    k += 1;
                }
                if k < n && !matches!(bytes[k], b'_' | b'-') {
                    let mut alpha_run = 0;
                    while k + alpha_run < n && bytes[k + alpha_run].is_ascii_alphabetic() {
                        alpha_run += 1;
                    }
                    let tail_ok = alpha_run >= 3
                        && (k + alpha_run == n
                            || matches!(bytes[k + alpha_run], b'_' | b'-')
                            || bytes[k].is_ascii_uppercase());
                    if !tail_ok {
                        return None;
                    }
                }
            }
            i += 1;
        } else if b.is_ascii_digit() {
            let mut j = i + 1;
            while j < n && bytes[j].is_ascii_digit() {
                j += 1;
            }
            atoms.push(IdentAtom::Digits(&token[i..j]));
            i = j;
        } else if b.is_ascii_alphabetic() {
            let mut j = i + 1;
            if b.is_ascii_uppercase() {
                if j < n && bytes[j].is_ascii_lowercase() {
                    while j < n && bytes[j].is_ascii_lowercase() {
                        j += 1;
                    }
                } else {
                    while j < n
                        && bytes[j].is_ascii_uppercase()
                        && !(j + 1 < n && bytes[j + 1].is_ascii_lowercase())
                    {
                        j += 1;
                    }
                }
            } else {
                while j < n && bytes[j].is_ascii_lowercase() {
                    j += 1;
                }
            }
            atoms.push(IdentAtom::Alpha(&token[i..j]));
            i = j;
        } else {
            return None;
        }
    }
    Some(atoms)
}

/// Returns `true` when `word` contains an ASCII vowel (`a`, `e`, `i`, `o`, `u`, or optionally `y`).
fn has_ascii_vowel(word: &str, include_y: bool) -> bool {
    word.bytes().any(|b| {
        let lower = b.to_ascii_lowercase();
        matches!(lower, b'a' | b'e' | b'i' | b'o' | b'u') || (include_y && lower == b'y')
    })
}

/// Returns the longest contiguous run of ASCII consonants (excluding `a`, `e`, `i`, `o`, `u`, `y`).
fn max_consonant_run(word: &str) -> usize {
    let mut best = 0;
    let mut cur = 0;
    for b in word.bytes() {
        if matches!(
            b.to_ascii_lowercase(),
            b'a' | b'e' | b'i' | b'o' | b'u' | b'y'
        ) {
            cur = 0;
        } else {
            cur += 1;
            best = best.max(cur);
        }
    }
    best
}

/// Returns `true` when an alphabetic atom is a readable lowercase-ending word of 3+ letters.
fn is_readable_word(word: &str) -> bool {
    let bytes = word.as_bytes();
    bytes.len() >= 3
        && bytes.last().is_some_and(u8::is_ascii_lowercase)
        && bytes.iter().filter(|b| b.is_ascii_lowercase()).count() >= 2
}

/// Returns `true` when a digit atom is followed immediately by a lowercase-initial alphabetic atom.
fn is_digit_before_lower(prev: IdentAtom<'_>, next: IdentAtom<'_>) -> bool {
    let (IdentAtom::Digits(_), IdentAtom::Alpha(word)) = (prev, next) else {
        return false;
    };
    word.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
}

/// Returns `true` when a single uppercase letter precedes a mixed-case TitleCase word.
fn is_single_upper_before_word(prev: IdentAtom<'_>, next: IdentAtom<'_>) -> bool {
    let (IdentAtom::Alpha(p), IdentAtom::Alpha(n)) = (prev, next) else {
        return false;
    };
    p.len() == 1
        && p.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
        && n.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
        && n.bytes().any(|b| b.is_ascii_lowercase())
}

/// Collects structural metrics for `atoms`, returning `None` if an implausible consonant cluster appears.
fn collect_identifier_stats(atoms: &[IdentAtom<'_>]) -> Option<IdentStats> {
    let mut stats = IdentStats::default();
    for &atom in atoms {
        match atom {
            IdentAtom::Digits(_) => stats.digit_count += 1,
            IdentAtom::Alpha(word) => {
                stats.alpha_count += 1;
                stats.alpha_chars += word.len();
                if is_readable_word(word) {
                    stats.words3_count += 1;
                    stats.words3_chars += word.len();
                    stats.non_acronym_upper += word.bytes().filter(u8::is_ascii_uppercase).count();
                    if has_ascii_vowel(word, true) {
                        stats.vowel_words3_count += 1;
                        stats.vowel_words3_chars += word.len();
                        stats.max_vowel_word_len = stats.max_vowel_word_len.max(word.len());
                    } else {
                        stats.vowelless3_count += 1;
                    }
                    let cons_run = max_consonant_run(word);
                    if cons_run >= 5 {
                        return None;
                    }
                    if cons_run >= 4 {
                        stats.cons4_count += 1;
                    }
                } else if word.len() == 1 {
                    stats.single_alpha_count += 1;
                    if word.as_bytes()[0].is_ascii_uppercase() {
                        stats.non_acronym_upper += 1;
                    }
                } else if word.len() == 2
                    && word.as_bytes().get(1).is_some_and(u8::is_ascii_lowercase)
                    && !has_ascii_vowel(word, true)
                {
                    stats.bad_short_count += 1;
                    stats.non_acronym_upper += word.bytes().filter(u8::is_ascii_uppercase).count();
                } else if word.len() >= 2 && word.bytes().all(|b| b.is_ascii_uppercase()) {
                    stats.acronym_count += 1;
                    stats.acronym_chars += word.len();
                    stats.max_acronym_len = stats.max_acronym_len.max(word.len());
                } else {
                    stats.non_acronym_upper += word.bytes().filter(u8::is_ascii_uppercase).count();
                }
            }
        }
    }

    for pair in atoms.windows(2) {
        if is_digit_before_lower(pair[0], pair[1]) {
            stats.d2l_count += 1;
        }
        if is_single_upper_before_word(pair[0], pair[1]) {
            stats.single_upper_before_word += 1;
        }
    }
    Some(stats)
}

/// Returns `true` when `seg` is a short uppercase acronym (2–6 ASCII uppercase letters)
/// optionally followed by 1–4 ASCII digits.
fn is_short_acronym_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    let mut upper = 0;
    while upper < bytes.len() && bytes[upper].is_ascii_uppercase() {
        upper += 1;
    }
    let digits = bytes.len() - upper;
    (2..=6).contains(&upper) && digits <= 4 && bytes[upper..].iter().all(u8::is_ascii_digit)
}

/// Returns `true` when `seg` consists of a short uppercase acronym (2–6 letters), optional 1–4
/// digits, and a readable alphabetic suffix of at least 5 characters containing a vowel.
fn is_acronym_prefixed_readable_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    let mut upper = 0;
    while upper < bytes.len() && bytes[upper].is_ascii_uppercase() {
        upper += 1;
    }
    let mut pos = upper;
    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
        pos += 1;
    }
    let digits = pos - upper;
    if !(2..=6).contains(&upper) || digits > 4 || pos >= bytes.len() {
        return false;
    }
    let rest = &seg[pos..];
    rest.len() >= 5
        && rest.bytes().all(|b| b.is_ascii_alphabetic())
        && has_ascii_vowel(rest, true)
        && split_identifier_atoms(rest)
            .and_then(|atoms| collect_identifier_stats(&atoms))
            .is_some_and(|s| s.vowel_words3_count >= 1)
}

/// Returns `true` when a slash-delimited token without `+` or `=` padding matches a relative
/// file, module, or acronym-delimited specification path (for example `a/src/main/java/.../XMLCipher`,
/// `pkg/TlsV12ConfigProvider`, or `TLS/AES/GCM/NoPadding`) rather than Base64 data.
fn is_slash_separated_path(token: &str) -> bool {
    if token.starts_with("eyJ")
        || !token.contains('/')
        || token.contains('+')
        || token.ends_with('=')
    {
        return false;
    }
    let segments: Vec<&str> = token.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return false;
    }
    let mut lowercase_vowel_dirs = 0usize;
    let mut readable_long_segments = 0usize;
    for &seg in &segments {
        let is_lower_path = seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
        if is_lower_path {
            if seg.len() >= 2 && has_ascii_vowel(seg, true) {
                lowercase_vowel_dirs += 1;
            }
            continue;
        }
        let pure_alpha_stats = seg
            .bytes()
            .all(|b| b.is_ascii_alphabetic())
            .then(|| split_identifier_atoms(seg).and_then(|atoms| collect_identifier_stats(&atoms)))
            .flatten();
        if let Some(s) = pure_alpha_stats.filter(|s| s.vowel_words3_count >= 1) {
            if s.max_vowel_word_len >= 5 {
                readable_long_segments += 1;
            }
            continue;
        }
        if is_structured_code_identifier(seg) || is_acronym_prefixed_readable_segment(seg) {
            readable_long_segments += 1;
            continue;
        }
        if is_short_acronym_segment(seg) {
            continue;
        }
        return false;
    }
    lowercase_vowel_dirs >= 2
        || (readable_long_segments >= 1 && segments.iter().all(|seg| seg.len() >= 2))
}

/// Returns `true` when `token` matches structured PascalCase, camelCase, snake_case, or
/// kebab-case code identifier anatomy.
///
/// Distinguishes readable multi-word identifiers—including trailing or mid-token digits, short
/// uppercase acronyms, and single-letter prefixes—from JWTs, Base64url keys, and random
/// alphanumeric secrets.
fn is_structured_code_identifier(token: &str) -> bool {
    if token.starts_with("eyJ") {
        return false;
    }
    let Some(atoms) = split_identifier_atoms(token) else {
        return false;
    };
    let Some(s) = collect_identifier_stats(&atoms) else {
        return false;
    };

    let len = token.len();
    let n_upper = token.bytes().filter(u8::is_ascii_uppercase).count();
    let acronym_rich = s.acronym_count > 0
        && s.max_acronym_len <= 6
        && s.vowel_words3_count >= 2
        && s.max_vowel_word_len >= 5
        && s.vowelless3_count == 0
        && s.bad_short_count == 0
        && s.cons4_count == 0
        && s.acronym_count <= s.vowel_words3_count
        && (s.words3_chars + s.acronym_chars) * 100 >= s.alpha_chars * 80
        && s.vowel_words3_chars * 100 >= s.alpha_chars * 45
        && s.non_acronym_upper * 4 <= len
        && n_upper * 10 <= len * 6
        && s.digit_count <= s.words3_count;

    let leading_single_upper_prefix = s.single_upper_before_word == 1
        && s.vowel_words3_count == 2
        && s.max_vowel_word_len >= 5
        && s.acronym_count == 0
        && s.vowelless3_count == 0
        && s.bad_short_count == 0
        && s.cons4_count == 0
        && s.d2l_count == 0
        && s.single_alpha_count == 1
        && matches!(atoms.first(), Some(IdentAtom::Alpha(w)) if w.len() == 1 && w.as_bytes()[0].is_ascii_uppercase())
        && matches!(atoms.get(1), Some(IdentAtom::Alpha(w)) if w.len() >= 4 && has_ascii_vowel(w, true));

    if s.alpha_count == 0
        || s.digit_count == 0
        || s.words3_count < 2
        || s.vowel_words3_count == 0
        || (s.vowel_words3_count == 1 && s.max_vowel_word_len < 5)
        || (!acronym_rich && s.words3_chars * 100 < s.alpha_chars * 65)
        || (!acronym_rich && s.vowel_words3_chars * 100 < s.alpha_chars * 50)
        || (s.single_upper_before_word > 0
            && s.vowel_words3_count < 3
            && !leading_single_upper_prefix)
    {
        return false;
    }

    let starts_single_lower = token.as_bytes()[0].is_ascii_lowercase()
        && matches!(atoms.first(), Some(IdentAtom::Alpha(w)) if w.len() == 1);
    if starts_single_lower {
        let second_is_digits = matches!(atoms.get(1), Some(IdentAtom::Digits(_)));
        let second_is_title_word = matches!(
            atoms.get(1),
            Some(IdentAtom::Alpha(w))
                if w.len() >= 3
                    && w.as_bytes()[0].is_ascii_uppercase()
                    && w.bytes().skip(1).any(|b| b.is_ascii_lowercase())
        );
        let valid_prefix = s.vowel_words3_count >= 2
            && s.single_alpha_count <= 2
            && (n_upper * 4 <= len || acronym_rich)
            && atoms.len() >= 3
            && (second_is_digits || second_is_title_word);
        if !valid_prefix {
            return false;
        }
    }

    if s.cons4_count > 1
        || (s.cons4_count == 1 && s.vowel_words3_count < 2)
        || s.vowelless3_count > 2
        || (s.vowelless3_count > 1 && s.vowel_words3_count < 3)
        || s.bad_short_count > 1
        || (s.bad_short_count == 1 && s.vowel_words3_count < 3)
        || s.single_alpha_count > 2
        || (s.single_alpha_count == 2 && s.vowel_words3_count < 3)
        || (!acronym_rich && s.acronym_count > 1 && s.acronym_count >= s.vowel_words3_count)
        || s.d2l_count > 1
        || (s.d2l_count == 1 && s.vowel_words3_count < 3)
        || s.digit_count > s.words3_count
    {
        return false;
    }

    let noise = s.vowelless3_count
        + s.bad_short_count
        + s.cons4_count
        + s.d2l_count
        + s.single_upper_before_word;
    if noise > s.vowel_words3_count || (noise >= 2 && s.vowel_words3_count < 3) {
        return false;
    }

    if n_upper * 4 <= len || acronym_rich {
        return true;
    }
    n_upper * 10 <= len * 3
        && s.vowel_words3_count >= 3
        && s.acronym_count <= 1
        && s.digit_count <= 2
}

#[derive(Debug, Clone, Copy)]
enum Segment<'a> {
    Unredacted(&'a str),
    Protected(&'static str),
}

/// Normalizes `known_literals` by stripping optional surrounding `'...'`, `"..."`, or `` `...` ``
/// quotes, filtering empty strings and protected markers, and sorting longest-first.
fn normalize_known_literals(known_literals: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for &raw in known_literals {
        if raw.is_empty() || PROTECTED_MARKERS.contains(&raw) {
            continue;
        }
        let unquoted = strip_matching_quotes(raw);
        if !unquoted.is_empty() && !PROTECTED_MARKERS.contains(&unquoted) {
            // If `unquoted` contains any protected marker, split on protected markers and add each piece.
            for seg in split_preserving_markers(unquoted) {
                if let Segment::Unredacted(piece) = seg {
                    if !piece.is_empty() {
                        out.push(piece.to_owned());
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out.dedup();
    out
}

/// Filters `literals` in their existing longest-first order to only those occurring in at least one
/// [`Segment::Unredacted`] slice, scanning segments once per batch via SIMD `RegexSet`.
fn filter_present_literals<'a>(literals: &'a [String], segments: &[Segment<'_>]) -> Vec<&'a str> {
    const BATCH_SIZE: usize = 256;
    const REGEX_SET_DFA_LIMIT: usize = 4 * 1024 * 1024;

    if literals.is_empty() {
        return Vec::new();
    }
    let contains_in_any_segment = |lit: &str| {
        segments
            .iter()
            .any(|seg| matches!(seg, Segment::Unredacted(s) if s.contains(lit)))
    };
    if literals.len() <= 4 {
        return literals
            .iter()
            .map(String::as_str)
            .filter(|lit| contains_in_any_segment(lit))
            .collect();
    }

    let mut matched = Vec::new();
    for chunk in literals.chunks(BATCH_SIZE) {
        let escaped: Vec<String> = chunk.iter().map(|s| regex::escape(s)).collect();
        if let Ok(set) = RegexSetBuilder::new(&escaped)
            .size_limit(REGEX_SET_DFA_LIMIT)
            .build()
        {
            let mut hit_bits = vec![false; chunk.len()];
            for seg in segments {
                if let Segment::Unredacted(s) = seg {
                    for idx in set.matches(s) {
                        hit_bits[idx] = true;
                    }
                }
            }
            for (lit, hit) in chunk.iter().zip(hit_bits) {
                if hit {
                    matched.push(lit.as_str());
                }
            }
        } else {
            for lit in chunk {
                if contains_in_any_segment(lit.as_str()) {
                    matched.push(lit.as_str());
                }
            }
        }
    }
    matched
}

/// Strips a single pair of matching outer `'...'`, `"..."`, or `` `...` `` quotes when present.
fn strip_matching_quotes(s: &str) -> &str {
    if s.len() >= 2 {
        let bytes = s.as_bytes();
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' && last == b'"')
            || (first == b'\'' && last == b'\'')
            || (first == b'`' && last == b'`')
        {
            return &s[1..s.len() - 1];
        }
    }
    s
}

/// Splits `text` into borrowed [`Segment::Unredacted`] and [`Segment::Protected`] pieces.
fn split_preserving_markers(text: &str) -> Vec<Segment<'_>> {
    if text.is_empty() {
        return Vec::new();
    }
    if !text.contains(REDACTED_KEY_MARKER) && !text.contains("[REDACTED:") {
        return vec![Segment::Unredacted(text)];
    }

    let mut out = Vec::new();
    let mut last = 0usize;
    for m in PROTECTED_MARKER_RE.find_iter(text) {
        if m.start() > last {
            out.push(Segment::Unredacted(&text[last..m.start()]));
        }
        let marker = PROTECTED_MARKERS
            .iter()
            .copied()
            .find(|&cand| cand == m.as_str())
            .expect("matched static marker must exist in PROTECTED_MARKERS");
        out.push(Segment::Protected(marker));
        last = m.end();
    }
    if last < text.len() {
        out.push(Segment::Unredacted(&text[last..]));
    }
    out
}

/// Applies non-overlapping replacements yielded by `find_matches` across [`Segment::Unredacted`]
/// slices without allocating intermediate strings when a slice has no matches.
fn apply_redactions<'a>(
    segments: Vec<Segment<'a>>,
    mut find_matches: impl FnMut(&str, &mut Vec<(usize, usize, &'static str)>),
) -> Vec<Segment<'a>> {
    let mut out = Vec::with_capacity(segments.len());
    let mut spans = Vec::new();
    for seg in segments {
        match seg {
            Segment::Protected(m) => out.push(Segment::Protected(m)),
            Segment::Unredacted(s) => {
                spans.clear();
                find_matches(s, &mut spans);
                if spans.is_empty() {
                    out.push(Segment::Unredacted(s));
                    continue;
                }
                let mut last = 0usize;
                for &(start, end, marker) in &spans {
                    if start > last {
                        out.push(Segment::Unredacted(&s[last..start]));
                    }
                    out.push(Segment::Protected(marker));
                    last = end;
                }
                if last < s.len() {
                    out.push(Segment::Unredacted(&s[last..]));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_literal_precedence_and_partial_markers_stay_exact() {
        // Longer literal `"bcdefg"` must win before shorter `"abcd"` even though `"abcd"` starts earlier.
        assert_eq!(
            redact_excerpt("xabcdefg", &["abcd", "bcdefg"]),
            "xa«redacted:key»"
        );

        // Existing protected markers remain intact while unknown partial bracket strings still redact.
        assert_eq!(
            redact_excerpt("[REDACTED:PEM] [REDACTED:FOO]", &["[REDACTED:"]),
            "[REDACTED:PEM] «redacted:key»FOO]"
        );

        // Repeated calls across PEM, key literals, hex, and base64 remain idempotent.
        let sample = concat!(
            "key='mySecretVal123' hex=",
            "0123456789abcdef0123456789abcdef",
            " -----BEGIN KEY-----abcd-----END KEY-----"
        );
        let once = redact_excerpt(sample, &["\"mySecretVal123\""]);
        assert!(!once.contains("mySecretVal123"));
        assert!(!once.contains("0123456789abcdef0123456789abcdef"));
        assert!(once.contains(REDACTED_KEY_MARKER));
        assert!(once.contains(REDACTED_HEX_MARKER));
        assert!(once.contains(REDACTED_PEM_MARKER));
        assert_eq!(redact_excerpt(&once, &["\"mySecretVal123\""]), once);
    }

    #[test]
    fn large_literal_batch_over_256_entries_preserves_longest_first_matches() {
        // Exercises the RegexSet chunked (>256) path with real mixed token prefixes.
        let filler: Vec<String> = (0..300)
            .map(|i| format!("token_literal_seed_{i:04}"))
            .collect();
        let mut refs: Vec<&str> = filler.iter().map(String::as_str).collect();
        refs.push("token_literal_seed_0299_extended");

        let text = "call(token_literal_seed_0042, token_literal_seed_0299_extended)";
        let redacted = redact_excerpt(text, &refs);
        assert_eq!(redacted, "call(«redacted:key», «redacted:key»)");
        assert_eq!(redact_excerpt(&redacted, &refs), redacted);
    }

    /// Ensures PascalCase and camelCase identifiers with trailing or mid-token digits stay readable.
    #[test]
    fn preserves_mixed_case_code_identifiers_with_digits() {
        let excerpt =
            "handle.getPrimitive(DeterministicAeadConfig2026.get(), DeterministicAead.class);";
        assert_eq!(redact_excerpt(excerpt, &[]), excerpt);
        assert!(!contains_secret(excerpt));

        let identifiers = [
            "DeterministicAeadConfig2026",
            "DeterministicAeadConfig2026Test",
            "AeadConfig2026",
            "SignatureConfig2026",
            "HybridConfig2026",
            "JwtConfig2026",
            "KeysetHandle2026",
            "TlsV12Config2026",
            "Aes128GcmConfig2026",
            "RsaSsaPkcs1Config2026",
            "RsaSsaPkcs1Sha256Config2026",
            "JwtRsaSsaPkcs1Config2026",
            "DeterministicAeadConfigurationV0",
            "ChaCha20Poly1305ProtoSerialization",
            "Ed25519PrivateKeyManager",
            "ConfigurationFips140v2WithoutConscryptTest",
            "x509AuthenticationFilter",
            "ECDSAWithSHA256Signature",
            "sha256withRSAAndMGF1Padding",
            "Aes_128Gcm_CipherProvider",
            "Aes-128Gcm-CipherProvider",
            "gTlsV12SessionConfigManager",
            "ICryptoProviderFactory2026",
            "ICryptoProvider2026",
        ];

        for id in identifiers {
            assert!(!is_high_entropy_secret_token(id), "false secret: {id}");
            assert!(!contains_secret(id), "false contains_secret: {id}");
            assert_eq!(redact_excerpt(id, &[]), id, "unexpected redaction: {id}");
        }

        // Shorter direct token checks (below the 24-char regex window).
        assert!(!is_high_entropy_secret_token("Aes_128Gcm_Cipher"));
        assert!(!is_high_entropy_secret_token("TLS/AES"));

        let diff_paths = [
            "--- a/src/main/java/org/apache/xml/security/encryption/XMLCipher.java",
            "+++ b/crates/app/src/tls_listener/TlsListenerAdapter.rs",
            "pkg/TlsV12ConfigProvider",
            "TLS/AES/GCM/NoPadding",
            "TLS/AES/CBC/PKCS5Padding",
        ];
        for path in diff_paths {
            assert!(!contains_secret(path), "false path secret: {path}");
            assert_eq!(redact_excerpt(path, &[]), path);
        }
    }

    /// Ensures Base64, JWT, Base64url, and random alphanumeric secrets still redact to `[REDACTED:BASE64]`.
    #[test]
    fn preserves_redaction_for_base64_jwt_and_random_alphanumeric_secrets() {
        let secrets = [
            "dGhpcyBpcyBhIHNlY3JldCBrZXkgbWF0ZXJpYWw=",
            "mK9xQ7zL2vR8nP4wJ6yT1bC5",
            "aB3dE5fG7hI9jK1lM3nO5pQ7",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ",
            "hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg",
            "ghp_9xQ7zL2vR8nP4wJ6yT1bC5mK3sD8fG2h",
            // Use a known, deterministic alphabet instead of a credential.
            concat!("sk_live_", "0aA1bB2cC3dD4eE5fF6gG7hH8iI9jJ"),
            concat!("sk_live_", "51H7xQ7zL2vR8nP4wJ6yT1bC5"),
            "dGhpcyBpcyBhIHNlY3JldCBrZXkgbWF0",
            "c2VjcmV0S2V5VmFsdWUxMjM0NTY3OA",
            "dGhpcyBp/c2VjcmV0/S2V5VmFs",
            "AB/CDEFGHIJKLMNOPQRSTUVwx",
        ];

        for secret in secrets {
            assert!(
                is_high_entropy_secret_token(secret),
                "missed secret: {secret}"
            );
            assert!(contains_secret(secret), "missed contains_secret: {secret}");
            assert_eq!(redact_excerpt(secret, &[]), REDACTED_BASE64_MARKER);
        }

        // Shorter random alphanumeric tokens also classify as high-entropy when checked directly.
        assert!(is_high_entropy_secret_token("aB3dE5fG7hI9jK1lM"));

        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.\
            eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.\
            SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        assert_eq!(
            redact_excerpt(jwt, &[]),
            "[REDACTED:BASE64].[REDACTED:BASE64].[REDACTED:BASE64]"
        );

        let mixed = "call(DeterministicAeadConfig2026.get(), \"dGhpcyBpcyBhIHNlY3JldCBrZXkgbWF0ZXJpYWw=\", \"mK9xQ7zL2vR8nP4wJ6yT1bC5\")";
        let expected =
            "call(DeterministicAeadConfig2026.get(), \"[REDACTED:BASE64]\", \"[REDACTED:BASE64]\")";
        let once = redact_excerpt(mixed, &[]);
        assert_eq!(once, expected);
        assert_eq!(redact_excerpt(&once, &[]), once);
    }

    #[test]
    fn contains_redaction_marker_detects_all_protected_markers() {
        for marker in [
            REDACTED_KEY_MARKER,
            REDACTED_PEM_MARKER,
            REDACTED_HEX_MARKER,
            REDACTED_BASE64_MARKER,
        ] {
            let sample = format!("prefix {marker} suffix");
            assert!(
                contains_redaction_marker(&sample),
                "missed marker: {marker}"
            );
        }
        assert!(!contains_redaction_marker("plain source code excerpt"));
        assert!(!contains_redaction_marker("[REDACTED:OTHER]"));
    }
}
