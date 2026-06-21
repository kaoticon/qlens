// Breadcrumb: crates/qlens-driver/src/env.rs
//! Shared operator environment variable names and dotenv parsing helpers.

use std::io::Cursor;

use crate::CliError;

/// Environment variable selecting a local KB archive file.
pub const KB: &str = "QLENS_KB";
/// Environment variable selecting KB archive verification mode (`signed` or `pinned`).
pub const KB_TRUST: &str = "QLENS_KB_TRUST";
/// Environment variable supplying the expected full-archive SHA-256 pin.
pub const KB_SHA256: &str = "QLENS_KB_SHA256";
/// Environment variable supplying ordered KB extension archives as a JSON array.
pub const KB_EXTENSIONS: &str = "QLENS_KB_EXTENSIONS";
/// Environment variable naming the absolute path of an installed KB package settings JSON file.
pub const KB_PACKAGE: &str = "QLENS_KB_PACKAGE";
/// Environment variable overriding the maximum single-file byte limit for discovery.
pub const MAX_FILE_BYTES: &str = "QLENS_MAX_FILE_BYTES";
/// Environment variable overriding the total byte limit across discovered files.
pub const MAX_TOTAL_BYTES: &str = "QLENS_MAX_TOTAL_BYTES";
/// Environment variable overriding the maximum number of discovered files.
pub const MAX_FILES: &str = "QLENS_MAX_FILES";
/// Environment variable overriding comma-separated excluded directory names.
pub const EXCLUDED_DIRS: &str = "QLENS_EXCLUDED_DIRS";
/// Environment variable overriding comma-separated test directory segments.
pub const TEST_DIR_SEGMENTS: &str = "QLENS_TEST_DIR_SEGMENTS";
/// Environment variable overriding comma-separated test directory prefixes.
pub const TEST_DIR_PREFIXES: &str = "QLENS_TEST_DIR_PREFIXES";
/// Environment variable overriding comma-separated example directory segments.
pub const EXAMPLE_DIR_SEGMENTS: &str = "QLENS_EXAMPLE_DIR_SEGMENTS";
/// Environment variable overriding comma-separated parent segments excluded from example-directory matching.
pub const EXAMPLE_EXCLUDED_PARENTS: &str = "QLENS_EXAMPLE_EXCLUDED_PARENTS";
/// Environment variable overriding comma-separated test filename prefixes.
pub const TEST_FILE_PREFIXES: &str = "QLENS_TEST_FILE_PREFIXES";
/// Environment variable overriding comma-separated exact test filenames.
pub const TEST_FILE_NAMES: &str = "QLENS_TEST_FILE_NAMES";
/// Environment variable overriding comma-separated test filename suffixes.
pub const TEST_FILE_SUFFIXES: &str = "QLENS_TEST_FILE_SUFFIXES";

/// Read an optional UTF-8 operator environment variable.
///
/// # Errors
/// Returns [`CliError::Usage`] if the variable is present with non-UTF-8 bytes.
pub fn operator_text(name: &str) -> Result<Option<String>, CliError> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(CliError::Usage(format!("invalid {name}"))),
    }
}

/// Parse assignments in an operator dotenv document using `dotenvy` without executing shell code.
///
/// # Errors
/// Returns a [`dotenvy::Error`] if any line is malformed.
pub fn parse_dotenv_lines(raw: &str) -> Result<Vec<(String, String)>, dotenvy::Error> {
    dotenvy::from_read_iter(Cursor::new(raw)).collect()
}

/// Read a comma-separated list of values in order, trimming empty fields.
#[must_use]
pub fn comma_separated(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_assignments_preserve_order_and_literal_values() {
        let entries =
            parse_dotenv_lines("# EXCLUDED=ignored\nexport SCAN=a=b\nSCAN=\"x,, y\"\n").unwrap();
        assert_eq!(
            entries,
            [
                ("SCAN".to_owned(), "a=b".to_owned()),
                ("SCAN".to_owned(), "x,, y".to_owned()),
            ]
        );
        assert_eq!(comma_separated(&entries[1].1), ["x", "y"]);
    }

    #[test]
    fn unquoted_whitespace_and_unterminated_quotes_return_errors() {
        assert!(parse_dotenv_lines("SCAN=x,, y\n").is_err());
        assert!(parse_dotenv_lines("KEY=\"unterminated").is_err());
    }
}
