// Breadcrumb: crates/qlens-frontend-common/src/discovery.rs — Workspace test- and example-path classification helper shared across discovery and language frontends.
//! Test- and example-path classification helper shared across discovery and language frontends.
//!
//! Default pattern lists are embedded from `test-paths.env` and may be overridden
//! through operator environment variables of the same names.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::OnceLock;

/// Embedded default path classification settings from `test-paths.env`.
const SHIPPED_SCAN_ENV: &str = include_str!("../test-paths.env");

/// Environment variable overriding comma-separated test directory segments.
pub const ENV_TEST_DIR_SEGMENTS: &str = "QLENS_TEST_DIR_SEGMENTS";
/// Environment variable overriding comma-separated test directory prefixes.
pub const ENV_TEST_DIR_PREFIXES: &str = "QLENS_TEST_DIR_PREFIXES";
/// Environment variable overriding comma-separated example directory segments.
pub const ENV_EXAMPLE_DIR_SEGMENTS: &str = "QLENS_EXAMPLE_DIR_SEGMENTS";
/// Environment variable overriding comma-separated parent segments excluded from example-directory matching.
pub const ENV_EXAMPLE_EXCLUDED_PARENTS: &str = "QLENS_EXAMPLE_EXCLUDED_PARENTS";
/// Environment variable overriding comma-separated test filename prefixes.
pub const ENV_TEST_FILE_PREFIXES: &str = "QLENS_TEST_FILE_PREFIXES";
/// Environment variable overriding comma-separated exact test filenames.
pub const ENV_TEST_FILE_NAMES: &str = "QLENS_TEST_FILE_NAMES";
/// Environment variable overriding comma-separated test filename suffixes.
pub const ENV_TEST_FILE_SUFFIXES: &str = "QLENS_TEST_FILE_SUFFIXES";

fn defaults() -> &'static BTreeMap<String, String> {
    static DEFAULTS: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    DEFAULTS.get_or_init(|| {
        dotenvy::from_read_iter(Cursor::new(SHIPPED_SCAN_ENV))
            .collect::<Result<_, _>>()
            .expect("embedded test-paths.env parses as dotenv")
    })
}

/// Effective test and example path rules from `test-paths.env` and operator overrides.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TestPathPatterns {
    /// Directory segments treated as test directories (matched ASCII case-insensitively).
    pub test_dir_segments: Vec<String>,
    /// Directory name prefixes treated as test directories (matched ASCII case-insensitively).
    pub test_dir_prefixes: Vec<String>,
    /// Directory segments treated as example or benchmark directories (matched ASCII case-insensitively).
    pub example_dir_segments: Vec<String>,
    /// Parent directory segments suppressing example-directory matches (for reverse-DNS paths).
    pub example_excluded_parents: Vec<String>,
    /// Filename prefixes identifying test files.
    pub test_file_prefixes: Vec<String>,
    /// Exact filenames identifying test files.
    pub test_file_names: Vec<String>,
    /// Filename suffixes identifying test files.
    pub test_file_suffixes: Vec<String>,
}

impl TestPathPatterns {
    /// Names of the operator settings supported by the embedded path rules.
    pub fn shipped_env_keys() -> impl Iterator<Item = &'static str> {
        defaults().keys().map(String::as_str)
    }

    /// Returns the embedded defaults without reading process environment variables.
    ///
    /// # Panics
    ///
    /// Panics only if the embedded `test-paths.env` fails dotenv parsing.
    #[must_use]
    pub fn shipped() -> &'static Self {
        static SHIPPED: OnceLock<TestPathPatterns> = OnceLock::new();
        SHIPPED.get_or_init(|| Self::from_lookup(|_| None))
    }

    /// Returns the active process-level patterns, resolving env overrides once against the embedded defaults.
    #[must_use]
    pub fn current() -> &'static Self {
        static CURRENT: OnceLock<TestPathPatterns> = OnceLock::new();
        CURRENT.get_or_init(Self::from_env)
    }

    /// Loads patterns from process environment overrides falling back to the embedded `test-paths.env` defaults.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Resolves patterns using `lookup`, falling back to `test-paths.env` defaults for unset variables.
    ///
    /// # Panics
    ///
    /// Panics only if the embedded `test-paths.env` fails dotenv parsing.
    #[must_use]
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let defaults = defaults();
        let load = |key: &str, lower: bool| -> Vec<String> {
            let raw = lookup(key)
                .or_else(|| defaults.get(key).cloned())
                .unwrap_or_default();
            let mut entries: Vec<_> = raw
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(|item| {
                    if lower {
                        item.to_ascii_lowercase()
                    } else {
                        item.to_owned()
                    }
                })
                .collect();
            // Matching uses membership, so equivalent lists must have the same identity.
            entries.sort_unstable();
            entries.dedup();
            entries
        };
        Self {
            test_dir_segments: load(ENV_TEST_DIR_SEGMENTS, true),
            test_dir_prefixes: load(ENV_TEST_DIR_PREFIXES, true),
            example_dir_segments: load(ENV_EXAMPLE_DIR_SEGMENTS, true),
            example_excluded_parents: load(ENV_EXAMPLE_EXCLUDED_PARENTS, true),
            test_file_prefixes: load(ENV_TEST_FILE_PREFIXES, false),
            test_file_names: load(ENV_TEST_FILE_NAMES, false),
            test_file_suffixes: load(ENV_TEST_FILE_SUFFIXES, false),
        }
    }

    /// Returns `true` when `path` matches configured test directory or test filename conventions.
    #[must_use]
    pub fn matches_test(&self, path: &str) -> bool {
        let normalized = path.replace('\\', "/");
        let mut parts = normalized.split('/');
        let Some(file_name) = parts.next_back() else {
            return false;
        };
        if parts.any(|dir| {
            let lower = dir.to_ascii_lowercase();
            self.test_dir_segments.iter().any(|s| s == &lower)
                || self.test_dir_prefixes.iter().any(|p| lower.starts_with(p))
        }) {
            return true;
        }
        self.test_file_names.iter().any(|n| n == file_name)
            || self
                .test_file_prefixes
                .iter()
                .any(|p| file_name.starts_with(p))
            || self
                .test_file_suffixes
                .iter()
                .any(|s| file_name.ends_with(s))
    }

    /// Returns `true` when `path` matches configured test, example, sample, demo, or benchmark conventions.
    #[must_use]
    pub fn matches_test_or_example(&self, path: &str) -> bool {
        if self.matches_test(path) {
            return true;
        }
        let normalized = path.replace('\\', "/");
        let segs: Vec<String> = normalized.split('/').map(str::to_ascii_lowercase).collect();
        let dir_count = segs.len().saturating_sub(1);
        segs[..dir_count].iter().enumerate().any(|(idx, seg)| {
            if !self.example_dir_segments.iter().any(|s| s == seg) {
                return false;
            }
            !(idx > 0
                && self
                    .example_excluded_parents
                    .iter()
                    .any(|p| p == &segs[idx - 1]))
        })
    }
}

/// Returns `true` when `path` follows configured test file or directory conventions.
#[must_use]
pub fn is_test_path(path: &str) -> bool {
    TestPathPatterns::current().matches_test(path)
}

/// Returns `true` when `path` follows configured test or example file or directory conventions.
#[must_use]
pub fn is_test_or_example_path(path: &str) -> bool {
    TestPathPatterns::current().matches_test_or_example(path)
}

#[cfg(test)]
mod tests {
    use super::{is_test_or_example_path, is_test_path, TestPathPatterns, ENV_TEST_DIR_SEGMENTS};

    #[test]
    fn recognizes_test_paths_across_supported_languages() {
        assert!(is_test_path("src/test/java/org/keycloak/CryptoTest.java"));
        assert!(is_test_path("CryptoTests.java"));
        assert!(is_test_path("TlsTest.kt"));
        assert!(is_test_path("CipherTest.cs"));
        assert!(is_test_path("CipherTests.cs"));
        assert!(is_test_path("tests/unit/crypto_test.py"));
        assert!(is_test_path("tests/x.py"));
        assert!(is_test_path("pkg/test_x.py"));
        assert!(is_test_path("test_tls.py"));
        assert!(is_test_path("pkg/test.py"));
        assert!(is_test_path("test.py"));
        assert!(is_test_path("pkg/conftest.py"));
        assert!(is_test_path("crypto/tls/handshake_test.go"));
        assert!(is_test_path("src/jws.test.ts"));
        assert!(is_test_path("src/jwe.spec.js"));
        assert!(is_test_path("crates/crypto/src/aead_test.rs"));
        assert!(is_test_path("pkg/testdata/vector.go"));
        assert!(!is_test_path("latest.py"));
        assert!(!is_test_path("contest.py"));
        assert!(!is_test_path("pkg/latest.py"));
        assert!(!is_test_path("pkg/contest.py"));
        assert!(!is_test_path("pkg/myconftest.py"));
        assert!(!is_test_path(
            "src/main/java/org/keycloak/CryptoProvider.java"
        ));
        assert!(!is_test_path("crypto/tls/handshake.go"));
    }

    #[test]
    fn distinguishes_example_dirs_from_reverse_dns_packages_and_honors_overrides() {
        assert!(is_test_or_example_path("examples/quantum/backup.js"));
        assert!(is_test_or_example_path("pkg/benchmarks/hash.go"));
        assert!(!is_test_or_example_path(
            "src/main/java/com/example/App.java"
        ));
        assert!(!is_test_or_example_path(
            "src/main/java/org/example/App.java"
        ));
        let custom = TestPathPatterns::from_lookup(|key| {
            (key == ENV_TEST_DIR_SEGMENTS).then(|| "spec_suite".to_owned())
        });
        assert!(custom.matches_test("spec_suite/a.py"));
        assert!(!custom.matches_test("tests/a.py"));
    }
}
