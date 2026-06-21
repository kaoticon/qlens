// Breadcrumb: crates/qlens-scanner-lint/src/config.rs — Dotenv loading, Cargo workspace discovery, TOML rule compilation, and KB term extraction.
//! Configuration loading and validation for `qlens-scanner-lint`.
//!
//! Reads defaults from `<workspace>/.env.example`, overrides from `<workspace>/.env` via `dotenvy`,
//! then process environment variables (`QLENS_SCANNER_LINT__CONFIG`, `QLENS_SCANNER_LINT__BASELINE`,
//! `QLENS_SCANNER_LINT__KB`), and finally CLI flags. See `docs/design/kb-boundary.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use qlens_kb::Kb;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

/// Environment key selecting the `scanner-lint.toml` path.
pub const ENV_CONFIG_KEY: &str = "QLENS_SCANNER_LINT__CONFIG";

/// Environment key selecting the `scanner-lint-baseline.json` path.
pub const ENV_BASELINE_KEY: &str = "QLENS_SCANNER_LINT__BASELINE";

/// Environment key selecting the Knowledge Base directory used by `kb_term`.
pub const ENV_KB_KEY: &str = "QLENS_SCANNER_LINT__KB";

/// Minimum trimmed character length required on every allowlist justification.
pub const MIN_JUSTIFICATION_LEN: usize = 20;

/// Resolved workspace root and configuration, baseline, and optional KB paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPaths {
    /// Repository or workspace root directory.
    pub root: PathBuf,
    /// Path to `scanner-lint.toml`.
    pub config_path: PathBuf,
    /// Path to `scanner-lint-baseline.json`.
    pub baseline_path: PathBuf,
    /// Optional Knowledge Base source directory for the `kb_term` rule.
    pub kb_dir: Option<PathBuf>,
}

/// Allowed boundary categories for allowlisted literals (see `docs/design/kb-boundary.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowlistCategory {
    /// Language or runtime construct that is not a cryptographic API.
    LanguageIntrinsic,
    /// Documented language convention (for example Go's `_test.go` filename suffix).
    LanguageSemantics,
    /// `qlens-kb` grammar syntax only: separators, generic brackets, or wildcard syntax.
    KbSymbolSyntax,
    /// Schema property or field key in KB definitions, compatibility checks, or selectors.
    KbSchemaKey,
    /// Package-ecosystem or PURL type identifier.
    EcosystemIdentifier,
    /// Code parsing or formatting the `calg:` URI scheme itself.
    CalgGrammar,
    /// Canonical wire-format identifier, protocol field, digest prefix, or export property key.
    WireFormat,
    /// Package or archive metadata filename or directory name checked during packaging validation.
    PackagingMetadata,
    /// Artifact signature verification or co-signature wire-format identifier.
    TrustVerifier,
}

impl AllowlistCategory {
    /// Returns the canonical snake-case wire identifier for this category.
    ///
    /// ```
    /// use qlens_scanner_lint_lib::config::AllowlistCategory;
    ///
    /// assert_eq!(AllowlistCategory::CalgGrammar.as_str(), "calg_grammar");
    /// assert_eq!(AllowlistCategory::LanguageSemantics.as_str(), "language_semantics");
    /// assert_eq!(AllowlistCategory::KbSchemaKey.as_str(), "kb_schema_key");
    /// assert_eq!(AllowlistCategory::WireFormat.as_str(), "wire_format");
    /// assert_eq!(AllowlistCategory::PackagingMetadata.as_str(), "packaging_metadata");
    /// assert_eq!(AllowlistCategory::TrustVerifier.as_str(), "trust_verifier");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LanguageIntrinsic => "language_intrinsic",
            Self::LanguageSemantics => "language_semantics",
            Self::KbSymbolSyntax => "kb_symbol_syntax",
            Self::KbSchemaKey => "kb_schema_key",
            Self::EcosystemIdentifier => "ecosystem_identifier",
            Self::CalgGrammar => "calg_grammar",
            Self::WireFormat => "wire_format",
            Self::PackagingMetadata => "packaging_metadata",
            Self::TrustVerifier => "trust_verifier",
        }
    }
}

/// Single checked-in allowlist entry suppressing an approved finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistEntry {
    /// Workspace-relative forward-slash path of the Rust source or embedded asset file.
    pub path: String,
    /// Enclosing function name (or `"<module>"` / `"<asset>"`).
    pub function: String,
    /// Optional rule ID restricting this entry (skipped during staleness checks when that rule is skipped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Exact unescaped finding literal text.
    pub literal: String,
    /// Allowlist category justifying this entry.
    pub category: AllowlistCategory,
    /// Human-readable justification (at least 20 trimmed characters).
    pub justification: String,
}

/// Scope globs controlling which Rust source files are analyzed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeConfig {
    /// Workspace-relative glob patterns for crates in scanner scope.
    pub crates: Vec<String>,
    /// Workspace-relative glob patterns excluded from scanning (tests, benches, examples).
    #[serde(default)]
    pub exclude: Vec<String>,
}

/// Dynamic KB recipe-ID rule configuration loaded at lint time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KbRecipesConfig {
    /// Workspace-relative directory containing top-level KB recipe YAML files (for example `kb/recipes`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
    /// Reviewed recipe and strategy IDs for standalone linting without a KB mount.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ids: Vec<String>,
    /// Rule identifier emitted when a literal matches a loaded recipe or strategy ID.
    pub rule: String,
}

/// Expression names monitored by `name_comparison`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectsConfig {
    /// Final field, binding, or method-receiver identifiers inspected when compared with string literals.
    #[serde(default)]
    pub names: Vec<String>,
}

/// Enum type names monitored by `ecosystem_table`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnumTablesConfig {
    /// Enum type names whose repeated `Type::Variant` entries in arrays or match arms are flagged.
    #[serde(default)]
    pub paths: Vec<String>,
}

/// Configuration for the KB-derived `kb_term` rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KbTermsConfig {
    /// Minimum character length for KB method and function names (typically 4).
    #[serde(default)]
    pub min_method_len: usize,
    /// Minimum character length for KB type short names (typically 3).
    #[serde(default)]
    pub min_type_len: usize,
    /// Generic language or IR vocabulary excluded from `kb_term` matching (case-insensitive).
    #[serde(default)]
    pub ignore: Vec<String>,
}

/// Detailed rule entry permitting an explicit case-sensitivity opt-out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetailedRuleSpec {
    /// Regex patterns matching this rule.
    pub patterns: Vec<String>,
    /// Set `true` to match with exact letter case (default `false`: case-insensitive).
    #[serde(default)]
    pub case_sensitive: bool,
}

/// Rule specification in `[rules]`: either a pattern list (case-insensitive) or a detailed table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RuleSpec {
    /// Regex pattern list compiled case-insensitively by default.
    Patterns(Vec<String>),
    /// Expanded table supporting `case_sensitive = true`.
    Detailed(DetailedRuleSpec),
}

impl RuleSpec {
    /// Returns the raw regex pattern slice and whether matching is case-sensitive.
    #[must_use]
    pub fn as_parts(&self) -> (&[String], bool) {
        match self {
            Self::Patterns(patterns) => (patterns.as_slice(), false),
            Self::Detailed(spec) => (spec.patterns.as_slice(), spec.case_sensitive),
        }
    }
}

#[derive(Debug, Deserialize)]
struct KbRecipeEntry {
    recipe: String,
    #[serde(default)]
    strategies: Vec<KbStrategyEntry>,
}

#[derive(Debug, Deserialize)]
struct KbStrategyEntry {
    id: String,
}

/// Deserialized representation of `scanner-lint.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawLintConfig {
    /// Crate include and test/bench/example exclude globs.
    pub scope: ScopeConfig,
    /// Optional dynamic KB recipe/strategy ID rule specification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kb_recipes: Option<KbRecipesConfig>,
    /// Minimum string-literal count triggering `literal_table` (must be >= 2 when configured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_threshold: Option<usize>,
    /// Subject identifiers inspected by `name_comparison`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subjects: Option<SubjectsConfig>,
    /// Enum type names inspected by `ecosystem_table`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enum_tables: Option<EnumTablesConfig>,
    /// Term-extraction filters for the KB-derived `kb_term` rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kb_terms: Option<KbTermsConfig>,
    /// Rule ID to regex pattern specification mapping.
    pub rules: BTreeMap<String, RuleSpec>,
    /// Approved allowlist entries for generic intrinsics, language semantics, and KB grammar syntax.
    #[serde(default)]
    pub allowlist: Vec<AllowlistEntry>,
}

/// Compiled literal matching rule driven by `scanner-lint.toml`.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    /// Rule identifier (`calg_literal`, `library_literal`, etc.).
    pub id: String,
    /// Compiled regular expressions matching the rule.
    pub patterns: Vec<Regex>,
}

/// Lowercased Knowledge Base vocabulary checked by `kb_term`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KbTermSet {
    /// Lowercased type short names, method names, model ID prefixes, and algorithm IDs.
    terms: BTreeSet<String>,
}

impl KbTermSet {
    /// Extracts deny terms from a loaded [`Kb`] using `cfg` length thresholds and ignore list.
    #[must_use]
    pub fn from_kb(kb: &Kb, cfg: &KbTermsConfig) -> Self {
        let min_method_len = if cfg.min_method_len == 0 {
            4
        } else {
            cfg.min_method_len
        };
        let min_type_len = if cfg.min_type_len == 0 {
            3
        } else {
            cfg.min_type_len
        };
        let ignored: BTreeSet<String> = cfg
            .ignore
            .iter()
            .map(|term| term.trim().to_ascii_lowercase())
            .filter(|term| !term.is_empty())
            .collect();

        let mut terms = BTreeSet::new();
        let mut insert_term = |raw: &str, min_len: usize| {
            let trimmed = raw.trim();
            if trimmed.chars().count() < min_len {
                return;
            }
            let lower = trimmed.to_ascii_lowercase();
            if !ignored.contains(&lower) {
                terms.insert(lower);
            }
        };

        for alg in kb.algorithms() {
            insert_term(&alg.id, 1);
        }

        for model in kb.all_models() {
            let model_id = model.model.as_str();
            insert_term(model_id, 1);
            let segments: Vec<&str> = model_id.split('.').collect();
            for prefix_len in 2..segments.len() {
                insert_term(&segments[..prefix_len].join("."), 1);
            }

            for (type_name, type_model) in &model.types {
                if let Some(short) = extract_short_symbol(type_name) {
                    insert_term(short, min_type_len);
                }
                for method_name in type_model.methods.keys() {
                    if let Some(short) = extract_short_symbol(method_name) {
                        insert_term(short, min_method_len);
                    }
                }
            }

            for fn_name in model.functions.keys() {
                if let Some(short) = extract_short_symbol(fn_name) {
                    insert_term(short, min_method_len);
                }
            }
        }

        Self { terms }
    }

    /// Returns `true` when `literal` matches a KB term ignoring ASCII case.
    #[must_use]
    pub fn contains_ignore_case(&self, literal: &str) -> bool {
        let lower = literal.to_ascii_lowercase();
        self.terms.contains(&lower)
    }

    /// Returns the number of unique lowercased terms loaded from the KB.
    #[must_use]
    pub fn len(&self) -> usize {
        self.terms.len()
    }

    /// Returns `true` when no terms are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }
}

/// Extracts the short trailing identifier from a qualified type or function symbol.
fn extract_short_symbol(raw: &str) -> Option<&str> {
    let without_params = raw.split('(').next().unwrap_or(raw);
    let without_generics = without_params.split('<').next().unwrap_or(without_params);
    let tail = without_generics
        .rsplit(['.', '/', ':'])
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some(tail)
}

/// Validated and compiled lint configuration ready for repository scanning.
#[derive(Debug, Clone)]
pub struct CompiledConfig {
    /// Raw deserialized configuration.
    pub raw: RawLintConfig,
    /// Compiled `scope.crates` glob matcher.
    include_globs: GlobSet,
    /// Compiled `scope.exclude` glob matcher.
    exclude_globs: GlobSet,
    /// Compiled regex rules from `[rules]` and optional `[kb_recipes]`.
    pub rules: Vec<CompiledRule>,
    /// Subject names monitored by `name_comparison`.
    pub subject_names: BTreeSet<String>,
    /// Enum type names monitored by `ecosystem_table`.
    pub enum_table_paths: BTreeSet<String>,
    /// Optional `literal_table` threshold; `None` disables `literal_table`.
    pub table_threshold: Option<usize>,
    /// KB-derived deny terms loaded via [`Self::load_kb`].
    pub kb_terms: Option<KbTermSet>,
}

impl CompiledConfig {
    /// Parses and validates a `scanner-lint.toml` document string.
    ///
    /// # Errors
    ///
    /// Returns an error if TOML parsing fails, globs or regexes fail to compile, required sections
    /// are empty, `table_threshold < 2`, or any allowlist entry has an invalid category, a
    /// justification shorter than 20 characters, or a duplicate `(path, function, literal)` tuple.
    pub fn from_toml_str(raw_toml: &str) -> Result<Self> {
        Self::compile_toml(raw_toml, None)
    }

    /// Loads and validates `scanner-lint.toml` from disk.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or fails schema/validation checks.
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw_toml = fs::read_to_string(path)
            .with_context(|| format!("failed to read lint configuration `{}`", path.display()))?;
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .and_then(discover_workspace_root)
            .or_else(|| {
                path.parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf)
            });
        Self::compile_toml(&raw_toml, base_dir.as_deref())
            .with_context(|| format!("in lint configuration `{}`", path.display()))
    }

    /// Parses and compiles `raw_toml`, resolving any `kb_recipes` directory relative to `base_dir`
    /// or the discovered workspace root.
    fn compile_toml(raw_toml: &str, base_dir: Option<&Path>) -> Result<Self> {
        let raw: RawLintConfig = toml::from_str(raw_toml).map_err(|err| {
            let msg = err.to_string();
            if msg.contains("unknown variant") {
                anyhow::anyhow!(
                    "invalid scanner-lint configuration: {msg} (allowed categories: \
                     language_intrinsic, language_semantics, kb_symbol_syntax, kb_schema_key, \
                     ecosystem_identifier, calg_grammar, wire_format, packaging_metadata, \
                     trust_verifier; see docs/design/kb-boundary.md)"
                )
            } else {
                anyhow::anyhow!("invalid scanner-lint configuration: {msg}")
            }
        })?;

        if raw.scope.crates.is_empty() {
            bail!("scanner-lint configuration error: `scope.crates` must not be empty");
        }
        let include_globs = compile_globset(&raw.scope.crates, "scope.crates")?;
        let exclude_globs = compile_globset(&raw.scope.exclude, "scope.exclude")?;

        if let Some(threshold) = raw.table_threshold {
            if threshold < 2 {
                bail!(
                    "scanner-lint configuration error: `table_threshold` must be at least 2 (got {threshold})"
                );
            }
        }

        if raw.rules.is_empty()
            && raw.kb_recipes.is_none()
            && raw.subjects.is_none()
            && raw.enum_tables.is_none()
            && raw.table_threshold.is_none()
        {
            bail!("scanner-lint configuration error: configuration must define at least one rule");
        }

        let mut compiled_rules =
            Vec::with_capacity(raw.rules.len() + usize::from(raw.kb_recipes.is_some()));
        for (rule_id, spec) in &raw.rules {
            if rule_id.trim().is_empty() {
                bail!("scanner-lint configuration error: rule ID must not be empty");
            }
            let (raw_patterns, case_sensitive) = spec.as_parts();
            if raw_patterns.is_empty() {
                bail!(
                    "scanner-lint configuration error: rule `{rule_id}` must list at least one pattern"
                );
            }
            let mut patterns = Vec::with_capacity(raw_patterns.len());
            for pattern in raw_patterns {
                let re = RegexBuilder::new(pattern)
                    .case_insensitive(!case_sensitive)
                    .build()
                    .with_context(|| format!("invalid regex `{pattern}` in `rules.{rule_id}`"))?;
                patterns.push(re);
            }
            compiled_rules.push(CompiledRule {
                id: rule_id.clone(),
                patterns,
            });
        }

        if let Some(ref kb_recipes) = raw.kb_recipes {
            if raw.rules.contains_key(&kb_recipes.rule) {
                bail!(
                    "scanner-lint configuration error: `kb_recipes.rule` (`{}`) duplicates a static rule in `[rules]`",
                    kb_recipes.rule
                );
            }
            let resolved_base = match base_dir {
                Some(dir) => dir.to_path_buf(),
                None => {
                    let cwd = std::env::current_dir()
                        .context("failed to determine current directory for kb_recipes")?;
                    discover_workspace_root(&cwd).unwrap_or(cwd)
                }
            };
            compiled_rules.push(compile_kb_recipes_rule(kb_recipes, &resolved_base)?);
        }

        let mut seen_allowlist = BTreeSet::new();
        for (idx, entry) in raw.allowlist.iter().enumerate() {
            validate_allowlist_entry(idx, entry, &mut seen_allowlist)?;
        }

        let subject_names = raw
            .subjects
            .as_ref()
            .map(|cfg| {
                cfg.names
                    .iter()
                    .map(|name| name.trim().to_owned())
                    .filter(|name| !name.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let enum_table_paths = raw
            .enum_tables
            .as_ref()
            .map(|cfg| {
                cfg.paths
                    .iter()
                    .map(|path| path.trim().to_owned())
                    .filter(|path| !path.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let table_threshold = raw.table_threshold;
        Ok(Self {
            raw,
            include_globs,
            exclude_globs,
            rules: compiled_rules,
            subject_names,
            enum_table_paths,
            table_threshold,
            kb_terms: None,
        })
    }

    /// Loads Knowledge Base terms from `dir` via `qlens_kb::Kb::load_dir` to enable `kb_term`.
    ///
    /// # Errors
    ///
    /// Returns an error if `dir` fails KB directory loading or schema validation.
    pub fn load_kb(&mut self, dir: &Path) -> Result<usize> {
        let kb = Kb::load_dir(dir)
            .with_context(|| format!("failed to load KB directory `{}`", dir.display()))?;
        let terms_cfg = self.raw.kb_terms.clone().unwrap_or_default();
        let term_set = KbTermSet::from_kb(&kb, &terms_cfg);
        let count = term_set.len();
        self.kb_terms = Some(term_set);
        Ok(count)
    }

    /// Add exact matches from a verified recipe directory to the configured rule.
    /// Existing checks, including any required directory, stay in effect.
    ///
    /// # Errors
    ///
    /// Returns an error for an unconfigured rule or an invalid or empty recipe directory.
    pub fn include_recipes(&mut self, dir: &Path) -> Result<()> {
        let cfg = self
            .raw
            .kb_recipes
            .as_ref()
            .context("--recipes requires a configured [kb_recipes] rule")?;
        let rule = self
            .rules
            .iter_mut()
            .find(|rule| rule.id == cfg.rule)
            .context("missing compiled recipe ID rule")?;
        let ids = load_recipe_ids(dir)?;
        rule.patterns.push(recipe_pattern(&ids)?);
        Ok(())
    }

    /// Returns `true` when workspace-relative `rel_path` matches `scope.crates` and not `scope.exclude`.
    #[must_use]
    pub fn is_path_in_scope(&self, rel_path: &str) -> bool {
        self.include_globs.is_match(rel_path) && !self.exclude_globs.is_match(rel_path)
    }

    /// Returns `true` when workspace-relative `rel_path` matches `scope.exclude`.
    #[must_use]
    pub fn is_path_excluded(&self, rel_path: &str) -> bool {
        self.exclude_globs.is_match(rel_path)
    }

    /// Finds the index of the allowlist entry matching `(rule, path, function, literal)`, if any.
    #[must_use]
    pub fn match_allowlist(
        &self,
        rule: &str,
        path: &str,
        function: &str,
        literal: &str,
    ) -> Option<usize> {
        self.raw.allowlist.iter().position(|entry| {
            entry
                .rule
                .as_deref()
                .is_none_or(|expected| expected == rule)
                && entry.path == path
                && entry.function == function
                && entry.literal == literal
        })
    }

    /// Returns the set of rule IDs configured via `[kb_terms]` that were skipped because `--kb`
    /// was not supplied.
    #[must_use]
    pub fn skipped_rules(&self) -> BTreeSet<String> {
        let mut skipped = BTreeSet::new();
        if self.kb_terms.is_none() {
            skipped.insert(crate::visitor::RULE_KB_TERM.to_owned());
        }
        skipped
    }
}

/// Compile reviewed IDs and any mandatory source directory into a single case-insensitive rule.
fn compile_kb_recipes_rule(cfg: &KbRecipesConfig, base_dir: &Path) -> Result<CompiledRule> {
    if cfg.rule.trim().is_empty() {
        bail!("scanner-lint configuration error: `kb_recipes.rule` must not be empty");
    }
    let mut ids = BTreeSet::new();
    for id in &cfg.ids {
        if id.trim().is_empty() || id.trim() != id || !ids.insert(id.clone()) {
            bail!("scanner-lint configuration error: invalid or duplicate recipe ID `{id}`");
        }
    }
    if let Some(dir) = &cfg.dir {
        if dir.trim().is_empty() {
            bail!("scanner-lint configuration error: `kb_recipes.dir` must not be empty");
        }
        ids.extend(load_recipe_ids(&anchor_path(base_dir, Path::new(dir)))?);
    }
    if ids.is_empty() {
        bail!("scanner-lint configuration error: `kb_recipes` requires IDs or a directory");
    }
    Ok(CompiledRule {
        id: cfg.rule.clone(),
        patterns: vec![recipe_pattern(&ids)?],
    })
}

/// Compiles a set of recipe and strategy IDs into a case-insensitive exact-match regex.
fn recipe_pattern(ids: &BTreeSet<String>) -> Result<Regex> {
    let alternation = ids
        .iter()
        .map(|id| regex::escape(id))
        .collect::<Vec<_>>()
        .join("|");
    RegexBuilder::new(&format!("^(?:{alternation})$"))
        .case_insensitive(true)
        .build()
        .context("failed to compile recipe ID rule")
}

/// Loads top-level recipe YAML and JSON files from `dir`.
///
/// A requested directory must contain at least one valid recipe or strategy ID.
fn load_recipe_ids(dir: &Path) -> Result<BTreeSet<String>> {
    let mut files = Vec::new();
    for entry_res in fs::read_dir(dir)
        .with_context(|| format!("failed to read KB recipe directory `{}`", dir.display()))?
    {
        let entry =
            entry_res.with_context(|| format!("failed reading entry in `{}`", dir.display()))?;
        let path = entry.path();
        if path.is_file()
            && matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("yaml" | "yml" | "json")
            )
        {
            files.push(path);
        }
    }
    files.sort();

    let mut ids = BTreeSet::new();
    for path in files {
        let text = fs::read_to_string(&path)
            .with_context(|| format!("failed to read recipe file `{}`", path.display()))?;
        let recipes: Vec<KbRecipeEntry> =
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                serde_json::from_str(&text)
                    .with_context(|| format!("failed to parse recipe JSON `{}`", path.display()))?
            } else {
                serde_yml::from_str(&text)
                    .with_context(|| format!("failed to parse recipe YAML `{}`", path.display()))?
            };
        for r in recipes {
            if !r.recipe.is_empty() {
                ids.insert(r.recipe);
            }
            for s in r.strategies {
                if !s.id.is_empty() {
                    ids.insert(s.id);
                }
            }
        }
    }

    if ids.is_empty() {
        bail!(
            "scanner-lint configuration error: no recipe or strategy IDs loaded from `{}`",
            dir.display()
        );
    }

    Ok(ids)
}

/// Validates a single allowlist entry for completeness, justification length, and uniqueness.
fn validate_allowlist_entry(
    idx: usize,
    entry: &AllowlistEntry,
    seen: &mut BTreeSet<(String, String, String, Option<String>)>,
) -> Result<()> {
    if entry.path.trim().is_empty() {
        bail!("allowlist entry #{idx}: `path` must not be empty");
    }
    if entry.function.trim().is_empty() {
        bail!(
            "allowlist entry #{idx} (`{}`): `function` must not be empty",
            entry.path
        );
    }
    if let Some(rule) = &entry.rule {
        if rule.trim().is_empty() || rule.trim() != rule {
            bail!(
                "allowlist entry #{idx} (`{}` in `{}`): `rule` must be non-empty without surrounding whitespace",
                entry.path,
                entry.function
            );
        }
    }
    if entry.literal.is_empty() {
        bail!(
            "allowlist entry #{idx} (`{}` in `{}`): `literal` must not be empty",
            entry.path,
            entry.function
        );
    }
    let justification_len = entry.justification.trim().chars().count();
    if justification_len < MIN_JUSTIFICATION_LEN {
        bail!(
            "allowlist entry #{idx} (`{}` `{}` `{}`): `justification` must be at least {MIN_JUSTIFICATION_LEN} characters (got {justification_len}; see docs/design/kb-boundary.md)",
            entry.path,
            entry.function,
            entry.literal
        );
    }

    let key = (
        entry.path.clone(),
        entry.function.clone(),
        entry.literal.clone(),
        entry.rule.clone(),
    );
    if !seen.insert(key) {
        bail!(
            "allowlist entry #{idx}: duplicate entry for (`{}`, `{}`, `{}`, `{:?}`)",
            entry.path,
            entry.function,
            entry.literal,
            entry.rule
        );
    }

    Ok(())
}

/// Compiles a list of glob pattern strings into a [`GlobSet`].
fn compile_globset(patterns: &[String], section: &str) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern)
            .with_context(|| format!("invalid glob `{pattern}` in `{section}`"))?;
        builder.add(glob);
    }
    builder
        .build()
        .with_context(|| format!("failed to build glob matcher for `{section}`"))
}

/// Discovers the Cargo workspace root via `cargo metadata --format-version 1 --no-deps`.
#[must_use]
pub fn discover_workspace_root(start: &Path) -> Option<PathBuf> {
    let start_dir = if start.is_dir() {
        start
    } else {
        start.parent()?
    };
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(start_dir)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let parsed: JsonValue = serde_json::from_slice(&output.stdout).ok()?;
    let root = parsed.get("workspace_root")?.as_str()?;
    Some(PathBuf::from(root))
}

/// Loads `.env` and then `.env.example` from `root` into the process environment via `dotenvy`
/// without overwriting already-set process environment variables.
///
/// # Errors
///
/// Returns an error if either file exists and cannot be parsed by `dotenvy`.
pub fn load_workspace_dotenv(root: &Path) -> Result<()> {
    for filename in [".env", ".env.example"] {
        let path = root.join(filename);
        if path.is_file() {
            dotenvy::from_path(&path)
                .with_context(|| format!("failed to load dotenv file `{}`", path.display()))?;
        }
    }
    Ok(())
}

/// Reads key-value pairs from a dotenv file using `dotenvy` without mutating process environment.
fn read_dotenv_file(path: &Path) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    if !path.is_file() {
        return Ok(map);
    }
    for item in dotenvy::from_path_iter(path)
        .with_context(|| format!("failed to open dotenv file `{}`", path.display()))?
    {
        let (key, value) =
            item.with_context(|| format!("failed to parse dotenv file `{}`", path.display()))?;
        map.insert(key, value);
    }
    Ok(map)
}

/// Resolves `scanner-lint.toml`, `scanner-lint-baseline.json`, and optional KB directory paths
/// using precedence: `<root>/.env.example` `<` `<root>/.env` `<` process environment `<` CLI flags.
///
/// # Errors
///
/// Returns an error if `.env.example` or `.env` cannot be parsed by `dotenvy`, or if either
/// required path (`QLENS_SCANNER_LINT__CONFIG` / `QLENS_SCANNER_LINT__BASELINE`) is unset.
pub fn resolve_paths(
    root: &Path,
    config_override: Option<&Path>,
    baseline_override: Option<&Path>,
    kb_override: Option<&Path>,
) -> Result<ResolvedPaths> {
    let mut merged = read_dotenv_file(&root.join(".env.example"))?;
    for (key, value) in read_dotenv_file(&root.join(".env"))? {
        merged.insert(key, value);
    }

    let resolve_key = |key: &str| -> Option<String> {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
        merged
            .get(key)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    };

    let config_path = match config_override {
        Some(p) => anchor_path(root, p),
        None => {
            let raw = resolve_key(ENV_CONFIG_KEY).ok_or_else(|| {
                anyhow::anyhow!(
                    "missing `{ENV_CONFIG_KEY}` (set it in .env.example, .env, the environment, or pass --config)"
                )
            })?;
            anchor_path(root, Path::new(&raw))
        }
    };
    let baseline_path = match baseline_override {
        Some(p) => anchor_path(root, p),
        None => {
            let raw = resolve_key(ENV_BASELINE_KEY).ok_or_else(|| {
                anyhow::anyhow!(
                    "missing `{ENV_BASELINE_KEY}` (set it in .env.example, .env, the environment, or pass --baseline)"
                )
            })?;
            anchor_path(root, Path::new(&raw))
        }
    };
    let kb_dir = match kb_override {
        Some(p) => Some(anchor_path(root, p)),
        None => resolve_key(ENV_KB_KEY).map(|raw| anchor_path(root, Path::new(&raw))),
    };

    Ok(ResolvedPaths {
        root: root.to_path_buf(),
        config_path,
        baseline_path,
        kb_dir,
    })
}

/// Anchors a relative path under `root` while preserving absolute paths unchanged.
fn anchor_path(root: &Path, candidate: &Path) -> PathBuf {
    if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        root.join(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        discover_workspace_root, load_recipe_ids, resolve_paths, AllowlistCategory, CompiledConfig,
        MIN_JUSTIFICATION_LEN,
    };
    use crate::visitor::scan_rust_source;
    use crate::{run_check, scan_repository};
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::Path;
    use tempfile::tempdir;

    const STANDALONE: &str = r#"
        [scope]
        crates = ["crates/qlens-analysis/**"]
        exclude = ["**/tests/**"]
        [kb_recipes]
        rule = "recipe_id_literal"
        ids = ["sha1-to-sha256"]
        [rules]
    "#;

    #[test]
    fn standalone_and_mounted_ids_are_exact_and_cumulative() {
        let mut config = CompiledConfig::from_toml_str(STANDALONE).unwrap();
        let sample = r#"
            fn check() {
                let _ = "sha1-to-sha256";
                let _ = "sha1-to-sha256-extra";
                let _ = "cipher-use-random-iv";
                let _ = "js-csprng-iv";
            }
        "#;
        let hits = |config: &CompiledConfig| {
            scan_rust_source("crates/qlens-analysis/src/lib.rs", sample, config)
                .unwrap()
                .findings
                .into_iter()
                .map(|finding| finding.literal)
                .collect::<Vec<_>>()
        };
        assert_eq!(hits(&config), ["sha1-to-sha256"]);

        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("recipes.yaml"),
            "- recipe: cipher-use-random-iv\n  strategies:\n  - id: js-csprng-iv\n",
        )
        .unwrap();
        config.include_recipes(dir.path()).unwrap();
        assert_eq!(
            hits(&config),
            ["sha1-to-sha256", "cipher-use-random-iv", "js-csprng-iv"]
        );
    }

    #[test]
    fn regex_rules_are_case_insensitive_with_opt_out() {
        let toml = r#"
            [scope]
            crates = ["crates/**"]
            [rules]
            library_literal = ["openssl"]
            exact_only = { patterns = ["ExactToken"], case_sensitive = true }
        "#;
        let config = CompiledConfig::from_toml_str(toml).unwrap();
        let sample = r#"
            fn sample() {
                let _ = "AndroidOpenSSL";
                let _ = "exacttoken";
                let _ = "ExactToken";
            }
        "#;
        let found: Vec<(String, String)> =
            scan_rust_source("crates/sample/src/lib.rs", sample, &config)
                .unwrap()
                .findings
                .into_iter()
                .map(|f| (f.rule, f.literal))
                .collect();
        assert_eq!(
            found,
            vec![
                ("library_literal".to_owned(), "AndroidOpenSSL".to_owned()),
                ("exact_only".to_owned(), "ExactToken".to_owned()),
            ]
        );
    }

    #[test]
    fn allowlist_requires_twenty_character_justification_and_rejects_removed_category() {
        let short = r#"
            [scope]
            crates = ["crates/**"]
            [rules]
            library_literal = ["openssl"]
            [[allowlist]]
            path = "crates/a/src/lib.rs"
            function = "f"
            literal = "openssl"
            category = "language_semantics"
            justification = "too short"
        "#;
        let err = CompiledConfig::from_toml_str(short).unwrap_err();
        assert!(err
            .to_string()
            .contains(&format!("at least {MIN_JUSTIFICATION_LEN} characters")));

        let removed = short.replace("language_semantics", "adr_exception");
        assert!(CompiledConfig::from_toml_str(&removed).is_err());
        assert_eq!(
            AllowlistCategory::LanguageSemantics.as_str(),
            "language_semantics"
        );
    }

    #[test]
    fn allowlist_accepts_extended_taxonomy_categories() {
        for (wire, expected) in [
            ("kb_schema_key", AllowlistCategory::KbSchemaKey),
            ("wire_format", AllowlistCategory::WireFormat),
            ("packaging_metadata", AllowlistCategory::PackagingMetadata),
            ("trust_verifier", AllowlistCategory::TrustVerifier),
        ] {
            let toml = format!(
                r#"
                [scope]
                crates = ["crates/**"]
                [rules]
                library_literal = ["openssl"]
                [[allowlist]]
                path = "crates/a/src/lib.rs"
                function = "f"
                literal = "openssl"
                category = "{wire}"
                justification = "Verified taxonomy category regression test entry."
                "#
            );
            let cfg = CompiledConfig::from_toml_str(&toml).unwrap();
            assert_eq!(cfg.raw.allowlist[0].category, expected);
            assert_eq!(expected.as_str(), wire);
        }
    }

    #[test]
    fn stale_allowlist_entry_fails_check() {
        let dir = tempdir().unwrap();
        let src_dir = dir.path().join("crates/a/src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("lib.rs"), "pub fn clean() -> u32 { 1 }\n").unwrap();
        let baseline_path = dir.path().join("baseline.json");
        fs::write(&baseline_path, "{}\n").unwrap();

        let toml = r#"
            [scope]
            crates = ["crates/**"]
            [rules]
            library_literal = ["openssl"]
            [[allowlist]]
            path = "crates/a/src/lib.rs"
            function = "clean"
            literal = "openssl"
            category = "ecosystem_identifier"
            justification = "Stale allowlist entry kept for regression test coverage."
        "#;
        let config = CompiledConfig::from_toml_str(toml).unwrap();
        let report = run_check(dir.path(), &config, &baseline_path).unwrap();
        assert!(!report.is_clean());
        assert_eq!(report.stale_allowlist.len(), 1);
        assert!(report.format_text().contains("stale allowlist"));
    }

    /// Verifies rule-scoped allowlist entries stay matched only for their rule and are skipped
    /// during staleness checks when that rule is inactive (such as `kb_term` without `--kb`).
    #[test]
    fn rule_scoped_allowlist_respects_rule_and_skipped_rules() {
        let dir = tempdir().unwrap();
        let src_dir = dir.path().join("crates/a/src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(
            src_dir.join("lib.rs"),
            "pub fn f() -> &'static str { \"openssl\" }\n",
        )
        .unwrap();
        let baseline_path = dir.path().join("baseline.json");
        fs::write(
            &baseline_path,
            "{\n  \"crates/a/src/lib.rs\": { \"library_literal\": 1 }\n}\n",
        )
        .unwrap();

        let toml = r#"
            [scope]
            crates = ["crates/**"]
            [rules]
            library_literal = ["openssl"]
            [[allowlist]]
            path = "crates/a/src/lib.rs"
            function = "f"
            rule = "kb_term"
            literal = "openssl"
            category = "language_intrinsic"
            justification = "Rule-scoped allowlist entry should not match library_literal or fail when kb_term is skipped."
        "#;
        let config = CompiledConfig::from_toml_str(toml).unwrap();
        assert!(config
            .match_allowlist("library_literal", "crates/a/src/lib.rs", "f", "openssl")
            .is_none());
        assert_eq!(
            config.match_allowlist("kb_term", "crates/a/src/lib.rs", "f", "openssl"),
            Some(0)
        );
        let report = run_check(dir.path(), &config, &baseline_path).unwrap();
        assert!(report.is_clean(), "{}", report.format_text());
        assert_eq!(report.allowlisted_count, 0);
        let audit = crate::run_allowlist_audit(dir.path(), &config).unwrap();
        assert!(audit.is_clean(), "{}", audit.format_text());
        assert!(audit.entries.is_empty());
    }

    #[test]
    fn requested_recipe_sources_must_be_present_and_valid() {
        let mut config = CompiledConfig::from_toml_str(STANDALONE).unwrap();
        let dir = tempdir().unwrap();
        assert!(config.include_recipes(&dir.path().join("missing")).is_err());
        assert!(config.include_recipes(dir.path()).is_err());

        let config_path = dir.path().join("scanner-lint.toml");
        let required = STANDALONE.replace("[kb_recipes]", "[kb_recipes]\ndir = 'required'");
        fs::write(&config_path, required).unwrap();
        assert!(CompiledConfig::from_file(&config_path).is_err());

        fs::write(dir.path().join("recipes.yaml"), "invalid: [").unwrap();
        assert!(config.include_recipes(dir.path()).is_err());
        assert_eq!(config.rules[0].patterns.len(), 1);
    }

    #[test]
    fn json_and_yaml_recipe_sources_load_ids() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("normalized.json"),
            r#"[{"recipe":"json-recipe","strategies":[{"id":"json-strategy"}]}]"#,
        )
        .unwrap();
        let mut config = CompiledConfig::from_toml_str(STANDALONE).unwrap();
        config.include_recipes(dir.path()).unwrap();
        assert_eq!(config.rules[0].patterns.len(), 2);
        let added = &config.rules[0].patterns[1];
        assert!(added.is_match("json-recipe"));
        assert!(added.is_match("JSON-STRATEGY"));
        assert!(!added.is_match("unrelated-id"));

        fs::write(
            dir.path().join("source.yaml"),
            "- recipe: yaml-recipe\n  strategies:\n    - id: yaml-strategy\n",
        )
        .unwrap();
        let ids = load_recipe_ids(dir.path()).unwrap();
        assert_eq!(
            ids,
            BTreeSet::from([
                "json-recipe".to_owned(),
                "json-strategy".to_owned(),
                "yaml-recipe".to_owned(),
                "yaml-strategy".to_owned(),
            ])
        );

        fs::write(
            dir.path().join("broken.json"),
            r#"[{"recipe":"unterminated"#,
        )
        .unwrap();
        assert!(config.include_recipes(dir.path()).is_err());
        assert_eq!(config.rules[0].patterns.len(), 2);
    }

    #[test]
    fn empty_scope_cannot_pass_a_repository_scan() {
        let config = CompiledConfig::from_toml_str(STANDALONE).unwrap();
        let dir = tempdir().unwrap();
        let err = scan_repository(dir.path(), &config).unwrap_err();
        assert!(err.to_string().contains("no scanner source files"));
    }

    #[test]
    fn workspace_root_discovery_uses_cargo_metadata() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let root =
            discover_workspace_root(manifest_dir).expect("workspace root via cargo metadata");
        assert!(root.join("Cargo.toml").is_file());
        let resolved = resolve_paths(&root, None, None, None).expect("resolve paths via dotenvy");
        assert_eq!(resolved.config_path, root.join("scanner-lint.toml"));
        assert_eq!(
            resolved.baseline_path,
            root.join("scanner-lint-baseline.json")
        );
    }
}
