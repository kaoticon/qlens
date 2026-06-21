// Breadcrumb: crates/qlens-kb/src/kb/index/alias.rs — Alias table compilation and ecosystem parser indexing.
//! Compiles alias tables, regex matchers, and model-declared string parsers.

use std::collections::{BTreeMap, BTreeSet};

use qlens_core::{Calg, ParamRole, ParamValue};
use regex::{Regex, RegexSet};

use crate::model::{
    AlgorithmDef, AliasEntry, AliasMatch, AliasParamValue, AliasResolution, AliasTable,
    AliasTarget, ApiModel, Ecosystem, ModelId, ModelLanguage, OidResolution, ParamType, ParserSpec,
};

use super::super::validate::{validate_alias_entry_refs, ParamRegistryContext};
use super::super::KbError;
use super::FxMap;

/// A compiled regex alias matcher paired with its validated KB entry.
#[derive(Debug, Clone)]
pub(crate) struct CompiledRegexAlias {
    pub(crate) entry: AliasEntry,
    pub(in crate::kb) regex: Regex,
}

/// Per-ecosystem lookup tables for literal, pattern, and regex alias entries.
#[derive(Debug, Clone)]
pub(crate) struct AliasIndex {
    pub(crate) literals: FxMap<String, AliasEntry>,
    pub(in crate::kb) literals_lower: FxMap<String, AliasEntry>,
    pub(crate) patterns: FxMap<String, AliasEntry>,
    pub(in crate::kb) regex_set: RegexSet,
    pub(crate) regex_entries: Vec<CompiledRegexAlias>,
}

impl Default for AliasIndex {
    fn default() -> Self {
        Self {
            literals: FxMap::default(),
            literals_lower: FxMap::default(),
            patterns: FxMap::default(),
            regex_set: RegexSet::empty(),
            regex_entries: Vec::new(),
        }
    }
}

/// Compiled alias indexes grouped by ecosystem.
pub(super) struct AliasIndexes {
    pub(super) aliases_by_ecosystem: BTreeMap<Ecosystem, AliasIndex>,
    pub(super) alias_literals: Vec<String>,
}

/// Groups, validates, and compiles ecosystem alias tables and OID alias entries.
pub(super) fn build_alias_indexes(
    alias_tables: Vec<AliasTable>,
    param_ctx: &ParamRegistryContext<'_>,
    oid_to_alg: &mut FxMap<String, usize>,
    oid_resolutions: &mut FxMap<String, OidResolution>,
) -> Result<AliasIndexes, KbError> {
    // Group and compile alias tables + OID entries from x509-oid alias table.
    let mut raw_aliases: BTreeMap<Ecosystem, Vec<AliasEntry>> = BTreeMap::new();
    for table in alias_tables {
        raw_aliases
            .entry(table.ecosystem)
            .or_default()
            .extend(table.entries);
    }

    let mut aliases_by_ecosystem = BTreeMap::new();
    let mut alias_literals_set = BTreeSet::new();
    for (ecosystem, entries_list) in raw_aliases {
        let mut literals = FxMap::default();
        let mut literals_lower = FxMap::default();
        let mut patterns = FxMap::default();
        let mut regex_strings = Vec::new();
        let mut regex_entries = Vec::new();

        let mut matchers = BTreeSet::new();
        for (entry_idx, entry) in entries_list.into_iter().enumerate() {
            let file_label = format!("algorithms/aliases/{ecosystem}.yaml");
            let validated_target =
                validate_alias_entry_refs(&file_label, entry_idx, &entry, param_ctx)?;
            let key = match &entry.matcher {
                AliasMatch::Literal(literal) => (0, literal.as_str()),
                AliasMatch::Oid(oid) => (0, oid.as_str()),
                AliasMatch::Pattern(pattern) => (1, pattern.as_str()),
                AliasMatch::Regex(regex) => (2, regex.as_str()),
            };
            if !matchers.insert((key.0, key.1.to_owned())) {
                return Err(KbError::Schema(format!(
                    "duplicate alias matcher in {ecosystem}: {}",
                    key.1
                )));
            }
            match &entry.matcher {
                AliasMatch::Literal(lit) => {
                    alias_literals_set.insert(lit.clone());
                    literals_lower
                        .entry(lit.to_ascii_lowercase())
                        .or_insert_with(|| entry.clone());
                    literals.entry(lit.clone()).or_insert(entry);
                }
                AliasMatch::Pattern(pat) => {
                    patterns.entry(pat.clone()).or_insert(entry);
                }
                AliasMatch::Oid(oid) => {
                    literals_lower
                        .entry(oid.as_str().to_ascii_lowercase())
                        .or_insert_with(|| entry.clone());
                    literals
                        .entry(oid.as_str().to_owned())
                        .or_insert_with(|| entry.clone());
                    if ecosystem.as_str() == "x509-oid" {
                        oid_to_alg.insert(oid.as_str().to_owned(), validated_target.alg_idx);
                        let curve = entry
                            .to
                            .params
                            .get(ParamRole::CURVE)
                            .and_then(|pv| match pv {
                                AliasParamValue::Explicit(crate::model::YamlScalar::String(s))
                                | AliasParamValue::Defaulted {
                                    defaulted: crate::model::YamlScalar::String(s),
                                } => Some(s.clone()),
                                _ => None,
                            });
                        oid_resolutions.insert(
                            oid.as_str().to_owned(),
                            OidResolution {
                                calg: validated_target.calg,
                                algorithm: entry.to.algorithm.clone(),
                                parameter_set: entry.to.parameter_set.clone(),
                                curve,
                                params: validated_target.params,
                            },
                        );
                    }
                }
                AliasMatch::Regex(re_src) => {
                    let compiled =
                        Regex::new(re_src).map_err(|source| KbError::InvalidAliasRegex {
                            ecosystem: ecosystem.clone(),
                            pattern: re_src.clone(),
                            source,
                        })?;
                    regex_strings.push(re_src.clone());
                    regex_entries.push(CompiledRegexAlias {
                        entry,
                        regex: compiled,
                    });
                }
            }
        }

        let regex_set =
            RegexSet::new(&regex_strings).map_err(|source| KbError::InvalidAliasRegex {
                ecosystem: ecosystem.clone(),
                pattern: "<regex_set>".to_owned(),
                source,
            })?;

        aliases_by_ecosystem.insert(
            ecosystem,
            AliasIndex {
                literals,
                literals_lower,
                patterns,
                regex_set,
                regex_entries,
            },
        );
    }

    Ok(AliasIndexes {
        aliases_by_ecosystem,
        alias_literals: alias_literals_set.into_iter().collect(),
    })
}

/// Extracts parameter and default maps from a KB alias target plus optional runtime captures.
pub(in crate::kb) fn extract_alias_target_params(
    target: &AliasTarget,
    extra_params: Option<BTreeMap<String, ParamValue>>,
) -> (
    BTreeMap<String, ParamValue>,
    BTreeMap<ParamRole, ParamValue>,
) {
    let mut params = BTreeMap::new();
    let mut defaulted = BTreeMap::new();

    if let Some(extras) = extra_params {
        params.extend(extras);
    }

    for (key, param_val) in &target.params {
        match param_val {
            AliasParamValue::Explicit(scalar) => {
                params.insert(key.clone(), scalar.to_param_value());
            }
            AliasParamValue::Defaulted { defaulted: scalar } => {
                let pv = scalar.to_param_value();
                params.insert(key.clone(), pv.clone());
                if let Ok(role) = ParamRole::new(key) {
                    defaulted.insert(role, pv);
                }
            }
        }
    }

    (params, defaulted)
}

/// Pure canonical algorithm identity paired with resolved and defaulted parameter maps.
type ResolvedTargetParts = (
    Calg,
    BTreeMap<String, ParamValue>,
    BTreeMap<ParamRole, ParamValue>,
);

/// Builds a pure [`Calg`] plus parameter maps from an alias target and runtime captures.
pub(in crate::kb) fn build_calg_from_target(
    target: &AliasTarget,
    extra_params: Option<BTreeMap<String, ParamValue>>,
) -> Option<ResolvedTargetParts> {
    let (params, defaulted) = extract_alias_target_params(target, extra_params);
    let calg = Calg::new(&target.algorithm, target.parameter_set.clone()).ok()?;
    Some((calg, params, defaulted))
}

/// Resolves a pre-validated alias entry into its canonical [`AliasResolution`].
pub(in crate::kb) fn resolve_matched_alias(entry: &AliasEntry, _spelling: &str) -> AliasResolution {
    if entry.to.partial || !entry.to.candidates.is_empty() {
        let candidates: Vec<Calg> = entry
            .to
            .candidates
            .iter()
            .map(|imp| imp.calg().clone())
            .collect();
        if !candidates.is_empty() {
            return AliasResolution::Pattern { candidates };
        }
        let Ok(calg) = Calg::new(&entry.to.algorithm, entry.to.parameter_set.clone()) else {
            return AliasResolution::Unknown;
        };
        return AliasResolution::Pattern {
            candidates: vec![calg],
        };
    }

    let (params, defaulted) = extract_alias_target_params(&entry.to, None);
    let Ok(calg) = Calg::new(&entry.to.algorithm, entry.to.parameter_set.clone()) else {
        return AliasResolution::Unknown;
    };
    AliasResolution::Resolved {
        calg,
        params,
        defaulted,
    }
}

/// Collects and orders model-declared algorithm string parsers keyed by alias ecosystem.
///
/// Uses each parser's explicit `resolve_via` ecosystem when set, falling back to the primary
/// alias ecosystem declared for the model's language in `algorithms/ecosystems.yaml`.
pub(in crate::kb) fn collect_parsers_by_ecosystem(
    models: &BTreeMap<ModelId, ApiModel>,
    language_ecosystems: &FxMap<String, Vec<Ecosystem>>,
    ecosystem_fallbacks: &FxMap<Ecosystem, Vec<Ecosystem>>,
) -> FxMap<Ecosystem, Vec<ParserSpec>> {
    let mut grouped: FxMap<Ecosystem, Vec<ParserSpec>> = FxMap::default();
    for model in models.values() {
        let lang_key = match model.library.ecosystem {
            ModelLanguage::Java => "java",
            ModelLanguage::Kotlin => "kotlin",
            ModelLanguage::Python => "python",
            ModelLanguage::Go => "go",
            ModelLanguage::C => "c",
            ModelLanguage::Js => "js",
            ModelLanguage::Dotnet => "dotnet",
            ModelLanguage::CSharp => "csharp",
            ModelLanguage::Rust => "rust",
        };
        let eco_from_model = language_ecosystems
            .get(lang_key)
            .and_then(|list| list.first())
            .or_else(|| {
                ecosystem_fallbacks
                    .get(lang_key)
                    .and_then(|list| list.first())
            })
            .cloned();
        for parser in model.parsers.values() {
            let via_eco = parser
                .resolve_via
                .strip_prefix("aliases/")
                .and_then(|s| s.strip_suffix(".yaml"))
                .and_then(|s| Ecosystem::parse(s).ok());
            for eco in [via_eco, eco_from_model.clone()].into_iter().flatten() {
                let bucket = grouped.entry(eco).or_default();
                if !bucket.iter().any(|existing| existing == parser) {
                    bucket.push(parser.clone());
                }
            }
        }
    }
    for bucket in grouped.values_mut() {
        bucket.sort_by_key(|p| {
            std::cmp::Reverse((
                !p.segment_aliases.is_empty(),
                p.wildcard_token.is_some(),
                p.size_suffix_separator.is_some(),
                !p.ignore_values.is_empty(),
            ))
        });
    }
    grouped
}

/// Splits a parser segment into normalized algorithm stem and optional trailing numeric size.
pub(in crate::kb) fn split_parser_algorithm_and_size(
    parser: &ParserSpec,
    raw: &str,
) -> (String, Option<i64>) {
    let lower = raw.trim().to_ascii_lowercase();
    if let Some(sep) = parser.size_suffix_separator.as_deref() {
        if let Some((prefix, suffix)) = lower.rsplit_once(sep) {
            if let Ok(bits) = suffix.parse::<i64>() {
                return (prefix.to_owned(), Some(bits));
            }
        }
    }
    (lower, None)
}

/// Normalizes a single parsed segment using configured ignore lists and segment aliases.
pub(in crate::kb) fn apply_parser_segment_field(
    parser: &ParserSpec,
    field: &str,
    segment: &str,
) -> Option<String> {
    let lower = segment.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if parser
        .ignore_values
        .get(field)
        .is_some_and(|ignored| ignored.iter().any(|item| item.eq_ignore_ascii_case(&lower)))
    {
        return None;
    }
    let mapped = parser
        .segment_aliases
        .get(field)
        .and_then(|aliases| aliases.get(&lower))
        .cloned()
        .unwrap_or(lower);
    if mapped.is_empty() {
        None
    } else {
        Some(mapped)
    }
}

/// Extracts parameter key-value pairs from `spelling` according to `parser`.
pub(in crate::kb) fn extract_parser_segment_params(
    parser: &ParserSpec,
    spelling: &str,
    alg_def: Option<&AlgorithmDef>,
    extras: &mut BTreeMap<String, ParamValue>,
) -> bool {
    if parser.split.is_empty() || parser.fields.len() <= 1 {
        return false;
    }
    let parts: Vec<&str> = spelling.split(&parser.split).map(str::trim).collect();
    if parts.len() != parser.fields.len() {
        return false;
    }
    let (_, key_size) = split_parser_algorithm_and_size(parser, parts[0]);
    if let Some(bits) = key_size {
        extras.insert("key_size".to_owned(), ParamValue::Int(bits));
    }
    for (field, seg) in parser.fields.iter().zip(parts.iter()).skip(1) {
        if let Some(val) = apply_parser_segment_field(parser, field, seg) {
            let pv = if alg_def
                .and_then(|alg| alg.params.get(field))
                .is_some_and(|p| p.param_type == ParamType::Int)
            {
                val.parse::<i64>()
                    .map_or(ParamValue::String(val), ParamValue::Int)
            } else {
                ParamValue::String(val)
            };
            extras.insert(field.clone(), pv);
        }
    }
    true
}
