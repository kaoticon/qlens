// Breadcrumb: crates/qlens-kb/src/kb/query/aliases.rs — Alias and ecosystem parser resolution queries.
//! Alias resolution, JCA service scoping, and parser execution queries on [`Kb`].

use std::collections::BTreeMap;

use qlens_core::{Calg, ParamValue};
use regex::Regex;

use crate::model::{AliasEntry, AliasResolution, Ecosystem, ParamType, ParserSpec, Primitive};

use super::super::index::alias::{
    apply_parser_segment_field, build_calg_from_target, extract_parser_segment_params,
    resolve_matched_alias, split_parser_algorithm_and_size,
};
use super::super::Kb;

impl Kb {
    /// Resolves an ecosystem spelling (JCA transformation, algorithm name, OID, etc.) to a
    /// canonical `calg` plus any defaulted parameters.
    #[must_use]
    pub fn resolve_alias(&self, ecosystem: &Ecosystem, spelling: &str) -> AliasResolution {
        let trimmed = spelling.trim();
        if trimmed.is_empty() {
            return AliasResolution::Unknown;
        }

        if let Some(res) = self.lookup_alias_in_index(ecosystem, trimmed) {
            return res;
        }

        // Check KB-declared related ecosystem tables for unified language ecosystems.
        for fb in self.ecosystem_fallbacks(ecosystem) {
            if let Some(res) = self.lookup_alias_in_index(fb, trimmed) {
                return res;
            }
            if let Some(res) = self.execute_ecosystem_parsers(fb, trimmed) {
                return res;
            }
        }

        if let Some(res) = self.execute_ecosystem_parsers(ecosystem, trimmed) {
            return res;
        }

        AliasResolution::Unknown
    }

    /// Resolves only aliases declared in the supplied ecosystem, without trying
    /// other providers or language namespaces. Use this when evidence identifies
    /// a specific ecosystem and foreign defaults would make unsupported claims.
    #[must_use]
    pub fn resolve_alias_in_ecosystem(
        &self,
        ecosystem: &Ecosystem,
        spelling: &str,
    ) -> AliasResolution {
        let trimmed = spelling.trim();
        if trimmed.is_empty() {
            return AliasResolution::Unknown;
        }
        self.lookup_alias_in_index(ecosystem, trimmed)
            .or_else(|| self.execute_ecosystem_parsers(ecosystem, trimmed))
            .unwrap_or(AliasResolution::Unknown)
    }

    /// Looks up `trimmed` directly in `ecosystem`'s literal, pattern, and regex indexes.
    fn lookup_alias_in_index(
        &self,
        ecosystem: &Ecosystem,
        trimmed: &str,
    ) -> Option<AliasResolution> {
        let index = self.inner.aliases_by_ecosystem.get(ecosystem)?;
        if let Some(entry) = index.literals.get(trimmed) {
            return Some(resolve_matched_alias(entry, trimmed));
        }
        let lower = trimmed.to_ascii_lowercase();
        if let Some(entry) = index.literals_lower.get(&lower) {
            return Some(resolve_matched_alias(entry, trimmed));
        }
        if let Some(entry) = index.patterns.get(trimmed) {
            return Some(resolve_matched_alias(entry, trimmed));
        }
        let matches = index.regex_set.matches(trimmed);
        if let Some(first_idx) = matches.iter().next() {
            if let Some(compiled) = index.regex_entries.get(first_idx) {
                return Some(self.resolve_regex_alias(
                    ecosystem,
                    &compiled.entry,
                    &compiled.regex,
                    trimmed,
                ));
            }
        }
        None
    }

    /// Resolves a JCA spelling only within its declared API service. Provider
    /// defaults require evidence of the provider and of the applicable service.
    #[must_use]
    pub fn resolve_jca_service_alias(
        &self,
        spelling: &str,
        service: &str,
        provider: Option<&str>,
    ) -> AliasResolution {
        let trimmed = spelling.trim();
        let Some((eco, index)) = self.inner.aliases_by_ecosystem.get_key_value("jca") else {
            return AliasResolution::Unknown;
        };
        let entry = index
            .literals
            .get(trimmed)
            .or_else(|| index.literals_lower.get(&trimmed.to_ascii_lowercase()))
            .or_else(|| index.patterns.get(trimmed))
            .or_else(|| {
                index
                    .regex_set
                    .matches(trimmed)
                    .iter()
                    .next()
                    .and_then(|i| index.regex_entries.get(i))
                    .map(|e| &e.entry)
            });
        let Some(entry) = entry else {
            return AliasResolution::Unknown;
        };
        if !entry.services.iter().any(|s| s == service) {
            return AliasResolution::Unknown;
        }
        let resolution = self
            .lookup_alias_in_index(eco, trimmed)
            .unwrap_or(AliasResolution::Unknown);
        match resolution {
            AliasResolution::Resolved {
                mut calg,
                mut params,
                mut defaulted,
            } => {
                if let Some(algorithm) = entry.service_algorithms.get(service) {
                    if let Ok(updated) =
                        Calg::new(algorithm, calg.parameter_set().map(str::to_owned))
                    {
                        calg = updated;
                    }
                }
                let established = entry
                    .default_provider
                    .as_deref()
                    .zip(provider)
                    .is_some_and(|(expected, actual)| expected == actual)
                    && entry.default_service.as_deref() == Some(service);
                if !established {
                    for role in defaulted.keys() {
                        params.remove(role.as_str());
                    }
                    defaulted.clear();
                    if let Some(generic) = &entry.generic_algorithm {
                        if let Ok(updated) =
                            Calg::new(generic, calg.parameter_set().map(str::to_owned))
                        {
                            calg = updated;
                        }
                    }
                }
                AliasResolution::Resolved {
                    calg,
                    params,
                    defaulted,
                }
            }
            other => other,
        }
    }

    /// Iterates the effective literal lookup indices, including OID keys.
    pub fn literal_alias_entries(&self) -> impl Iterator<Item = &AliasEntry> {
        self.inner
            .aliases_by_ecosystem
            .values()
            .flat_map(|idx| idx.literals.values())
    }

    /// Iterates every `match.literal` spelling across all loaded alias tables.
    ///
    /// Excludes `regex`, `oid`, and `pattern` alias matchers.
    pub fn alias_literals(&self) -> impl Iterator<Item = &str> {
        self.inner.alias_literals.iter().map(String::as_str)
    }

    /// Iterates all KB-declared ecosystem identifiers in deterministic sorted order.
    pub fn ecosystems(&self) -> impl Iterator<Item = &Ecosystem> {
        self.inner.declared_ecosystems.iter()
    }

    /// Looks up a KB-declared [`Ecosystem`] identifier by case-insensitive name.
    #[must_use]
    pub fn ecosystem(&self, name: &str) -> Option<&Ecosystem> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return None;
        }
        let lower;
        let key = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            lower = trimmed.to_ascii_lowercase();
            lower.as_str()
        } else {
            trimmed
        };
        self.inner.declared_ecosystems.get(key)
    }

    /// Returns the canonical ordered alias ecosystems declared for `language` in
    /// `algorithms/ecosystems.yaml`.
    #[must_use]
    pub fn alias_ecosystems(&self, language: &str) -> &[Ecosystem] {
        self.inner
            .language_ecosystems
            .get(&language.trim().to_ascii_lowercase())
            .map_or(&[], Vec::as_slice)
    }

    /// Returns the ordered fallback alias ecosystems configured for `ecosystem`.
    #[must_use]
    pub fn ecosystem_fallbacks(&self, ecosystem: &Ecosystem) -> &[Ecosystem] {
        self.inner
            .ecosystem_fallbacks
            .get(ecosystem)
            .map_or(&[], Vec::as_slice)
    }

    /// Maps a protocol or sub-protocol identifier (or canonical key) to its canonical
    /// ecosystem or protocol identifier declared in `algorithms/ecosystems.yaml`.
    #[must_use]
    pub fn canonical_protocol_ecosystem(&self, raw: &str) -> Option<&str> {
        let key = raw.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        self.inner
            .protocol_alias_to_canonical
            .get(&key)
            .map(String::as_str)
    }

    /// Returns `true` when `name` resolves to a cipher suite in the TLS alias registry or a registered extension.
    #[must_use]
    pub fn is_tls_ciphersuite_name(&self, name: &str) -> bool {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Some(tls_eco) = self.ecosystem("tls") {
            if let AliasResolution::Resolved { calg, .. } = self.resolve_alias(tls_eco, trimmed) {
                if self
                    .algorithm(calg.registry_id())
                    .is_some_and(|def| def.primitive != Primitive::Protocol)
                {
                    return true;
                }
            }
        }
        self.inner
            .symbol_lookup
            .as_ref()
            .is_some_and(|hook| hook.0.is_suite_name(self, trimmed))
    }

    /// Resolves a matched regex alias entry using parser hints and named captures.
    fn resolve_regex_alias(
        &self,
        ecosystem: &Ecosystem,
        entry: &AliasEntry,
        regex: &Regex,
        spelling: &str,
    ) -> AliasResolution {
        if entry.to.partial || !entry.to.candidates.is_empty() {
            return resolve_matched_alias(entry, spelling);
        }

        let mut extras = BTreeMap::new();
        if let Some(caps) = regex.captures(spelling) {
            let alg_def = self.algorithm(&entry.to.algorithm);
            if alg_def.is_some_and(|definition| definition.primitive == Primitive::BlockCipher) {
                if let Some(parsers) = self.inner.parsers_by_ecosystem.get(ecosystem) {
                    for parser in parsers {
                        if extract_parser_segment_params(parser, spelling, alg_def, &mut extras) {
                            break;
                        }
                    }
                }
            }

            // Copy named capture groups into params when the target family declares that param.
            if let Some(alg) = alg_def {
                for name in regex.capture_names().flatten() {
                    if let Some(param_spec) = alg.params.get(name) {
                        if let Some(matched) = caps.name(name) {
                            let raw_val = matched.as_str();
                            let pv = match param_spec.param_type {
                                ParamType::Int => raw_val.parse::<i64>().ok().map(ParamValue::Int),
                                ParamType::Bool => raw_val
                                    .to_ascii_lowercase()
                                    .parse::<bool>()
                                    .ok()
                                    .map(ParamValue::Bool),
                                ParamType::HashRef => self
                                    .resolve_named_hash_capture(ecosystem, raw_val)
                                    .map(ParamValue::String),
                                ParamType::AlgorithmRef => self
                                    .resolve_named_algorithm_capture(ecosystem, raw_val)
                                    .map(ParamValue::String),
                                ParamType::String | ParamType::ModeRef | ParamType::CurveRef => {
                                    Some(ParamValue::String(raw_val.to_ascii_lowercase()))
                                }
                            };
                            if let Some(v) = pv {
                                extras.insert(name.to_owned(), v);
                            }
                        }
                    }
                }
            }
        }

        match build_calg_from_target(&entry.to, Some(extras)) {
            Some((calg, params, defaulted)) => AliasResolution::Resolved {
                calg,
                params,
                defaulted,
            },
            None => AliasResolution::Unknown,
        }
    }

    /// Resolves a named hash capture group against aliases or algorithm IDs.
    pub(in crate::kb) fn resolve_named_hash_capture(
        &self,
        ecosystem: &Ecosystem,
        raw: &str,
    ) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(AliasResolution::Resolved { calg, .. }) =
            self.lookup_alias_in_index(ecosystem, trimmed)
        {
            return Some(calg.registry_id().to_owned());
        }
        let lower = trimmed.to_ascii_lowercase();
        self.algorithm(&lower).map(|a| a.id.clone())
    }

    /// Resolves a named algorithm capture group via parsers, aliases, or algorithm IDs.
    pub(in crate::kb) fn resolve_named_algorithm_capture(
        &self,
        ecosystem: &Ecosystem,
        raw: &str,
    ) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(parsers) = self.inner.parsers_by_ecosystem.get(ecosystem) {
            for parser in parsers {
                let (stem, _) = split_parser_algorithm_and_size(parser, trimmed);
                if let Some(resolved_id) =
                    self.resolve_parser_algorithm_id(ecosystem, parser, &stem)
                {
                    return Some(resolved_id);
                }
            }
        }
        if let Some(AliasResolution::Resolved { calg, .. }) =
            self.lookup_alias_in_index(ecosystem, trimmed)
        {
            return Some(calg.registry_id().to_owned());
        }
        let lower = trimmed.to_ascii_lowercase();
        self.algorithm(&lower).map(|a| a.id.clone())
    }

    /// Maps a parser algorithm segment to a known registry algorithm ID.
    fn resolve_parser_algorithm_id(
        &self,
        ecosystem: &Ecosystem,
        parser: &ParserSpec,
        alg_seg: &str,
    ) -> Option<String> {
        let lower = alg_seg.trim().to_ascii_lowercase();
        let mapped = parser
            .fields
            .first()
            .and_then(|field| parser.segment_aliases.get(field))
            .and_then(|map| map.get(&lower))
            .map(String::as_str)
            .unwrap_or(&lower);
        if let Some(alg) = self.algorithm(mapped) {
            return Some(alg.id.clone());
        }
        if let Some(AliasResolution::Resolved { calg, .. }) =
            self.lookup_alias_in_index(ecosystem, alg_seg)
        {
            return Some(calg.registry_id().to_owned());
        }
        None
    }

    /// Runs all model-declared string parsers registered for `ecosystem`.
    fn execute_ecosystem_parsers(
        &self,
        ecosystem: &Ecosystem,
        spelling: &str,
    ) -> Option<AliasResolution> {
        let parsers = self.inner.parsers_by_ecosystem.get(ecosystem)?;
        for parser in parsers {
            if let Some(res) = self.execute_parser_spec(ecosystem, parser, spelling) {
                return Some(res);
            }
        }
        None
    }

    /// Evaluates a single [`ParserSpec`] against `spelling`.
    fn execute_parser_spec(
        &self,
        ecosystem: &Ecosystem,
        parser: &ParserSpec,
        spelling: &str,
    ) -> Option<AliasResolution> {
        if parser.split.is_empty() || parser.fields.is_empty() {
            return None;
        }
        let parts: Vec<&str> = spelling.split(&parser.split).map(str::trim).collect();
        if parts.len() != parser.fields.len() {
            return None;
        }

        let (alg_stem, key_size_from_alg) = split_parser_algorithm_and_size(parser, parts[0]);
        let alg_id = self.resolve_parser_algorithm_id(ecosystem, parser, &alg_stem)?;
        let alg_def = self.algorithm(&alg_id)?;

        if let Some(wildcard) = parser.wildcard_token.as_deref() {
            if parts[1..].contains(&wildcard) {
                let calg = Calg::from_id(alg_id).ok()?;
                return Some(AliasResolution::Pattern {
                    candidates: vec![calg],
                });
            }
        }

        let mut params = BTreeMap::new();
        if let Some(ks) = key_size_from_alg {
            params.insert("key_size".to_owned(), ParamValue::Int(ks));
        }
        for (field, seg) in parser.fields.iter().zip(parts.iter()).skip(1) {
            let token = apply_parser_segment_field(parser, field, seg);
            if let Some(val) = token {
                let pv = if alg_def
                    .params
                    .get(field)
                    .is_some_and(|p| p.param_type == ParamType::Int)
                {
                    val.parse::<i64>()
                        .map_or(ParamValue::String(val), ParamValue::Int)
                } else {
                    ParamValue::String(val)
                };
                params.insert(field.clone(), pv);
            }
        }
        let calg = Calg::from_id(alg_id).ok()?;
        Some(AliasResolution::Resolved {
            calg,
            params,
            defaulted: BTreeMap::new(),
        })
    }
}
