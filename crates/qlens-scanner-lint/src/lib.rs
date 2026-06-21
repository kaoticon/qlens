// Breadcrumb: crates/qlens-scanner-lint/src/lib.rs — Crate root orchestrating file discovery, AST and asset scanning, allowlist suppression, and ratchet checks.
//! `qlens-scanner-lint`: automated scanner/KB boundary lint and CI ratchet (see `docs/design/kb-boundary.md`).
//!
//! Scans non-test Rust source and embedded `include_str!` / `include_bytes!` assets in scanner
//! crates, suppresses only justified allowlist entries, fails on stale allowlist entries, and
//! enforces a monotonic per-file baseline ratchet.

#![deny(missing_docs)]

pub mod baseline;
pub mod config;
pub mod visitor;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use ignore::WalkBuilder;

use crate::baseline::{
    build_baseline_counts, compare_baseline, plan_baseline_update, read_baseline, write_baseline,
    AllowlistAuditEntry, AllowlistAuditReport, BaselineMap, CheckReport, UpdatePlan,
};
use crate::config::{AllowlistEntry, CompiledConfig};
use crate::visitor::{scan_asset_source, scan_rust_source, Finding};

/// Complete repository scan result before or after baseline comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOutput {
    /// Sorted list of active (non-allowlisted) findings.
    pub active_findings: Vec<Finding>,
    /// Number of raw findings suppressed by the allowlist.
    pub allowlisted_count: usize,
    /// Per-allowlist-entry raw match counts (aligned with `CompiledConfig::raw.allowlist`).
    pub allowlist_match_counts: Vec<usize>,
    /// Aggregated `path -> rule_id -> count` baseline map of active findings.
    pub baseline_counts: BaselineMap,
    /// Number of non-test Rust files scanned.
    pub scanned_files: usize,
    /// Number of embedded `include_str!` / `include_bytes!` text assets scanned.
    pub scanned_assets: usize,
}

/// Discovers and scans all in-scope Rust source files and referenced embedded assets under `root`.
///
/// # Errors
///
/// Returns an error if any in-scope Rust file cannot be read or parsed with `syn`, or if path
/// normalization fails.
pub fn scan_repository(root: &Path, config: &CompiledConfig) -> Result<ScanOutput> {
    let mut candidate_files = Vec::new();
    let walker = WalkBuilder::new(root).hidden(false).build();

    for entry_res in walker {
        let entry = entry_res
            .with_context(|| format!("directory walk failed under `{}`", root.display()))?;
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let abs_path = entry.path();
        if abs_path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let rel = abs_path
            .strip_prefix(root)
            .with_context(|| format!("failed to strip root from `{}`", abs_path.display()))?;
        let rel_str = to_forward_slash_path(rel);
        if config.is_path_in_scope(&rel_str) {
            candidate_files.push((rel_str, abs_path.to_path_buf()));
        }
    }

    candidate_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut per_file_results = Vec::with_capacity(candidate_files.len());
    let mut excluded_test_submodules = BTreeSet::new();

    for (rel_str, abs_path) in candidate_files {
        let source =
            fs::read_to_string(&abs_path).with_context(|| format!("failed to read `{rel_str}`"))?;
        let scan_res = scan_rust_source(&rel_str, &source, config)?;
        for sub in &scan_res.excluded_test_submodules {
            excluded_test_submodules.insert(sub.clone());
        }
        per_file_results.push((rel_str, scan_res.findings, scan_res.referenced_assets));
    }

    let mut active_findings = Vec::new();
    let mut allowlisted_count = 0usize;
    let mut allowlist_match_counts = vec![0usize; config.raw.allowlist.len()];
    let mut scanned_files = 0usize;
    let mut referenced_assets = BTreeSet::new();

    for (rel_str, file_findings, assets) in per_file_results {
        if excluded_test_submodules.contains(&rel_str) {
            continue;
        }
        scanned_files += 1;
        referenced_assets.extend(assets);
        for finding in file_findings {
            if let Some(idx) = config.match_allowlist(
                &finding.rule,
                &finding.path,
                &finding.function,
                &finding.literal,
            ) {
                allowlist_match_counts[idx] += 1;
                allowlisted_count += 1;
            } else {
                active_findings.push(finding);
            }
        }
    }

    let mut scanned_assets = 0usize;
    for asset_rel in referenced_assets {
        if config.is_path_excluded(&asset_rel) {
            continue;
        }
        let abs_asset = root.join(&asset_rel);
        if !abs_asset.is_file() {
            continue;
        }
        let bytes = fs::read(&abs_asset)
            .with_context(|| format!("failed to read embedded asset `{asset_rel}`"))?;
        let Ok(content) = std::str::from_utf8(&bytes) else {
            continue;
        };
        scanned_assets += 1;
        for finding in scan_asset_source(&asset_rel, content, &config.rules) {
            if let Some(idx) = config.match_allowlist(
                &finding.rule,
                &finding.path,
                &finding.function,
                &finding.literal,
            ) {
                allowlist_match_counts[idx] += 1;
                allowlisted_count += 1;
            } else {
                active_findings.push(finding);
            }
        }
    }

    if scanned_files == 0 {
        anyhow::bail!("no scanner source files matched the configured scope");
    }
    active_findings.sort();
    let baseline_counts = build_baseline_counts(&active_findings);

    Ok(ScanOutput {
        active_findings,
        allowlisted_count,
        allowlist_match_counts,
        baseline_counts,
        scanned_files,
        scanned_assets,
    })
}

/// Runs a full `check` scan, audits allowlist staleness, and compares against `baseline_path`.
///
/// # Errors
///
/// Returns an error if scanning fails or the baseline file cannot be read/parsed.
pub fn run_check(
    root: &Path,
    config: &CompiledConfig,
    baseline_path: &Path,
) -> Result<CheckReport> {
    let scan = scan_repository(root, config)?;
    let baseline = read_baseline(baseline_path)?;
    let skipped_rules = config.skipped_rules();
    let stale_allowlist: Vec<AllowlistEntry> = config
        .raw
        .allowlist
        .iter()
        .zip(&scan.allowlist_match_counts)
        .filter(|&(entry, &matches)| {
            matches == 0
                && !entry
                    .rule
                    .as_deref()
                    .is_some_and(|rule| skipped_rules.contains(rule))
        })
        .map(|(entry, _)| entry.clone())
        .collect();
    Ok(compare_baseline(
        &baseline,
        &scan.baseline_counts,
        scan.allowlisted_count,
        stale_allowlist,
        &skipped_rules,
    ))
}

/// Plans and, when permitted, writes an updated baseline file at `baseline_path`.
///
/// # Errors
///
/// Returns an error if scanning fails, an existing baseline cannot be parsed, or writing fails.
pub fn run_update_baseline(
    root: &Path,
    config: &CompiledConfig,
    baseline_path: &Path,
    allow_increase: bool,
) -> Result<UpdatePlan> {
    let scan = scan_repository(root, config)?;
    let existing = if baseline_path.exists() {
        read_baseline(baseline_path)?
    } else {
        BaselineMap::new()
    };
    let skipped_rules = config.skipped_rules();
    let plan = plan_baseline_update(
        &existing,
        &scan.baseline_counts,
        allow_increase,
        &skipped_rules,
    );
    if plan.allowed {
        write_baseline(baseline_path, &plan.next_baseline)?;
    }
    Ok(plan)
}

/// Audits every allowlist entry in `config` against the current repository scan.
///
/// # Errors
///
/// Returns an error if repository scanning fails.
pub fn run_allowlist_audit(root: &Path, config: &CompiledConfig) -> Result<AllowlistAuditReport> {
    let scan = scan_repository(root, config)?;
    let skipped_rules = config.skipped_rules();
    let entries: Vec<AllowlistAuditEntry> = config
        .raw
        .allowlist
        .iter()
        .cloned()
        .zip(scan.allowlist_match_counts)
        .filter(|(entry, _)| {
            !entry
                .rule
                .as_deref()
                .is_some_and(|rule| skipped_rules.contains(rule))
        })
        .map(|(entry, matches)| AllowlistAuditEntry { entry, matches })
        .collect();
    let stale_count = entries.iter().filter(|e| e.matches == 0).count();
    Ok(AllowlistAuditReport {
        entries,
        stale_count,
        suppressed_count: scan.allowlisted_count,
    })
}

/// Normalizes a relative [`Path`] to forward slashes for cross-platform determinism.
fn to_forward_slash_path(path: &Path) -> String {
    path.components()
        .filter_map(|comp| match comp {
            std::path::Component::Normal(seg) => Some(seg.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}
