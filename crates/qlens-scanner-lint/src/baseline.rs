// Breadcrumb: crates/qlens-scanner-lint/src/baseline.rs — Baseline serialization, ratchet comparison, allowlist auditing, and grouped inventory formatting.
//! Baseline ratchet comparison, update planning, allowlist auditing, and inventory rendering.
//!
//! See `docs/design/kb-boundary.md` for rule definitions, allowlist categories, and ratchet policy.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::config::AllowlistEntry;
use crate::visitor::Finding;

/// Sorted baseline counts mapping `path -> rule_id -> count`.
pub type BaselineMap = BTreeMap<String, BTreeMap<String, usize>>;

/// Classification of a per-file, per-rule baseline discrepancy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    /// Existing path and rule saw a higher count than the baseline.
    Increase,
    /// Existing path gained findings for a rule that had zero in the baseline.
    NewRule,
    /// A file absent from the baseline has findings.
    NewPath,
    /// Finding count dropped below the checked-in baseline without running `update-baseline`.
    Decrease,
}

/// Single `(path, rule)` difference between baseline and current scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineDiffEntry {
    /// Workspace-relative file path.
    pub path: String,
    /// Rule identifier.
    pub rule: String,
    /// Checked-in baseline count.
    pub baseline: usize,
    /// Current scan count.
    pub current: usize,
    /// Discrepancy kind.
    pub kind: DiffKind,
}

/// Summary of `check` comparing current scan counts against a baseline and auditing allowlist entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    /// Sorted list of per-file/per-rule differences.
    pub diffs: Vec<BaselineDiffEntry>,
    /// Allowlist entries that matched zero raw findings.
    pub stale_allowlist: Vec<AllowlistEntry>,
    /// Rules skipped for this invocation (for example `kb_term` when `--kb` is omitted).
    pub skipped_rules: BTreeSet<String>,
    /// True if any count rose or a new path/rule appeared.
    pub has_increases: bool,
    /// True if any count fell below the checked-in baseline.
    pub has_decreases: bool,
    /// Total active (non-allowlisted) findings in the current scan.
    pub total_findings: usize,
    /// Active finding totals grouped by rule identifier.
    pub rule_totals: BTreeMap<String, usize>,
    /// Active finding totals grouped by crate name.
    pub crate_totals: BTreeMap<String, usize>,
    /// Number of files with active findings.
    pub file_count: usize,
    /// Number of findings suppressed by the allowlist.
    pub allowlisted_count: usize,
}

impl CheckReport {
    /// Returns `true` when scan counts match the baseline and no allowlist entry is stale.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.diffs.is_empty() && self.stale_allowlist.is_empty()
    }

    /// Formats a human-readable summary grouped by rule and crate, plus diffs and stale entries.
    #[must_use]
    pub fn format_text(&self) -> String {
        let skipped_note = if self.skipped_rules.is_empty() {
            String::new()
        } else {
            let names: Vec<&str> = self.skipped_rules.iter().map(String::as_str).collect();
            format!(
                " (skipped rules: {}; pass --kb DIR to enforce)",
                names.join(", ")
            )
        };

        if self.is_clean() {
            let mut out = format!(
                "scanner-lint check OK: {} findings across {} files match baseline ({} allowlisted){skipped_note}.\n",
                self.total_findings, self.file_count, self.allowlisted_count
            );
            append_group_summary(&mut out, &self.rule_totals, &self.crate_totals);
            return out;
        }

        let mut out = format!("scanner-lint check FAILED{skipped_note}:\n");
        for diff in &self.diffs {
            let signed_delta = isize::try_from(diff.current).unwrap_or(isize::MAX)
                - isize::try_from(diff.baseline).unwrap_or(isize::MAX);
            let label = match diff.kind {
                DiffKind::Increase => "increase",
                DiffKind::NewRule => "new rule",
                DiffKind::NewPath => "new path",
                DiffKind::Decrease => "stale baseline",
            };
            let _ = writeln!(
                out,
                "  {} {} [{}]: {} -> {} ({signed_delta:+}, {label})",
                if diff.current > diff.baseline {
                    "+"
                } else {
                    "-"
                },
                diff.path,
                diff.rule,
                diff.baseline,
                diff.current
            );
        }
        if !self.stale_allowlist.is_empty() {
            let _ = writeln!(
                out,
                "Error: {} stale allowlist entries match no finding:",
                self.stale_allowlist.len()
            );
            for entry in &self.stale_allowlist {
                let _ = writeln!(
                    out,
                    "  stale allowlist: {} ({}) `{}` [{}]",
                    entry.path,
                    entry.function,
                    entry.literal,
                    entry.category.as_str()
                );
            }
        }
        if self.has_increases {
            out.push_str(
                "Error: scanner API-model findings increased. Keep cryptographic API knowledge in KB data rather than scanner code (see docs/design/kb-boundary.md).\n",
            );
        }
        if self.has_decreases {
            out.push_str(
                "Hint: counts dropped below the checked-in baseline; run `cargo run -p qlens-scanner-lint -- update-baseline` to lock in reductions.\n",
            );
        }
        append_group_summary(&mut out, &self.rule_totals, &self.crate_totals);
        out
    }
}

/// Appends deterministic rule and crate count summaries to CLI output.
fn append_group_summary(
    out: &mut String,
    rule_totals: &BTreeMap<String, usize>,
    crate_totals: &BTreeMap<String, usize>,
) {
    if !rule_totals.is_empty() {
        out.push_str("By rule:\n");
        for (rule, count) in rule_totals {
            let _ = writeln!(out, "  {rule}: {count}");
        }
    }
    if !crate_totals.is_empty() {
        out.push_str("By crate:\n");
        for (krate, count) in crate_totals {
            let _ = writeln!(out, "  {krate}: {count}");
        }
    }
}

/// Repository-wide per-rule count delta used by `update-baseline`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTotalDelta {
    /// Rule identifier.
    pub rule: String,
    /// Total count in the previous baseline.
    pub baseline_total: usize,
    /// Total count in the current scan.
    pub current_total: usize,
}

/// Planned outcome of `update-baseline`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatePlan {
    /// Whether the baseline rewrite is permitted.
    pub allowed: bool,
    /// Per-rule repository-wide totals comparing previous baseline and current scan.
    pub rule_totals: Vec<RuleTotalDelta>,
    /// All per-file/per-rule differences.
    pub diffs: Vec<BaselineDiffEntry>,
    /// Human-readable descriptions of cross-file moves when totals do not rise.
    pub moves: Vec<String>,
    /// Next baseline map to write when `allowed` is true.
    pub next_baseline: BaselineMap,
}

impl UpdatePlan {
    /// Formats a human-readable report describing allowed moves/updates or refused increases.
    #[must_use]
    pub fn format_text(&self, allow_increase: bool) -> String {
        let mut out = String::new();
        if !self.allowed {
            out.push_str(
                "scanner-lint update-baseline REFUSED: repository-wide total increased for:\n",
            );
            for rt in &self.rule_totals {
                if rt.current_total > rt.baseline_total {
                    let delta = rt.current_total - rt.baseline_total;
                    let _ = writeln!(
                        out,
                        "  {}: {} -> {} (+{delta})",
                        rt.rule, rt.baseline_total, rt.current_total
                    );
                }
            }
            for diff in &self.diffs {
                if diff.current > diff.baseline {
                    let delta = diff.current - diff.baseline;
                    let _ = writeln!(
                        out,
                        "  + {} [{}]: {} -> {} (+{delta})",
                        diff.path, diff.rule, diff.baseline, diff.current
                    );
                }
            }
            out.push_str(
                "Remove the added API knowledge (see docs/design/kb-boundary.md) or pass `--allow-increase` only when bootstrapping a new rule.\n",
            );
            return out;
        }

        if self.diffs.is_empty() {
            out.push_str("scanner-lint update-baseline: baseline is already up to date.\n");
            return out;
        }

        let _ = writeln!(
            out,
            "scanner-lint update-baseline: updated {} file/rule entries{}:",
            self.diffs.len(),
            if allow_increase {
                " (--allow-increase)"
            } else {
                ""
            }
        );
        for mv in &self.moves {
            let _ = writeln!(out, "  move: {mv}");
        }
        for diff in &self.diffs {
            let signed_delta = isize::try_from(diff.current).unwrap_or(isize::MAX)
                - isize::try_from(diff.baseline).unwrap_or(isize::MAX);
            let _ = writeln!(
                out,
                "  {} [{}]: {} -> {} ({signed_delta:+})",
                diff.path, diff.rule, diff.baseline, diff.current
            );
        }
        out
    }
}

/// Audit result for a single configured allowlist entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistAuditEntry {
    /// Configured allowlist entry.
    pub entry: AllowlistEntry,
    /// Number of raw findings suppressed by this entry.
    pub matches: usize,
}

/// Result of running `allowlist-audit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistAuditReport {
    /// Per-entry match results in configuration order.
    pub entries: Vec<AllowlistAuditEntry>,
    /// Number of stale entries with zero matches.
    pub stale_count: usize,
    /// Total raw findings suppressed across all entries.
    pub suppressed_count: usize,
}

impl AllowlistAuditReport {
    /// Returns `true` when every allowlist entry matches at least one raw finding.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.stale_count == 0
    }

    /// Formats the audit result for CLI output.
    #[must_use]
    pub fn format_text(&self) -> String {
        if self.is_clean() {
            return format!(
                "scanner-lint allowlist-audit OK: {} entries verified ({} findings suppressed).",
                self.entries.len(),
                self.suppressed_count
            );
        }
        let mut out = format!(
            "scanner-lint allowlist-audit FAILED: {} stale allowlist entries match no finding (remove obsolete entries; see docs/design/kb-boundary.md):\n",
            self.stale_count
        );
        for item in &self.entries {
            if item.matches == 0 {
                let _ = writeln!(
                    out,
                    "  stale: {} ({}) `{}` [{}]",
                    item.entry.path,
                    item.entry.function,
                    item.entry.literal,
                    item.entry.category.as_str()
                );
            }
        }
        out
    }
}

/// Aggregates active findings into a sorted `path -> rule_id -> count` map.
#[must_use]
pub fn build_baseline_counts(findings: &[Finding]) -> BaselineMap {
    let mut map: BaselineMap = BTreeMap::new();
    for finding in findings {
        *map.entry(finding.path.clone())
            .or_default()
            .entry(finding.rule.clone())
            .or_insert(0) += 1;
    }
    map
}

/// Extracts the owning crate directory name from a workspace-relative path (`crates/<name>/...`).
#[must_use]
pub fn crate_name_for_path(rel_path: &str) -> &str {
    let mut parts = rel_path.split('/');
    match (parts.next(), parts.next()) {
        (Some("crates"), Some(krate)) if !krate.is_empty() => krate,
        _ => "<workspace>",
    }
}

/// Computes active finding totals grouped by crate name.
#[must_use]
pub fn crate_totals_map(map: &BaselineMap) -> BTreeMap<String, usize> {
    let mut totals = BTreeMap::new();
    for (path, rules) in map {
        let count: usize = rules.values().sum();
        if count > 0 {
            *totals
                .entry(crate_name_for_path(path).to_owned())
                .or_insert(0) += count;
        }
    }
    totals
}

/// Computes repository-wide finding totals keyed by rule ID.
#[must_use]
pub fn rule_totals_map(map: &BaselineMap) -> BTreeMap<String, usize> {
    let mut totals = BTreeMap::new();
    for rules in map.values() {
        for (rule, count) in rules {
            *totals.entry(rule.clone()).or_insert(0) += count;
        }
    }
    totals
}

/// Reads a checked-in `scanner-lint-baseline.json` file.
///
/// # Errors
///
/// Returns an error if the baseline file does not exist or contains invalid JSON.
pub fn read_baseline(path: &Path) -> Result<BaselineMap> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read baseline `{}`", path.display()))?;
    let parsed: BaselineMap = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse baseline JSON `{}`", path.display()))?;
    Ok(parsed)
}

/// Writes a deterministic pretty-printed baseline JSON file with a trailing newline.
///
/// # Errors
///
/// Returns an error if serialization fails or the file cannot be written.
pub fn write_baseline(path: &Path, baseline: &BaselineMap) -> Result<()> {
    let mut json = serde_json::to_string_pretty(baseline)
        .context("failed to serialize baseline counts to JSON")?;
    json.push('\n');
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory `{}`", parent.display()))?;
        }
    }
    fs::write(path, json)
        .with_context(|| format!("failed to write baseline `{}`", path.display()))?;
    Ok(())
}

/// Compares `current` counts against `baseline` while ignoring rules listed in `skipped_rules`.
#[must_use]
pub fn compare_baseline(
    baseline: &BaselineMap,
    current: &BaselineMap,
    allowlisted_count: usize,
    stale_allowlist: Vec<AllowlistEntry>,
    skipped_rules: &BTreeSet<String>,
) -> CheckReport {
    let mut all_paths: BTreeSet<&str> = BTreeSet::new();
    for path in baseline.keys().chain(current.keys()) {
        all_paths.insert(path.as_str());
    }

    let mut diffs = Vec::new();
    let mut has_increases = false;
    let mut has_decreases = false;

    for path in all_paths {
        let base_rules = baseline.get(path);
        let curr_rules = current.get(path);
        let mut rules: BTreeSet<&str> = BTreeSet::new();
        if let Some(m) = base_rules {
            for r in m.keys() {
                rules.insert(r.as_str());
            }
        }
        if let Some(m) = curr_rules {
            for r in m.keys() {
                rules.insert(r.as_str());
            }
        }

        for rule in rules {
            if skipped_rules.contains(rule) {
                continue;
            }
            let base_cnt = base_rules.and_then(|m| m.get(rule)).copied().unwrap_or(0);
            let curr_cnt = curr_rules.and_then(|m| m.get(rule)).copied().unwrap_or(0);
            if curr_cnt > base_cnt {
                has_increases = true;
                let kind = if !baseline.contains_key(path) {
                    DiffKind::NewPath
                } else if base_cnt == 0 {
                    DiffKind::NewRule
                } else {
                    DiffKind::Increase
                };
                diffs.push(BaselineDiffEntry {
                    path: path.to_owned(),
                    rule: rule.to_owned(),
                    baseline: base_cnt,
                    current: curr_cnt,
                    kind,
                });
            } else if curr_cnt < base_cnt {
                has_decreases = true;
                diffs.push(BaselineDiffEntry {
                    path: path.to_owned(),
                    rule: rule.to_owned(),
                    baseline: base_cnt,
                    current: curr_cnt,
                    kind: DiffKind::Decrease,
                });
            }
        }
    }

    let rule_totals = rule_totals_map(current);
    let crate_totals = crate_totals_map(current);
    let total_findings: usize = rule_totals.values().sum();
    let file_count = current.len();

    CheckReport {
        diffs,
        stale_allowlist,
        skipped_rules: skipped_rules.clone(),
        has_increases,
        has_decreases,
        total_findings,
        rule_totals,
        crate_totals,
        file_count,
        allowlisted_count,
    }
}

/// Computes an [`UpdatePlan`] comparing `current` against `baseline`.
///
/// Preserves existing baseline counts for any rule in `skipped_rules` so runs without `--kb`
/// do not zero out KB-derived baseline entries. Allows per-file counts to move between files
/// as long as no rule's repository-wide total rises (unless `allow_increase` is `true`).
#[must_use]
pub fn plan_baseline_update(
    baseline: &BaselineMap,
    current: &BaselineMap,
    allow_increase: bool,
    skipped_rules: &BTreeSet<String>,
) -> UpdatePlan {
    let mut next_baseline = current.clone();
    if !skipped_rules.is_empty() {
        for (path, rules) in baseline {
            for (rule, &count) in rules {
                if skipped_rules.contains(rule) {
                    next_baseline
                        .entry(path.clone())
                        .or_default()
                        .insert(rule.clone(), count);
                }
            }
        }
    }

    let base_totals = rule_totals_map(baseline);
    let curr_totals = rule_totals_map(&next_baseline);

    let mut all_rules: BTreeSet<&str> = BTreeSet::new();
    for r in base_totals.keys().chain(curr_totals.keys()) {
        all_rules.insert(r.as_str());
    }

    let mut rule_totals = Vec::new();
    let mut allowed = true;
    for rule in &all_rules {
        let b_tot = base_totals.get(*rule).copied().unwrap_or(0);
        let c_tot = curr_totals.get(*rule).copied().unwrap_or(0);
        if c_tot > b_tot && !allow_increase {
            allowed = false;
        }
        rule_totals.push(RuleTotalDelta {
            rule: (*rule).to_owned(),
            baseline_total: b_tot,
            current_total: c_tot,
        });
    }

    let check = compare_baseline(baseline, &next_baseline, 0, Vec::new(), skipped_rules);
    let mut moves = Vec::new();

    if allowed {
        for rt in &rule_totals {
            let rule_diffs: Vec<&BaselineDiffEntry> =
                check.diffs.iter().filter(|d| d.rule == rt.rule).collect();
            let inc_files: Vec<String> = rule_diffs
                .iter()
                .filter(|d| d.current > d.baseline)
                .map(|d| format!("{} (+{})", d.path, d.current - d.baseline))
                .collect();
            let dec_files: Vec<String> = rule_diffs
                .iter()
                .filter(|d| d.current < d.baseline)
                .map(|d| format!("{} (-{})", d.path, d.baseline - d.current))
                .collect();
            if !inc_files.is_empty() && !dec_files.is_empty() {
                moves.push(format!(
                    "{}: from [{}] to [{}] (repo total {} -> {})",
                    rt.rule,
                    dec_files.join(", "),
                    inc_files.join(", "),
                    rt.baseline_total,
                    rt.current_total
                ));
            }
        }
    }

    UpdatePlan {
        allowed,
        rule_totals,
        diffs: check.diffs,
        moves,
        next_baseline,
    }
}

/// Serializable payload emitted by `inventory --format json`.
#[derive(Debug, Serialize)]
struct InventoryJson<'a> {
    total_findings: usize,
    allowlisted_findings: usize,
    file_count: usize,
    rule_totals: BTreeMap<String, usize>,
    crate_totals: BTreeMap<String, usize>,
    files: BaselineMap,
    findings: &'a [Finding],
}

/// Renders deterministic JSON inventory output from sorted findings.
///
/// # Errors
///
/// Returns an error if JSON serialization fails.
pub fn render_inventory_json(findings: &[Finding], allowlisted_count: usize) -> Result<String> {
    let files = build_baseline_counts(findings);
    let rule_totals = rule_totals_map(&files);
    let crate_totals = crate_totals_map(&files);
    let payload = InventoryJson {
        total_findings: findings.len(),
        allowlisted_findings: allowlisted_count,
        file_count: files.len(),
        rule_totals,
        crate_totals,
        files,
        findings,
    };
    let mut out =
        serde_json::to_string_pretty(&payload).context("failed to serialize inventory JSON")?;
    out.push('\n');
    Ok(out)
}

/// Renders deterministic Markdown inventory output grouped by rule, crate, and ranked file.
#[must_use]
pub fn render_inventory_md(findings: &[Finding], allowlisted_count: usize) -> String {
    let files = build_baseline_counts(findings);
    let rule_totals = rule_totals_map(&files);
    let crate_totals = crate_totals_map(&files);
    let rule_columns: Vec<String> = rule_totals.keys().cloned().collect();

    let mut out = String::new();
    out.push_str("# Scanner API-Model Lint Inventory\n\n");
    let _ = writeln!(
        out,
        "- **Total active findings:** {} across {} files ({} allowlisted)",
        findings.len(),
        files.len(),
        allowlisted_count
    );
    for (rule, total) in &rule_totals {
        let _ = writeln!(out, "- **`{rule}`:** {total}");
    }
    out.push('\n');

    out.push_str("## Crates\n\n");
    out.push_str("| Crate | Total |\n|---|---|\n");
    let mut ranked_crates: Vec<(&str, usize)> =
        crate_totals.iter().map(|(k, &v)| (k.as_str(), v)).collect();
    ranked_crates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    for (krate, total) in ranked_crates {
        let _ = writeln!(out, "| `{krate}` | {total} |");
    }
    out.push('\n');

    out.push_str("## Files Ranked by Finding Count\n\n");
    out.push_str("| File |");
    for col in &rule_columns {
        let _ = write!(out, " `{col}` |");
    }
    out.push_str(" Total |\n|---|");
    for _ in &rule_columns {
        out.push_str("---|");
    }
    out.push_str("---|\n");

    let mut ranked: Vec<(&str, &BTreeMap<String, usize>, usize)> = files
        .iter()
        .map(|(path, rules)| {
            let total: usize = rules.values().sum();
            (path.as_str(), rules, total)
        })
        .collect();
    ranked.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(b.0)));

    for (path, rules, total) in ranked {
        let _ = write!(out, "| `{path}` |");
        for col in &rule_columns {
            let cnt = rules.get(col).copied().unwrap_or(0);
            let _ = write!(out, " {cnt} |");
        }
        let _ = writeln!(out, " {total} |");
    }

    out.push_str("\n## All Findings\n\n");
    out.push_str("| File | Function | Line | Rule | Literal |\n");
    out.push_str("|---|---|---|---|---|\n");
    for finding in findings {
        let escaped_lit = escape_md_cell(&finding.literal);
        let escaped_fn = escape_md_cell(&finding.function);
        let _ = writeln!(
            out,
            "| `{}` | `{}` | {} | `{}` | `{}` |",
            finding.path, escaped_fn, finding.line, finding.rule, escaped_lit
        );
    }

    out
}

/// Escapes characters that break inline Markdown table code cells.
fn escape_md_cell(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('`', "\\`")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}
