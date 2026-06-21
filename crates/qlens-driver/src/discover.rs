// Breadcrumb: crates/qlens-driver/src/discover.rs
//! Discover source files deterministically and record input budget exclusions.

use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use ignore::WalkBuilder;
use qlens_analysis::Source;
use qlens_core::{DiagnosticLevel, Digest, IdInput, RepoPath};
use qlens_kb::Kb;
use qlens_qlg::{ApiCallCoverageStatus, Diagnostic, Document};

use crate::kb::Limits;

/// Controls where ignore rules come from and which directory entries are eligible.
#[derive(Clone, Copy, Debug)]
pub enum Traversal<'a> {
    /// Use ignore files only inside the target, without hidden paths or symlinks.
    Local(&'a Limits),
    /// Apply the operator's repository settings, including repository metadata rules.
    Repository {
        /// Consult parent, repository and global ignore files.
        respect_gitignore: bool,
        /// Traverse links when explicitly enabled.
        follow_symlinks: bool,
    },
}

/// A regular file selected by the walker, before reading or classifying it.
#[derive(Debug)]
pub struct WalkCandidate {
    /// Path to open, including the scan root.
    pub abs_path: PathBuf,
    /// Path relative to the scan root using forward slashes.
    pub rel_str: String,
    direct_file: bool,
}

/// Walk files in stable name order, pruning directories before opening their contents.
///
/// # Errors
/// Returns an error for an invalid root. Individual traversal and ignore errors
/// are yielded to the caller so a scan can report them or stop immediately.
pub fn walk_files<'a>(
    root: &'a Path,
    traversal: Traversal<'_>,
) -> Result<impl Iterator<Item = Result<WalkCandidate>> + 'a> {
    let mut walker = WalkBuilder::new(root);
    let repository = matches!(traversal, Traversal::Repository { .. });
    let direct_file = match traversal {
        Traversal::Local(limits) => {
            let kind = fs::symlink_metadata(root)?.file_type();
            ensure!(
                kind.is_dir() || kind.is_file(),
                "target must be a regular file or directory"
            );
            let excluded = limits.excluded_dirs.clone();
            walker
                .follow_links(false)
                .parents(false)
                .git_global(false)
                .git_exclude(false)
                .require_git(false)
                .filter_entry(move |entry| {
                    entry.depth() == 0
                        || !entry.file_type().is_some_and(|t| t.is_dir())
                        || !excluded.iter().any(|dir| entry.file_name() == dir.as_str())
                });
            kind.is_file()
        }
        Traversal::Repository {
            respect_gitignore,
            follow_symlinks,
        } => {
            ensure!(
                root.is_dir(),
                "scan target `{}` is not a directory",
                root.display()
            );
            walker
                .hidden(false)
                .filter_entry(|entry| entry.file_name() != ".git")
                .git_ignore(respect_gitignore)
                .git_global(respect_gitignore)
                .git_exclude(respect_gitignore)
                .ignore(respect_gitignore)
                .follow_links(follow_symlinks);
            false
        }
    };
    let files = walker
        .sort_by_file_name(Ord::cmp)
        .build()
        .filter_map(move |result| {
            let entry = match result {
                Ok(entry) => entry,
                Err(err) => return Some(Err(err.into())),
            };
            if let Some(err) = entry.error() {
                return Some(Err(anyhow::anyhow!("invalid ignore rules: {err}")));
            }
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                return None;
            }
            let rel = if direct_file {
                Path::new(entry.file_name())
            } else {
                match entry.path().strip_prefix(root) {
                    Ok(rel) => rel,
                    Err(err) => return Some(Err(err.into())),
                }
            };
            let name = match rel.to_str() {
                Some(name) => Cow::Borrowed(name),
                // Preserve repository scans' original display names on Unix.
                None if repository => rel.to_string_lossy(),
                None => return Some(Err(anyhow::anyhow!("non-UTF-8 source path"))),
            };
            let rel_str = if cfg!(windows) {
                name.replace('\\', "/")
            } else {
                name.into_owned()
            };
            Some(Ok(WalkCandidate {
                abs_path: entry.into_path(),
                rel_str,
                direct_file,
            }))
        });
    Ok(files)
}

/// Reason a candidate could not be read within a scan's byte budget.
#[derive(Debug)]
pub enum ReadIssue {
    /// Opening the file or reading its contents failed.
    Read(io::Error),
    /// Inspecting metadata on the open file failed.
    Metadata(io::Error),
    /// The initial file size or the first byte over budget exceeded the limit.
    TooLarge {
        /// Observed size in bytes.
        size: u64,
        /// The open file grew beyond the bound after the size check.
        grew: bool,
    },
}

impl WalkCandidate {
    /// Read at most one byte over the budget to detect growth after opening.
    ///
    /// # Errors
    /// Returns [`ReadIssue`] for an I/O failure or a limit violation.
    pub fn read_bounded(&self, limit: u64) -> Result<Vec<u8>, ReadIssue> {
        let file = File::open(&self.abs_path).map_err(ReadIssue::Read)?;
        let meta = file.metadata().map_err(ReadIssue::Metadata)?;
        if meta.len() > limit {
            return Err(ReadIssue::TooLarge {
                size: meta.len(),
                grew: false,
            });
        }
        let mut bytes = Vec::new();
        file.take(limit.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(ReadIssue::Read)?;
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if size > limit {
            return Err(ReadIssue::TooLarge { size, grew: true });
        }
        Ok(bytes)
    }
}

#[derive(Clone, Copy)]
enum BudgetHit {
    FileCount,
    TooLarge,
    Grew,
}

impl BudgetHit {
    const fn message(self) -> &'static str {
        match self {
            Self::FileCount => "file count limit reached, remaining inputs omitted",
            Self::TooLarge => "source exceeds file or total byte limit",
            Self::Grew => "source grew beyond file or total byte limit",
        }
    }
}

// Discovery sees inputs that never reach the frontends. Bind their stable coverage
// information to the subject, keeping OS messages and absolute paths out of the ID.
fn discovery_root(
    sources: Digest,
    out_of_scope: u64,
    skipped: &[(RepoPath, BudgetHit)],
    read_errors: &[(RepoPath, String)],
) -> Digest {
    let mut input = IdInput::new();
    input
        .with_field_str("qlens:discovery:v1")
        .with_field_bytes(&sources.bytes)
        .with_field_bytes(&out_of_scope.to_le_bytes());
    for (path, hit) in skipped {
        let kind = match hit {
            BudgetHit::FileCount => "count",
            BudgetHit::TooLarge => "size",
            BudgetHit::Grew => "growth",
        };
        input.with_field_str(kind).with_field_str(path.as_str());
    }
    for (path, _) in read_errors {
        input
            .with_field_str("unreadable")
            .with_field_str(path.as_str());
    }
    Digest::blake3_of(input.as_bytes())
}

/// Walk `root` with local limits, read supported source bytes and collect initial analysis facts.
pub(crate) fn scan(root: &Path, kb: &Kb, limits: &Limits) -> Result<Document> {
    #[derive(serde::Serialize)]
    struct DriverConfig<'a> {
        analyzers: [&'static str; 1],
        limits: &'a Limits,
    }
    let mut sources = Vec::new();
    let mut skipped = Vec::new();
    let mut read_errors = Vec::new();
    let mut out_of_scope: u64 = 0;
    let mut remaining = limits.max_total_bytes;
    for candidate in walk_files(root, Traversal::Local(limits))? {
        let candidate = candidate?;
        let name = &candidate.rel_str;
        let normalized = RepoPath::new(name)?;
        ensure!(
            !cfg!(unix) || name == normalized.as_str(),
            "ambiguous source path: {name:?}"
        );
        if !candidate.direct_file && !qlens_analysis::supported(normalized.as_str()) {
            out_of_scope += 1;
            continue;
        }
        if sources.len() + skipped.len() + read_errors.len() == limits.max_files {
            skipped.push((normalized, BudgetHit::FileCount));
            break;
        }
        let max = remaining.min(limits.max_file_bytes);
        let bytes = match candidate.read_bounded(max) {
            Ok(bytes) => bytes,
            Err(ReadIssue::TooLarge { grew, .. }) => {
                let reason = if grew {
                    BudgetHit::Grew
                } else {
                    BudgetHit::TooLarge
                };
                skipped.push((normalized, reason));
                continue;
            }
            Err(ReadIssue::Read(err) | ReadIssue::Metadata(err)) => {
                read_errors.push((normalized, format!("failed to read source file: {err}")));
                continue;
            }
        };
        remaining -= bytes.len() as u64;
        sources.push(Source::new(normalized.as_str(), &bytes));
    }
    let mut doc = qlens_analysis::scan_with_config(
        &sources,
        kb,
        &DriverConfig {
            analyzers: ["direct"],
            limits,
        },
    )?;
    if out_of_scope != 0 || !skipped.is_empty() || !read_errors.is_empty() {
        let header = &mut doc.header;
        header.subject.root_digest = discovery_root(
            header.subject.root_digest,
            out_of_scope,
            &skipped,
            &read_errors,
        );
        header.id = qlens_analysis::scan_urn(
            &header.subject.root_digest,
            &header.tool.kb.digest,
            &header
                .tool
                .config_digest
                .context("scan did not return a configuration digest")?,
        )?;
    }
    let scope = doc
        .header
        .scope
        .as_mut()
        .context("scan did not return scope metadata")?;
    scope.exclude.extend(
        limits
            .excluded_dirs
            .iter()
            .map(|dir| format!("**/{dir}/**")),
    );
    scope.exclude.push("**/.*".into());
    if let Some(coverage) = &mut scope.api_call_inventory {
        coverage.out_of_scope += out_of_scope;
    }
    if !read_errors.is_empty() {
        if let Some(coverage) = &mut scope.api_call_inventory {
            if coverage.collected {
                coverage.status = ApiCallCoverageStatus::Partial;
            }
            let reason = "unreadable input file".to_owned();
            if !coverage.reasons.iter().any(|existing| existing == &reason) {
                coverage.reasons.push(reason);
            }
        }
        for (file, message) in read_errors {
            doc.diagnostics.push(Diagnostic {
                level: DiagnosticLevel::Warning,
                code: "discovery.read_error".into(),
                file: Some(file),
                site: None,
                range: None,
                message,
                extra: Default::default(),
            });
        }
    }
    if !skipped.is_empty() {
        scope.budget_hits = Some(scope.budget_hits.unwrap_or_default() + skipped.len() as u64);
        if let Some(coverage) = &mut scope.api_call_inventory {
            if coverage.collected {
                coverage.status = ApiCallCoverageStatus::Partial;
            }
            let reason = "discovery budget exceeded".to_owned();
            if !coverage.reasons.iter().any(|existing| existing == &reason) {
                coverage.reasons.push(reason);
            }
        }
        for (file, reason) in skipped {
            doc.diagnostics.push(Diagnostic {
                level: DiagnosticLevel::Warning,
                code: "discovery.budget".into(),
                file: Some(file),
                site: None,
                range: None,
                message: reason.message().into(),
                extra: Default::default(),
            });
        }
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_identity_uses_relative_paths_and_omission_kinds() -> Result<()> {
        let root = Digest::blake3_of(b"");
        let file = RepoPath::new("src/main.go")?;
        let unreadable =
            |path, message: &str| discovery_root(root, 0, &[], &[(path, message.into())]);
        let first = unreadable(file.clone(), "permission denied");
        assert_eq!(first, unreadable(file.clone(), "access denied"));
        assert_ne!(
            first,
            unreadable(RepoPath::new("other.go")?, "permission denied")
        );
        let budget = |hit| discovery_root(root, 0, &[(file.clone(), hit)], &[]);
        assert_ne!(first, budget(BudgetHit::FileCount));
        assert_ne!(budget(BudgetHit::TooLarge), budget(BudgetHit::FileCount));
        assert_ne!(budget(BudgetHit::Grew), budget(BudgetHit::TooLarge));
        Ok(())
    }

    #[test]
    fn explicit_file_read_honors_the_exact_byte_boundary() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let input = dir.path().join("source.txt");
        fs::write(&input, b"abc")?;
        let limits = Limits::shipped()?;
        let mut files = walk_files(&input, Traversal::Local(&limits))?;
        let file = files.next().context("missing input")??;
        assert!(files.next().is_none());
        assert!(file.direct_file);
        assert_eq!(file.rel_str, "source.txt");
        assert_eq!(file.read_bounded(3).unwrap(), b"abc");
        assert!(matches!(
            file.read_bounded(2),
            Err(ReadIssue::TooLarge {
                size: 3,
                grew: false
            })
        ));
        fs::remove_file(&input)?;
        assert!(matches!(file.read_bounded(3), Err(ReadIssue::Read(_))));
        Ok(())
    }

    #[test]
    fn repository_walk_preserves_hidden_inputs_and_omits_git_metadata() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::create_dir(root.join(".git"))?;
        fs::write(root.join(".git/config"), b"")?;
        fs::write(root.join(".hidden"), b"")?;
        fs::write(root.join("z"), b"")?;
        fs::write(root.join("a"), b"")?;
        let paths = |scope| {
            walk_files(root, scope)?
                .map(|entry| entry.map(|file| file.rel_str))
                .collect::<Result<Vec<_>>>()
        };
        let limits = Limits::shipped()?;
        assert_eq!(paths(Traversal::Local(&limits))?, ["a", "z"]);
        assert_eq!(
            paths(Traversal::Repository {
                respect_gitignore: false,
                follow_symlinks: false,
            })?,
            [".hidden", "a", "z"]
        );
        Ok(())
    }
}
