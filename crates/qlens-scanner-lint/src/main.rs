// Breadcrumb: crates/qlens-scanner-lint/src/main.rs — CLI entrypoint for scanner/KB boundary lint and ratchet commands.
//! CLI entrypoint for `qlens-scanner-lint` (`check`, `update-baseline`, `inventory`, `allowlist-audit`).

#![deny(missing_docs)]

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use qlens_scanner_lint_lib::baseline::{render_inventory_json, render_inventory_md};
use qlens_scanner_lint_lib::config::{
    discover_workspace_root, load_workspace_dotenv, resolve_paths, CompiledConfig,
    ENV_BASELINE_KEY, ENV_CONFIG_KEY, ENV_KB_KEY,
};
use qlens_scanner_lint_lib::{
    run_allowlist_audit, run_check, run_update_baseline, scan_repository,
};

/// Command-line interface for enforcing the scanner/KB boundary (see `docs/design/kb-boundary.md`).
#[derive(Parser, Debug)]
#[command(
    name = "qlens-scanner-lint",
    about = "Enforce the scanner/KB boundary: keep cryptographic API knowledge in KB data rather than scanner code",
    long_about = "Static AST and embedded-asset lint keeping cryptographic API knowledge out of scanner code.\n\n\
Rules:\n\
  calg_literal         Canonical `calg:` URI literals hardcoded in scanner code.\n\
  check_name_literal   Hardcoded check names or configuration directive literals.\n\
  library_literal      Library, namespace, or API prefix literals (case-insensitive by default).\n\
  model_id_comparison  Comparisons or match arms against `model_id`.\n\
  recipe_id_literal    Hardcoded recipe or strategy identifiers.\n\
  name_comparison      Comparisons, matches, or prefix/suffix/contains lookups on configured subject names.\n\
  literal_table        Match arms, `matches!`, or membership arrays holding many string literals.\n\
  ecosystem_table      Arrays or match arms listing two or more configured enum variants.\n\
  kb_term              Literals matching KB type short names, method names, model ID prefixes, or algorithm IDs.\n\n\
See docs/design/kb-boundary.md for allowed generic capabilities and allowlist categories."
)]
struct Cli {
    /// Repository root directory (defaults to `cargo metadata` `workspace_root` from cwd).
    #[arg(long, global = true, value_name = "DIR")]
    root: Option<PathBuf>,

    /// Path to `scanner-lint.toml` (loaded from `.env.example`/`.env` or `QLENS_SCANNER_LINT__CONFIG`).
    #[arg(long, global = true, value_name = "PATH", env = ENV_CONFIG_KEY)]
    config: Option<PathBuf>,

    /// Path to `scanner-lint-baseline.json` (loaded from `.env.example`/`.env` or `QLENS_SCANNER_LINT__BASELINE`).
    #[arg(long, global = true, value_name = "PATH", env = ENV_BASELINE_KEY)]
    baseline: Option<PathBuf>,

    /// Knowledge Base directory enabling `kb_term` (loaded from `.env.example`/`.env` or `QLENS_SCANNER_LINT__KB`).
    #[arg(long, global = true, value_name = "DIR", env = ENV_KB_KEY)]
    kb: Option<PathBuf>,

    /// Check additional recipe and strategy IDs from a verified directory of YAML files.
    #[arg(long, global = true, value_name = "DIR")]
    recipes: Option<PathBuf>,

    /// Lint subcommand to execute.
    #[command(subcommand)]
    command: Command,
}

/// Supported subcommands.
#[derive(Subcommand, Debug)]
enum Command {
    /// Scan scanner code and embedded assets, reject stale allowlist entries, and verify counts against the baseline.
    Check,
    /// Rewrite the baseline from the current scan unless any rule's total increased.
    UpdateBaseline {
        /// Permit repository-wide rule total increases (bootstrap only, never used in CI).
        #[arg(long)]
        allow_increase: bool,
    },
    /// Emit every non-allowlisted finding with file, function, line, rule, and literal.
    Inventory {
        /// Output format (`md` or `json`).
        #[arg(long, value_enum, default_value_t = InventoryFormat::Md)]
        format: InventoryFormat,
    },
    /// Verify every allowlist entry matches at least one finding and meets justification requirements.
    AllowlistAudit,
}

/// Output format for the `inventory` subcommand.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum InventoryFormat {
    /// Markdown summary grouped by rule, crate, and file.
    Md,
    /// Deterministic JSON report.
    Json,
}

/// Program entry point returning explicit exit codes (`0` success, `1` ratchet/lint failure).
fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("qlens-scanner-lint error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// Peeks `--root <DIR>` or `--root=<DIR>` before dotenv loading so clap `env =` sees the right workspace.
fn peek_root_arg() -> Option<PathBuf> {
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--root" {
            return args.next().map(PathBuf::from);
        }
        if let Some(raw) = arg.to_str().and_then(|s| s.strip_prefix("--root=")) {
            return Some(PathBuf::from(raw));
        }
    }
    None
}

/// Resolves the root directory used before `Cli::parse()` runs `dotenvy`.
fn resolve_bootstrap_root(cwd: &Path) -> PathBuf {
    match peek_root_arg() {
        Some(dir) => dir,
        None => discover_workspace_root(cwd).unwrap_or_else(|| cwd.to_path_buf()),
    }
}

/// Executes the parsed CLI subcommand.
fn run() -> Result<ExitCode> {
    let cwd = std::env::current_dir().context("failed to read current working directory")?;
    let bootstrap_root = resolve_bootstrap_root(&cwd);
    load_workspace_dotenv(&bootstrap_root)?;

    let cli = Cli::parse();
    let root = match cli.root {
        Some(r) => r,
        None => bootstrap_root,
    };
    let paths = resolve_paths(
        &root,
        cli.config.as_deref(),
        cli.baseline.as_deref(),
        cli.kb.as_deref(),
    )?;
    let mut config = CompiledConfig::from_file(&paths.config_path)?;
    if let Some(dir) = &cli.recipes {
        config.include_recipes(dir)?;
    }
    if let Some(dir) = &paths.kb_dir {
        config.load_kb(dir)?;
    } else {
        eprintln!(
            "warning: --kb (or {ENV_KB_KEY}) not set; skipping `kb_term` rule (see docs/design/kb-boundary.md)."
        );
    }

    match cli.command {
        Command::Check => {
            let report = run_check(&paths.root, &config, &paths.baseline_path)?;
            print!("{}", report.format_text());
            if report.is_clean() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        Command::UpdateBaseline { allow_increase } => {
            let plan =
                run_update_baseline(&paths.root, &config, &paths.baseline_path, allow_increase)?;
            print!("{}", plan.format_text(allow_increase));
            if plan.allowed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        Command::Inventory { format } => {
            let scan = scan_repository(&paths.root, &config)?;
            let rendered = match format {
                InventoryFormat::Md => {
                    render_inventory_md(&scan.active_findings, scan.allowlisted_count)
                }
                InventoryFormat::Json => {
                    render_inventory_json(&scan.active_findings, scan.allowlisted_count)?
                }
            };
            write_stdout_gracefully(&rendered)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::AllowlistAudit => {
            let report = run_allowlist_audit(&paths.root, &config)?;
            println!("{}", report.format_text());
            if report.is_clean() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
    }
}

/// Writes `text` to stdout while ignoring `BrokenPipe` when piped to downstream commands like `head`.
fn write_stdout_gracefully(text: &str) -> Result<()> {
    let mut stdout = io::stdout().lock();
    if let Err(err) = stdout.write_all(text.as_bytes()) {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return Ok(());
        }
        return Err(err.into());
    }
    if let Err(err) = stdout.flush() {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return Ok(());
        }
        return Err(err.into());
    }
    Ok(())
}
