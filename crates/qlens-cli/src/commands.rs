// Breadcrumb: crates/qlens-cli/src/commands.rs
//! QLens Community command-line definitions, dispatch and exit-code mapping.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{anyhow, Result};
use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand, ValueEnum};
use qlens_driver::env;
use qlens_driver::explain::explain;
use qlens_driver::export::{export, Export};
use qlens_driver::gate::{compare, gate, GateOutcome, Threshold};
use qlens_driver::kb::{ArchiveSpec, KnowledgeSpec, Limits};
use qlens_driver::report::{self, convert, emit, emit_bytes, output, DocumentFormat, ReportError};
use qlens_driver::scan::TestPathPatterns;
use qlens_driver::{assess, scan, CliError, Status};
use qlens_export::{CbomOptions, CbomSpec, SarifOptions, SarifPolicyScope};
use qlens_kb::{kb_info, KbTrust};
use qlens_qlg::{DocKind, InventoryView};
use serde::Serialize;

use crate::render;

/// Community command-line parser.
#[derive(Parser)]
#[command(
    name = "qlens",
    version,
    about = "QLens Community source scanner and offline report tools"
)]
struct Cli {
    /// Subcommand to run.
    #[command(subcommand)]
    command: Command,
}

/// Saved report input for commands that require a document.
#[derive(Args)]
struct Input {
    /// Saved QLG JSON or NDJSON document.
    #[arg(short = 'i', long = "in")]
    input: PathBuf,
}

/// Optional report destination.
#[derive(Args)]
struct Output {
    /// Destination file. Defaults to standard output.
    #[arg(short = 'o', long)]
    out: Option<PathBuf>,
}

/// Operator KB selection flags.
#[derive(Args, Debug, Default)]
struct KnowledgeArgs {
    /// Local KB archive. Also accepts QLENS_KB.
    /// Any explicit selection or trust setting disables automatic package discovery.
    #[arg(long)]
    kb: Option<PathBuf>,
    /// Archive verification requirements.
    #[command(flatten)]
    archive: ArchiveArgs,
    /// Explicitly trust a local development source directory.
    #[arg(long, conflicts_with_all = ["kb", "kb_sha256", "kb_trust", "kb_extensions"])]
    kb_source: Option<PathBuf>,
    /// Ordered KB extension archive as `<namespace>:sha256:<64-hex>:<path>`.
    /// Repeatable. Also accepts `QLENS_KB_EXTENSIONS` as a JSON array of
    /// `{"path","digest","namespace"}` objects.
    #[arg(long = "kb-extension", value_name = "NAMESPACE:sha256:HEX:PATH")]
    kb_extensions: Vec<String>,
}

impl KnowledgeArgs {
    /// Convert CLI flags into a driver [`KnowledgeSpec`].
    fn spec(&self) -> KnowledgeSpec {
        KnowledgeSpec {
            kb: self.kb.clone(),
            archive: self.archive.spec(),
            kb_source: self.kb_source.clone(),
            kb_extensions: self.kb_extensions.clone(),
        }
    }
}

/// Operator requirements shared by all commands that open an archive.
#[derive(Args, Debug, Default)]
struct ArchiveArgs {
    /// Approved SHA-256 of the entire archive, as `sha256:` plus 64 lowercase hex digits.
    /// Also accepts `QLENS_KB_SHA256`.
    #[arg(long)]
    kb_sha256: Option<String>,
    /// Require signatures (`signed`) or a full archive SHA-256 (`pinned`, default).
    /// Both modes check every supplied pin and verify any signatures present.
    /// Also accepts `QLENS_KB_TRUST`.
    #[arg(long, value_name = "signed|pinned")]
    kb_trust: Option<KbTrust>,
}

impl ArchiveArgs {
    /// Convert CLI flags into a driver [`ArchiveSpec`].
    fn spec(&self) -> ArchiveSpec {
        ArchiveSpec {
            kb_sha256: self.kb_sha256.clone(),
            kb_trust: self.kb_trust,
        }
    }
}

/// Wire representation of a QLG document.
#[derive(ValueEnum, Clone, Copy)]
enum Format {
    /// JSON document.
    #[value(alias = "qlg")]
    Json,
    /// Streaming NDJSON records.
    #[value(alias = "qlg-ndjson")]
    Ndjson,
}

impl From<Format> for DocumentFormat {
    fn from(value: Format) -> Self {
        match value {
            Format::Json => Self::Json,
            Format::Ndjson => Self::Ndjson,
        }
    }
}

/// Display format for inventory and explanation commands.
#[derive(ValueEnum, Clone, Copy)]
enum View {
    /// Human-readable text.
    Text,
    /// Structured JSON.
    Json,
}

/// Policy severity threshold flag value.
#[derive(ValueEnum, Clone, Copy)]
enum ThresholdArg {
    /// Reject disallowed and non-compliant uses.
    Disallowed,
    /// Also reject deprecated uses.
    Deprecated,
    /// Also reject rules requiring review.
    NeedsReview,
}

impl From<ThresholdArg> for Threshold {
    fn from(value: ThresholdArg) -> Self {
        match value {
            ThresholdArg::Disallowed => Self::Disallowed,
            ThresholdArg::Deprecated => Self::Deprecated,
            ThresholdArg::NeedsReview => Self::NeedsReview,
        }
    }
}

/// Interoperability export format.
#[derive(ValueEnum, Clone, Copy)]
enum ExportKind {
    /// SARIF 2.1.0 findings report.
    Sarif,
    /// CycloneDX CBOM report.
    Cbom,
}

/// CycloneDX CBOM specification version flag value.
#[derive(ValueEnum, Clone, Copy, Debug)]
enum CbomSpecArg {
    /// CycloneDX 1.6.
    #[value(name = "1.6")]
    V1_6,
    /// CycloneDX 1.7.
    #[value(name = "1.7")]
    V1_7,
}

impl From<CbomSpecArg> for CbomSpec {
    fn from(value: CbomSpecArg) -> Self {
        match value {
            CbomSpecArg::V1_6 => Self::V1_6,
            CbomSpecArg::V1_7 => Self::V1_7,
        }
    }
}

#[derive(Subcommand)]
enum KnowledgeCommand {
    /// Print KB identity, signature status, content counts and any archive verification evidence.
    Info(KnowledgeArgs),
    /// Verify an archive before copying it to a new, offline location.
    Import {
        /// KB archive file to verify and import.
        file: PathBuf,
        /// New destination path for the imported KB archive.
        #[arg(short = 'o', long)]
        out: PathBuf,
        /// Archive verification requirements.
        #[command(flatten)]
        archive: ArchiveArgs,
    },
    /// Verify an archive without installing it.
    Verify {
        /// KB archive file to verify.
        file: PathBuf,
        /// Archive verification requirements.
        #[command(flatten)]
        archive: ArchiveArgs,
    },
}

#[derive(Subcommand)]
enum Command {
    /// Scan Python, Go, JavaScript and TypeScript source files.
    Scan {
        /// Source file or directory to scan.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Knowledge base selection and trust options.
        #[command(flatten)]
        knowledge: KnowledgeArgs,
        /// Optional report destination.
        #[command(flatten)]
        output: Output,
        /// Output report format.
        #[arg(long, value_enum, default_value = "json")]
        format: Format,
        /// Evaluate the resulting report against a policy threshold (0 pass, 1 violation, 2 unknown, 3 runtime error, 64 usage error).
        #[arg(long, value_enum)]
        fail_on: Option<ThresholdArg>,
        /// Treat insufficient evidence as a violation when gating.
        #[arg(long, requires = "fail_on")]
        fail_on_unknown: bool,
    },
    /// List cryptographic operations or captured API calls.
    Inventory {
        /// Saved QLG input report.
        #[command(flatten)]
        input: Input,
        /// Optional output destination.
        #[command(flatten)]
        output: Output,
        /// Inventory projection view to display.
        #[arg(long, default_value = "operations")]
        view: InventoryView,
        /// Output format.
        #[arg(long, value_enum, default_value = "text")]
        format: View,
    },
    /// Explain an entity from a saved report, including associated evidence.
    Explain {
        /// Saved entity identifier to explain.
        id: String,
        /// Saved QLG input report.
        #[command(flatten)]
        input: Input,
        /// Optional output destination.
        #[command(flatten)]
        output: Output,
        /// Output format.
        #[arg(long, value_enum, default_value = "text")]
        format: View,
    },
    /// Apply the same KB's policy and manual guidance to a saved scan.
    Assess {
        /// Saved QLG input scan.
        #[command(flatten)]
        input: Input,
        /// Optional output destination.
        #[command(flatten)]
        output: Output,
        /// Knowledge base selection and trust options.
        #[command(flatten)]
        knowledge: KnowledgeArgs,
    },
    /// Compare two saved scans and record policy transitions.
    Diff {
        /// Baseline saved QLG JSON or NDJSON scan.
        #[arg(long)]
        base: PathBuf,
        /// Head saved QLG JSON or NDJSON scan.
        #[arg(long)]
        head: PathBuf,
        /// Optional output destination.
        #[command(flatten)]
        output: Output,
    },
    /// Gate a scan or diff (0 pass, 1 violation, 2 unknown, 3 runtime error, 64 usage error).
    Gate {
        /// Saved QLG input scan or diff.
        #[command(flatten)]
        input: Input,
        /// Minimum policy verdict treated as a violation.
        #[arg(long, value_enum, default_value = "disallowed")]
        fail_on: ThresholdArg,
        /// Treat insufficient evidence as a violation.
        #[arg(long)]
        fail_on_unknown: bool,
    },
    /// Convert a QLG report without changing its recorded facts or judgments.
    Convert {
        /// Saved QLG input report.
        #[command(flatten)]
        input: Input,
        /// Optional output destination.
        #[command(flatten)]
        output: Output,
        /// Target QLG wire format.
        #[arg(long, value_enum)]
        format: Format,
    },
    /// Validate QLG JSON or NDJSON schema, ordering and references.
    Validate {
        /// Saved QLG input report to validate.
        #[command(flatten)]
        input: Input,
    },
    /// Export SARIF or CycloneDX CBOM from a saved scan.
    Export {
        /// Interoperability format to generate.
        #[arg(value_enum)]
        format: ExportKind,
        /// Saved QLG input scan.
        #[command(flatten)]
        input: Input,
        /// Optional output destination.
        #[command(flatten)]
        output: Output,
        /// Optional path to write structured conversion loss entries as JSON.
        #[arg(long, value_name = "PATH")]
        loss_report: Option<PathBuf>,
        /// SARIF policy run scope (`combined`, `all`, or `<policy-id>`).
        /// Prefix a policy literally named `combined` or `all` with `policy:`.
        #[arg(long, default_value = "combined", value_name = "SCOPE")]
        sarif_policy: String,
        /// Include passing (`acceptable`, `best_practice`, `not_applicable`) verdicts in SARIF output.
        #[arg(long)]
        include_acceptable: bool,
        /// CycloneDX CBOM specification version (`1.6` or `1.7`).
        #[arg(long, value_enum, default_value_t = CbomSpecArg::V1_6)]
        cbom_spec: CbomSpecArg,
        /// Enable rich `qlens:*` properties in CycloneDX CBOM output.
        #[arg(long)]
        rich: bool,
        /// Include policy assessments as `qlens:verdict:*` properties in CycloneDX CBOM output.
        #[arg(long)]
        with_assessments: bool,
    },
    /// Inspect, verify or import a knowledge base.
    Kb {
        /// Knowledge base subcommand.
        #[command(subcommand)]
        command: KnowledgeCommand,
    },
    /// Print discovery limits, path classification rules and operator setting sources.
    Config,
}

/// Structured output emitted by `qlens config`.
#[derive(Serialize)]
struct ConfigSummary {
    limits: Limits,
    test_paths: &'static TestPathPatterns,
    overrides: Vec<String>,
    signed_archive_configured: bool,
    archive_configured: bool,
    archive_trust_configured: bool,
    archive_pin_configured: bool,
    archive_package_configured: bool,
    kb_extensions_configured: bool,
    kb_trust_issuer: String,
    kb_trust_subject: String,
    release_trust_issuer: String,
    release_trust_subject: String,
    kb_pq_trusted_keys_configured: bool,
    kb_pq_trusted_key_ids: Vec<String>,
    release_pq_trusted_keys_configured: bool,
    release_pq_trusted_key_ids: Vec<String>,
}

/// Parses a CLI `--sarif-policy` scope (`combined`, `all`, `policy:<id>`, or `<id>`).
fn parse_sarif_policy(raw: &str) -> Result<SarifPolicyScope, CliError> {
    if let Some(id) = raw.strip_prefix("policy:") {
        if id.is_empty() {
            return Err(CliError::Usage(
                "`--sarif-policy policy:<id>` requires a non-empty policy ID".to_owned(),
            ));
        }
        return Ok(SarifPolicyScope::Single(id.to_owned()));
    }
    match raw {
        "combined" => Ok(SarifPolicyScope::Combined),
        "all" => Ok(SarifPolicyScope::All),
        "" => Err(CliError::Usage(
            "`--sarif-policy` must not be empty".to_owned(),
        )),
        id => Ok(SarifPolicyScope::Single(id.to_owned())),
    }
}

fn write_json(out: &mut dyn Write, value: &impl Serialize) -> Result<()> {
    serde_json::to_writer_pretty(&mut *out, value)?;
    writeln!(out)?;
    Ok(())
}

fn report_err(err: ReportError) -> CliError {
    CliError::Failure(err.into())
}

fn print_status(outcome: GateOutcome, fail_on_unknown: bool) -> Status {
    eprintln!("gate: {outcome}");
    outcome.exit_code(fail_on_unknown)
}

/// Borrowed CLI parameters for the `export` subcommand.
struct ExportRequest<'a> {
    format: ExportKind,
    input: &'a Input,
    dest: &'a Output,
    loss_report: Option<&'a PathBuf>,
    sarif_policy: &'a str,
    include_acceptable: bool,
    cbom_spec: CbomSpecArg,
    rich: bool,
    with_assessments: bool,
}

/// Runs the `export` subcommand to emit SARIF 2.1.0 or CycloneDX CBOM output and optional loss data.
fn run_export(req: &ExportRequest<'_>) -> Result<(), CliError> {
    let doc = report::read(&req.input.input).map_err(report_err)?;
    if doc.header.kind != DocKind::Scan {
        return Err(CliError::Failure(anyhow!("export requires a scan")));
    }
    let (mut text, loss) = match req.format {
        ExportKind::Sarif => {
            let opts = SarifOptions {
                policy: parse_sarif_policy(req.sarif_policy)?,
                include_acceptable: req.include_acceptable,
                pretty: true,
            };
            export(&doc, Export::Sarif(&opts, None)).map_err(|err| CliError::Failure(err.into()))?
        }
        ExportKind::Cbom => {
            let opts = CbomOptions {
                spec: req.cbom_spec.into(),
                rich: req.rich,
                with_assessments: req.with_assessments,
            };
            export(&doc, Export::Cbom(&opts, None)).map_err(|err| CliError::Failure(err.into()))?
        }
    };
    if let Some(loss_path) = req.loss_report {
        let mut buf = Vec::new();
        write_json(&mut buf, &loss).map_err(CliError::Failure)?;
        emit_bytes(Some(loss_path.as_path()), &buf).map_err(report_err)?;
    }
    if !loss.entries.is_empty() {
        eprintln!(
            "export note: {} conversion loss item(s) recorded",
            loss.entries.len()
        );
    }
    text.push('\n');
    emit_bytes(req.dest.out.as_deref(), text.as_bytes()).map_err(report_err)
}

/// Prints resolved discovery limits, operator override keys, and trust configuration summary.
fn run_config() -> Result<(), CliError> {
    let archive = std::env::var_os(env::KB).is_some();
    let trust = std::env::var_os(env::KB_TRUST);
    let kb_identity = qlens_trust::SignerIdentity::kb_from_env()
        .map_err(|err| CliError::Usage(err.to_string()))?;
    let release_identity = qlens_trust::SignerIdentity::release_from_env()
        .map_err(|err| CliError::Usage(err.to_string()))?;
    let kb_pq_trust =
        qlens_trust::PqTrust::kb_from_env().map_err(|err| CliError::Usage(err.to_string()))?;
    let release_pq_trust =
        qlens_trust::PqTrust::release_from_env().map_err(|err| CliError::Usage(err.to_string()))?;
    let kb_pq_key_ids: Vec<String> = kb_pq_trust
        .trusted_keys
        .iter()
        .map(|k| k.key_id.clone())
        .collect();
    let release_pq_key_ids: Vec<String> = release_pq_trust
        .trusted_keys
        .iter()
        .map(|k| k.key_id.clone())
        .collect();
    let overrides = Limits::shipped_env_keys()?
        .into_iter()
        .chain(TestPathPatterns::shipped_env_keys().map(str::to_owned))
        .filter(|key| std::env::var_os(key).is_some())
        .collect();
    let config = ConfigSummary {
        limits: Limits::load()?,
        test_paths: TestPathPatterns::current(),
        overrides,
        signed_archive_configured: archive && trust.as_ref().is_some_and(|s| s == "signed"),
        archive_configured: archive,
        archive_trust_configured: trust.is_some(),
        archive_pin_configured: std::env::var_os(env::KB_SHA256).is_some(),
        archive_package_configured: std::env::var_os(env::KB_PACKAGE).is_some(),
        kb_extensions_configured: std::env::var_os(env::KB_EXTENSIONS).is_some(),
        kb_trust_issuer: kb_identity.issuer,
        kb_trust_subject: kb_identity.subject.as_pattern_str(),
        release_trust_issuer: release_identity.issuer,
        release_trust_subject: release_identity.subject.as_pattern_str(),
        kb_pq_trusted_keys_configured: !kb_pq_key_ids.is_empty(),
        kb_pq_trusted_key_ids: kb_pq_key_ids,
        release_pq_trusted_keys_configured: !release_pq_key_ids.is_empty(),
        release_pq_trusted_key_ids: release_pq_key_ids,
    };
    output(None, |out| {
        write_json(out, &config).map_err(ReportError::Other)
    })
    .map_err(report_err)
}

fn run(cli: &Cli) -> Result<Status, CliError> {
    match &cli.command {
        Command::Scan {
            path,
            knowledge,
            output: dest,
            format,
            fail_on,
            fail_on_unknown,
        } => {
            let kb = knowledge.spec().load()?;
            let limits = Limits::load()?;
            let doc = scan(path, &kb, &limits)?;
            if qlens_analysis_incomplete(&doc) {
                eprintln!("Incomplete scan. Consult the report diagnostics and coverage.");
            }
            emit(dest.out.as_deref(), &doc, (*format).into()).map_err(report_err)?;
            if let Some(threshold) = fail_on {
                return Ok(print_status(
                    gate(&doc, (*threshold).into()),
                    *fail_on_unknown,
                ));
            }
        }
        Command::Inventory {
            input,
            output: dest,
            view,
            format,
        } => {
            let doc = report::read(&input.input).map_err(report_err)?;
            let inventory = qlens_qlg::inventory(&doc, *view).map_err(|err| anyhow!(err))?;
            output(dest.out.as_deref(), |out| {
                let res = match format {
                    View::Text => render::inventory_text(&doc, &inventory, out),
                    View::Json => write_json(out, &inventory),
                };
                res.map_err(ReportError::Other)
            })
            .map_err(report_err)?;
        }
        Command::Explain {
            id,
            input,
            output: dest,
            format,
        } => {
            let doc = report::read(&input.input).map_err(report_err)?;
            let explanation = explain(&doc, id).map_err(|err| CliError::Failure(err.into()))?;
            output(dest.out.as_deref(), |out| {
                let res = match format {
                    View::Text => render::explanation_text(&explanation, out),
                    View::Json => write_json(out, &explanation),
                };
                res.map_err(ReportError::Other)
            })
            .map_err(report_err)?;
        }
        Command::Assess {
            input,
            output: dest,
            knowledge,
        } => {
            let mut doc = report::read(&input.input).map_err(report_err)?;
            let kb = knowledge.spec().load()?;
            assess(&mut doc, &kb)?;
            emit(dest.out.as_deref(), &doc, DocumentFormat::Json).map_err(report_err)?;
        }
        Command::Diff {
            base,
            head,
            output: dest,
        } => {
            let base_doc = report::read(base).map_err(report_err)?;
            let head_doc = report::read(head).map_err(report_err)?;
            let doc = compare(&base_doc, &head_doc).map_err(|err| CliError::Failure(err.into()))?;
            emit(dest.out.as_deref(), &doc, DocumentFormat::Json).map_err(report_err)?;
        }
        Command::Gate {
            input,
            fail_on,
            fail_on_unknown,
        } => {
            let doc = report::read(&input.input).map_err(report_err)?;
            return Ok(print_status(
                gate(&doc, (*fail_on).into()),
                *fail_on_unknown,
            ));
        }
        Command::Convert {
            input,
            output: dest,
            format,
        } => {
            let doc = report::read(&input.input).map_err(report_err)?;
            convert(doc, dest.out.as_deref(), (*format).into()).map_err(report_err)?;
        }
        Command::Validate { input } => {
            report::read(&input.input).map_err(report_err)?;
            eprintln!("Valid QLG");
        }
        Command::Export {
            format,
            input,
            output: dest,
            loss_report,
            sarif_policy,
            include_acceptable,
            cbom_spec,
            rich,
            with_assessments,
        } => {
            run_export(&ExportRequest {
                format: *format,
                input,
                dest,
                loss_report: loss_report.as_ref(),
                sarif_policy,
                include_acceptable: *include_acceptable,
                cbom_spec: *cbom_spec,
                rich: *rich,
                with_assessments: *with_assessments,
            })?;
        }
        Command::Kb { command } => {
            let kb = match command {
                KnowledgeCommand::Info(knowledge) => knowledge.spec().load()?,
                KnowledgeCommand::Verify { file, archive } => archive
                    .spec()
                    .for_file(file)?
                    .load(file, &[])
                    .map_err(|err| CliError::Failure(err.into()))?,
                KnowledgeCommand::Import { file, out, archive } => archive
                    .spec()
                    .for_file(file)?
                    .import_new(file, out)
                    .map_err(|err| CliError::Failure(err.into()))?,
            };
            output(None, |out| {
                write_json(out, &kb_info(&kb)).map_err(ReportError::Other)
            })
            .map_err(report_err)?;
        }
        Command::Config => run_config()?,
    }
    Ok(Status::Success)
}

fn qlens_analysis_incomplete(doc: &qlens_qlg::Document) -> bool {
    qlens_driver::scan::is_incomplete(doc)
}

/// Parse the process arguments and execute the requested command.
pub fn execute() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            return if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                Status::Success.into()
            } else {
                Status::Usage.into()
            };
        }
    };
    match run(&cli) {
        Ok(code) => code.into(),
        Err(err) => {
            eprintln!("qlens: {err:#}");
            err.status().into()
        }
    }
}
