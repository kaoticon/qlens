// Breadcrumb: crates/qlens-cli/src/render.rs
//! Human-readable rendering for inventory projections and typed explanations.

use std::io::Write;

use anyhow::Result;
use qlens_driver::explain::Explanation;
use qlens_qlg::presentation::EvidenceIndex;
use qlens_qlg::{Document, Inventory, InventoryView};

/// Render a human-readable operation or call inventory including coverage metadata.
///
/// # Errors
/// Propagates output write failures.
pub fn inventory_text(
    doc: &Document,
    projection: &Inventory<'_>,
    out: &mut dyn Write,
) -> Result<()> {
    let index = EvidenceIndex::new(doc);
    let coverage = projection
        .coverage
        .map_or("unavailable", |c| c.status.as_str());
    writeln!(
        out,
        "Coverage {coverage} | {} operations | {} calls | {} configurations",
        projection.totals.operations,
        projection.totals.call_sites,
        projection.totals.configurations
    )?;
    if let Some(coverage) = projection.coverage {
        for reason in &coverage.reasons {
            writeln!(out, "  {}", reason.escape_debug())?;
        }
    }
    match projection.view {
        InventoryView::Operations => {
            for record in &projection.operations {
                writeln!(
                    out,
                    "{}  {}",
                    record.usage.id,
                    index.usage_label(record.usage.id).escape_debug()
                )?;
            }
            for record in &projection.configurations {
                writeln!(
                    out,
                    "{}  {}",
                    record.configuration.id,
                    index.site_label(record.anchor_site.id).escape_debug()
                )?;
            }
        }
        InventoryView::Calls => {
            for record in &projection.calls {
                writeln!(
                    out,
                    "{}  {}  {}",
                    record.site.id,
                    index.site_label(record.site.id).escape_debug(),
                    serde_json::to_string(record.api_call)?
                )?;
            }
        }
    }
    Ok(())
}

/// Render a concise explanation from a typed [`Explanation`] without expanding excerpts.
///
/// # Errors
/// Propagates output write or serialization failures.
pub fn explanation_text(explanation: &Explanation, out: &mut dyn Write) -> Result<()> {
    writeln!(
        out,
        "{}  {}",
        explanation.id.escape_debug(),
        explanation.explanation.escape_debug()
    )?;
    for op in &explanation.operations {
        for evidence in &op.evidence {
            write!(
                out,
                "  Evidence {}  {}",
                evidence.id.to_canonical_string().escape_debug(),
                evidence.kind.as_str().escape_debug()
            )?;
            if let Some(model) = &evidence.model {
                write!(out, "  {}", serde_json::to_string(model)?)?;
            }
            writeln!(out)?;
        }
    }
    for assessment in &explanation.assessments {
        writeln!(
            out,
            "  {}  {}",
            assessment.verdict.as_str().escape_debug(),
            assessment.rule.escape_debug()
        )?;
        if let Some(reason) = &assessment.rationale {
            writeln!(out, "    {}", reason.escape_debug())?;
        }
    }
    for plan in &explanation.guidance {
        writeln!(
            out,
            "  {} / {}  {}",
            plan.recipe.escape_debug(),
            plan.strategy.escape_debug(),
            plan.safety.as_str().escape_debug()
        )?;
        for step in &plan.steps {
            writeln!(out, "    - {}", step.escape_debug())?;
        }
    }
    Ok(())
}
