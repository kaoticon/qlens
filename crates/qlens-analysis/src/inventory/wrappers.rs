// Breadcrumb: crates/qlens-analysis/src/inventory/wrappers.rs — Local invocation provenance.
//! Preserve declaration and argument links on the modeled inner call. The
//! outer use is a distinct source position, not a second provider match.

use qlens_core::{DetailValue, Span};
use qlens_frontend_js::wrappers::{bytes, wrapper_origins, Bytes, ForwardArgument, Wrapper};
use qlens_ir::Module;
use qlens_qlg::Evidence;

fn location(span: Bytes) -> DetailValue {
    DetailValue::Array(
        span.into_iter()
            .map(|n| DetailValue::Uint(u64::from(n)))
            .collect(),
    )
}

fn argument(arg: &ForwardArgument) -> DetailValue {
    let mut fields =
        std::collections::BTreeMap::from([("expression".to_owned(), location(arg.expression))]);
    if let Some(index) = arg.parameter {
        fields.insert("parameter".to_owned(), DetailValue::Uint(u64::from(index)));
    }
    if let Some(span) = arg.declaration {
        fields.insert("declaration".to_owned(), location(span));
    }
    DetailValue::Object(fields)
}

fn details(wrapper: Wrapper) -> DetailValue {
    DetailValue::Object(
        [
            ("declaration".to_owned(), location(wrapper.declaration)),
            ("returned".to_owned(), location(wrapper.returned)),
            (
                "conditions".to_owned(),
                DetailValue::Array(wrapper.conditions.into_iter().map(location).collect()),
            ),
            (
                "callers".to_owned(),
                DetailValue::Array(wrapper.callers.into_iter().map(location).collect()),
            ),
            (
                "arguments".to_owned(),
                DetailValue::Array(wrapper.arguments.iter().map(argument).collect()),
            ),
        ]
        .into(),
    )
}

/// Require a unique lexical proof at this exact use and the same path
/// on the function summary. A type assertion or target spelling is insufficient.
pub(super) fn receiver(module: &Module, span: Span) -> Option<Span> {
    let js = module.ext.js.as_ref()?;
    let mut proofs = js.receivers.iter().filter(|proof| proof.call == span);
    let proof = proofs.next()?;
    if proofs.next().is_some() || proof.path.is_empty() {
        return None;
    }
    let mut summaries = js
        .summaries
        .iter()
        .filter(|s| s.declaration == proof.declaration);
    let summary = summaries.next()?;
    (summaries.next().is_none() && summary.receiver.as_ref() == Some(&proof.path))
        .then_some(proof.declaration)
}

pub(super) fn attach(module: &Module, span: Span, evidence: &mut Evidence) {
    if let Some(declaration) = receiver(module, span) {
        evidence.detail.insert(
            "receiver_declaration".to_owned(),
            location(bytes(declaration)),
        );
    }
    let origins = wrapper_origins(module, span);
    if !origins.is_empty() {
        evidence.detail.insert(
            "local_wrappers".to_owned(),
            DetailValue::Array(origins.into_iter().map(details).collect()),
        );
    }
}
