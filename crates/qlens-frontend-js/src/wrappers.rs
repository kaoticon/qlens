// Breadcrumb: crates/qlens-frontend-js/src/wrappers.rs — Source locations in local forwarding chains.
//! Inspect the lexical evidence attached to a lowered JavaScript or
//! TypeScript module without resolving or guessing its package ownership.

use qlens_core::Span;
use qlens_ir::Module;
use serde::Serialize;

/// Half-open byte range within the source module. The interned file symbol
/// cannot be compared across independent lowering threads.
pub type Bytes = [u32; 2];

/// Extract source coordinates without the process-local file symbol.
#[must_use]
pub fn bytes(span: Span) -> Bytes {
    [span.byte_start, span.byte_end]
}

/// Argument of an inner invocation, in original source order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ForwardArgument {
    /// Expression supplied to the inner call.
    pub expression: Bytes,
    /// Zero-based formal parameter of the outer function, if forwarded.
    pub parameter: Option<u32>,
    /// Lexical declaration of a captured or imported value.
    pub declaration: Option<Bytes>,
}

/// An immutable local function forwarding to an inner call. This proof
/// includes no source excerpts, provider names, or inferred algorithm.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Wrapper {
    /// Declared identifier of the forwarding function.
    pub declaration: Bytes,
    /// Return statement or expression body carrying the inner call.
    pub returned: Bytes,
    /// Guards on the invocation path.
    pub conditions: Vec<Bytes>,
    /// Locally bound invocations of this declaration, in source order.
    pub callers: Vec<Bytes>,
    /// Inner call arguments in invocation order.
    pub arguments: Vec<ForwardArgument>,
}

/// Relate a returned invocation to callers through the declaration identified
/// by the frontend. Name equality cannot connect two distinct lexical bindings.
#[must_use]
pub fn wrapper_origins(module: &Module, span: Span) -> Vec<Wrapper> {
    let mut origins = Vec::new();
    let Some(js) = module.ext.js.as_ref() else {
        return origins;
    };
    for summary in &js.summaries {
        for fact in summary.forwarded.iter().filter(|f| f.call == span) {
            let mut callers: Vec<_> = js
                .calls
                .iter()
                .filter(|binding| binding.function == Some(summary.declaration))
                .map(|binding| bytes(binding.call))
                .collect();
            if callers.is_empty() {
                continue;
            }
            callers.sort_unstable();
            origins.push(Wrapper {
                declaration: bytes(summary.declaration),
                returned: bytes(fact.returned),
                conditions: fact.conditions.iter().copied().map(bytes).collect(),
                callers,
                arguments: fact
                    .arguments
                    .iter()
                    .map(|arg| ForwardArgument {
                        expression: bytes(arg.expression),
                        parameter: arg.parameter,
                        declaration: arg.declaration.map(bytes),
                    })
                    .collect(),
            });
        }
    }
    origins.sort_by_key(|entry| (entry.declaration, entry.returned));
    origins
}
