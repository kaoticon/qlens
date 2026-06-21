// Breadcrumb: crates/qlens-analysis/src/kb_index.rs — Local lookup by type and constructor.
//! Indices shared by call and constructor resolution.

use qlens_kb::{ApiModel, Kb, TypeModel};
use std::collections::HashMap;

/// A reusable index over a single loaded knowledge base.
#[derive(Debug)]
pub struct KbAnalysisIndex<'kb> {
    /// `(model, type_model)` pairs keyed by exact type key across `model.types`.
    type_models_by_name: HashMap<&'kb str, Vec<(&'kb ApiModel, &'kb TypeModel)>>,
}

impl<'kb> KbAnalysisIndex<'kb> {
    /// Index model entries and retain declaration order for matching.
    #[must_use]
    pub fn new(kb: &'kb Kb) -> Self {
        let mut type_models_by_name: HashMap<&'kb str, Vec<(&'kb ApiModel, &'kb TypeModel)>> =
            HashMap::new();
        for model in kb.all_models() {
            for (tname, tm) in &model.types {
                let tname_str = tname.as_str();
                type_models_by_name
                    .entry(tname_str)
                    .or_default()
                    .push((model, tm));
            }
        }
        Self {
            type_models_by_name,
        }
    }

    /// Returns all `(model, type_model)` pairs declaring exact `name` in canonical model order.
    #[inline]
    pub fn type_models(&self, name: &str) -> &[(&'kb ApiModel, &'kb TypeModel)] {
        self.type_models_by_name
            .get(name)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}
