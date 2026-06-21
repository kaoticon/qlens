// Breadcrumb: crates/qlens-kb/src/kb/query/policies.rs — Policy pack and remediation recipe queries.
//! Policy pack and remediation recipe query methods on [`Kb`].

use qlens_core::ProfileTargetKind;

use crate::model::{PolicyPackDef, RecipeDef};

use super::super::Kb;

impl Kb {
    /// Looks up a policy pack bundled inside the KB (`nist-ir-8547`, `qlens-hygiene`, ...).
    #[must_use]
    pub fn policy_pack(&self, id: &str) -> Option<&PolicyPackDef> {
        self.inner.policy_packs.get(id)
    }

    /// Returns all bundled policy packs sorted by ID.
    pub fn policy_packs(&self) -> impl Iterator<Item = &PolicyPackDef> {
        self.inner.policy_packs.values()
    }

    /// Looks up a remediation recipe by ID (`pke-to-mlkem`, `sig-to-mldsa`).
    #[must_use]
    pub fn recipe(&self, id: &str) -> Option<&RecipeDef> {
        self.inner.recipes.get(id)
    }

    /// Iterates every remediation recipe loaded from `recipes/*` in recipe-id order.
    pub fn recipes(&self) -> impl Iterator<Item = &RecipeDef> {
        self.inner.recipes.values()
    }

    /// Returns all recipes whose `applies_to.profile_kinds` includes `kind`, in recipe-id order.
    pub fn recipes_for_profile_kind(
        &self,
        kind: ProfileTargetKind,
    ) -> impl Iterator<Item = &RecipeDef> {
        self.inner
            .recipes
            .values()
            .filter(move |recipe| recipe.supports_profile_kind(kind))
    }
}
