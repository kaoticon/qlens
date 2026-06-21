// Breadcrumb: crates/qlens-frontend-go/src/lower/evidence.rs — Optional Go evidence.
//! Record additional bindings against original SSA instructions. Apply them only
//! to an independent workspace view, after the direct graph passes validation.

use std::collections::{BTreeMap, BTreeSet};

use qlens_core::RepoPath;
use qlens_frontend_common::FrontendError;
use qlens_ir::{
    validate, BinaryOp, CallTarget, Function, GlobalTarget, Inst, InstData, OpaqueKind, SymbolPath,
    TypeRef, ValueIdx, VarKey,
};
use tree_sitter::Node;

use super::{
    go_import_matches_local_pkg, is_non_trivial_go_type, normalize_go_callee, FileLowerCtx,
    FnLowerCtx,
};

/// Temporary declarations for a function. Unused type hints require no second view.
#[derive(Default)]
pub(super) struct Evidence {
    pub(super) changes: Changes,
    pub(super) types: BTreeMap<ValueIdx, String>,
    pub(super) strings: BTreeSet<ValueIdx>,
    returns: BTreeMap<ValueIdx, Vec<Option<String>>>,
    slots: BTreeMap<VarKey, (ValueIdx, usize)>,
}

impl Evidence {
    // Without the signature the local graph can reuse the first result.
    // Track extra return slots by lexical binding, never by the aliased value alone.
    pub(super) fn bind_slot(&mut self, key: VarKey, call: ValueIdx, slot: usize) {
        if self
            .returns
            .get(&call)
            .is_some_and(|values| values.len() > slot)
        {
            self.slots.insert(key, (call, slot));
        }
    }

    pub(super) fn unbind_slot(&mut self, key: VarKey) {
        self.slots.remove(&key);
    }

    pub(super) fn replace(&mut self, index: ValueIdx, inst: Inst) {
        // Symbolic constants may encode numbers as text. Only a source read
        // establishes a string result, just as in file-local lowering.
        if matches!(
            inst,
            Inst::GlobalRef(GlobalTarget::Env(_) | GlobalTarget::Config(_))
        ) {
            self.strings.insert(index);
        }
        self.changes.values.insert(index, inst);
    }

    pub(super) fn set_type(&mut self, index: ValueIdx, ty: &str) {
        if is_non_trivial_go_type(ty) {
            self.types.insert(index, ty.to_owned());
        }
    }
}

pub(super) enum Receiver {
    Typed(String),
    Slot(String),
    Global(SymbolPath, String),
}

impl Receiver {
    fn ty(&self) -> &str {
        match self {
            Self::Typed(ty) | Self::Slot(ty) | Self::Global(_, ty) => ty,
        }
    }
}

#[derive(Default)]
pub(super) struct Changes {
    values: BTreeMap<ValueIdx, Inst>,
    pub(super) targets: BTreeMap<ValueIdx, CallTarget>,
    pub(super) receivers: BTreeMap<ValueIdx, Receiver>,
    pub(super) concatenations: BTreeMap<ValueIdx, Vec<ValueIdx>>,
}

impl Changes {
    pub(super) fn is_empty(&self) -> bool {
        self.values.is_empty()
            && self.targets.is_empty()
            && self.receivers.is_empty()
            && self.concatenations.is_empty()
    }

    /// Remaps all recorded pre-compaction [`ValueIdx`] keys and operands using `remap` from
    /// [`qlens_frontend_common::lowering::LoweringCursor::finish_with_remap`]. Entries whose key
    /// or operand was eliminated during compaction are dropped.
    pub(super) fn remap(&mut self, remap: &[Option<ValueIdx>]) {
        let map_val = |v: ValueIdx| remap.get(v.index()).copied().flatten();
        let old_values = std::mem::take(&mut self.values);
        for (idx, mut inst) in old_values {
            let Some(new_idx) = map_val(idx) else {
                continue;
            };
            let mut valid = true;
            inst.visit_operands_mut(|op| {
                if let Some(mapped) = map_val(*op) {
                    *op = mapped;
                } else {
                    valid = false;
                }
            });
            if valid {
                self.values.insert(new_idx, inst);
            }
        }
        let old_targets = std::mem::take(&mut self.targets);
        for (idx, hint) in old_targets {
            if let Some(new_idx) = map_val(idx) {
                self.targets.insert(new_idx, hint);
            }
        }
        let old_receivers = std::mem::take(&mut self.receivers);
        for (idx, recv) in old_receivers {
            if let Some(new_idx) = map_val(idx) {
                self.receivers.insert(new_idx, recv);
            }
        }
        let old_concats = std::mem::take(&mut self.concatenations);
        for (idx, parts) in old_concats {
            let Some(new_idx) = map_val(idx) else {
                continue;
            };
            let mapped_parts: Option<Vec<ValueIdx>> = parts.into_iter().map(map_val).collect();
            if let Some(parts) = mapped_parts {
                self.concatenations.insert(new_idx, parts);
            }
        }
    }

    pub(super) fn apply(
        self,
        function: &mut Function,
        file: &RepoPath,
    ) -> Result<(), FrontendError> {
        let invalid = |reason: &str| FrontendError::InvalidIr {
            file: file.as_str().to_owned(),
            reason: format!("Go evidence in {}: {reason}", function.name.as_str()),
        };
        for (index, inst) in self.values {
            function.values[index].inst = inst;
        }
        for (index, parts) in self.concatenations {
            let inst = &mut function.values[index].inst;
            let Inst::BinOp {
                op: BinaryOp::Add, ..
            } = inst
            else {
                return Err(invalid("missing operands for string addition"));
            };
            *inst = Inst::Concat(parts);
        }
        for (index, hint) in self.targets {
            let Inst::Call { target, .. } = &mut function.values[index].inst else {
                return Err(invalid("target without call"));
            };
            *target = hint;
        }

        // Keep the original value indices. A typed use is additional evidence,
        // so it belongs immediately before its consumer, never at the definition.
        let mut receivers = self.receivers;
        if !receivers.is_empty() {
            for block in &mut function.blocks {
                let mut ordered = Vec::with_capacity(block.insts.len());
                for &instruction in &block.insts {
                    let index = instruction.to_value();
                    if let Some(receiver) = receivers.remove(&index) {
                        let source = &function.values[index];
                        let span = source.span;
                        let base = match source.inst {
                            Inst::Call { recv, .. } => recv,
                            Inst::Load { base, .. } => Some(base),
                            _ => return Err(invalid("type without a receiver")),
                        };
                        let mut before = |inst| {
                            let value = function.values.push(InstData {
                                inst,
                                span,
                                conditional: None,
                            });
                            ordered.push(value.to_inst());
                            value
                        };
                        let (raw, ty) = match receiver {
                            Receiver::Global(symbol, ty) => {
                                (before(Inst::GlobalRef(GlobalTarget::Symbol(symbol))), ty)
                            }
                            Receiver::Typed(ty) => {
                                let base = base.ok_or_else(|| invalid("missing receiver"))?;
                                (base, ty)
                            }
                            Receiver::Slot(ty) => {
                                let call = base.ok_or_else(|| invalid("missing return value"))?;
                                (
                                    before(Inst::Opaque {
                                        kind: OpaqueKind::MultiReturnSlot,
                                        label: None,
                                        args: vec![call],
                                    }),
                                    ty,
                                )
                            }
                        };
                        let typed = before(Inst::Cast {
                            value: raw,
                            ty: TypeRef::new(ty),
                        });
                        match &mut function.values[index].inst {
                            Inst::Call { recv, .. } => *recv = Some(typed),
                            Inst::Load { base, .. } => *base = typed,
                            _ => return Err(invalid("unbound receiver")),
                        }
                    }
                    ordered.push(instruction);
                }
                block.insts = ordered;
                if receivers.is_empty() {
                    break;
                }
            }
            if !receivers.is_empty() {
                return Err(invalid("missing receiver instruction"));
            }
        }
        validate(function).map_err(|errors| invalid(&format!("{errors:?}")))
    }
}

impl<'a> FnLowerCtx<'a> {
    pub(super) fn workspace_global(&self, name: &str) -> Option<(SymbolPath, &'a str)> {
        let index = self.file_ctx.workspace?.lookup?;
        if self
            .file_ctx
            .imports
            .iter()
            .any(|import| go_import_matches_local_pkg(import, name))
        {
            return None;
        }
        let qualified = self.file_ctx.qualify_go_type_name(name);
        let ty = index
            .resolve_global_type(&qualified)
            .or_else(|| index.resolve_global_type(name))
            .filter(|ty| is_non_trivial_go_type(ty))?;
        Some((SymbolPath::new(qualified), ty))
    }

    pub(super) fn workspace_receiver(
        &self,
        callee: Node<'_>,
        receiver: Option<ValueIdx>,
    ) -> Option<Receiver> {
        let hints = self.file_ctx.workspace?;
        if let Some(value) = receiver {
            if !self.evidence.slots.is_empty() {
                if let Some(id) = callee
                    .child_by_field_name("operand")
                    .filter(|op| op.kind() == "identifier")
                {
                    let name = self.file_ctx.src[id.byte_range()].trim();
                    if let Some(&(call, slot)) = self
                        .lookup_var(name)
                        .and_then(|var| self.evidence.slots.get(&var))
                    {
                        if call == value {
                            return self
                                .evidence
                                .returns
                                .get(&call)?
                                .get(slot)?
                                .as_deref()
                                .filter(|ty| is_non_trivial_go_type(ty))
                                .map(|ty| Receiver::Slot(ty.to_owned()));
                        }
                    }
                }
            }
            return self
                .evidence
                .types
                .get(&value)
                .cloned()
                .map(Receiver::Typed);
        }
        let index = hints.lookup?;
        let operand = callee.child_by_field_name("operand")?;
        let name = normalize_go_callee(&self.file_ctx.src[operand.byte_range()]);
        if operand.kind() == "identifier" {
            let (symbol, ty) = self.workspace_global(&name)?;
            return Some(Receiver::Global(symbol, ty.to_owned()));
        }
        let (symbol, _) = self.file_ctx.resolve_package_selector(&name);
        let ty = index
            .resolve_global_type(&symbol)
            .filter(|ty| is_non_trivial_go_type(ty))?;
        Some(Receiver::Global(SymbolPath::new(symbol), ty.to_owned()))
    }

    pub(super) fn record_workspace_returns(
        &mut self,
        call: ValueIdx,
        text: &str,
        callee: Node<'_>,
        receiver: Option<ValueIdx>,
        added: Option<&Receiver>,
    ) {
        let Some(hints) = self.file_ctx.workspace else {
            return;
        };
        if hints.kb.is_none() && hints.lookup.is_none() {
            return;
        }
        let key = if let Some(owner) = added
            .map(Receiver::ty)
            .or_else(|| receiver.and_then(|v| self.val_types.get(&v).map(String::as_str)))
        {
            let method = callee
                .child_by_field_name("field")
                .map(|field| self.file_ctx.src[field.byte_range()].trim())
                .unwrap_or_else(|| text.rsplit('.').next().unwrap_or(text));
            format!("{owner}.{method}")
        } else if receiver.is_some() {
            return;
        } else if text.contains('.') {
            let (qualified, package) = self.file_ctx.resolve_package_selector(text);
            if package.is_none() {
                return;
            }
            qualified
        } else {
            self.file_ctx.qualify_go_type_name(text)
        };
        let returned = self
            .file_ctx
            .resolve_fn_returns(&key)
            .or_else(|| hints.lookup.and_then(|idx| idx.resolve_fn_returns(&key)))
            .map(<[Option<String>]>::to_vec)
            .or_else(|| FileLowerCtx::resolve_kb_return_slots(hints.kb, &key));
        if let Some(slots) = returned {
            if let Some(Some(ty)) = slots.first() {
                self.evidence.set_type(call, ty);
            }
            if slots.len() > 1 {
                self.evidence.returns.insert(call, slots);
            }
        }
    }
}
