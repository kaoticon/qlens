// Breadcrumb: crates/qlens-analysis/src/arg_bind.rs — Local qIR operand evidence.
//! Bind qIR operands to a selected model. Only catalogued strings and explicitly
//! modeled numeric parameters may leave the analysis as observed values.

use std::collections::{BTreeMap, BTreeSet};

use qlens_core::{Calg, Operation, ParamRole, ParamValue, UnresolvedReason, Value};
use qlens_ir::{Function, GlobalTarget, Inst, Language, Literal, Module, SymbolPath, ValueIdx};
use qlens_kb::{AliasResolution, Kb, ModelEntry, ModelParamSpec, WhenArgValue};

use crate::binding::resolve_imported_symbol;
use crate::site_emit::{
    hash_constructor, resolve_call_param_arg, resolve_spelling_for_language, SourceLineIndex,
};
use crate::when_arg::extract_arg_scalar;

pub(super) type Arguments = BTreeMap<ParamRole, Value<ParamValue>>;

#[derive(Default)]
pub(super) struct Binding {
    pub params: Arguments,
    pub algorithm: Option<Value<Calg>>,
    /// Literal evidence that contradicts an explicitly closed selector.
    pub invalid_selector: bool,
    /// A modeled descriptor operand, kept apart from scalar selectors.
    pub descriptor: Option<ValueIdx>,
}

fn resolve(
    kb: &Kb,
    lang: Language,
    spelling: &str,
    from_model: bool,
) -> (Value<Calg>, BTreeMap<String, ParamValue>) {
    // A URI supplied by source can carry arbitrary fields. Only trusted model
    // definitions can specify canonical identifiers.
    if !from_model && Calg::has_scheme(spelling.trim()) {
        return (
            missing(UnresolvedReason::PartiallyResolved),
            BTreeMap::new(),
        );
    }
    let resolved = match resolve_spelling_for_language(lang, spelling, kb) {
        AliasResolution::Resolved { calg, params, .. } => Some((calg, params)),
        AliasResolution::Pattern { candidates } => {
            return (
                Value::Unresolved {
                    reason: UnresolvedReason::MultipleValues,
                    candidates,
                },
                BTreeMap::new(),
            );
        }
        AliasResolution::Unknown => kb
            .algorithm(spelling)
            .and_then(|def| Calg::from_id(&def.id).ok())
            .map(|calg| (calg, BTreeMap::new())),
    };
    if let Some((calg, params)) = resolved {
        if kb.algorithm(calg.registry_id()).is_some() {
            return (
                Value::Resolved {
                    value: calg,
                    flows: vec![],
                },
                params,
            );
        }
    }
    (
        missing(UnresolvedReason::PartiallyResolved),
        BTreeMap::new(),
    )
}

fn missing<T>(reason: UnresolvedReason) -> Value<T> {
    Value::Unresolved {
        reason,
        candidates: Vec::new(),
    }
}

fn argument(
    spec: &ModelParamSpec,
    scalar: Option<&WhenArgValue>,
    algorithm: Option<&Calg>,
) -> Value<ParamValue> {
    let value = match spec.meaning.as_str() {
        ParamRole::ALGORITHM | ParamRole::TRANSFORMATION => {
            algorithm.map(|id| ParamValue::String(id.to_canonical()))
        }
        ParamRole::KEY_SIZE
        | ParamRole::ITERATIONS
        | ParamRole::MEMORY_COST
        | ParamRole::PARALLELISM
        | ParamRole::TAG_LENGTH
        | ParamRole::SECURITY_STRENGTH => match scalar {
            Some(WhenArgValue::Int(value)) => Some(ParamValue::Int(*value)),
            _ => None,
        },
        _ => match scalar {
            Some(WhenArgValue::String(s)) => spec.enum_map.get(s).cloned().map(ParamValue::String),
            _ => None,
        },
    };
    value.map_or_else(
        || missing(UnresolvedReason::RuntimeInput),
        |value| Value::Resolved {
            value,
            flows: vec![],
        },
    )
}

/// A frontend may represent a bare reference as a string. Preserve the
/// distinction between a lexical import and a literal before alias lookup.
/// A runtime reference with a known spelling is still a runtime value.
fn argument_evidence(
    module: &Module,
    func: &Function,
    lines: &SourceLineIndex<'_>,
    value: ValueIdx,
) -> (Option<WhenArgValue>, Option<SymbolPath>) {
    let inst = &func.values[value];
    let written = lines.slice_at(inst.span).map(str::trim);
    let is_shadowed = |name: &str| {
        let root = name.split_once('.').map_or(name, |(root, _)| root);
        func.params.iter().any(|p| p.name == root)
            || func.local_bindings.iter().any(|local| {
                local.name == root
                    && local.scope_span.byte_start <= inst.span.byte_start
                    && inst.span.byte_end <= local.scope_span.byte_end
            })
    };
    let symbol = match &inst.inst {
        Inst::GlobalRef(GlobalTarget::Symbol(symbol)) => {
            let sym = symbol.as_str();
            if module.language == Language::Python {
                if module.globals.iter().any(|g| g.name == *symbol) {
                    return (None, None);
                }
                if let Some(raw) = written {
                    if let Some(resolved) = resolve_imported_symbol(raw, &module.imports) {
                        if resolved == sym {
                            if is_shadowed(raw) {
                                return (None, None);
                            }
                            return (None, Some(SymbolPath::new(resolved)));
                        }
                    }
                }
            }
            sym
        }
        Inst::Const(Literal::Str(s)) if module.language == Language::Python => {
            let Some(raw) = written else {
                return (None, None);
            };
            // The lowerer may keep only the selector of a proven import.
            if raw != s && resolve_imported_symbol(raw, &module.imports).is_none() {
                return (extract_arg_scalar(value, func), None);
            }
            raw
        }
        _ => return (extract_arg_scalar(value, func), None),
    };
    if is_shadowed(symbol) {
        return (None, None);
    }
    let imported = resolve_imported_symbol(symbol, &module.imports).map(SymbolPath::new);
    (None, imported)
}

fn hash_argument(
    kb: &Kb,
    module: &Module,
    entry: &ModelEntry,
    imported: Option<&SymbolPath>,
    scalar: Option<&WhenArgValue>,
) -> Value<ParamValue> {
    let selected = match (imported, scalar) {
        (Some(symbol), _) => hash_constructor(kb, symbol, entry.library.ecosystem).or_else(|| {
            if module.language != Language::Python {
                return None;
            }
            let model = kb.model(&entry.model_id)?;
            let required = model.required_module.as_deref()?;
            let canonical = qlens_kb::kb::canonicalize_required_module_path(
                symbol.as_str(),
                required,
                &model.module_aliases,
            )?;
            hash_constructor(kb, &SymbolPath::new(canonical), entry.library.ecosystem)
        }),
        (None, Some(WhenArgValue::String(s))) => Some(s.as_str()),
        _ => None,
    };
    let Some(name) = selected else {
        return missing(UnresolvedReason::RuntimeInput);
    };
    let (resolved, _) = resolve(kb, module.language, name, imported.is_some());
    let Some(id) = resolved.known() else {
        return missing(UnresolvedReason::PartiallyResolved);
    };
    if !kb
        .algorithm(id.registry_id())
        .is_some_and(|def| def.operations.contains(&Operation::Hash))
    {
        return missing(UnresolvedReason::PartiallyResolved);
    }
    Value::Resolved {
        value: ParamValue::String(id.registry_id().to_owned()),
        flows: vec![],
    }
}

// qIR records all argument values in order. The Python named suffix additionally
// carries its keyword names. Validate that each source operand has exactly
// one destination before resolving values, so a keyword cannot bind twice.
fn slots(
    entry: &ModelEntry,
    args: &[ValueIdx],
    kwargs: &[(String, ValueIdx)],
) -> Option<BTreeSet<usize>> {
    let positional = args.len().checked_sub(kwargs.len())?;
    let mut used = BTreeSet::new();
    for index in 0..positional {
        let slot = entry.params.iter().position(|p| p.index == Some(index))?;
        used.insert(slot);
    }
    for ((key, arg), actual) in kwargs.iter().zip(&args[positional..]) {
        let slot = entry
            .params
            .iter()
            .position(|p| p.keyword.as_deref() == Some(key))?;
        if !used.insert(slot) || arg != actual {
            return None;
        }
    }
    if entry
        .params
        .iter()
        .enumerate()
        .any(|(i, p)| !p.optional && !used.contains(&i))
    {
        return None;
    }
    Some(used)
}

pub(super) fn bind(
    kb: &Kb,
    module: &Module,
    func: &Function,
    lines: &SourceLineIndex<'_>,
    entry: &ModelEntry,
    args: &[ValueIdx],
    kwargs: &[(String, ValueIdx)],
) -> Option<Binding> {
    // JavaScript lowers options-object properties into kwargs for field
    // predicates. They are metadata on positional operands, never additional
    // arguments or a suffix of the actual operands. Keep them available to
    // when_arg refinement, but bind exactly the source argument list here.
    let kwargs = match module.language {
        Language::JavaScript | Language::TypeScript => &[][..],
        _ => kwargs,
    };
    let used = slots(entry, args, kwargs)?;
    let mut params = BTreeMap::new();
    let mut algorithm = None;
    let mut invalid_selector = false;
    let mut descriptor = None;
    for slot in used {
        let spec = &entry.params[slot];
        let index = resolve_call_param_arg(args, kwargs, spec, slot)?;
        let (scalar, imported) = argument_evidence(module, func, lines, index);
        let selector = match &scalar {
            Some(WhenArgValue::String(value)) => Some(std::borrow::Cow::Borrowed(value.as_str())),
            Some(WhenArgValue::Int(value)) => Some(std::borrow::Cow::Owned(value.to_string())),
            _ => None,
        };
        let selected = selector.as_deref().and_then(|key| spec.enum_map.get(key));
        let invalid = spec.closed_enum
            && !spec.enum_map.is_empty()
            && selector.is_some()
            && selected.is_none();
        invalid_selector |= invalid;
        if matches!(
            spec.meaning,
            qlens_kb::ParamMeaning::Algorithm | qlens_kb::ParamMeaning::Transformation
        ) {
            if spec.kind == Some(qlens_kb::ValueKind::DescriptorObject) {
                descriptor = Some(index);
            }
            let (resolved_alg, alias_params) = match (&scalar, selected) {
                (_, Some(id)) => resolve(kb, module.language, id, true),
                (_, None) if invalid => (
                    missing(UnresolvedReason::PartiallyResolved),
                    BTreeMap::new(),
                ),
                (Some(WhenArgValue::String(name)), None) => {
                    resolve(kb, module.language, name, false)
                }
                _ => (missing(UnresolvedReason::RuntimeInput), BTreeMap::new()),
            };
            for (key, pv) in alias_params {
                if let Ok(role) = ParamRole::new(&key) {
                    params.entry(role).or_insert(Value::Resolved {
                        value: pv,
                        flows: vec![],
                    });
                }
            }
            algorithm = Some(resolved_alg);
        }
        let value = if spec.meaning == qlens_kb::ParamMeaning::Hash {
            hash_argument(kb, module, entry, imported.as_ref(), scalar.as_ref())
        } else {
            argument(
                spec,
                scalar.as_ref(),
                algorithm.as_ref().and_then(Value::known),
            )
        };
        params.insert(ParamRole::from(spec.meaning), value);
    }
    if algorithm.is_none() {
        let resolve_implies = |imp: &qlens_kb::Implies| -> Value<Calg> {
            let value = imp.calg().clone();
            if kb.algorithm(value.registry_id()).is_some() {
                Value::Resolved {
                    value,
                    flows: vec![],
                }
            } else {
                missing(UnresolvedReason::PartiallyResolved)
            }
        };
        if let Some(id) = &entry.implies {
            let resolved_alg = resolve_implies(id);
            if resolved_alg.known().is_some() {
                for (key, pv) in id.params() {
                    if let Ok(role) = ParamRole::new(key) {
                        params.entry(role).or_insert(Value::Resolved {
                            value: pv.clone(),
                            flows: vec![],
                        });
                    }
                }
            }
            algorithm = Some(resolved_alg);
        } else if !entry.implies_any.is_empty() {
            let candidates = entry
                .implies_any
                .iter()
                .filter_map(|s| resolve_implies(s).known().cloned())
                .collect();
            algorithm = Some(Value::Unresolved {
                reason: UnresolvedReason::MultipleValues,
                candidates,
            });
        }
    }
    Some(Binding {
        params,
        algorithm,
        invalid_selector,
        descriptor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Frontend;
    use qlens_core::{ClassifiedFile, FileKind, Origin, RepoPath, Symbols};
    use qlens_frontend_js::JsFrontend;
    use qlens_frontend_python::PythonFrontend;

    fn invocation(frontend: &dyn Frontend, path: &str, bytes: &[u8]) -> Module {
        let file = ClassifiedFile::new(
            RepoPath::new(path).unwrap(),
            FileKind::from_path(path),
            Origin::FirstParty,
            bytes,
        );
        frontend
            .lower(&file, bytes, &Symbols::new())
            .unwrap()
            .module
    }

    #[test]
    fn expressions_are_not_single_string_literals() {
        let module = invocation(
            &JsFrontend::new(),
            "expressions.js",
            b"function select(input, b) { use( 'direct' , 'a' + 'b', `a${b}`, input); }",
        );
        let (function, args) = module
            .functions
            .iter()
            .find_map(|f| {
                f.values.iter().find_map(|v| match &v.inst {
                    Inst::Call { args, .. } if args.len() == 4 => Some((f, args)),
                    _ => None,
                })
            })
            .unwrap();
        assert_eq!(
            extract_arg_scalar(args[0], function),
            Some(WhenArgValue::String("direct".into()))
        );
        for &value in &args[1..] {
            assert_eq!(extract_arg_scalar(value, function), None);
        }
    }

    #[test]
    fn comparisons_do_not_bind_keywords() {
        let module = invocation(
            &PythonFrontend::new(),
            "keywords.py",
            b"invoke(choice == expected, 'a=b', choice = 'text')\n",
        );
        let (function, args, kwargs) = module
            .functions
            .iter()
            .find_map(|f| {
                f.values.iter().find_map(|v| match &v.inst {
                    Inst::Call { args, kwargs, .. } if args.len() == 3 => Some((f, args, kwargs)),
                    _ => None,
                })
            })
            .unwrap();
        assert_eq!(kwargs, &[("choice".to_owned(), args[2])]);
        assert_eq!(
            extract_arg_scalar(args[2], function),
            Some(WhenArgValue::String("text".into()))
        );
    }
}
