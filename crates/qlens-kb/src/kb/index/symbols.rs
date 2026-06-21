// Breadcrumb: crates/qlens-kb/src/kb/index/symbols.rs — API model symbol, sink, and static owner indexing.
//! Indexes API model entries, sinks, C arity contracts, and static symbol owners.

use std::collections::{BTreeMap, HashSet};

use crate::model::{
    ApiModel, CallLifecycle, Implies, ModelCallKind, ModelEntry, ModelId, ReturnSpec, SinkDef,
    TypeModel,
};

use super::{FixedHashBuilder, FxMap};

/// Indexes sink and source definitions by exact symbol, wildcard stem, and bare stem.
pub(super) fn index_sinks(sinks: &[SinkDef]) -> FxMap<String, Vec<SinkDef>> {
    let mut sinks_by_symbol: FxMap<String, Vec<SinkDef>> = FxMap::default();
    for sink in sinks {
        for sym in &sink.symbols {
            sinks_by_symbol
                .entry(sym.clone())
                .or_default()
                .push(sink.clone());
            if let Some(stem) = wildcard_symbol_stem(sym) {
                if stem != *sym {
                    sinks_by_symbol.entry(stem).or_default().push(sink.clone());
                }
            }
            let paren_stem = sym.split('(').next().unwrap_or(sym).trim();
            if !paren_stem.is_empty() && paren_stem != sym.as_str() {
                let entry = sinks_by_symbol.entry(paren_stem.to_owned()).or_default();
                if !entry.iter().any(|s| s.id == sink.id) {
                    entry.push(sink.clone());
                }
            }
        }
    }
    sinks_by_symbol
}

/// Collects every exact type name declared across all loaded API models.
pub(super) fn collect_model_type_names(
    models: &BTreeMap<ModelId, ApiModel>,
) -> HashSet<String, FixedHashBuilder> {
    models
        .values()
        .flat_map(|model| model.types.keys().cloned())
        .collect()
}

/// A neutral data helper alone cannot establish that other calls on the
/// same package need crypto models. Any direct evidence overrides this.
fn is_forwarding_helper(entry: &ModelEntry, models: &BTreeMap<ModelId, ApiModel>) -> bool {
    let Some(function) = models
        .get(&entry.model_id)
        .and_then(|model| model.functions.get(&entry.call_name))
    else {
        return false;
    };
    entry.call_kind == ModelCallKind::Function
        && entry.lifecycle == Some(CallLifecycle::Unknown)
        && entry.operation.is_none()
        && entry.implies.is_none()
        && entry.implies_any.is_empty()
        && entry.params.is_empty()
        && entry.when_arg.is_empty()
        && !function.return_consumers.is_empty()
        && function
            .return_consumers
            .values()
            .all(|consumer| consumer.operation == qlens_core::Operation::Unknown)
}

/// Collects qualified type names and static owner stems (`Outer.Inner` / `Outer$Inner`)
/// from all loaded KB models and sinks for frontend static-qualifier disambiguation.
pub(super) fn collect_static_symbol_owners(
    models: &BTreeMap<ModelId, ApiModel>,
    models_by_symbol: &FxMap<String, Vec<ModelEntry>>,
    sinks_by_symbol: &FxMap<String, Vec<SinkDef>>,
) -> FxMap<String, bool> {
    let mut owners = FxMap::default();
    let mut insert_owner = |raw: &str, direct: bool| {
        if raw.is_empty() {
            return;
        }
        *owners.entry(raw.to_owned()).or_default() |= direct;
        if raw.contains('$') {
            *owners.entry(raw.replace('$', ".")).or_default() |= direct;
        }
    };
    for model in models.values() {
        for type_name in model.types.keys() {
            insert_owner(type_name, true);
        }
    }
    for sym in models_by_symbol.keys().chain(sinks_by_symbol.keys()) {
        let bare = sym.split('(').next().unwrap_or(sym).trim();
        if let Some((owner, _)) = bare.rsplit_once('.').or_else(|| bare.rsplit_once("::")) {
            let direct = sinks_by_symbol.contains_key(sym)
                || models_by_symbol.get(sym).is_none_or(|entries| {
                    entries.is_empty()
                        || entries
                            .iter()
                            .any(|entry| !is_forwarding_helper(entry, models))
                });
            insert_owner(owner.trim(), direct);
        }
    }
    owners
}

/// Indexes a direct symbol implication (`implies` or `implies_any`) under both its exact pattern
/// and any bare `(*)` stem.
fn index_symbol_implication(
    model: &ApiModel,
    sym: &str,
    implies: Option<Implies>,
    implies_any: Vec<Implies>,
    index: &mut FxMap<String, Vec<ModelEntry>>,
) {
    let mut entry = ModelEntry {
        model_id: model.model.clone(),
        library: model.library.clone(),
        type_name: None,
        call_name: sym.to_owned(),
        call_kind: ModelCallKind::Function,
        symbol_pattern: sym.to_owned(),
        params: Vec::new(),
        returns: None,
        returns_spec: None,
        selector: None,
        operation: None,
        implies,
        implies_any,
        lifecycle: None,
        when_arg: Vec::new(),
        anchor_kind: None,
        stored_format: model.stored_format,
        registration_callback: false,
        keyset_mutator: false,
        consolidate_kind: None,
        spawns_child_handle: false,
        inherits_receiver_algorithm: false,
        config_consumer: false,
        hints: crate::model::MethodHints::default(),
    };
    entry.lifecycle = Some(entry.derive_call_role(None).into());
    if let Some(bare) = sym.strip_suffix("(*)") {
        if !bare.contains('(') {
            insert_model_symbol(bare, entry.clone(), index);
        }
    }
    insert_model_symbol(sym, entry, index);
}

// A native function name followed by an explicit operand count. Type descriptors are separate.
/// Parses an explicit bare C arity contract (`symbol(arity=N)`) into its stem and count.
pub(crate) fn c_arity_contract(symbol: &str) -> Option<(&str, usize)> {
    let (name, count) = symbol.split_once("(arity=")?;
    let count = count.strip_suffix(')')?;
    let valid_name = name.split("::").all(|part| {
        let mut bytes = part.bytes();
        bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    });
    if !valid_name
        || count.starts_with('0') && count.len() != 1
        || !count.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((name, count.parse().ok()?))
}

/// Indexes every type, factory, method, function, and implication in `model`.
pub(in crate::kb) fn index_api_model(model: &ApiModel, index: &mut FxMap<String, Vec<ModelEntry>>) {
    for (type_name, type_model) in &model.types {
        index_type_model(model, type_name, type_model, index);
    }
    for (func_name, func_model) in &model.functions {
        for sym in &func_model.symbols {
            let mut entry = ModelEntry::for_function_symbol(model, func_name, sym, func_model);
            if model.library.ecosystem == crate::ModelLanguage::C {
                if let Some((bare, _)) = c_arity_contract(sym) {
                    entry.symbol_pattern = bare.to_owned();
                    index.entry(sym.clone()).or_default().push(entry);
                    continue;
                }
            }
            if let Some(bare) = sym.strip_suffix("(*)") {
                if !bare.contains('(') {
                    insert_model_symbol(bare, entry.clone(), index);
                }
            }
            insert_model_symbol(sym, entry, index);
        }
    }
    for (sym, implied_calg) in &model.implies {
        index_symbol_implication(model, sym, Some(implied_calg.clone()), Vec::new(), index);
    }
    for (sym, implied_candidates) in &model.implies_any {
        index_symbol_implication(model, sym, None, implied_candidates.clone(), index);
    }
}

/// Indexes factories, constructors, and methods declared on `type_model`.
fn index_type_model(
    model: &ApiModel,
    type_name: &str,
    type_model: &TypeModel,
    index: &mut FxMap<String, Vec<ModelEntry>>,
) {
    let has_opmode_kind_from = type_model
        .operation_from
        .as_ref()
        .is_some_and(|oa| oa.kind_from.is_some());
    let type_op = if has_opmode_kind_from {
        None
    } else {
        type_model.operation
    };

    index_type_factories(model, type_name, type_model, type_op, index);
    index_type_methods(model, type_name, type_model, type_op, index);
}

/// Indexes declared and synthetic constructor-style factory entries on `type_model`.
fn index_type_factories(
    model: &ApiModel,
    type_name: &str,
    type_model: &TypeModel,
    type_op: Option<qlens_core::Operation>,
    index: &mut FxMap<String, Vec<ModelEntry>>,
) {
    for factory in &type_model.factory {
        let mut entry = ModelEntry {
            model_id: model.model.clone(),
            library: model.library.clone(),
            type_name: Some(type_name.to_owned()),
            call_name: "factory".to_owned(),
            call_kind: ModelCallKind::Factory,
            symbol_pattern: factory.symbol.clone(),
            params: factory.params.clone(),
            returns: factory
                .returns
                .as_ref()
                .and_then(ReturnSpec::as_fixed)
                .map(str::to_owned),
            returns_spec: factory.returns.clone(),
            selector: factory.selector,
            operation: factory.operation.or(type_op),
            implies: factory
                .implies
                .clone()
                .or_else(|| type_model.implies.clone()),
            implies_any: type_model.implies_any.clone(),
            lifecycle: factory.lifecycle,
            when_arg: factory.when_arg.clone(),
            anchor_kind: factory.anchor_kind,
            stored_format: factory
                .stored_format
                .or(type_model.stored_format)
                .or(model.stored_format),
            registration_callback: false,
            keyset_mutator: false,
            consolidate_kind: type_model.consolidate_kind,
            spawns_child_handle: false,
            inherits_receiver_algorithm: false,
            config_consumer: type_model.config_consumer,
            hints: crate::model::MethodHints::default(),
        };
        entry.lifecycle = Some(entry.derive_call_role(Some(type_model)).into());
        insert_model_symbol(&factory.symbol, entry.clone(), index);
        // Mirror constructor-style factory symbols (`TypeName` or `TypeName(...)`) into the
        // `<init>` index so `resolve_new_model`'s `<init>(*)` probe preserves `when_arg` rules
        // and explicit parameter contracts rather than falling back to an unparameterized entry.
        if factory.symbol == type_name {
            insert_model_symbol(&format!("{type_name}.<init>(*)"), entry, index);
        } else if let Some(sig) = factory
            .symbol
            .strip_prefix(type_name)
            .filter(|rest| rest.starts_with('('))
        {
            insert_model_symbol(&format!("{type_name}.<init>{sig}"), entry, index);
        }
    }
    let has_general_ctor_factory = type_model.factory.iter().any(|factory| {
        factory.symbol == type_name
            || factory.symbol == format!("{type_name}.<init>()")
            || factory.symbol == format!("{type_name}.<init>(*)")
    });
    if !has_general_ctor_factory
        && (type_model.implies.is_some() || !type_model.implies_any.is_empty())
    {
        let mut entry = ModelEntry {
            model_id: model.model.clone(),
            library: model.library.clone(),
            type_name: Some(type_name.to_owned()),
            call_name: "factory".to_owned(),
            call_kind: ModelCallKind::Factory,
            symbol_pattern: type_name.to_owned(),
            params: Vec::new(),
            returns: Some("this".to_owned()),
            returns_spec: Some(ReturnSpec::binding(crate::model::ReturnBinding::This)),
            selector: None,
            operation: type_op,
            implies: type_model.implies.clone(),
            implies_any: type_model.implies_any.clone(),
            lifecycle: None,
            when_arg: Vec::new(),
            anchor_kind: None,
            stored_format: type_model.stored_format.or(model.stored_format),
            registration_callback: false,
            keyset_mutator: false,
            consolidate_kind: type_model.consolidate_kind,
            spawns_child_handle: false,
            inherits_receiver_algorithm: false,
            config_consumer: type_model.config_consumer,
            hints: crate::model::MethodHints::default(),
        };
        entry.lifecycle = Some(entry.derive_call_role(Some(type_model)).into());
        insert_model_symbol(type_name, entry.clone(), index);
        insert_model_symbol(&format!("{type_name}.<init>()"), entry, index);
    }
}

/// Indexes method symbols declared on `type_model`, honoring operation inheritance rules.
fn index_type_methods(
    model: &ApiModel,
    type_name: &str,
    type_model: &TypeModel,
    type_op: Option<qlens_core::Operation>,
    index: &mut FxMap<String, Vec<ModelEntry>>,
) {
    for (method_name, method) in &type_model.methods {
        // Types with runtime operation selection only inherit `type_op` on terminal or one-shot calls;
        // lifecycle steps that configure, update, build descriptors, or construct handles never inherit it.
        let suppress_inherited_op = matches!(
            method.lifecycle,
            Some(
                CallLifecycle::Factory
                    | CallLifecycle::ParameterDescriptor
                    | CallLifecycle::Configure
            )
        ) || (type_model.operation_from.is_some()
            && !matches!(
                method.lifecycle,
                Some(CallLifecycle::Terminal | CallLifecycle::OneShot)
            ));
        let entry_operation =
            method
                .operation
                .or(if suppress_inherited_op { None } else { type_op });
        let entry_implies_any = if method.implies_any.is_empty() {
            type_model.implies_any.clone()
        } else {
            method.implies_any.clone()
        };
        for sym in &method.symbols {
            let mut entry = ModelEntry {
                model_id: model.model.clone(),
                library: model.library.clone(),
                type_name: Some(type_name.to_owned()),
                call_name: method_name.clone(),
                call_kind: ModelCallKind::Method,
                symbol_pattern: sym.clone(),
                params: method.params.clone(),
                returns: method
                    .returns
                    .as_ref()
                    .and_then(ReturnSpec::as_fixed)
                    .map(str::to_owned),
                returns_spec: method.returns.clone(),
                selector: method.selector,
                operation: entry_operation,
                implies: method
                    .implies
                    .clone()
                    .or_else(|| type_model.implies.clone()),
                implies_any: entry_implies_any.clone(),
                lifecycle: method.lifecycle,
                when_arg: method.when_arg.clone(),
                anchor_kind: method.anchor_kind,
                stored_format: method
                    .stored_format
                    .or(type_model.stored_format)
                    .or(model.stored_format),
                registration_callback: method.registration_callback,
                keyset_mutator: method.keyset_mutator,
                consolidate_kind: method.consolidate_kind.or(type_model.consolidate_kind),
                spawns_child_handle: method.spawns_child_handle,
                inherits_receiver_algorithm: method.inherits_receiver_algorithm,
                config_consumer: method.config_consumer || type_model.config_consumer,
                hints: method.hints.clone(),
            };
            entry.lifecycle = Some(entry.derive_call_role(Some(type_model)).into());
            insert_model_symbol(sym, entry, index);
        }
    }
}

/// Inserts `entry` under both `symbol` and its wildcard stem when parameterized.
fn insert_model_symbol(
    symbol: &str,
    entry: ModelEntry,
    index: &mut FxMap<String, Vec<ModelEntry>>,
) {
    index
        .entry(symbol.to_owned())
        .or_default()
        .push(entry.clone());
    if let Some(stem) = wildcard_symbol_stem(symbol) {
        if stem != symbol {
            index.entry(stem).or_default().push(entry);
        }
    }
}

/// Replaces a symbol's argument list with `(*)` when parentheses are present.
pub(in crate::kb) fn wildcard_symbol_stem(symbol: &str) -> Option<String> {
    let open = symbol.find('(')?;
    Some(format!("{}(*)", &symbol[..open]))
}
