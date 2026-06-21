// Breadcrumb: crates/qlens-policy/src/eval.rs — Three-valued expression evaluation.
//! Kleene three-valued evaluator for direct-call policy expressions.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::Arc;

use qlens_core::{
    Calg, Observation, ParamRole, ParamValue, QuantumStatus, QuantumStatusKind, Value,
};
use qlens_kb::Kb;
use qlens_qlg::Usage;
use serde_json::Value as JsonValue;

use crate::expr::{CmpOp, ComprehensionKind, Expr, FieldPath, Literal, StringMethod};

/// Three-valued Kleene truth value paired with the unknown fields read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tri {
    /// Definitely satisfies the predicate.
    True,
    /// Definitely violates or fails the predicate.
    False,
    /// Cannot be decided because one or more read fields are unresolved or absent.
    Unknown {
        /// Sorted, deduplicated list of unknown field paths consulted.
        reads: Vec<FieldPath>,
    },
}

impl Tri {
    /// Builds [`Tri::Unknown`] from `reads`, sorting and deduplicating paths.
    #[must_use]
    pub fn unknown(mut reads: Vec<FieldPath>) -> Self {
        reads.sort();
        reads.dedup();
        Self::Unknown { reads }
    }

    /// Builds [`Tri::Unknown`] from a single unknown [`FieldPath`].
    #[must_use]
    pub fn unknown_one(path: FieldPath) -> Self {
        Self::Unknown { reads: vec![path] }
    }

    /// Returns `true` when this value is [`Tri::True`].
    #[must_use]
    pub const fn is_true(&self) -> bool {
        matches!(self, Self::True)
    }

    /// Returns `true` when this value is [`Tri::False`].
    #[must_use]
    pub const fn is_false(&self) -> bool {
        matches!(self, Self::False)
    }

    /// Returns `true` when this value is [`Tri::Unknown`].
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown { .. })
    }

    /// Returns the unknown field paths recorded by this value, if any.
    #[must_use]
    pub fn reads(&self) -> &[FieldPath] {
        match self {
            Self::True | Self::False => &[],
            Self::Unknown { reads } => reads,
        }
    }

    /// Kleene strong negation: `!True = False`, `!False = True`, `!Unknown(r) = Unknown(r)`.
    #[must_use]
    #[expect(
        clippy::should_implement_trait,
        reason = "inherent Kleene negation mirrors std::ops::Not for explicit method-call syntax"
    )]
    pub fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown { reads } => Self::Unknown { reads },
        }
    }

    /// Kleene strong conjunction (`&&`): `False && U = False`, `U && False = False`.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, rhs) => rhs,
            (lhs, Self::True) => lhs,
            (Self::Unknown { reads: mut a }, Self::Unknown { reads: b }) => {
                a.extend(b);
                Self::unknown(a)
            }
        }
    }

    /// Kleene strong disjunction (`||`): `True || U = True`, `U || True = True`.
    #[must_use]
    pub fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, rhs) => rhs,
            (lhs, Self::False) => lhs,
            (Self::Unknown { reads: mut a }, Self::Unknown { reads: b }) => {
                a.extend(b);
                Self::unknown(a)
            }
        }
    }

    fn into_eval_value(self) -> EvalValue {
        match self {
            Self::True => EvalValue::Bool(true),
            Self::False => EvalValue::Bool(false),
            Self::Unknown { reads } => EvalValue::Unknown { paths: reads },
        }
    }
}

impl std::ops::Not for Tri {
    type Output = Self;

    fn not(self) -> Self::Output {
        Self::not(self)
    }
}

/// Runtime value bound inside an [`EvalEnv`] or computed by an expression.
#[derive(Debug, Clone, PartialEq)]
pub enum EvalValue {
    /// Boolean value.
    Bool(bool),
    /// 64-bit signed integer.
    Int(i64),
    /// 64-bit floating-point number.
    Float(f64),
    /// UTF-8 string.
    String(String),
    /// Explicit null / unset optional value.
    Null,
    /// Homogeneous or mixed value sequence.
    List(Vec<EvalValue>),
    /// String-keyed record / object map.
    Map(BTreeMap<String, EvalValue>),
    /// Unresolved or absent value tracked by provenance field paths.
    Unknown {
        /// Field paths whose resolution is unknown.
        paths: Vec<FieldPath>,
    },
}

impl EvalValue {
    /// Constructs an unknown value originating at a single field path.
    #[must_use]
    pub fn unknown_one(path: FieldPath) -> Self {
        Self::Unknown { paths: vec![path] }
    }

    /// Converts a JSON value (for example loaded from policy parameters) into an [`EvalValue`].
    #[must_use]
    pub fn from_json(value: &JsonValue) -> Self {
        match value {
            JsonValue::Null => Self::Null,
            JsonValue::Bool(b) => Self::Bool(*b),
            JsonValue::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Self::Int(i)
                } else if let Some(u) = n.as_u64() {
                    i64::try_from(u).map_or_else(|_| Self::Float(u as f64), Self::Int)
                } else {
                    n.as_f64().map_or(Self::Null, Self::Float)
                }
            }
            JsonValue::String(s) => Self::String(s.clone()),
            JsonValue::Array(items) => Self::List(items.iter().map(Self::from_json).collect()),
            JsonValue::Object(obj) => Self::Map(
                obj.iter()
                    .map(|(k, v)| (k.clone(), Self::from_json(v)))
                    .collect(),
            ),
        }
    }

    /// Converts a core [`ParamValue`] into an [`EvalValue`].
    #[must_use]
    pub fn from_param(value: &ParamValue) -> Self {
        match value {
            ParamValue::Bool(b) => Self::Bool(*b),
            ParamValue::Int(i) => Self::Int(*i),
            ParamValue::String(s) => Self::String(s.clone()),
            ParamValue::List(items) => {
                Self::List(items.iter().cloned().map(Self::String).collect())
            }
        }
    }

    fn kind_name(&self) -> &'static str {
        match self {
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Float(_) => "float",
            Self::String(_) => "string",
            Self::Null => "null",
            Self::List(_) => "list",
            Self::Map(_) => "map",
            Self::Unknown { .. } => "unknown",
        }
    }
}

/// Evaluation failure returned by [`eval`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvalError {
    /// Referenced a root binding that does not exist in the environment.
    #[error("unknown identifier '{name}' while evaluating '{path}'")]
    UnknownIdentifier {
        /// Missing root variable name.
        name: String,
        /// Full field path that could not be resolved.
        path: FieldPath,
    },
    /// Incompatible operand or receiver type during expression evaluation.
    #[error("type mismatch: expected {expected}, found {actual}")]
    TypeMismatch {
        /// Expected runtime type description.
        expected: &'static str,
        /// Observed runtime type description.
        actual: &'static str,
    },
    /// Expression evaluated to a non-boolean scalar or aggregate instead of [`Tri`].
    #[error("expression did not evaluate to a boolean (found {actual})")]
    NonBooleanResult {
        /// Actual type yielded by the expression.
        actual: &'static str,
    },
    /// Encountered a non-finite floating-point value (for example `NaN`).
    #[error("invalid non-finite floating-point comparison")]
    InvalidNumber,
}

#[derive(Debug, Clone)]
struct BindingMap {
    entries: BTreeMap<String, EvalValue>,
}

impl BindingMap {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    fn get(&self, name: &str) -> Option<&EvalValue> {
        self.entries.get(name)
    }

    fn insert(&mut self, name: String, value: EvalValue) {
        self.entries.insert(name, value);
    }
}

#[derive(Debug)]
struct EnvLayer {
    bindings: BindingMap,
    parent: Option<Arc<EnvLayer>>,
}

impl Clone for EnvLayer {
    fn clone(&self) -> Self {
        Self {
            bindings: self.bindings.clone(),
            parent: self.parent.clone(),
        }
    }
}

fn lookup<'a>(layer: &'a EnvLayer, name: &str) -> Option<&'a EvalValue> {
    if let Some(value) = layer.bindings.get(name) {
        return Some(value);
    }
    layer
        .parent
        .as_deref()
        .and_then(|parent| lookup(parent, name))
}

/// Variable bindings consulted during expression evaluation.
///
/// [`EvalEnv::overlay`] and [`Clone`] share parent bindings instead of copying them.
/// A local name shadows the same name in a parent scope.
#[derive(Debug)]
pub struct EvalEnv {
    layer: Arc<EnvLayer>,
}

impl Default for EvalEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for EvalEnv {
    fn clone(&self) -> Self {
        self.overlay()
    }
}

impl EvalEnv {
    /// Creates an empty evaluation environment.
    #[must_use]
    pub fn new() -> Self {
        Self {
            layer: Arc::new(EnvLayer {
                bindings: BindingMap::new(),
                parent: None,
            }),
        }
    }

    /// Returns a child scope that sees `self` without copying its bindings.
    #[must_use]
    pub fn overlay(&self) -> Self {
        Self {
            layer: Arc::new(EnvLayer {
                bindings: BindingMap::new(),
                parent: Some(Arc::clone(&self.layer)),
            }),
        }
    }

    /// Binds a top-level variable by builder pattern and returns `self`.
    #[must_use]
    pub fn with_binding(mut self, name: impl Into<String>, value: EvalValue) -> Self {
        self.insert_binding(name, value);
        self
    }

    /// Inserts or updates a top-level variable binding in this scope only.
    pub fn insert_binding(&mut self, name: impl Into<String>, value: EvalValue) {
        let layer = Arc::make_mut(&mut self.layer);
        layer.bindings.insert(name.into(), value);
    }

    /// Looks up a top-level variable binding by name, walking parent scopes.
    #[must_use]
    pub fn get_binding(&self, name: &str) -> Option<&EvalValue> {
        lookup(self.layer.as_ref(), name)
    }

    /// Builds an evaluation environment exposing a [`Usage`] under `u`, optionally enriched with [`Kb`] metadata.
    #[must_use]
    pub fn from_usage(usage: &Usage, kb: Option<&Kb>) -> Self {
        Self::new().with_binding("u", EvalValue::Map(usage_fields(usage, kb, false)))
    }

    /// Presence test for `has(...)`. A present field is true even when its value is unresolved.
    ///
    /// Unknown applies only when a parent value is unresolved, so a child field's presence
    /// cannot be decided. Reading the value stays unknown.
    fn has_path(&self, path: &FieldPath) -> Result<Tri, EvalError> {
        let mut segs = path.segments().iter();
        let Some(root) = segs.next() else {
            return Ok(Tri::False);
        };
        let Some(mut curr) = self.get_binding(root) else {
            return Err(EvalError::UnknownIdentifier {
                name: root.clone(),
                path: path.clone(),
            });
        };

        let mut peekable = segs.peekable();
        while let Some(seg) = peekable.next() {
            let is_last = peekable.peek().is_none();
            match curr {
                // The parent value is unresolved, so this child may or may not exist.
                EvalValue::Unknown { paths } => return Ok(Tri::unknown(paths.clone())),
                EvalValue::Map(map) => match map.get(seg.as_str()) {
                    Some(EvalValue::Null) if is_last => return Ok(Tri::False),
                    Some(next) => curr = next,
                    None => return Ok(Tri::False),
                },
                EvalValue::Null => return Ok(Tri::False),
                other => {
                    return Err(EvalError::TypeMismatch {
                        expected: "map",
                        actual: other.kind_name(),
                    });
                }
            }
        }

        // The field was found. An unresolved value is still present.
        Ok(match curr {
            EvalValue::Null => Tri::False,
            _ => Tri::True,
        })
    }

    /// Resolves a [`FieldPath`] to a runtime value, turning absent subfields into [`EvalValue::Unknown`].
    fn resolve_path(&self, path: &FieldPath) -> Result<EvalValue, EvalError> {
        let mut segs = path.segments().iter();
        let Some(root) = segs.next() else {
            return Ok(EvalValue::Null);
        };
        let Some(mut curr) = self.get_binding(root) else {
            return Err(EvalError::UnknownIdentifier {
                name: root.clone(),
                path: path.clone(),
            });
        };

        for seg in segs {
            match curr {
                EvalValue::Unknown { paths } => {
                    return Ok(EvalValue::Unknown {
                        paths: paths.clone(),
                    });
                }
                EvalValue::Map(map) => {
                    if let Some(next) = map.get(seg.as_str()) {
                        curr = next;
                    } else {
                        return Ok(EvalValue::unknown_one(path.clone()));
                    }
                }
                other => {
                    return Err(EvalError::TypeMismatch {
                        expected: "map",
                        actual: other.kind_name(),
                    });
                }
            }
        }

        Ok(curr.clone())
    }
}

/// Build common policy fields from a QLG usage without changing the underlying facts.
#[must_use]
pub fn usage_fields(
    usage: &Usage,
    kb: Option<&Kb>,
    include_observation_confidence: bool,
) -> BTreeMap<String, EvalValue> {
    let mut u = BTreeMap::new();
    u.insert(
        "id".to_owned(),
        EvalValue::String(usage.id.to_canonical_string()),
    );
    u.insert(
        "operation".to_owned(),
        EvalValue::String(usage.operation.as_str().to_owned()),
    );
    u.insert(
        "origin".to_owned(),
        EvalValue::String(usage.origin.as_str().to_owned()),
    );
    u.insert(
        "implementation".to_owned(),
        EvalValue::String(usage.implementation.as_str().to_owned()),
    );
    u.insert(
        "exposure".to_owned(),
        EvalValue::String(usage.exposure.as_str().to_owned()),
    );
    u.insert(
        "tier".to_owned(),
        EvalValue::Int(i64::from(usage.tier.as_u8())),
    );
    u.insert(
        "confidence".to_owned(),
        EvalValue::Float(f64::from(usage.confidence.get())),
    );
    u.insert(
        "env_profile".to_owned(),
        usage
            .env_profile
            .as_ref()
            .map_or(EvalValue::Null, |s| EvalValue::String(s.clone())),
    );
    u.insert(
        "condition".to_owned(),
        usage
            .condition
            .as_ref()
            .map_or(EvalValue::Null, |s| EvalValue::String(s.clone())),
    );
    u.insert(
        "baseline".to_owned(),
        usage.baseline.map_or(EvalValue::Null, |b| {
            EvalValue::String(b.as_str().to_owned())
        }),
    );

    let mut purpose_map = BTreeMap::new();
    purpose_map.insert(
        "value".to_owned(),
        EvalValue::String(usage.purpose.value.as_str().to_owned()),
    );
    purpose_map.insert(
        "confidence".to_owned(),
        EvalValue::Float(f64::from(usage.purpose.confidence.get())),
    );
    purpose_map.insert(
        "for".to_owned(),
        usage.purpose.target.map_or(EvalValue::Null, |t| {
            EvalValue::String(t.as_str().to_owned())
        }),
    );
    u.insert("purpose".to_owned(), EvalValue::Map(purpose_map));
    insert_algorithm_fields(&mut u, &usage.algorithm, kb, None, None);
    u.insert(
        "params".to_owned(),
        parameter_values(usage.algorithm.known(), &usage.params),
    );
    u.insert(
        "quantum".to_owned(),
        quantum_value(usage.quantum.status, Some(&usage.algorithm)),
    );
    insert_security_bits(
        &mut u,
        Some(&usage.algorithm),
        &usage.params,
        Some(&usage.quantum),
        usage.classical_bits,
    );
    u.insert(
        "observations".to_owned(),
        observation_values(&usage.observations, include_observation_confidence),
    );
    u
}

/// Bind `u.quantum.effective_bits` and `u.classical_bits`, preserving unresolved evidence.
pub fn insert_security_bits(
    u: &mut BTreeMap<String, EvalValue>,
    algorithm: Option<&Value<Calg>>,
    params: &BTreeMap<ParamRole, Value<ParamValue>>,
    quantum: Option<&QuantumStatus>,
    derived_classical_bits: Option<u16>,
) {
    let unresolved_alg_path = FieldPath::from_dotted("u.algorithm");
    let strength_param_slot = [ParamRole::KEY_SIZE, ParamRole::CURVE]
        .into_iter()
        .find_map(|role| {
            params
                .iter()
                .any(|(r, v)| r.as_str() == role && v.is_unresolved())
                .then(|| FieldPath::new(vec!["u".to_owned(), "params".to_owned(), role.to_owned()]))
        });
    let q_status_kind = quantum.map_or(QuantumStatusKind::Unknown, |q| q.status);
    let q_eff_bits = quantum.and_then(|q| q.effective_bits);
    let q_effective_bits = match q_eff_bits {
        Some(bits) => EvalValue::Int(i64::from(bits)),
        None if algorithm.is_some_and(|a| a.is_unresolved()) => {
            EvalValue::unknown_one(unresolved_alg_path.clone())
        }
        None => match &strength_param_slot {
            Some(slot) => EvalValue::unknown_one(slot.clone()),
            None if algorithm.is_some()
                && matches!(
                    q_status_kind,
                    QuantumStatusKind::GroverReduced | QuantumStatusKind::Unknown
                ) =>
            {
                EvalValue::unknown_one(FieldPath::from_dotted("u.quantum.effective_bits"))
            }
            None => EvalValue::Null,
        },
    };
    if let Some(EvalValue::Map(quantum_map)) = u.get_mut("quantum") {
        quantum_map.insert("effective_bits".to_owned(), q_effective_bits);
    }

    let classical_bits = match derived_classical_bits {
        Some(bits) => EvalValue::Int(i64::from(bits)),
        None if algorithm.is_some_and(|a| a.is_unresolved()) => {
            EvalValue::unknown_one(unresolved_alg_path)
        }
        None => match strength_param_slot {
            Some(slot) => EvalValue::unknown_one(slot),
            None if algorithm.is_some()
                && matches!(
                    q_status_kind,
                    QuantumStatusKind::ShorBroken
                        | QuantumStatusKind::GroverReduced
                        | QuantumStatusKind::Unknown
                ) =>
            {
                EvalValue::unknown_one(FieldPath::from_dotted("u.classical_bits"))
            }
            None => EvalValue::Null,
        },
    };
    u.insert("classical_bits".to_owned(), classical_bits);
}

/// Bind algorithm metadata while preserving any explicit family or primitive.
pub fn insert_algorithm_fields(
    u: &mut BTreeMap<String, EvalValue>,
    algorithm: &Value<Calg>,
    kb: Option<&Kb>,
    family: Option<&str>,
    primitive: Option<&str>,
) {
    let unresolved_alg_path = FieldPath::from_dotted("u.algorithm");
    let (alg_val, top_primitive) = match algorithm.known() {
        Some(calg) => {
            let mut m = BTreeMap::new();
            m.insert(
                "id".to_owned(),
                EvalValue::String(calg.registry_id().to_owned()),
            );
            m.insert(
                "canonical".to_owned(),
                EvalValue::String(calg.to_canonical()),
            );
            m.insert("calg".to_owned(), EvalValue::String(calg.to_canonical()));
            m.insert(
                "parameter_set".to_owned(),
                calg.parameter_set()
                    .map_or(EvalValue::Null, |ps| EvalValue::String(ps.to_owned())),
            );
            let kb_alg = kb.and_then(|k| k.algorithm(calg.registry_id()));
            let fam = family
                .map(str::to_owned)
                .or_else(|| kb_alg.map(|a| a.family.clone()))
                .unwrap_or_else(|| calg.registry_id().to_owned());
            m.insert("family".to_owned(), EvalValue::String(fam));
            let prim = primitive
                .map(str::to_owned)
                .or_else(|| kb_alg.map(|a| a.primitive.as_str().to_owned()))
                .map_or(EvalValue::Null, EvalValue::String);
            m.insert("primitive".to_owned(), prim.clone());
            let sec_status = kb_alg
                .and_then(|a| a.security_status)
                .map_or(EvalValue::Null, |s| {
                    EvalValue::String(s.as_str().to_owned())
                });
            m.insert("security_status".to_owned(), sec_status);
            (EvalValue::Map(m), prim)
        }
        None => (
            EvalValue::unknown_one(unresolved_alg_path.clone()),
            primitive.map_or_else(
                || EvalValue::unknown_one(unresolved_alg_path),
                |p| EvalValue::String(p.to_owned()),
            ),
        ),
    };
    u.insert("algorithm".to_owned(), alg_val);
    u.insert("primitive".to_owned(), top_primitive);
}

/// Bind observed parameters over defaults. An unresolved observation masks a default.
#[must_use]
pub fn parameter_values(
    algorithm: Option<&Calg>,
    params: &BTreeMap<ParamRole, Value<ParamValue>>,
) -> EvalValue {
    let mut params_map = BTreeMap::new();
    if let Some(calg) = algorithm {
        if let Some(ps) = calg.parameter_set() {
            params_map.insert("parameter_set".to_owned(), EvalValue::String(ps.to_owned()));
        }
    }
    for (role, val) in params {
        let rendered = match val.known() {
            Some(pv) => EvalValue::from_param(pv),
            None => EvalValue::unknown_one(FieldPath::new(vec![
                "u".to_owned(),
                "params".to_owned(),
                role.as_str().to_owned(),
            ])),
        };
        params_map.insert(role.as_str().to_owned(), rendered);
    }
    EvalValue::Map(params_map)
}

/// Retain the source of uncertainty for a missing quantum classification.
#[must_use]
pub fn quantum_value(status: QuantumStatusKind, algorithm: Option<&Value<Calg>>) -> EvalValue {
    let status_value = if status == QuantumStatusKind::Unknown {
        match algorithm {
            Some(a) if a.is_unresolved() => {
                EvalValue::unknown_one(FieldPath::from_dotted("u.algorithm"))
            }
            Some(_) => EvalValue::unknown_one(FieldPath::from_dotted("u.quantum.status")),
            None => EvalValue::Null,
        }
    } else {
        EvalValue::String(status.as_str().to_owned())
    };
    EvalValue::Map(BTreeMap::from([("status".to_owned(), status_value)]))
}

/// Build observation values in source order, optionally including confidence.
#[must_use]
pub fn observation_values(observations: &[Observation], include_confidence: bool) -> EvalValue {
    let observations = observations
        .iter()
        .map(|obs| {
            let mut m = BTreeMap::new();
            m.insert(
                "id".to_owned(),
                EvalValue::String(obs.id.as_str().to_owned()),
            );
            if include_confidence {
                m.insert(
                    "confidence".to_owned(),
                    EvalValue::Float(f64::from(obs.confidence.get())),
                );
            }
            EvalValue::Map(m)
        })
        .collect();
    EvalValue::List(observations)
}

/// Evaluates a parsed CEL-subset [`Expr`] under Kleene three-valued logic.
///
/// # Errors
///
/// Returns [`EvalError`] on unbound identifiers, type mismatches, non-boolean root expressions,
/// or non-finite floating-point comparisons.
pub fn eval(expr: &Expr, env: &EvalEnv) -> Result<Tri, EvalError> {
    match expr {
        Expr::Literal(Literal::Bool(b)) => Ok(if *b { Tri::True } else { Tri::False }),
        Expr::Not(inner) => Ok(eval(inner, env)?.not()),
        Expr::And(lhs, rhs) => {
            let l = eval(lhs, env)?;
            if l.is_false() {
                return Ok(Tri::False);
            }
            let r = eval(rhs, env)?;
            Ok(l.and(r))
        }
        Expr::Or(lhs, rhs) => {
            let l = eval(lhs, env)?;
            if l.is_true() {
                return Ok(Tri::True);
            }
            let r = eval(rhs, env)?;
            Ok(l.or(r))
        }
        Expr::Has(path) => env.has_path(path),
        Expr::Cmp { op, lhs, rhs } => eval_cmp(*op, lhs, rhs, env),
        Expr::StringCall {
            method,
            target,
            arg,
        } => eval_string_call(*method, target, arg, env),
        Expr::Comprehension {
            kind,
            target,
            var,
            body,
        } => eval_comprehension(*kind, target, var, body, env),
        Expr::Field(_) | Expr::Literal(_) | Expr::List(_) | Expr::Size(_) => {
            match eval_value(expr, env)? {
                EvalValue::Bool(b) => Ok(if b { Tri::True } else { Tri::False }),
                EvalValue::Unknown { paths } => Ok(Tri::unknown(paths)),
                other => Err(EvalError::NonBooleanResult {
                    actual: other.kind_name(),
                }),
            }
        }
    }
}

fn eval_value(expr: &Expr, env: &EvalEnv) -> Result<EvalValue, EvalError> {
    match expr {
        Expr::Literal(lit) => Ok(match lit {
            Literal::Bool(b) => EvalValue::Bool(*b),
            Literal::Int(i) => EvalValue::Int(*i),
            Literal::Float(f) => EvalValue::Float(*f),
            Literal::String(s) => EvalValue::String(s.clone()),
            Literal::Null => EvalValue::Null,
        }),
        Expr::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(eval_value(item, env)?);
            }
            Ok(EvalValue::List(out))
        }
        Expr::Field(path) => env.resolve_path(path),
        Expr::Size(target) => match eval_value(target, env)? {
            EvalValue::Unknown { paths } => Ok(EvalValue::Unknown { paths }),
            EvalValue::String(s) => {
                let len = i64::try_from(s.chars().count()).unwrap_or(i64::MAX);
                Ok(EvalValue::Int(len))
            }
            EvalValue::List(items) => {
                let len = i64::try_from(items.len()).unwrap_or(i64::MAX);
                Ok(EvalValue::Int(len))
            }
            EvalValue::Map(map) => {
                let len = i64::try_from(map.len()).unwrap_or(i64::MAX);
                Ok(EvalValue::Int(len))
            }
            other => Err(EvalError::TypeMismatch {
                expected: "string, list, or map",
                actual: other.kind_name(),
            }),
        },
        Expr::Not(_)
        | Expr::And(_, _)
        | Expr::Or(_, _)
        | Expr::Cmp { .. }
        | Expr::Has(_)
        | Expr::StringCall { .. }
        | Expr::Comprehension { .. } => Ok(eval(expr, env)?.into_eval_value()),
    }
}

fn eval_cmp(op: CmpOp, lhs: &Expr, rhs: &Expr, env: &EvalEnv) -> Result<Tri, EvalError> {
    let l = eval_value(lhs, env)?;
    let r = eval_value(rhs, env)?;

    if op == CmpOp::In {
        return eval_in(&l, &r);
    }

    eval_scalar_cmp(op, &l, &r)
}

fn eval_in(needle: &EvalValue, haystack: &EvalValue) -> Result<Tri, EvalError> {
    match haystack {
        EvalValue::Unknown { paths: rhs_paths } => {
            let mut reads = rhs_paths.clone();
            if let EvalValue::Unknown { paths: lhs_paths } = needle {
                reads.extend(lhs_paths.iter().cloned());
            }
            Ok(Tri::unknown(reads))
        }
        EvalValue::List(items) => {
            let mut acc = Tri::False;
            for item in items {
                let eq = eval_scalar_cmp(CmpOp::Eq, needle, item)?;
                acc = acc.or(eq);
                if acc.is_true() {
                    return Ok(Tri::True);
                }
            }
            Ok(acc)
        }
        other => Err(EvalError::TypeMismatch {
            expected: "list",
            actual: other.kind_name(),
        }),
    }
}

fn eval_scalar_cmp(op: CmpOp, l: &EvalValue, r: &EvalValue) -> Result<Tri, EvalError> {
    match (l, r) {
        (EvalValue::Unknown { paths: a }, EvalValue::Unknown { paths: b }) => {
            let mut combined = a.clone();
            combined.extend(b.iter().cloned());
            Ok(Tri::unknown(combined))
        }
        (EvalValue::Unknown { paths }, _) | (_, EvalValue::Unknown { paths }) => {
            Ok(Tri::unknown(paths.clone()))
        }
        _ => match op {
            CmpOp::Eq => values_equal(l, r),
            CmpOp::Ne => Ok(values_equal(l, r)?.not()),
            CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge => {
                let ord = compare_ordered(l, r)?;
                let matched = match op {
                    CmpOp::Lt => ord == Ordering::Less,
                    CmpOp::Le => ord != Ordering::Greater,
                    CmpOp::Gt => ord == Ordering::Greater,
                    CmpOp::Ge => ord != Ordering::Less,
                    CmpOp::Eq | CmpOp::Ne | CmpOp::In => unreachable!(),
                };
                Ok(if matched { Tri::True } else { Tri::False })
            }
            CmpOp::In => unreachable!(),
        },
    }
}

fn tri_bool(value: bool) -> Tri {
    if value {
        Tri::True
    } else {
        Tri::False
    }
}

/// Structural equality under Kleene logic.
///
/// A nested unknown does not decide the comparison. A resolved mismatch (different
/// length, missing key, or unequal concrete entry) is false. Otherwise an unknown
/// map or list entry makes the comparison unknown.
fn values_equal(l: &EvalValue, r: &EvalValue) -> Result<Tri, EvalError> {
    match (l, r) {
        (EvalValue::Unknown { paths: a }, EvalValue::Unknown { paths: b }) => {
            let mut reads = a.clone();
            reads.extend(b.iter().cloned());
            Ok(Tri::unknown(reads))
        }
        (EvalValue::Unknown { paths }, _) | (_, EvalValue::Unknown { paths }) => {
            Ok(Tri::unknown(paths.clone()))
        }
        (EvalValue::Null, EvalValue::Null) => Ok(Tri::True),
        (EvalValue::Null, _) | (_, EvalValue::Null) => Ok(Tri::False),
        (EvalValue::Bool(a), EvalValue::Bool(b)) => Ok(tri_bool(a == b)),
        (EvalValue::Int(a), EvalValue::Int(b)) => Ok(tri_bool(a == b)),
        (EvalValue::Float(a), EvalValue::Float(b)) => {
            if a.is_nan() || b.is_nan() {
                return Err(EvalError::InvalidNumber);
            }
            Ok(tri_bool(a == b))
        }
        (EvalValue::Int(i), EvalValue::Float(f)) => {
            Ok(tri_bool(cmp_int_float(*i, *f)? == Ordering::Equal))
        }
        (EvalValue::Float(f), EvalValue::Int(i)) => Ok(tri_bool(
            cmp_int_float(*i, *f)?.reverse() == Ordering::Equal,
        )),
        (EvalValue::String(a), EvalValue::String(b)) => Ok(tri_bool(a == b)),
        (EvalValue::List(a), EvalValue::List(b)) => {
            if a.len() != b.len() {
                return Ok(Tri::False);
            }
            eq_pairs(a.iter().zip(b.iter()))
        }
        (EvalValue::Map(a), EvalValue::Map(b)) => {
            if a.len() != b.len() {
                return Ok(Tri::False);
            }
            let mut pairs = Vec::with_capacity(a.len());
            for (k, la) in a {
                let Some(rb) = b.get(k) else {
                    return Ok(Tri::False);
                };
                pairs.push((la, rb));
            }
            eq_pairs(pairs.into_iter())
        }
        _ => Ok(Tri::False),
    }
}

/// Conjoins entry equalities. A resolved mismatch is false. Unknown entries stay unknown.
fn eq_pairs<'a>(
    pairs: impl Iterator<Item = (&'a EvalValue, &'a EvalValue)>,
) -> Result<Tri, EvalError> {
    let mut acc = Tri::True;
    for (l, r) in pairs {
        acc = acc.and(values_equal(l, r)?);
        if acc.is_false() {
            return Ok(Tri::False);
        }
    }
    Ok(acc)
}

fn compare_ordered(l: &EvalValue, r: &EvalValue) -> Result<Ordering, EvalError> {
    match (l, r) {
        (EvalValue::Int(a), EvalValue::Int(b)) => Ok(a.cmp(b)),
        (EvalValue::Float(a), EvalValue::Float(b)) => {
            a.partial_cmp(b).ok_or(EvalError::InvalidNumber)
        }
        (EvalValue::Int(i), EvalValue::Float(f)) => cmp_int_float(*i, *f),
        (EvalValue::Float(f), EvalValue::Int(i)) => cmp_int_float(*i, *f).map(Ordering::reverse),
        (EvalValue::String(a), EvalValue::String(b)) => Ok(a.cmp(b)),
        (EvalValue::Bool(a), EvalValue::Bool(b)) => Ok(a.cmp(b)),
        (a, b) => Err(EvalError::TypeMismatch {
            expected: a.kind_name(),
            actual: b.kind_name(),
        }),
    }
}

fn cmp_int_float(i: i64, f: f64) -> Result<Ordering, EvalError> {
    if f.is_nan() {
        return Err(EvalError::InvalidNumber);
    }
    if f.is_infinite() {
        return Ok(if f.is_sign_positive() {
            Ordering::Less
        } else {
            Ordering::Greater
        });
    }
    // Exact comparison without losing precision for |i| > 2^53.
    const MIN_I64_F64: f64 = -9_223_372_036_854_775_808.0; // -2^63, exact in f64
    const SUP_I64_F64: f64 = 9_223_372_036_854_775_808.0; // +2^63, exact in f64
    if f < MIN_I64_F64 {
        return Ok(Ordering::Greater);
    }
    if f >= SUP_I64_F64 {
        return Ok(Ordering::Less);
    }
    let trunc = f.trunc() as i64;
    Ok(match i.cmp(&trunc) {
        Ordering::Less => Ordering::Less,
        Ordering::Greater => Ordering::Greater,
        Ordering::Equal => {
            let frac = f.fract();
            if frac > 0.0 {
                Ordering::Less
            } else if frac < 0.0 {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        }
    })
}

fn eval_string_call(
    method: StringMethod,
    target: &Expr,
    arg: &Expr,
    env: &EvalEnv,
) -> Result<Tri, EvalError> {
    let t = eval_value(target, env)?;
    let a = eval_value(arg, env)?;

    match (t, a) {
        (EvalValue::Unknown { paths: mut p1 }, EvalValue::Unknown { paths: p2 }) => {
            p1.extend(p2);
            Ok(Tri::unknown(p1))
        }
        (EvalValue::Unknown { paths }, EvalValue::String(_))
        | (EvalValue::String(_), EvalValue::Unknown { paths }) => Ok(Tri::unknown(paths)),
        (EvalValue::String(s), EvalValue::String(pat)) => {
            let matched = match method {
                StringMethod::StartsWith => s.starts_with(&pat),
                StringMethod::EndsWith => s.ends_with(&pat),
            };
            Ok(if matched { Tri::True } else { Tri::False })
        }
        (EvalValue::Unknown { .. }, other) | (other, EvalValue::Unknown { .. }) => {
            Err(EvalError::TypeMismatch {
                expected: "string",
                actual: other.kind_name(),
            })
        }
        (EvalValue::String(_), other) | (other, _) => Err(EvalError::TypeMismatch {
            expected: "string",
            actual: other.kind_name(),
        }),
    }
}

fn eval_comprehension(
    kind: ComprehensionKind,
    target: &Expr,
    var: &str,
    body: &Expr,
    env: &EvalEnv,
) -> Result<Tri, EvalError> {
    let items = match eval_value(target, env)? {
        EvalValue::Unknown { paths } => return Ok(Tri::unknown(paths)),
        EvalValue::List(items) => items,
        other => {
            return Err(EvalError::TypeMismatch {
                expected: "list",
                actual: other.kind_name(),
            });
        }
    };

    let mut acc = match kind {
        ComprehensionKind::Exists => Tri::False,
        ComprehensionKind::All => Tri::True,
    };

    let mut child = env.overlay();
    for item in items {
        child.insert_binding(var, item);
        let step = eval(body, &child)?;
        match kind {
            ComprehensionKind::Exists => {
                acc = acc.or(step);
                if acc.is_true() {
                    return Ok(Tri::True);
                }
            }
            ComprehensionKind::All => {
                acc = acc.and(step);
                if acc.is_false() {
                    return Ok(Tri::False);
                }
            }
        }
    }

    Ok(acc)
}
