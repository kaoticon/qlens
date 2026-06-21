// Breadcrumb: crates/qlens-policy/tests/kleene.rs — Property and truth-table tests for Kleene logic and CEL expressions.
//! Property and truth-table tests for 3-valued Kleene logic (`Tri`) and CEL policy expressions.

use proptest::prelude::*;
use qlens_policy::{eval, parse_expr, EvalEnv, EvalValue, FieldPath, Tri};
use std::collections::{BTreeMap, BTreeSet};

/// Discriminant tag for comparing Kleene truth values independently of tracked read paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TriKind {
    True,
    False,
    Unknown,
}

/// Projects a [`Tri`] value onto its truth-table discriminant.
fn tri_kind(t: &Tri) -> TriKind {
    match t {
        Tri::True => TriKind::True,
        Tri::False => TriKind::False,
        Tri::Unknown { .. } => TriKind::Unknown,
    }
}

/// Generates a deduplicated set of field provenance paths for unknown [`Tri`] values.
fn arb_reads() -> impl Strategy<Value = Vec<FieldPath>> {
    prop::collection::vec(
        prop_oneof![
            Just(FieldPath::from_dotted("u.algorithm")),
            Just(FieldPath::from_dotted("u.params.key_size")),
            Just(FieldPath::from_dotted("u.params.mode")),
            Just(FieldPath::from_dotted("u.quantum.effective_bits")),
            Just(FieldPath::from_dotted("u.classical_bits")),
        ],
        1..=3,
    )
    .prop_map(|v| {
        let set: BTreeSet<FieldPath> = v.into_iter().collect();
        set.into_iter().collect()
    })
}

/// Generates an arbitrary three-valued [`Tri`] outcome.
fn arb_tri() -> impl Strategy<Value = Tri> {
    prop_oneof![
        Just(Tri::True),
        Just(Tri::False),
        arb_reads().prop_map(Tri::unknown),
    ]
}

/// Converts a [`Tri`] value into the corresponding [`EvalValue`] binding.
fn tri_to_eval_value(t: &Tri) -> EvalValue {
    match t {
        Tri::True => EvalValue::Bool(true),
        Tri::False => EvalValue::Bool(false),
        Tri::Unknown { reads } => EvalValue::Unknown {
            paths: reads.clone(),
        },
    }
}

/// Verifies exhaustive truth tables and 10,000 generated cases of Kleene algebraic laws.
#[test]
fn kleene_truth_tables_and_algebraic_laws_10000_cases() {
    let p_x = FieldPath::from_dotted("u.algorithm");
    let p_y = FieldPath::from_dotted("u.params.key_size");
    let ux = Tri::unknown_one(p_x.clone());
    let uy = Tri::unknown_one(p_y);
    let uxy = Tri::unknown(vec![
        p_x.clone(),
        FieldPath::from_dotted("u.params.key_size"),
    ]);

    // Exhaustive truth table for `!`
    assert_eq!(Tri::True.not(), Tri::False);
    assert_eq!(Tri::False.not(), Tri::True);
    assert_eq!(ux.clone().not(), ux);

    // Exhaustive 9-cell truth table for `&&`
    assert_eq!(Tri::True.and(Tri::True), Tri::True);
    assert_eq!(Tri::True.and(Tri::False), Tri::False);
    assert_eq!(Tri::True.and(ux.clone()), ux);
    assert_eq!(Tri::False.and(Tri::True), Tri::False);
    assert_eq!(Tri::False.and(Tri::False), Tri::False);
    assert_eq!(Tri::False.and(ux.clone()), Tri::False);
    assert_eq!(ux.clone().and(Tri::True), ux);
    assert_eq!(ux.clone().and(Tri::False), Tri::False);
    assert_eq!(ux.clone().and(uy.clone()), uxy);

    // Exhaustive 9-cell truth table for `||`
    assert_eq!(Tri::True.or(Tri::True), Tri::True);
    assert_eq!(Tri::True.or(Tri::False), Tri::True);
    assert_eq!(Tri::True.or(ux.clone()), Tri::True);
    assert_eq!(Tri::False.or(Tri::True), Tri::True);
    assert_eq!(Tri::False.or(Tri::False), Tri::False);
    assert_eq!(Tri::False.or(ux.clone()), ux);
    assert_eq!(ux.clone().or(Tri::True), Tri::True);
    assert_eq!(ux.clone().or(Tri::False), ux);
    assert_eq!(ux.or(uy), uxy);

    // Pre-parsed CEL expressions used inside 10,000-case property test
    let expr_not_not = parse_expr("!!a").expect("parse");
    let expr_dm_and_l = parse_expr("!(a && b)").expect("parse");
    let expr_dm_and_r = parse_expr("!a || !b").expect("parse");
    let expr_dm_or_l = parse_expr("!(a || b)").expect("parse");
    let expr_dm_or_r = parse_expr("!a && !b").expect("parse");
    let expr_comm_and_l = parse_expr("a && b").expect("parse");
    let expr_comm_and_r = parse_expr("b && a").expect("parse");
    let expr_comm_or_l = parse_expr("a || b").expect("parse");
    let expr_comm_or_r = parse_expr("b || a").expect("parse");
    let expr_assoc_and_l = parse_expr("(a && b) && c").expect("parse");
    let expr_assoc_and_r = parse_expr("a && (b && c)").expect("parse");
    let expr_assoc_or_l = parse_expr("(a || b) || c").expect("parse");
    let expr_assoc_or_r = parse_expr("a || (b || c)").expect("parse");
    let expr_idem_and = parse_expr("a && a").expect("parse");
    let expr_idem_or = parse_expr("a || a").expect("parse");
    let expr_dist_l = parse_expr("a && (b || c)").expect("parse");
    let expr_dist_r = parse_expr("(a && b) || (a && c)").expect("parse");
    let expr_abs = parse_expr("a || (a && b)").expect("parse");
    let expr_a = parse_expr("a").expect("parse");

    let cfg = ProptestConfig {
        cases: 10_000,
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(cfg);
    runner
        .run(&(arb_tri(), arb_tri(), arb_tri()), |(a, b, c)| {
            let env = EvalEnv::new()
                .with_binding("a", tri_to_eval_value(&a))
                .with_binding("b", tri_to_eval_value(&b))
                .with_binding("c", tri_to_eval_value(&c));

            // Double negation
            prop_assert_eq!(&a.clone().not().not(), &a);
            prop_assert_eq!(
                eval(&expr_not_not, &env).unwrap(),
                eval(&expr_a, &env).unwrap()
            );

            // De Morgan (exact including reads)
            prop_assert_eq!(
                eval(&expr_dm_and_l, &env).unwrap(),
                eval(&expr_dm_and_r, &env).unwrap()
            );
            prop_assert_eq!(
                eval(&expr_dm_or_l, &env).unwrap(),
                eval(&expr_dm_or_r, &env).unwrap()
            );

            // Commutativity (exact including reads via direct ops & AST eval)
            prop_assert_eq!(a.clone().and(b.clone()), b.clone().and(a.clone()));
            prop_assert_eq!(a.clone().or(b.clone()), b.or(a.clone()));
            prop_assert_eq!(
                eval(&expr_comm_and_l, &env).unwrap(),
                eval(&expr_comm_and_r, &env).unwrap()
            );
            prop_assert_eq!(
                eval(&expr_comm_or_l, &env).unwrap(),
                eval(&expr_comm_or_r, &env).unwrap()
            );

            // Associativity (exact including reads)
            prop_assert_eq!(
                eval(&expr_assoc_and_l, &env).unwrap(),
                eval(&expr_assoc_and_r, &env).unwrap()
            );
            prop_assert_eq!(
                eval(&expr_assoc_or_l, &env).unwrap(),
                eval(&expr_assoc_or_r, &env).unwrap()
            );

            // Idempotence, identity, annihilation
            prop_assert_eq!(&eval(&expr_idem_and, &env).unwrap(), &a);
            prop_assert_eq!(&eval(&expr_idem_or, &env).unwrap(), &a);
            prop_assert_eq!(&a.clone().and(Tri::True), &a);
            prop_assert_eq!(a.clone().and(Tri::False), Tri::False);
            prop_assert_eq!(&a.clone().or(Tri::False), &a);
            prop_assert_eq!(a.clone().or(Tri::True), Tri::True);

            // Truth-value lattice distributivity & absorption
            prop_assert_eq!(
                tri_kind(&eval(&expr_dist_l, &env).unwrap()),
                tri_kind(&eval(&expr_dist_r, &env).unwrap())
            );
            prop_assert_eq!(tri_kind(&eval(&expr_abs, &env).unwrap()), tri_kind(&a));
            Ok(())
        })
        .expect("10,000 Kleene law test cases passed");

    // Quantifiers & `in` short-circuiting over mixed unknown lists
    let q_env = EvalEnv::new().with_binding(
        "xs",
        EvalValue::List(vec![
            EvalValue::Map(BTreeMap::from([(
                "flag".to_owned(),
                EvalValue::unknown_one(p_x.clone()),
            )])),
            EvalValue::Map(BTreeMap::from([("flag".to_owned(), EvalValue::Bool(true))])),
        ]),
    );
    let e_exists = parse_expr("xs.exists(x, x.flag)").expect("exists parse");
    let e_all = parse_expr("xs.all(x, x.flag)").expect("all parse");
    assert_eq!(eval(&e_exists, &q_env).unwrap(), Tri::True);
    assert_eq!(eval(&e_all, &q_env).unwrap(), Tri::unknown_one(p_x));
}

/// Comprehension variables shadow parent bindings and do not copy the parent map.
#[test]
fn overlay_shadows_parent_without_copying_bindings() {
    let mut env = EvalEnv::new();
    env.insert_binding("u", EvalValue::String("outer".to_owned()));
    env.insert_binding(
        "usages",
        EvalValue::List(vec![EvalValue::Int(1), EvalValue::Int(2)]),
    );
    let expr = parse_expr("usages.all(u, u == 1 || u == 2) && u == \"outer\"").expect("parse");
    assert_eq!(eval(&expr, &env).expect("eval"), Tri::True);
    assert_eq!(
        env.get_binding("u"),
        Some(&EvalValue::String("outer".to_owned()))
    );

    let mut child = env.overlay();
    child.insert_binding("u", EvalValue::Null);
    assert_eq!(child.get_binding("u"), Some(&EvalValue::Null));
    assert_eq!(
        env.get_binding("u"),
        Some(&EvalValue::String("outer".to_owned())),
        "a child binding must not replace the parent"
    );
}

/// Wraps a single `mode` entry inside an [`EvalValue::Map`].
fn mode_map(value: EvalValue) -> EvalValue {
    EvalValue::Map(BTreeMap::from([("mode".to_owned(), value)]))
}

/// Parses and evaluates a CEL expression string against `env`.
fn eval_src(src: &str, env: &EvalEnv) -> Tri {
    let expr = parse_expr(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    eval(&expr, env).unwrap_or_else(|e| panic!("eval `{src}`: {e}"))
}

/// Verifies a nested unresolved `mode` does not decide map or list equality, while
/// `has(u.params.mode)` checks field presence independently of value resolution.
#[test]
fn unresolved_nested_mode_equality_is_unknown_and_has_is_presence() {
    let mode = FieldPath::from_dotted("u.params.mode");
    let unknown_mode = Tri::unknown_one(mode.clone());
    let unresolved = EvalValue::unknown_one(mode.clone());
    let params = mode_map(unresolved);
    let ecb = mode_map(EvalValue::String("ecb".to_owned()));
    let env = EvalEnv::new()
        .with_binding(
            "u",
            EvalValue::Map(BTreeMap::from([("params".to_owned(), params.clone())])),
        )
        .with_binding("expected", ecb.clone());

    // `u.params != {"mode": "ecb"}` is unknown, not true, when mode is unresolved.
    assert_eq!(eval_src("u.params != expected", &env), unknown_mode);
    assert_eq!(eval_src("u.params == expected", &env), unknown_mode);
    // The same unresolved entry compared with itself is still unknown, not equal and not unequal.
    assert_eq!(eval_src("u.params != u.params", &env), unknown_mode);
    assert_eq!(eval_src("u.params == u.params", &env), unknown_mode);

    // A nested list entry carries the same unknown.
    let lists = EvalEnv::new()
        .with_binding("left", EvalValue::List(vec![params.clone()]))
        .with_binding("right", EvalValue::List(vec![ecb.clone()]));
    assert_eq!(eval_src("left != right", &lists), unknown_mode);
    assert_eq!(eval_src("left == right", &lists), unknown_mode);
    let direct = EvalEnv::new()
        .with_binding(
            "left",
            EvalValue::List(vec![EvalValue::unknown_one(mode.clone())]),
        )
        .with_binding(
            "right",
            EvalValue::List(vec![EvalValue::String("ecb".to_owned())]),
        );
    assert_eq!(eval_src("left != right", &direct), unknown_mode);
    let mut membership = EvalEnv::new();
    membership.insert_binding("params", params);
    membership.insert_binding("options", EvalValue::List(vec![ecb.clone()]));
    assert_eq!(eval_src("params in options", &membership), unknown_mode);

    // A resolved mismatch still decides inequality. The unresolved sibling is not consulted.
    let mismatch = EvalEnv::new()
        .with_binding(
            "left",
            EvalValue::Map(BTreeMap::from([
                ("mode".to_owned(), EvalValue::unknown_one(mode)),
                ("padding".to_owned(), EvalValue::String("pkcs5".to_owned())),
            ])),
        )
        .with_binding(
            "right",
            EvalValue::Map(BTreeMap::from([
                ("mode".to_owned(), EvalValue::String("ecb".to_owned())),
                ("padding".to_owned(), EvalValue::String("pkcs7".to_owned())),
            ])),
        );
    assert_eq!(eval_src("left == right", &mismatch), Tri::False);
    assert_eq!(eval_src("left != right", &mismatch), Tri::True);

    let gcm = mode_map(EvalValue::String("gcm".to_owned()));
    let resolved = EvalEnv::new()
        .with_binding("left", gcm.clone())
        .with_binding("right", ecb);
    assert_eq!(eval_src("left == right", &resolved), Tri::False);
    assert_eq!(eval_src("left != right", &resolved), Tri::True);
    assert_eq!(
        eval_src("left == left", &EvalEnv::new().with_binding("left", gcm)),
        Tri::True
    );

    // Presence is independent of whether the value is resolved.
    assert_eq!(eval_src("has(u.params.mode)", &env), Tri::True);
    assert_eq!(eval_src("!has(u.params.mode)", &env), Tri::False);
    assert_eq!(eval_src("has(u.params.padding)", &env), Tri::False);
    assert_eq!(eval_src(r#"u.params.mode == "ecb""#, &env), unknown_mode);
    assert_eq!(eval_src(r#"u.params.mode != "ecb""#, &env), unknown_mode);

    // An unresolved parent does not establish that a child field is present.
    let parent = EvalEnv::new().with_binding(
        "u",
        EvalValue::Map(BTreeMap::from([(
            "params".to_owned(),
            EvalValue::unknown_one(FieldPath::from_dotted("u.params")),
        )])),
    );
    assert_eq!(
        eval_src("has(u.params.mode)", &parent),
        Tri::unknown_one(FieldPath::from_dotted("u.params"))
    );
}

/// Ensures `insert_security_bits` binds known bit counts and preserves unresolved evidence.
#[test]
fn security_bits_bind_known_and_preserve_unknown_paths() {
    use qlens_core::{
        Calg, ParamRole, ParamValue, QuantumStatus, QuantumStatusKind, UnresolvedReason, Value,
    };
    use qlens_policy::eval::{insert_security_bits, quantum_value};

    let rsa = Value::Resolved {
        value: Calg::parse("calg:rsa").expect("valid calg"),
        flows: Vec::new(),
    };
    let aes = Value::Resolved {
        value: Calg::parse("calg:aes").expect("valid calg"),
        flows: Vec::new(),
    };
    let unresolved_alg = Value::<Calg>::Unresolved {
        reason: UnresolvedReason::RuntimeInput,
        candidates: Vec::new(),
    };

    let bind = |alg: &Value<Calg>,
                params: &BTreeMap<ParamRole, Value<ParamValue>>,
                q: &QuantumStatus,
                classical: Option<u16>| {
        let mut u = BTreeMap::new();
        u.insert("quantum".to_owned(), quantum_value(q.status, Some(alg)));
        insert_security_bits(&mut u, Some(alg), params, Some(q), classical);
        EvalEnv::new().with_binding("u", EvalValue::Map(u))
    };

    let empty = BTreeMap::new();
    let q_shor = QuantumStatus {
        status: QuantumStatusKind::ShorBroken,
        effective_bits: Some(0),
        pq_assumptions: Vec::new(),
    };
    let env = bind(&rsa, &empty, &q_shor, Some(112));
    assert_eq!(eval_src("u.classical_bits <= 112", &env), Tri::True);
    assert_eq!(eval_src("u.quantum.effective_bits == 0", &env), Tri::True);

    let q_grover = QuantumStatus {
        status: QuantumStatusKind::GroverReduced,
        effective_bits: Some(64),
        pq_assumptions: Vec::new(),
    };
    let env_g = bind(&aes, &empty, &q_grover, Some(128));
    assert_eq!(
        eval_src("u.quantum.effective_bits < 64", &env_g),
        Tri::False
    );
    assert_eq!(
        eval_src("u.quantum.effective_bits >= 64", &env_g),
        Tri::True
    );
    assert_eq!(eval_src("u.classical_bits >= 128", &env_g), Tri::True);

    let q_unknown = QuantumStatus {
        status: QuantumStatusKind::Unknown,
        effective_bits: None,
        pq_assumptions: Vec::new(),
    };
    let env_alg = bind(&unresolved_alg, &empty, &q_unknown, None);
    assert_eq!(
        eval_src("u.classical_bits <= 112", &env_alg),
        Tri::unknown_one(FieldPath::from_dotted("u.algorithm"))
    );
    assert_eq!(
        eval_src("u.quantum.effective_bits < 64", &env_alg),
        Tri::unknown_one(FieldPath::from_dotted("u.algorithm"))
    );

    let mut params = BTreeMap::new();
    params.insert(
        ParamRole::new(ParamRole::KEY_SIZE).expect("valid param role"),
        Value::Unresolved {
            reason: UnresolvedReason::RuntimeInput,
            candidates: Vec::new(),
        },
    );
    let q_shor_none = QuantumStatus {
        status: QuantumStatusKind::ShorBroken,
        effective_bits: None,
        pq_assumptions: Vec::new(),
    };
    let env_ks = bind(&rsa, &params, &q_shor_none, None);
    assert_eq!(
        eval_src("u.classical_bits <= 112", &env_ks),
        Tri::unknown_one(FieldPath::from_dotted("u.params.key_size"))
    );

    let env_missing = bind(&rsa, &empty, &q_shor_none, None);
    assert_eq!(
        eval_src("u.classical_bits <= 112", &env_missing),
        Tri::unknown_one(FieldPath::from_dotted("u.classical_bits"))
    );
    let q_grover_none = QuantumStatus {
        status: QuantumStatusKind::GroverReduced,
        effective_bits: None,
        pq_assumptions: Vec::new(),
    };
    let env_gm = bind(&aes, &empty, &q_grover_none, None);
    assert_eq!(
        eval_src("u.quantum.effective_bits < 64", &env_gm),
        Tri::unknown_one(FieldPath::from_dotted("u.quantum.effective_bits"))
    );

    let q_na = QuantumStatus {
        status: QuantumStatusKind::NotApplicable,
        effective_bits: None,
        pq_assumptions: Vec::new(),
    };
    let env_na = bind(&aes, &empty, &q_na, None);
    assert_eq!(eval_src("u.classical_bits == null", &env_na), Tri::True);
    assert_eq!(
        eval_src("u.quantum.effective_bits == null", &env_na),
        Tri::True
    );
}
