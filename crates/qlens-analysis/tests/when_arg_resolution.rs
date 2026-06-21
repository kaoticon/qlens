// Breadcrumb: crates/qlens-analysis/tests/when_arg_resolution.rs — KB alias and self-meaning field matching in when_arg.
//! Exercises `when_arg` alias resolution and KB-declared self-meaning field matching against the
//! real fixture knowledge base and lowered JavaScript/TypeScript calls.

use std::collections::BTreeMap;
use std::path::Path;

use qlens_analysis::direct::Frontends;
use qlens_analysis::when_arg::{refine_when_arg, text_item_matches_rule};
use qlens_core::RepoPath;
use qlens_ir::{Function, Inst, Module, SymbolPath, ValueIdx};
use qlens_kb::model::ParamFieldBinding;
use qlens_kb::{
    Implies, Kb, ModelEntry, ParamMeaning, WhenArgFieldEquals, WhenArgRule, WhenArgThen,
    WhenArgValue,
};

/// Loads the checked-in fixture knowledge base used by `qlens-analysis` tests.
fn fixture_kb() -> Kb {
    Kb::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb"))
        .unwrap()
}

/// Lowers `source` as `path` using the real frontend and asserts syntax validity.
fn lower_js(kb: &Kb, path: &str, source: &[u8]) -> Module {
    let (module, has_errors) = Frontends::new(kb)
        .lower(&RepoPath::new(path).unwrap(), source)
        .unwrap();
    assert!(!has_errors, "unexpected parse error in {path}");
    module
}

/// Finds the first 2-argument call inside `module` and returns its owning function, args, and kwargs.
fn first_binary_call(module: &Module) -> (&Function, &[ValueIdx], &[(String, ValueIdx)]) {
    module
        .functions
        .iter()
        .find_map(|func| {
            func.values.iter().find_map(|vdata| match &vdata.inst {
                Inst::Call { args, kwargs, .. } if args.len() == 2 => {
                    Some((func, args.as_slice(), kwargs.as_slice()))
                }
                _ => None,
            })
        })
        .expect("expected a two-argument call")
}

/// Clones the real `webcrypto.SubtleCrypto.digest` entry from `kb`, optionally binding `name` as a
/// self-meaning `algorithm` property on parameter 0, and installs `rule`.
fn digest_entry_with_rule(kb: &Kb, bind_name_field: bool, rule: WhenArgRule) -> ModelEntry {
    let mut entry = kb
        .models_for_symbol(&SymbolPath::new("webcrypto.SubtleCrypto.digest"), None)
        .first()
        .expect("fixture KB should define webcrypto.SubtleCrypto.digest")
        .clone();
    if bind_name_field {
        entry.params[0].fields.push(ParamFieldBinding {
            path: "name".to_owned(),
            meaning: ParamMeaning::Algorithm,
        });
    }
    entry.when_arg = vec![rule];
    entry
}

/// Builds a `WhenArgThen` that implies canonical `sha-256`.
fn imply_sha256() -> WhenArgThen {
    WhenArgThen {
        implies: Some(Implies::parse("sha-256", "when_arg_resolution", "").unwrap()),
        ..WhenArgThen::default()
    }
}

/// Builds an empty `WhenArgRule` targeting positional argument 0.
fn arg0_rule() -> WhenArgRule {
    WhenArgRule {
        index: Some(0),
        keyword: None,
        equals: None,
        in_values: None,
        contains_any: None,
        starts_with_any: None,
        arg_type_in: None,
        omitted: None,
        field_equals: None,
        then: imply_sha256(),
    }
}

#[test]
fn scalar_predicates_resolve_through_kb_alias_tables() {
    let kb = fixture_kb();
    let eq_rule = WhenArgRule {
        equals: Some(WhenArgValue::String("SHA-256".to_owned())),
        ..arg0_rule()
    };
    let in_rule = WhenArgRule {
        in_values: Some(vec![WhenArgValue::String("SHA-256".to_owned())]),
        ..arg0_rule()
    };

    for path in ["alias.js", "alias.ts"] {
        let matched = lower_js(&kb, path, b"crypto.subtle.digest('sha256', data);");
        let (func, args, kwargs) = first_binary_call(&matched);

        for rule in [&eq_rule, &in_rule] {
            let mut entry = digest_entry_with_rule(&kb, false, rule.clone());
            assert!(refine_when_arg(
                &mut entry,
                args,
                kwargs,
                &[],
                func,
                &(),
                None,
                None,
                &kb
            ));
            assert_eq!(entry.implies.as_ref().map(Implies::as_str), Some("sha-256"));
        }

        for non_matching in [
            b"crypto.subtle.digest('sha-1', data);".as_slice(),
            b"crypto.subtle.digest('calg:sha-256', data);".as_slice(),
        ] {
            let module = lower_js(&kb, path, non_matching);
            let (func, args, kwargs) = first_binary_call(&module);
            let mut entry = digest_entry_with_rule(&kb, false, eq_rule.clone());
            assert!(!refine_when_arg(
                &mut entry,
                args,
                kwargs,
                &[],
                func,
                &(),
                None,
                None,
                &kb
            ));
            assert!(entry.implies.is_none());
        }
    }
}

#[test]
fn unrecognized_non_alias_strings_remain_case_sensitive() {
    let kb = fixture_kb();
    let rule = WhenArgRule {
        equals: Some(WhenArgValue::String("none".to_owned())),
        ..arg0_rule()
    };
    let module = lower_js(&kb, "case.js", b"crypto.subtle.digest('NONE', data);");
    let (func, args, kwargs) = first_binary_call(&module);
    let mut entry = digest_entry_with_rule(&kb, false, rule.clone());
    assert!(!refine_when_arg(
        &mut entry,
        args,
        kwargs,
        &[],
        func,
        &(),
        None,
        None,
        &kb
    ));
    assert!(text_item_matches_rule("none", &rule));
    assert!(!text_item_matches_rule("NONE", &rule));
}

#[test]
fn self_meaning_field_matches_object_and_bare_string_uniformly() {
    let kb = fixture_kb();
    let eq_rule = WhenArgRule {
        equals: Some(WhenArgValue::String("SHA-256".to_owned())),
        ..arg0_rule()
    };
    let in_rule = WhenArgRule {
        in_values: Some(vec![WhenArgValue::String("SHA-256".to_owned())]),
        ..arg0_rule()
    };
    let starts_rule = WhenArgRule {
        starts_with_any: Some(vec!["sha".to_owned()]),
        ..arg0_rule()
    };
    let contains_rule = WhenArgRule {
        contains_any: Some(vec!["256".to_owned()]),
        ..arg0_rule()
    };
    let field_rule = WhenArgRule {
        field_equals: Some(WhenArgFieldEquals {
            field: "name".to_owned(),
            value: WhenArgValue::String("sha256".to_owned()),
            match_scalar: true,
        }),
        ..arg0_rule()
    };
    let wildcard_field_rule = WhenArgRule {
        field_equals: Some(WhenArgFieldEquals {
            field: "name".to_owned(),
            value: WhenArgValue::String("*".to_owned()),
            match_scalar: false,
        }),
        ..arg0_rule()
    };

    let obj_mod = lower_js(
        &kb,
        "obj.js",
        b"crypto.subtle.digest({ name: 'sha256', other: 'sha-1' }, data);",
    );
    let (func, args, kwargs) = first_binary_call(&obj_mod);
    for rule in [
        &eq_rule,
        &in_rule,
        &starts_rule,
        &contains_rule,
        &field_rule,
    ] {
        let mut entry = digest_entry_with_rule(&kb, true, rule.clone());
        assert!(refine_when_arg(
            &mut entry,
            args,
            kwargs,
            &[],
            func,
            &(),
            None,
            None,
            &kb
        ));
        assert_eq!(entry.implies.as_ref().map(Implies::as_str), Some("sha-256"));
    }

    let mismatch_mod = lower_js(
        &kb,
        "mismatch.js",
        b"crypto.subtle.digest({ name: 'sha-1' }, data);",
    );
    let (func, args, kwargs) = first_binary_call(&mismatch_mod);
    for rule in [&eq_rule, &field_rule] {
        let mut entry = digest_entry_with_rule(&kb, true, rule.clone());
        assert!(!refine_when_arg(
            &mut entry,
            args,
            kwargs,
            &[],
            func,
            &(),
            None,
            None,
            &kb
        ));
    }

    let bare_mod = lower_js(&kb, "bare.js", b"crypto.subtle.digest('SHA-256', data);");
    let (func, args, kwargs) = first_binary_call(&bare_mod);

    let mut declared = digest_entry_with_rule(&kb, true, field_rule.clone());
    assert!(refine_when_arg(
        &mut declared,
        args,
        kwargs,
        &[],
        func,
        &(),
        None,
        None,
        &kb
    ));

    let mut undeclared = digest_entry_with_rule(&kb, false, field_rule);
    assert!(!refine_when_arg(
        &mut undeclared,
        args,
        kwargs,
        &[],
        func,
        &(),
        None,
        None,
        &kb
    ));

    let mut wildcard = digest_entry_with_rule(&kb, true, wildcard_field_rule);
    assert!(!refine_when_arg(
        &mut wildcard,
        args,
        kwargs,
        &[],
        func,
        &(),
        None,
        None,
        &kb
    ));
}

#[test]
fn conflicting_field_writes_do_not_match() {
    let kb = fixture_kb();
    let module = lower_js(
        &kb,
        "conflict.js",
        b"crypto.subtle.digest('sha256', 'sha-1');",
    );
    let (func, args, kwargs) = first_binary_call(&module);
    let mut stores = BTreeMap::new();
    stores.insert(
        args[0],
        vec![("name".to_owned(), args[0]), ("name".to_owned(), args[1])],
    );
    let rule = WhenArgRule {
        field_equals: Some(WhenArgFieldEquals {
            field: "name".to_owned(),
            value: WhenArgValue::String("SHA-256".to_owned()),
            match_scalar: false,
        }),
        ..arg0_rule()
    };
    let mut entry = digest_entry_with_rule(&kb, true, rule);
    assert!(!refine_when_arg(
        &mut entry,
        args,
        kwargs,
        &[],
        func,
        &(),
        Some(&stores),
        None,
        &kb
    ));
}
