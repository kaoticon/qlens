// Breadcrumb: crates/qlens-frontend-go/tests/go_scopes.rs — Lexical scoping and capture tests for Go lowering.
//! Checks which declaration supplies a cipher value or call target in the lowered Go IR.

use qlens_core::{ClassifiedFile, Digest, FileKind, Origin, RepoPath, Symbols};
use qlens_frontend_common::Frontend;
use qlens_frontend_go::GoFrontend;
use qlens_ir::{validate, CallTarget, Inst, Literal, Module, OpaqueKind, UnaryOp};

/// Lowers `source` as a synthetic Go file path and validates every emitted `qIR` function.
fn lower(source: &str) -> Module {
    let bytes = source.as_bytes();
    let file = ClassifiedFile {
        path: RepoPath::new("modes.go").unwrap(),
        kind: FileKind::Go,
        origin: Origin::FirstParty,
        content_hash: Digest::blake3_of(bytes),
        size: u64::try_from(bytes.len()).unwrap(),
    };
    let module = GoFrontend::new()
        .lower(&file, bytes, &Symbols::new())
        .unwrap()
        .module;
    for func in module.functions.iter() {
        validate(func).unwrap();
    }
    module
}

/// Verifies lexical shadowing across blocks, `if`, `switch`, `range`, `select`, and callbacks.
#[test]
fn each_cipher_use_reads_its_lexically_visible_declaration() {
    let module = lower(
        r#"
package modes

import (
    "crypto/aes"
    "crypto/cipher"
    "crypto/des"
)

func check(source string, block cipher.Block) {}
func inspect(key []byte, flag bool, blocks []cipher.Block, ch chan cipher.Block, input any) {
    block, _ := aes.NewCipher(key)
    {
        block, _ := des.NewCipher(key)
        check("crypto/des.NewCipher", (block))
        {
            var block, _ = aes.NewCipher(key)
            check("crypto/aes.NewCipher", block)
        }
        check("crypto/des.NewCipher", block)
    }
    check("crypto/aes.NewCipher", block)
    if block, err := des.NewTripleDESCipher(key); err == nil {
        check("crypto/des.NewTripleDESCipher", block)
    } else {
        check("crypto/des.NewTripleDESCipher", block)
    }
    switch flag {
    case true:
        block, _ := des.NewCipher(key)
        check("crypto/des.NewCipher", block)
    default:
        check("crypto/aes.NewCipher", block)
    }
    switch block := input.(type) {
    case cipher.Block:
        _ = block
    default:
        _ = block
    }
    check("crypto/aes.NewCipher", block)
    for _, block := range blocks { _ = block }
    select {
    case block := <-ch:
        _ = block
    default:
        check("crypto/aes.NewCipher", block)
    }
    _ = func(block cipher.Block) { _ = block }
    _ = func() { block, _ = des.NewCipher(key) }
    check("crypto/aes.NewCipher", block)
    defer func() { block, _ = des.NewCipher(key) }()
    check("crypto/aes.NewCipher", block)
    func(prior cipher.Block) {
        block, _ = des.NewCipher(key)
        check("crypto/aes.NewCipher", prior)
    }(block)
    check("crypto/des.NewCipher", block)
    {
        block, _ = des.NewTripleDESCipher(key)
    }
    other, _ := aes.NewCipher(key)
    block, previous := other, block
    check("crypto/aes.NewCipher", block)
    check("crypto/des.NewTripleDESCipher", previous)
    block, previous = previous, block
    check("crypto/des.NewTripleDESCipher", block)
    check("crypto/aes.NewCipher", previous)
}
"#,
    );
    let inspect = module
        .functions
        .iter()
        .find(|f| f.name.as_str() == "inspect")
        .unwrap();
    let mut checked = 0;
    for value in inspect.values.iter() {
        let Inst::Call {
            target: CallTarget::Static(name),
            args,
            ..
        } = &value.inst
        else {
            continue;
        };
        if name.as_str() == "check" {
            let Inst::Const(Literal::Str(expected)) = &inspect.values[args[0]].inst else {
                panic!("missing expected constructor");
            };
            let producer = &inspect.values[args[1]].inst;
            assert!(
                matches!(producer, Inst::Call { target: CallTarget::Static(symbol), .. } if symbol.as_str() == expected),
                "expected {expected}, got {producer:?}"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 18);
}

/// Verifies local bindings shadowing imported package aliases end at their enclosing Go block.
#[test]
fn import_shadowing_ends_at_the_enclosing_go_block() {
    let module = lower(
        r#"
package modes

import (
    symmetric "crypto/aes"
    . "crypto/des"
    "crypto/cipher"
)
type factory struct{}
func (factory) NewCipher(key []byte) (cipher.Block, error) { return nil, nil }

func inspect(key []byte) {
    {
        symmetric := factory{}
        _, _ = symmetric.NewCipher(key)
        NewTripleDESCipher := symmetric.NewCipher
        _, _ = (NewTripleDESCipher)(key)
    }
    _, _ = (symmetric.NewCipher)(key)
    _, _ = NewTripleDESCipher(key)
}
func named(key []byte) (symmetric factory) {
    _, _ = symmetric.NewCipher(key)
    return
}
"#,
    );
    let inspect = module
        .functions
        .iter()
        .find(|f| f.name.as_str() == "inspect")
        .unwrap();
    let calls: Vec<_> = inspect
        .values
        .iter()
        .filter_map(|v| match &v.inst {
            Inst::Call { target, recv, .. } => Some((target, recv)),
            _ => None,
        })
        .collect();
    assert!(matches!(calls.as_slice(), [
        (CallTarget::Static(local), Some(_)),
        (CallTarget::Dynamic(_), None),
        (CallTarget::Static(imported), None),
        (CallTarget::Static(bare), None)
    ] if local.as_str() == "NewCipher" && imported.as_str() == "crypto/aes.NewCipher" && bare.as_str() == "NewTripleDESCipher"));
    let named = module
        .functions
        .iter()
        .find(|f| f.name.as_str() == "named")
        .unwrap();
    assert!(named.values.iter().any(|v| matches!(&v.inst, Inst::Call {
        target: CallTarget::Static(member), recv: Some(_), ..
    } if member.as_str() == "NewCipher")));
}

/// Verifies deferred and goroutine callbacks mark mutated captures while keeping stable captures intact.
#[test]
fn delayed_callbacks_distinguish_mutable_captures_from_stable_blocks() {
    let module = lower(
        r#"
package modes
import ("crypto/aes"; "crypto/des"; "crypto/cipher")
func observe(b cipher.Block) {}
func schedule(key []byte) {
    block, _ := aes.NewCipher(key)
    stable, _ := des.NewCipher(key)
    defer func() { observe(block); observe(stable) }()
    block, _ = des.NewTripleDESCipher(key)
    go func() { block, _ = aes.NewCipher(key) }()
    observe(block)
}
"#,
    );
    let f = module
        .functions
        .iter()
        .find(|f| f.name.as_str() == "schedule")
        .unwrap();
    let origins: Vec<_> = f
        .values
        .iter()
        .filter_map(|v| {
            if let Inst::Call {
                target: CallTarget::Static(s),
                args,
                ..
            } = &v.inst
            {
                if s.as_str() == "observe" {
                    return Some(&f.values[args[0]].inst);
                }
            }
            None
        })
        .collect();
    let [Inst::Opaque { kind, label, .. }, Inst::Call {
        target: CallTarget::Static(stable),
        ..
    }, Inst::Phi(incoming)] = origins.as_slice()
    else {
        panic!("unexpected captured variable origins: {origins:?}");
    };
    assert_eq!(*kind, OpaqueKind::UnprovenFlow);
    assert_eq!(label.as_deref(), Some("mutable_capture"));
    assert_eq!(stable.as_str(), "crypto/des.NewCipher");
    let mut choices: Vec<_> = incoming
        .iter()
        .map(|(_, value)| match &f.values[*value].inst {
            Inst::Call {
                target: CallTarget::Static(symbol),
                ..
            } => symbol.as_str(),
            other => panic!("expected a cipher constructor, got {other:?}"),
        })
        .collect();
    choices.sort_unstable();
    assert_eq!(
        choices,
        ["crypto/aes.NewCipher", "crypto/des.NewTripleDESCipher"]
    );
}

/// Verifies address-taken bindings become opaque across pointer writes while unaddressed copies stay stable.
#[test]
fn a_pointer_can_change_only_the_binding_whose_address_was_taken() {
    let module = lower(
        r#"
package modes
import ("crypto/aes"; "crypto/des"; "crypto/cipher")
func replace(p *cipher.Block, replacement cipher.Block) { *p = replacement }
func use(b cipher.Block) {}
func pointer(key []byte) {
    block, _ := aes.NewCipher(key)
    saved := block
    replacement, _ := des.NewCipher(key)
    p := &(block)
    *p = replacement
    use(block)
    use(*p)
    block, _ = aes.NewCipher(key)
    replace(p, replacement)
    use(block)
    use(saved)
}
func loop(key []byte, flag bool) {
    block, _ := aes.NewCipher(key)
    replacement, _ := des.NewCipher(key)
    for flag {
        use(block)
        replace(&block, replacement)
    }
}
"#,
    );
    let f = module
        .functions
        .iter()
        .find(|f| f.name.as_str() == "pointer")
        .unwrap();
    let origins: Vec<_> = f
        .values
        .iter()
        .filter_map(|v| match &v.inst {
            Inst::Call {
                target: CallTarget::Static(name),
                args,
                ..
            } if name.as_str() == "use" => Some(&f.values[args[0]].inst),
            _ => None,
        })
        .collect();
    assert!(
        matches!(origins.as_slice(), [
        Inst::Opaque { kind: first, .. }, Inst::UnOp { op: UnaryOp::Deref, .. },
        Inst::Opaque { kind: second, .. }, Inst::Call { target: CallTarget::Static(saved), .. }
    ] if *first == OpaqueKind::AddressOf && *second == OpaqueKind::AddressOf && saved.as_str() == "crypto/aes.NewCipher"),
        "{origins:?}"
    );
    let loop_fn = module
        .functions
        .iter()
        .find(|f| f.name.as_str() == "loop")
        .unwrap();
    let arg = loop_fn
        .values
        .iter()
        .find_map(|v| match &v.inst {
            Inst::Call {
                target: CallTarget::Static(name),
                args,
                ..
            } if name.as_str() == "use" => Some(args[0]),
            _ => None,
        })
        .unwrap();
    let Inst::Phi(reaching) = &loop_fn.values[arg].inst else {
        panic!("missing loop-carried pointer write");
    };
    assert!(reaching.iter().any(|(_, v)| matches!(
        &loop_fn.values[*v].inst,
        Inst::Opaque {
            kind: OpaqueKind::AddressOf,
            ..
        }
    )));
}
