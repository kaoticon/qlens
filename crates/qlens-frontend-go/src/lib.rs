// Breadcrumb: crates/qlens-frontend-go/src/lib.rs — Go frontend.
//! Go syntax and file-local lowering to validated qIR.

#![deny(missing_docs)]

pub mod lower;
pub mod signatures;

use qlens_core::{ClassifiedFile, FileKind, Symbols};
use qlens_frontend_common::{Frontend, FrontendError, Lowered};
use qlens_ir::{CallTarget, Import, Language, Module};
use qlens_kb::Kb;

pub use lower::{GoHints, ParsedGo};

/// Optional type evidence supplied by the caller when local declarations are insufficient.
pub trait GoLookup: Send + Sync {
    /// Return the declared field type for a qualified owner.
    fn resolve_field_type(&self, owner: &str, field: &str) -> Option<&str>;

    /// Return declared types of all result slots of a qualified callable.
    fn resolve_fn_returns(&self, callable: &str) -> Option<&[Option<String>]>;

    /// Return the declared type of a qualified package variable.
    fn resolve_global_type(&self, symbol: &str) -> Option<&str>;
}

/// Optional resolution of a static symbol using its file's import declarations.
pub type TargetResolver = fn(&[Import], &str) -> Option<CallTarget>;

/// Tree-sitter-backed Go frontend. All KB lookups use the caller's selected input.
#[derive(Debug, Default, Clone)]
pub struct GoFrontend {
    kb: Option<Kb>,
}

impl GoFrontend {
    /// Creates a syntax-only frontend without loading any external data.
    #[must_use]
    pub const fn new() -> Self {
        Self { kb: None }
    }

    /// Creates a frontend with an explicit knowledge base.
    #[must_use]
    pub fn with_kb(kb: &Kb) -> Self {
        Self {
            kb: Some(kb.clone()),
        }
    }

    /// Lowers a file and indicates whether the parser recovered from syntax errors.
    ///
    /// # Errors
    ///
    /// Returns a file-specific diagnostic on invalid input or invalid qIR.
    pub fn lower_with_status(
        &self,
        file: &ClassifiedFile,
        src: &[u8],
        symbols: &Symbols,
    ) -> Result<(Module, bool), FrontendError> {
        let lowered = self.lower(file, src, symbols)?;
        Ok((lowered.module, lowered.recovered))
    }

    /// Consumes the same syntax and signatures used for declaration lookup.
    ///
    /// # Errors
    ///
    /// Returns an error for mismatched source bytes or a failed lowering.
    pub fn lower_parsed(
        &self,
        file: &ClassifiedFile,
        src: &[u8],
        symbols: &Symbols,
        parsed: ParsedGo,
        lookup: Option<&dyn GoLookup>,
        resolve_target: Option<TargetResolver>,
    ) -> Result<(Module, bool), FrontendError> {
        let lowered = parsed.lower(
            file,
            src,
            symbols,
            GoHints {
                kb: self.kb.as_ref(),
                lookup,
                resolve_target,
            },
            None,
        )?;
        Ok((lowered.module, lowered.recovered))
    }

    /// Produces the file-local module and, only when evidence changes instructions,
    /// an independent enriched view. Both views use the same syntax and SSA graph.
    ///
    /// `self` supplies the base hints. Additional hints never affect direct lowering.
    ///
    /// # Errors
    ///
    /// Returns the same source errors as [`Self::lower_parsed`] and rejects invalid
    /// projected instructions before returning either module.
    pub fn lower_parsed_pair(
        &self,
        file: &ClassifiedFile,
        src: &[u8],
        symbols: &Symbols,
        parsed: ParsedGo,
        additional: GoHints<'_>,
    ) -> Result<(Module, Option<Module>, bool), FrontendError> {
        let lowered = parsed.lower(
            file,
            src,
            symbols,
            GoHints {
                kb: self.kb.as_ref(),
                lookup: None,
                resolve_target: None,
            },
            Some(additional),
        )?;
        Ok((lowered.module, lowered.enriched, lowered.recovered))
    }
}

impl Frontend for GoFrontend {
    fn language(&self) -> Language {
        Language::Go
    }

    fn accepts(&self, file: &ClassifiedFile) -> bool {
        matches!(file.kind, FileKind::Go)
    }

    fn lower(
        &self,
        file: &ClassifiedFile,
        src: &[u8],
        symbols: &Symbols,
    ) -> Result<Lowered, FrontendError> {
        ParsedGo::parse(file, src, symbols)?.lower(
            file,
            src,
            symbols,
            GoHints {
                kb: self.kb.as_ref(),
                lookup: None,
                resolve_target: None,
            },
            None,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qlens_core::{Origin, RepoPath};
    use qlens_ir::Inst;

    fn input(source: &str) -> ClassifiedFile {
        ClassifiedFile::new(
            RepoPath::new("input.go").expect("valid repository path"),
            FileKind::Go,
            Origin::FirstParty,
            source.as_bytes(),
        )
    }

    fn lower(source: &str) -> Module {
        let (module, recovered) = GoFrontend::new()
            .lower_with_status(&input(source), source.as_bytes(), &Symbols::new())
            .expect("lower Go source");
        assert!(!recovered);
        module
    }

    #[test]
    fn local_short_declarations_and_parameters_shadow_the_import() {
        let source = r#"package demo
import (
    a "example.org/alpha"
    "example.org/beta"
)
func first(a int) { a.Do() }
func second() {
    a.Do()
    {
        a := 1
        a.Do()
    }
    a.Do()
    beta.Run()
}
"#;
        let module = lower(source);
        let mut calls = Vec::new();
        for function in module.functions.iter() {
            for value in function.values.iter() {
                if let Inst::Call {
                    target: CallTarget::Static(name),
                    recv,
                    ..
                } = &value.inst
                {
                    let prefix = &source[..value.span.byte_start as usize];
                    let line = prefix.bytes().filter(|c| *c == b'\n').count() + 1;
                    calls.push((name.as_str(), line, recv.is_some()));
                }
            }
        }
        assert_eq!(
            calls,
            [
                ("Do", 6, true),
                ("example.org/alpha.Do", 8, false),
                ("Do", 11, true),
                ("example.org/alpha.Do", 13, false),
                ("example.org/beta.Run", 14, false),
            ]
        );
        let beta = module
            .imports
            .iter()
            .find(|import| lower::go_import_matches_local_pkg(import, "beta"))
            .expect("implicit package import");
        assert_eq!(beta.path.as_str(), "example.org/beta");
    }

    /// Verifies that unaliased imported package calls resolve to their full import paths without
    /// breaking alias resolution, blank/dot imports, or local shadowing.
    #[test]
    fn unaliased_imported_package_calls_emit_full_import_path() {
        let source = r#"package demo
import (
    "example.com/vendor/pkg"
    alt "example.org/other/pkg"
    _ "example.org/blank/ignored"
    . "example.org/dot/exported"
)
func run() {
    pkg.Func()
    alt.Func()
    unimported.Call()
    exportedCall()
}
func shadowed(pkg int) {
    pkg.Func()
}
"#;
        let module = lower(source);
        let calls: Vec<_> = module
            .functions
            .iter()
            .flat_map(|function| function.values.iter())
            .filter_map(|value| match &value.inst {
                Inst::Call {
                    target: CallTarget::Static(name),
                    recv,
                    ..
                } => Some((name.as_str(), recv.is_some())),
                _ => None,
            })
            .collect();
        assert_eq!(
            calls,
            [
                ("example.com/vendor/pkg.Func", false),
                ("example.org/other/pkg.Func", false),
                ("unimported.Call", false),
                ("exportedCall", false),
                ("Func", true),
            ]
        );
    }

    #[test]
    fn argument_offsets_point_to_the_original_source() {
        let source = "package demo\nimport \"example.org/alpha\"\nfunc f() { x, _ := alpha.New(1); x.Close() }\n";
        let module = lower(source);
        let function = module.functions.iter().next().expect("function f");
        let calls: Vec<_> = function
            .values
            .iter_enumerated()
            .filter(|(_, value)| matches!(value.inst, Inst::Call { .. }))
            .collect();
        assert_eq!(calls.len(), 2);
        let (idx, first) = calls[0];
        let Inst::Call { args, .. } = &first.inst else {
            unreachable!()
        };
        assert_eq!(args.len(), 1);
        let arg = function.values[args[0]].span;
        assert_eq!(&source[arg.byte_start as usize..arg.byte_end as usize], "1");
        assert_eq!(
            &source[first.span.byte_start as usize..first.span.byte_end as usize],
            "alpha.New(1)"
        );
        assert!(
            matches!(&calls[1].1.inst, Inst::Call { recv: Some(receiver), .. } if *receiver == idx)
        );
    }

    #[test]
    fn self_embedded_pointer_allows_other_embedded_members_to_resolve() {
        let module = lower(
            r#"package demo
type Handle struct {}
type Child struct { Item Handle }
type Parent struct { *Parent; Child }
func (Child) Open() Handle { return Handle{} }
func (Handle) Read() {}
func use(p *Parent) { p.Item.Read(); p.Open().Read() }
"#,
        );
        let receivers = module.functions.iter().flat_map(|function| function.values.iter())
            .filter(|value| matches!(&value.inst, Inst::Cast { ty, .. } if ty.as_str() == "demo.Handle"))
            .count();
        assert_eq!(receivers, 2);
    }

    #[test]
    fn parser_recovery_is_visible_and_strict_lowering_rejects_it() {
        let source = "package demo\nfunc f() {}\n}";
        let file = input(source);
        let symbols = Symbols::new();
        let frontend = GoFrontend::new();
        let lowered = frontend
            .lower(&file, source.as_bytes(), &symbols)
            .expect("recover valid function");
        assert!(lowered.recovered);
        assert!(lowered.enriched.is_none());
        assert!(matches!(
            lower::lower_go_file(&file, source.as_bytes(), &symbols),
            Err(FrontendError::Parse { .. })
        ));
    }

    #[test]
    fn parsed_syntax_cannot_be_reused_with_changed_bytes() {
        let source = "package demo\nfunc f() {}";
        let file = input(source);
        let symbols = Symbols::new();
        let syntax = ParsedGo::parse(&file, source.as_bytes(), &symbols).expect("valid file");
        let result = GoFrontend::new().lower_parsed(
            &file,
            b"package demo\nfunc g() {}",
            &symbols,
            syntax,
            None,
            None,
        );
        assert!(matches!(result, Err(FrontendError::Lowering { .. })));
    }

    #[test]
    fn paired_native_binding_keeps_original_instructions_and_recovery() {
        fn resolve(imports: &[Import], name: &str) -> Option<CallTarget> {
            (imports.len() == 1 && name == "example.org/driver.Open").then(|| {
                CallTarget::Static(qlens_ir::SymbolPath::new("canonical.example/driver.Open"))
            })
        }
        let source = "package demo\nimport \"example.org/driver\"\nfunc f() { driver.Open(); driver.Open() }\nfunc g(driver T) { driver.Open() }\n}";
        let file = input(source);
        let symbols = Symbols::new();
        let local = GoFrontend::new();
        let (direct, projected, recovered) = local
            .lower_parsed_pair(
                &file,
                source.as_bytes(),
                &symbols,
                ParsedGo::parse(&file, source.as_bytes(), &symbols).unwrap(),
                GoHints {
                    resolve_target: Some(resolve),
                    ..GoHints::default()
                },
            )
            .unwrap();
        assert!(recovered);
        assert_eq!(
            direct,
            local
                .lower_with_status(&file, source.as_bytes(), &symbols)
                .unwrap()
                .0
        );
        let projected = projected.expect("two calls resolved");
        let mut changed = Vec::new();
        for (a, b) in direct.functions.iter().zip(projected.functions.iter()) {
            assert_eq!(a.attrs, b.attrs);
            assert_eq!(a.blocks, b.blocks);
            for (before, after) in a.values.iter().zip(b.values.iter()) {
                assert_eq!(before.span, after.span);
                if before.inst != after.inst {
                    assert!(
                        matches!(&before.inst, Inst::Call{target: CallTarget::Static(name), recv:None,..} if name.as_str()=="example.org/driver.Open")
                    );
                    assert!(
                        matches!(&after.inst, Inst::Call{target: CallTarget::Static(name), recv:None,..} if name.as_str()=="canonical.example/driver.Open")
                    );
                    changed.push(before.span.byte_start);
                }
            }
        }
        let offsets: Vec<_> = source
            .match_indices("driver.Open()")
            .take(2)
            .map(|(offset, _)| u32::try_from(offset).unwrap())
            .collect();
        assert_eq!(changed, offsets);
    }

    #[test]
    fn empty_hints_reuse_the_direct_module() {
        let source = "package demo\nfunc f() { invoke() }";
        let file = input(source);
        let symbols = Symbols::new();
        let (direct, projected, recovered) = GoFrontend::new()
            .lower_parsed_pair(
                &file,
                source.as_bytes(),
                &symbols,
                ParsedGo::parse(&file, source.as_bytes(), &symbols).unwrap(),
                GoHints::default(),
            )
            .unwrap();
        assert!(!recovered);
        assert_eq!(direct, lower(source));
        assert!(projected.is_none());
    }

    #[test]
    fn test_table_expectations_lower_generically_with_test_origin() {
        let source = r#"package demo
import "example.org/cfg"
func TestConfigTable(t *testing.T) {
    cases := []struct {
        input *cfg.Config
        want  *cfg.Config
    }{
        {
            input: &cfg.Config{MinVersion: 1},
            want:  &cfg.Config{MinVersion: 2},
        },
        {
            &cfg.Config{MinVersion: 3},
            &cfg.Config{MinVersion: 4},
        },
    }
    _ = cases
}
"#;
        let module = lower(source);
        let func = module.functions.iter().next().expect("TestConfigTable");
        assert!(func.attrs.is_test);
        assert!(func.values.iter().all(|v| !matches!(
            &v.inst,
            Inst::Opaque { label, .. }
                if matches!(label.as_deref(), Some("test_expectation_tls_config" | "table_row"))
        )));
        let config_news = func
            .values
            .iter()
            .filter(|v| matches!(&v.inst, Inst::New { ty, .. } if ty.as_str() == "example.org/cfg.Config"))
            .count();
        assert_eq!(config_news, 4);
        let min_version_stores = func
            .values
            .iter()
            .filter(
                |v| matches!(&v.inst, Inst::Store { field, .. } if field.as_str() == "MinVersion"),
            )
            .count();
        assert_eq!(min_version_stores, 4);
    }
}
