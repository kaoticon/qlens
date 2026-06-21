// Breadcrumb: crates/qlens-analysis/tests/options_arguments.rs — Object argument binding.
//! Preserve the source arity of calls with object arguments.

use qlens_analysis::{incomplete, scan, Source};
use qlens_kb::Kb;
use std::path::Path;

#[test]
fn object_properties_are_distinct_from_keyword_arguments() {
    let kb =
        Kb::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../qlens-kb/tests/fixtures/kb"))
            .unwrap();
    for path in ["use.js", "use.ts"] {
        let source = b"crypto.subtle.digest({name: 'SHA-256'}, data);";
        let direct = scan(&[Source::new(path, source)], &kb).unwrap();
        assert!(!incomplete(&direct), "{:?}", direct.diagnostics);
        assert_eq!(direct.facts.sites.len(), 1);
        assert_eq!(direct.facts.usages.len(), 1);
        assert_eq!(
            direct.facts.usages[0]
                .algorithm
                .known()
                .unwrap()
                .registry_id(),
            "sha-256"
        );

        let dynamic =
            b"function invoke(selected) { return crypto.subtle.digest({name: selected}, data); }";
        let unresolved = scan(&[Source::new(path, dynamic)], &kb).unwrap();
        assert!(incomplete(&unresolved));
        assert_eq!(unresolved.facts.usages.len(), 1);
        assert!(unresolved.facts.usages[0].algorithm.is_unresolved());

        for invalid in [
            "crypto.subtle.digest({name: 'SHA-256'});",
            "crypto.subtle.digest({name: 'SHA-256'}, data, data);",
        ] {
            let report = scan(&[Source::new(path, invalid.as_bytes())], &kb).unwrap();
            assert!(incomplete(&report));
            assert!(report.facts.sites.is_empty());
            assert!(report.facts.usages.is_empty());
        }
    }
}
