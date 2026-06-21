// Breadcrumb: crates/qlens-kb/tests/schema_drift.rs — Drift guard comparing generated JSON Schemas against committed schema files.
//! Verifies that all nine committed `schema/*.schema.json` files stay byte-identical to
//! [`qlens_kb::schema_gen::generate_all_schemas`]. Set `QLENS_UPDATE_SCHEMA=1` to rewrite them.

#![cfg(feature = "schema")]

use std::fs;
use std::path::Path;

use qlens_kb::schema_gen::generate_all_schemas;

#[test]
fn committed_kb_schemas_match_generated_rust_types() {
    let schema_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("schema");
    let update = std::env::var("QLENS_UPDATE_SCHEMA").as_deref() == Ok("1");

    for (filename, generated) in generate_all_schemas() {
        let path = schema_dir.join(filename);
        if update {
            fs::write(&path, &generated).unwrap_or_else(|err| {
                panic!("failed to update {}: {err}", path.display());
            });
            continue;
        }
        let committed = fs::read_to_string(&path).unwrap_or_else(|err| {
            panic!("failed to read {}: {err}", path.display());
        });
        assert_eq!(
            committed,
            generated,
            "schema drift detected in {filename}; regenerate with `QLENS_UPDATE_SCHEMA=1 cargo test -p qlens-kb --features schema --test kb_schema_drift` or `cargo run -p qlens-kb-tool --bin xtask --features schema -- kb-schema --write`"
        );
    }
}
