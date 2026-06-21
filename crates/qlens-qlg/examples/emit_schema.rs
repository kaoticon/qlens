// Breadcrumb: crates/qlens-qlg/examples/emit_schema.rs — Emits the generated QLG 1.0 JSON Schema to stdout.
//! Prints the pretty-formatted Draft 2020-12 JSON Schema generated from `qlens-qlg` types.

fn main() {
    let schema = qlens_qlg::schema_gen::generate_qlg_schema();
    let json = serde_json::to_string_pretty(&schema).expect("serialize generated QLG schema");
    println!("{json}");
}
