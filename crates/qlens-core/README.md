# `qlens-core`

> [QLens](../../README.md) › `qlens-core`

Core primitive types, canonical `calg:` algorithm identifiers, stable content-addressed IDs, confidence and derivation tracking, source spans, witnesses, and excerpt redaction shared across QLens crates.

## Features

- Default (`[]`): runtime types without JSON Schema generation.
- `schema`: enables `schemars` Draft 2020-12 `JsonSchema` derives.

## Usage

```rust
use qlens_core::{Calg, Digest};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let calg = Calg::parse("calg:sha-256")?;
    let digest = Digest::sha256_of(b"example");
    assert_eq!(calg.registry_id(), "sha-256");
    assert!(digest.to_canonical_string().starts_with("sha256:"));
    Ok(())
}
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
