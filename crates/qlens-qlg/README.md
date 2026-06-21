# `qlens-qlg`

> [QLens](../../README.md) › `qlens-qlg`

QLG 1.0 wire model, fact graph, deterministic JSON and ordered NDJSON readers/writers, canonical digests, diffing, inventory summaries, and schema/reference validation.

## Features

- Default (`[]`): wire model, I/O, canonical digests, and validation.
- `schema`: enables `schemars` schema generation (`qlens-core/schema`) for `qlg-1.0.schema.json`.

## Usage

```rust
use qlens_qlg::{read_any, validate_document};
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let doc = read_any(Path::new("report.qlg.json"))?;
    let checks = validate_document(&doc);
    if !checks.is_valid() {
        return Err(format!("invalid QLG report: {checks:?}").into());
    }
    Ok(())
}
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
