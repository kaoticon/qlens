# `qlens-kb`

> [QLens](../../README.md) › `qlens-kb`

Knowledge Base schemas, strict YAML/JSON loader, extension registration, canonical formatting, and query API for QLens cryptographic definitions and policies.

## Features

- Default (`[]`): schemas, strict directory loading (`Kb::load_dir`), formatting, and query API without trust or signing dependencies.
- `schema`: enables `schemars` Draft 2020-12 schema generation (`qlens-core/schema`).
- `verify`: enables bundle archive verification, signing helpers, deployment policies, and extension compatibility checks via `qlens-trust`.

## Usage

```rust
use qlens_kb::{kb_info, Kb};
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let kb = Kb::load_dir(Path::new("path/to/kb"))?;
    let info = kb_info(&kb);
    println!("KB {} ({} models)", info.version, info.api_model_count);
    Ok(())
}
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
