# `qlens-trust`

> [QLens](../../README.md) › `qlens-trust`

Shared Sigstore keyless bundle verifier and FIPS 204 ML-DSA-87 / ML-DSA-65 post-quantum co-signature verifier for QLens Knowledge Base bundles and release archives.

## Features

- Default (`[]`): offline Sigstore Fulcio/Rekor verification, ML-DSA signature verification, SHAKE256 external-µ computation, and release archive verification (`verify_release_archive`).
- `signing`: enables ML-DSA key derivation and payload signing helpers (`fips204/default-rng`).

## Usage

```rust
use qlens_trust::{load_trusted_root, verify_sigstore_bundle, SignerIdentity};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bundle_json = std::fs::read("bundle.sigstore.json")?;
    let payload = std::fs::read("payload.tar")?;
    let root = load_trusted_root(None)?;
    let identity = SignerIdentity::kb_from_env()?;
    verify_sigstore_bundle(&bundle_json, &payload, &[identity], &root)?;
    Ok(())
}
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
