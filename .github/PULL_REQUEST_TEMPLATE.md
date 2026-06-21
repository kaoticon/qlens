## Summary

<!-- Explain what changed, why it is needed, and (for scanner changes) which generic capability is affected. -->

## Checklist

- [ ] Scanner changes implement a generic capability and keep cryptographic API knowledge in the KB.
- [ ] New API recognition/resolution tests use real, pinned upstream inputs outside Git where applicable.
- [ ] Relevant checks pass (`cargo clippy --locked --all-targets -- -D warnings`, `cargo nextest run --locked`, `qlens-scanner-lint`, `python3 -IB .github/check.py`).
- [ ] No secrets, private paths, or unredacted scan reports are included.
- [ ] Documentation and schemas are updated where behavior or formats changed.
