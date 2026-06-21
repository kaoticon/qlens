# Security

> [QLens](README.md) › Security

Treat the scanned tree, saved reports, KB inputs and build instructions as separate trust boundaries. Run the scanner with read-only source and without credentials. Protect generated reports as sensitive data. Use `--kb-source` only with data you have reviewed. Verify distributed archives with `qlens kb verify` before use. Keep publisher identity and key material independent of the scan target.

Report suspected vulnerabilities in private through GitHub private vulnerability reporting on [kaoticon/qlens](https://github.com/kaoticon/qlens/security/advisories/new), or by email to `security@kaoticon.com` when GitHub advisories are unavailable. Include the version, platform, impact and a minimal reproduction with sensitive data removed. Expect an acknowledgement within 3 business days and an initial assessment within 7 business days. Keep keys, scanned source and unredacted reports out of public discussions.
