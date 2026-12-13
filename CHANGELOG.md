# Changelog

## 0.3.0
- New detections: RC4/ARC4 and Blowfish (broken), secp256k1/X448/ECDHE/DHE (quantum-vulnerable), ChaCha20-Poly1305 (quantum-safe).
- CLI: `--json-out` machine-readable report and `--min-score N` CI threshold on the readiness score.
- Packaging: ships a `py.typed` marker.
- CLI: `--version` flag. CBOM metadata now records files scanned and scan root.
- CI: tests run on Python 3.9-3.14 (ubuntu-24.04, where all these interpreters exist) with least-privilege permissions, plus a package job that builds the wheel, installs it and smoke-tests the CLI.
- Packaging: classifiers, explicit zero runtime dependencies, and a `.[test]` extra.
- Robustness: bounded 2 MB UTF-8 reads (configurable), explicit `errors` on `ScanReport`, symlink containment, deterministic paths, and repeat-scan output exclusion.
- CLI: incomplete scans and output failures exit 2; `--max-file-size` configures input bounds; `--min-score` is validated before scanning.
- Fix: bare `AESGCM` is no longer labelled AES-256, bare ChaCha20 is no longer labelled ChaCha20-Poly1305, and ambiguous CBOM primitives use `other`.
- CBOM: includes the official `$schema` URL and scan-error count; CI validates against the official 1.6 schema pinned by SHA-256.
- Docs: primary NIST/BSI/CycloneDX references, corrected risk-based roadmap wording, and report-path privacy notes.

## 0.2.0
- CBOM output is now a schema-valid CycloneDX 1.6 document (validated against the official schema).
- Fix: elliptic-curve keys were reported as RSA; RSA rules rewritten (OAEP/PSS, RS/PS signatures, Java and Node APIs, PEM headers).
- Skips lock files and minified bundles (their integrity hashes were reported as findings).
- New: `--ignore-dir` (repeatable) and `# pqc-ignore` line marker.
