<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/pqc-cbom-scan/main/assets/banner.jpg" alt="pqc-cbom-scan by Datanito — post-quantum crypto inventory &amp; CBOM" width="100%"></p>

<p align="center">
  <a href="https://pypi.org/project/pqc-cbom-scan/"><img src="https://img.shields.io/pypi/v/pqc-cbom-scan?color=3776ab&label=pypi" alt="pypi"></a>
  <a href="https://github.com/miladsaraf/pqc-cbom-scan/actions/workflows/ci.yml"><img src="https://github.com/miladsaraf/pqc-cbom-scan/actions/workflows/ci.yml/badge.svg" alt="tests"></a>
  <a href="https://huggingface.co/spaces/datanito/pqc-cbom-scan-playground"><img src="https://img.shields.io/badge/playground-live-ff9d00?style=flat-square" alt="Playground"></a>
  <img src="https://img.shields.io/badge/version-0.3.0-2563eb?style=flat-square" alt="version">
  <img src="https://img.shields.io/badge/python-3.9%2B-3776ab?style=flat-square" alt="Python">
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="MIT">
  <img src="https://img.shields.io/badge/runtime%20dependencies-zero-brightgreen?style=flat-square" alt="Zero runtime dependencies">
  <img src="https://img.shields.io/badge/stack-Datanito%20AI%20Guardrails-111827?style=flat-square" alt="Datanito AI Guardrails">
</p>

<p align="center"><a href="https://github.com/miladsaraf/pqc-cbom-scan/blob/main/README.md">English</a> | <a href="https://github.com/miladsaraf/pqc-cbom-scan/blob/main/README.de.md">Deutsch</a></p>

<p align="center"><b>Find quantum-vulnerable cryptography in your source code, get a 0 to 100 readiness score, and export a CycloneDX 1.6 CBOM. For EU, US, and global enterprise post-quantum migration programmes (NIST/BSI).</b></p>

## Why

Migrating to post-quantum cryptography starts with knowing where RSA, elliptic curves and Diffie-Hellman are used. Germany's national PQC guideline (BMI, BMDS and BSI, October 2026) recommends migration for high-risk use cases by the end of 2030 and medium-risk use cases by the end of 2035, with low-risk migration completed where practicable, in line with the EU roadmap. An inventory of cryptographic assets is the usual first step toward that. `pqc-cbom-scan` gives you a first-pass inventory from source code with no dependencies.

<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/pqc-cbom-scan/main/docs/pqc-cbom-scan.gif" alt="Terminal demo with real output — dark themed, monospace font, results shown in terminal style" width="760"></p>

## What it does

- Scans source and config files for RSA, ECDSA/ECDH/secp256k1/EdDSA/X25519, classic Diffie-Hellman, and broken primitives such as MD5, SHA-1, RC4 and Blowfish, across Python, Java, JavaScript, Go, PEM headers and more. AES-256, SHA-256/512 and ChaCha20-Poly1305 count as quantum-safe; ML-KEM/ML-DSA/SLH-DSA as PQC-ready.
- Writes a **CycloneDX 1.6 CBOM** (`--cbom-out`) that validates against the official 1.6 schema, with occurrences (file and line) per asset.
- Writes a self-contained HTML report (`--html-out`) and a readiness score.
- Fails CI with `--fail-on broken` or `--fail-on quantum-vulnerable`.
- Skips lock files, minified bundles and file symlinks, accepts `--ignore-dir`, and honours a `# pqc-ignore` comment on a line.
- Bounds input at 2 MB per file by default (`--max-file-size`). Oversized, unreadable and non-UTF-8 files are reported as scan errors and exit with code 2; output files are excluded from repeat scans.

## Install

```bash
pip install pqc-cbom-scan
```

## Usage

```bash
pqc-cbom-scan scan ./src --cbom-out cbom.json --html-out report.html --json-out report.json --ignore-dir node_modules
pqc-cbom-scan scan . --fail-on broken        # exit 1 if broken algorithms are found
pqc-cbom-scan scan . --min-score 80          # exit 1 if PQC readiness score < 80
pqc-cbom-scan scan . --max-file-size 5000000 # raise the per-file input limit to 5 MB
# Exit codes: 0 = pass, 1 = policy/threshold failure, 2 = invalid input or incomplete scan/output.
```

```python
from pqc_cbom_scan import scan_path, build_cyclonedx_cbom

report = scan_path(".")
print(report.readiness_score)
cbom = build_cyclonedx_cbom(report)
```

## Limits

- It is a **pattern scanner over source text**. It does not see crypto inside compiled binaries, third-party libraries' internals, TLS configuration of running servers, or hardware.
- A match shows an algorithm is *mentioned*; it may not be used in production code (tests, comments, docs). The readiness score is a rough triage number, not an assessment, and not a statement of compliance with any guideline.
- Key sizes and protocol parameters are not analysed yet. Bare `AESGCM` is not assumed to mean AES-256, and bare ChaCha20 is not assumed to include Poly1305 authentication.
- A score of 100 means no penalties from detected text matches, not that migration is complete. Grouped algorithms use the conservative CycloneDX `other` primitive when their exact role cannot be inferred.
- CBOM metadata contains the absolute scan root and relative source locations; review local paths before sharing reports externally.
- Migration hints reference NIST FIPS 203/204 and NIST IR 8547; check current BSI and NIST guidance for your case.

## Primary references

- [NIST IR 8547 (final, October 2026): Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [German national implementation of the EU PQC roadmap (BMI, BMDS and BSI, October 2026)](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Krypto/Leitlinie-Umstellung-PQC.html)
- NIST standards: [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)
- [CycloneDX 1.6 JSON schema](https://cyclonedx.org/schema/bom-1.6.schema.json), validated in CI against a SHA-256-pinned copy

## Part of Datanito

<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/pqc-cbom-scan/main/assets/family.png" alt="Datanito AI Guardrails" width="100%"></p>

| Layer | Repository | What it does |
| :-- | :-- | :-- |
| 1 · Privacy | [`llm-pii-shield`](https://github.com/miladsaraf/llm-pii-shield) | Redacts PII and API keys before text leaves your server |
| 2 · Grounding | [`rag-eval-gate`](https://github.com/miladsaraf/rag-eval-gate) | Checks RAG answers for citations, numbers and injected instructions |
| 3 · Oversight | [`agent-approval`](https://github.com/miladsaraf/agent-approval) | Human sign-off for agent tool calls, with a tamper-evident log |
| Companion | [`pqc-cbom-scan`](https://github.com/miladsaraf/pqc-cbom-scan) | Finds quantum-vulnerable cryptography, exports a CBOM |
| Companion | [`llm-edge-runtime`](https://github.com/miladsaraf/llm-edge-runtime) | Private local AI workstation — memory, vision, web search, and sandboxed agent tools |
| Preview | [`Datanito-OSS-1-1.5B`](https://huggingface.co/datanito/Datanito-OSS-1-1.5B) | Data pipeline for the planned Datanito-OSS-1-1.5B model |

## License

MIT. Copyright (c) 2026 [Milad Saraf](https://miladsaraf.com), [Datanito](https://datanito.com). See [LICENSE](https://github.com/miladsaraf/pqc-cbom-scan/blob/main/LICENSE).
Questions and security reports: info@miladsaraf.com (see [SECURITY.md](https://github.com/miladsaraf/pqc-cbom-scan/blob/main/SECURITY.md)).
