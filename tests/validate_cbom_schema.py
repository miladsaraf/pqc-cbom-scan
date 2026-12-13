"""Validate a representative CBOM against an official CycloneDX 1.6 schema.

CI installs jsonschema and passes the pinned schema path as argv[1]. This script is
intentionally not collected as a unit test because validation requires that extra.
"""
import json
import sys

from jsonschema import validate

from pqc_cbom_scan import Finding, ScanReport, build_cyclonedx_cbom


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: python tests/validate_cbom_schema.py <bom-1.6.schema.json>")
    with open(sys.argv[1], encoding="utf-8") as handle:
        schema = json.load(handle)
    report = ScanReport(
        root="/example/project",
        files_scanned=2,
        readiness_score=75,
        counts={"broken": 1, "quantum-vulnerable": 1, "quantum-safe": 1, "pqc-ready": 1},
        findings=[
            Finding("src/hash.py", 1, "MD5", "broken", "Replace MD5.", "hashlib.md5(data)"),
            Finding("src/key.py", 2, "RSA", "quantum-vulnerable", "Migrate to ML-KEM.", "RSA.generate(2048)"),
            Finding("src/aead.py", 3, "ChaCha20-Poly1305", "quantum-safe", "Keep AEAD.", "ChaCha20_Poly1305"),
            Finding("src/pqc.py", 4, "ML-KEM/ML-DSA", "pqc-ready", "PQC detected.", "ML-KEM-768"),
        ],
    )
    validate(instance=build_cyclonedx_cbom(report), schema=schema)
    print("CBOM validates against the official CycloneDX 1.6 schema")


if __name__ == "__main__":
    main()
