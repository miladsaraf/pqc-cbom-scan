# pqc-cbom-scan — Deutsche Kurzbeschreibung

**Inventarisierung quantenanfälliger Kryptografie im Quellcode** mit Bereitschaftsscore (0–100) und Export einer schema-validen CycloneDX-1.6-CBOM.

## Erkennung

- **Quantenvulnerabel:** RSA, ECDSA/ECDH/secp256k1/EdDSA/X25519, klassisches Diffie-Hellman (DH, ECDHE, DHE)
- **Gebrochen:** MD5, SHA-1, RC4/ARC4, Blowfish
- **Quantensicher:** AES-256, SHA-256/512, ChaCha20-Poly1305
- **PQC-bereit:** ML-KEM / ML-DSA / SLH-DSA

```bash
pqc-cbom-scan scan ./src --cbom-out cbom.json --html-out report.html --json-out report.json
pqc-cbom-scan scan . --fail-on broken   # Exit 1 bei gebrochenen Algorithmen
pqc-cbom-scan scan . --min-score 80     # Exit 1 unterhalb des Schwellenwerts
```

Orientiert an NIST IR 8547 und der deutschen PQC-Umstellungsleitlinie (BMI/BMDS/BSI, Oktober 2026).

Die vollständige Dokumentation (Englisch) finden Sie im [Haupt-README](../README.md).
