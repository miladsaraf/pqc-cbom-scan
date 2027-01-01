<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/pqc-cbom-scan/main/assets/banner.jpg" alt="pqc-cbom-scan von Datanito — Inventarisierung von Post-Quanten-Kryptografie &amp; CBOM" width="100%"></p>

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

<p align="center"><b>Finden Sie quantenanfällige Kryptografie in Ihrem Quellcode, erhalten Sie einen Bereitschaftsscore von 0 bis 100 und exportieren Sie eine CycloneDX-1.6-CBOM. Für EU-, US- und globale Enterprise-Migrationsprogramme zur Post-Quanten-Kryptografie (NIST/BSI).</b></p>

## Warum

Der Einstieg in die Migration zur Post-Quanten-Kryptografie beginnt mit dem Wissen, wo RSA, elliptische Kurven und Diffie-Hellman eingesetzt werden. Die deutsche nationale PQC-Leitlinie (BMI, BMDS und BSI, Oktober 2026) empfiehlt für Hochrisiko-Anwendungsfälle eine Migration bis Ende 2030 und für Mittelrisiko-Anwendungsfälle bis Ende 2035, wobei Niedrigrisiko-Migrationen, wo praktikabel, im Einklang mit der EU-Roadmap abzuschließen sind. Eine Inventarisierung kryptografischer Assets ist der übliche erste Schritt dorthin. `pqc-cbom-scan` liefert Ihnen eine Erstinventarisierung aus dem Quellcode — ganz ohne Abhängigkeiten.

<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/pqc-cbom-scan/main/assets/demo.svg" alt="Terminal-Demo mit echter Ausgabe" width="760"></p>

## Was es tut

- Durchsucht Quell- und Konfigurationsdateien nach RSA, ECDSA/ECDH/secp256k1/EdDSA/X25519, klassischem Diffie-Hellman sowie gebrochenen Primitiven wie MD5, SHA-1, RC4 und Blowfish, unter anderem in Python, Java, JavaScript, Go und PEM-Headern. AES-256, SHA-256/512 und ChaCha20-Poly1305 gelten als quantensicher; ML-KEM/ML-DSA/SLH-DSA als PQC-bereit.
- Schreibt eine **CycloneDX-1.6-CBOM** (`--cbom-out`), die gegen das offizielle 1.6-Schema validiert wird, mit Fundstellen (Datei und Zeile) pro Asset.
- Schreibt einen eigenständigen HTML-Bericht (`--html-out`) und einen Bereitschaftsscore.
- Schlägt in CI mit `--fail-on broken` oder `--fail-on quantum-vulnerable` fehl.
- Überspringt Lockfiles, minifizierte Bundles und Datei-Symlinks, akzeptiert `--ignore-dir` und beachtet einen `# pqc-ignore`-Kommentar in einer Zeile.
- Begrenzt die Eingabe standardmäßig auf 2 MB pro Datei (`--max-file-size`). Übergroße, unlesbare und nicht UTF-8-kodierte Dateien werden als Scan-Fehler gemeldet und führen zu Exit-Code 2; Ausgabedateien werden von Folgescans ausgeschlossen.

## Installation

```bash
pip install pqc-cbom-scan
```

## Verwendung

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

## Einschränkungen

- Es ist ein **Muster-Scanner über Quelltext**. Er sieht keine Kryptografie in kompilierten Binärdateien, in den Internas von Drittanbieter-Bibliotheken, in der TLS-Konfiguration laufender Server oder in Hardware.
- Ein Treffer zeigt, dass ein Algorithmus *erwähnt* wird; er wird möglicherweise nicht in Produktionscode verwendet (Tests, Kommentare, Dokumentation). Der Bereitschaftsscore ist eine grobe Triage-Zahl — keine Bewertung und keine Aussage zur Einhaltung einer Leitlinie.
- Schlüssellängen und Protokollparameter werden noch nicht analysiert. Aus einem nackten `AESGCM` wird nicht auf AES-256 geschlossen, und aus nacktem ChaCha20 nicht auf Poly1305-Authentifizierung.
- Ein Score von 100 bedeutet keine Abzüge aus erkannten Textmustern, nicht, dass die Migration abgeschlossen ist. Gruppierte Algorithmen verwenden das konservative CycloneDX-Primitiv `other`, wenn ihre genaue Rolle nicht ableitbar ist.
- CBOM-Metadaten enthalten das absolute Scan-Root und relative Quellorte; prüfen Sie lokale Pfade, bevor Sie Berichte extern teilen.
- Migrationshinweise verweisen auf NIST FIPS 203/204 und NIST IR 8547; prüfen Sie die aktuelle BSI- und NIST-Leitlinie für Ihren Fall.

## Primärreferenzen

- [NIST IR 8547 (final, October 2026): Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [German national implementation of the EU PQC roadmap (BMI, BMDS and BSI, October 2026)](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Krypto/Leitlinie-Umstellung-PQC.html)
- NIST-Standards: [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)
- [CycloneDX 1.6 JSON schema](https://cyclonedx.org/schema/bom-1.6.schema.json), in CI gegen eine SHA-256-gepinnte Kopie validiert

## Teil von Datanito

<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/pqc-cbom-scan/main/assets/family.png" alt="Datanito AI Guardrails" width="100%"></p>

| Schicht | Repository | Was es tut |
| :-- | :-- | :-- |
| 1 · Datenschutz | [`llm-pii-shield`](https://github.com/miladsaraf/llm-pii-shield) | Schwärzt PII und API-Keys, bevor Text Ihren Server verlässt |
| 2 · Erdung | [`rag-eval-gate`](https://github.com/miladsaraf/rag-eval-gate) | Prüft RAG-Antworten auf Zitate, Zahlen und injizierte Anweisungen |
| 3 · Aufsicht | [`agent-approval`](https://github.com/miladsaraf/agent-approval) | Menschliche Freigabe für Agent-Tool-Aufrufe mit manipulationssicherem Log |
| Begleitend | [`pqc-cbom-scan`](https://github.com/miladsaraf/pqc-cbom-scan) | Findet quantenanfällige Kryptografie und exportiert eine CBOM |
| Begleitend | [`llm-edge-runtime`](https://github.com/miladsaraf/llm-edge-runtime) | Private lokale KI-Workstation — Gedächtnis, Vision, Websuche und sandboxed Agent-Tools |
| Vorschau | [`Datanito-OSS-1-1.5B`](https://huggingface.co/datanito/Datanito-OSS-1-1.5B) | Datenpipeline für das geplante Modell Datanito-OSS-1-1.5B |

## Lizenz

MIT. Copyright (c) 2026 [Milad Saraf](https://miladsaraf.com), [Datanito](https://datanito.com). Siehe [LICENSE](https://github.com/miladsaraf/pqc-cbom-scan/blob/main/LICENSE).
Fragen und Sicherheitsmeldungen: info@miladsaraf.com (siehe [SECURITY.md](https://github.com/miladsaraf/pqc-cbom-scan/blob/main/SECURITY.md)).
