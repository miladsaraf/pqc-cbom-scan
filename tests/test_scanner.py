import json
from pqc_cbom_scan import build_cyclonedx_cbom, scan_path
from pqc_cbom_scan.cli import main as cli_main


def test_detects_broken_and_quantum_vulnerable_and_pqc(tmp_path):
    sample = tmp_path / "crypto_sample.py"
    sample.write_text(
        "import hashlib\n"
        "h1 = hashlib.md5(b'x')\n"
        "k = RSA.generate(2048)\n"
        "alg = 'ML-KEM-768'\n"
        "h2 = hashlib.sha256(b'ok')\n",
        encoding="utf-8",
    )
    rep = scan_path(str(tmp_path))
    assert rep.files_scanned == 1
    assert rep.counts["broken"] == 1
    assert rep.counts["quantum-vulnerable"] == 1
    assert rep.counts["quantum-safe"] == 1
    assert rep.counts["pqc-ready"] == 1
    cbom = build_cyclonedx_cbom(rep)
    assert cbom["bomFormat"] == "CycloneDX" and len(cbom["components"]) == 4


def test_cli_outputs_cbom_html_and_fail_gate(tmp_path):
    src = tmp_path / "app.py"
    src.write_text("import hashlib\nx = hashlib.md5(b'a')\n", encoding="utf-8")
    cbom_out = tmp_path / "cbom.json"
    html_out = tmp_path / "report.html"
    rc = cli_main(["scan", str(tmp_path), "--cbom-out", str(cbom_out), "--html-out", str(html_out), "--fail-on", "broken"])
    assert rc == 1
    assert json.loads(cbom_out.read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"
    assert "Post-Quantum Cryptography Readiness" in html_out.read_text(encoding="utf-8")


def test_lockfiles_ignore_marker_and_ec_not_labelled_rsa(tmp_path):
    (tmp_path / "package-lock.json").write_text('{"integrity": "sha1-abc"}')
    (tmp_path / "a.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "k = ec.generate_private_key(ec.SECP256R1())\n"
        "h = hashlib.md5(b'legacy')  # pqc-ignore\n"
    )
    rep = scan_path(str(tmp_path))
    assert rep.files_scanned == 1
    assert [f.algorithm for f in rep.findings] == ["ECDSA/ECDH"]


def test_rsa_variants_detected(tmp_path):
    (tmp_path / "k.js").write_text("crypto.generateKeyPairSync('rsa', {modulusLength: 2048})\nalg: 'RS256'\n")
    assert scan_path(str(tmp_path)).counts["quantum-vulnerable"] == 2


def test_new_rules_rc4_blowfish_secp256k1_chacha(tmp_path):
    (tmp_path / "c.py").write_text(
        "from Crypto.Cipher import ARC4, Blowfish\n"
        "k = ec.generate_private_key(ec.SECP256K1())\n"
        "c = ChaCha20_Poly1305.new(key=k)\n",
        encoding="utf-8",
    )
    rep = scan_path(str(tmp_path))
    assert rep.counts["broken"] == 2          # RC4 + Blowfish
    assert rep.counts["quantum-vulnerable"] == 1  # secp256k1
    assert rep.counts["quantum-safe"] == 1    # ChaCha20-Poly1305
    cbom = build_cyclonedx_cbom(rep)
    assert cbom["metadata"]["properties"][1]["name"] == "pqc-cbom-scan:files-scanned"


def test_cli_json_out_and_min_score(tmp_path):
    src = tmp_path / "app.py"
    src.write_text("import hashlib\nx = hashlib.md5(b'a')\n", encoding="utf-8")
    out = tmp_path / "report.json"
    assert cli_main(["scan", str(tmp_path), "--json-out", str(out), "--min-score", "80"]) == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["counts"]["broken"] == 1 and data["readiness_score"] < 80
    assert data["findings"][0]["algorithm"] == "MD5"
    # clean project passes a high threshold
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "ok.py").write_text("import hashlib\nh = hashlib.sha256(b'x')\n", encoding="utf-8")
    assert cli_main(["scan", str(clean), "--min-score", "80"]) == 0


def test_dh_variants_detected(tmp_path):
    (tmp_path / "tls.go").write_text("conf := tls.Config{MinVersion: tls.VersionTLS13}\n// ECDHE key exchange\n", encoding="utf-8")
    assert scan_path(str(tmp_path)).counts["quantum-vulnerable"] == 1


def test_cli_version(capsys):
    import pytest
    with pytest.raises(SystemExit) as e:
        cli_main(["--version"])
    assert e.value.code == 0
    assert "0.3.0" in capsys.readouterr().out


def test_ec_private_key_pem_files_are_detected(tmp_path):
    (tmp_path / "ec.pem").write_text(
        "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE...\n-----END EC PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    (tmp_path / "inline.py").write_text(
        'PEM = "-----BEGIN EC PRIVATE KEY-----\\n..."\n',
        encoding="utf-8",
    )
    rep = scan_path(str(tmp_path))
    assert rep.files_scanned == 2
    assert [(f.file, f.line, f.algorithm, f.status) for f in rep.findings] == [
        ("ec.pem", 1, "ECDSA/ECDH", "quantum-vulnerable"),
        ("inline.py", 1, "ECDSA/ECDH", "quantum-vulnerable"),
    ]
    cbom = build_cyclonedx_cbom(rep)
    assert any(c["name"] == "ECDSA/ECDH" for c in cbom["components"])
