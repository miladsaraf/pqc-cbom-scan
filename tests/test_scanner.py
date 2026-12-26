import json
import pytest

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


def test_dotenv_files_are_scanned(tmp_path):
    (tmp_path / ".env").write_text(
        "LEGACY_HASH=MD5\n"
        "TOKEN_ALG=sha1\n"
        "SIGNING_KEY=-----BEGIN RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    report = scan_path(str(tmp_path))
    assert report.files_scanned == 1
    assert sorted(f.algorithm for f in report.findings) == ["MD5", "RSA", "SHA-1"]
    assert report.counts["broken"] == 2
    assert report.counts["quantum-vulnerable"] == 1


def test_dotenv_variant_files_are_scanned(tmp_path):
    for name in (".env.local", ".env.production", ".env.example"):
        (tmp_path / name).write_text("LEGACY_HASH=md5\n", encoding="utf-8")
    report = scan_path(str(tmp_path))
    assert report.files_scanned == 3
    assert sorted(f.file for f in report.findings) == [".env.example", ".env.local", ".env.production"]
    assert report.counts["broken"] == 3


def test_algorithms_adjacent_to_non_ascii_text_are_detected(tmp_path):
    (tmp_path / "legacy.py").write_text(
        "# 使用MD5和SHA-1以及RC4进行旧版加密\n"
        "h = hashlib.md5(b'x')  # 使用hashlib.md5计算\n"
        "k = '使用RSA.generate生成密钥'\n"
        "sig = '使用RS256签名'\n"
        "ec = '使用ECDSA验签'\n"
        "kem = '使用ML-KEM交换密钥'\n"
        "ok = 'AES-256-GCM 和 SHA-256'\n",
        encoding="utf-8",
    )
    (tmp_path / "identifiers.py").write_text(
        "names = ['MD5Sum', 'XMD5', 'SHA-10', 'XRC4']\n", encoding="utf-8"
    )
    rep = scan_path(str(tmp_path))
    assert rep.counts["broken"] == 4
    assert rep.counts["quantum-vulnerable"] == 3
    assert rep.counts["pqc-ready"] == 1
    assert {f.algorithm for f in rep.findings} == {
        "MD5", "SHA-1", "RC4", "RSA", "ECDSA/ECDH", "ML-KEM/ML-DSA", "AES-256", "SHA-256/512",
    }
    assert all(f.file == "legacy.py" for f in rep.findings)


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


def test_rsa_private_key_pem_files_are_detected(tmp_path):
    (tmp_path / "rsa.pem").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    (tmp_path / "inline.py").write_text(
        'PEM = "-----BEGIN RSA PRIVATE KEY-----\\n..."\n',
        encoding="utf-8",
    )
    rep = scan_path(str(tmp_path))
    assert rep.files_scanned == 2
    assert sorted((f.file, f.line, f.algorithm, f.status) for f in rep.findings) == [
        ("inline.py", 1, "RSA", "quantum-vulnerable"),
        ("rsa.pem", 1, "RSA", "quantum-vulnerable"),
    ]
    cbom = build_cyclonedx_cbom(rep)
    assert any(c["name"] == "RSA" for c in cbom["components"])


def test_cli_rejects_out_of_range_min_score(tmp_path):
    (tmp_path / "app.py").write_text("import hashlib\nhashlib.sha256(b'x')\n", encoding="utf-8")
    for score in ("-1", "101"):
        with pytest.raises(SystemExit) as error:
            cli_main(["scan", str(tmp_path), "--min-score", score])
        assert error.value.code == 2


def test_cli_fail_on_quantum_vulnerable(tmp_path):
    vulnerable = tmp_path / "vulnerable"
    vulnerable.mkdir()
    (vulnerable / "rsa.pem").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    assert cli_main(["scan", str(vulnerable), "--fail-on", "quantum-vulnerable"]) == 1
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "ok.py").write_text("import hashlib\nhashlib.sha256(b'x')\n", encoding="utf-8")
    assert cli_main(["scan", str(clean), "--fail-on", "quantum-vulnerable"]) == 0


def test_cli_scan_errors_return_two(tmp_path, capsys):
    (tmp_path / "bad.py").write_bytes(b"hashlib.md5(b'x')\xff")
    assert cli_main(["scan", str(tmp_path)]) == 2
    err = capsys.readouterr().err
    assert "scan error" in err
    assert "UTF-8" in err


def test_quantum_safe_names_accept_case_prefix_and_separator_variants(tmp_path):
    (tmp_path / "crypto.js").write_text(
        'import hashlib\n'
        'h1 = hashlib.new("sha-256")\n'
        'const h2 = crypto.createHash("sha-512");\n'
        'const c = crypto.createCipheriv("chacha20-poly1305", key, iv);\n'
        'const mode = "AES_256_GCM";\n'
        'const suite = tls.CipherSuite.TLS_CHACHA20_POLY1305_SHA256;\n',
        encoding="utf-8",
    )
    rep = scan_path(str(tmp_path))
    assert rep.counts["quantum-safe"] == 6
    assert sorted(f.algorithm for f in rep.findings) == [
        "AES-256",
        "ChaCha20-Poly1305",
        "ChaCha20-Poly1305",
        "SHA-256/512",
        "SHA-256/512",
        "SHA-256/512",
    ]


def test_chacha20poly1305_without_separator_is_detected(tmp_path):
    (tmp_path / "c.py").write_text(
        "from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305\n"
        "c = ChaCha20Poly1305(key)\n"
        "lower = 'chacha20poly1305'\n",
        encoding="utf-8",
    )
    report = scan_path(str(tmp_path))
    assert [f.algorithm for f in report.findings] == ["ChaCha20-Poly1305"] * 3
    assert all(f.status == "quantum-safe" for f in report.findings)
    assert report.counts["quantum-safe"] == 3


def test_skip_rules_match_case_variants(tmp_path):
    for name in ("APP.MIN.JS", "PACKAGE-LOCK.JSON", "PNPM-LOCK.YAML"):
        (tmp_path / name).write_text("hashlib.md5(b'x')\n", encoding="utf-8")
    (tmp_path / "real.py").write_text("hashlib.md5(b'x')\n", encoding="utf-8")

    report = scan_path(str(tmp_path))
    assert report.files_scanned == 1
    assert [f.file for f in report.findings] == ["real.py"]


def test_skip_directories_are_case_insensitive_and_exclusions_prune_trees(tmp_path):
    for name in ("NODE_MODULES", ".GIT", "__PYCACHE__", "CustomDir"):
        d = tmp_path / name
        d.mkdir()
        (d / "ignored.py").write_text("hashlib.md5(b'x')\n", encoding="utf-8")
    generated = tmp_path / "Generated"
    (generated / "nested").mkdir(parents=True)
    (generated / "nested" / "code.py").write_text("hashlib.md5(b'x')\n", encoding="utf-8")
    (tmp_path / "real.py").write_text("hashlib.md5(b'x')\n", encoding="utf-8")

    report = scan_path(str(tmp_path), ignore_dirs=["customdir"], exclude_paths=[str(generated)])
    assert report.files_scanned == 1
    assert [f.file for f in report.findings] == ["real.py"]
