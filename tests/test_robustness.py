import json
import os

import pytest

from pqc_cbom_scan import build_cyclonedx_cbom, scan_path
from pqc_cbom_scan.cli import main as cli_main


def test_missing_or_file_root_is_rejected(tmp_path, capsys):
    source = tmp_path / "app.py"
    source.write_text("hashlib.md5(b'x')", encoding="utf-8")
    with pytest.raises(ValueError, match="not a directory"):
        scan_path(str(tmp_path / "missing"))
    with pytest.raises(ValueError, match="not a directory"):
        scan_path(str(source))
    assert cli_main(["scan", str(tmp_path / "missing")]) == 2
    assert "not a directory" in capsys.readouterr().err


def test_oversized_and_invalid_utf8_files_make_scan_incomplete(tmp_path):
    (tmp_path / "large.py").write_text("hashlib.md5(b'x')", encoding="utf-8")
    report = scan_path(str(tmp_path), max_file_size=8)
    assert report.files_scanned == 0
    assert len(report.errors) == 1
    assert "size limit" in report.errors[0]

    (tmp_path / "large.py").unlink()
    (tmp_path / "binary.py").write_bytes(b"hashlib.md5(b'x')\xff")
    report = scan_path(str(tmp_path))
    assert report.files_scanned == 0
    assert len(report.errors) == 1
    assert "UTF-8" in report.errors[0]

    with pytest.raises(ValueError, match="max_file_size"):
        scan_path(str(tmp_path), max_file_size=0)


def test_symlinked_files_cannot_escape_scan_root(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("hashlib.md5(b'x')", encoding="utf-8")
    (root / "linked.py").symlink_to(outside)
    report = scan_path(str(root))
    assert report.files_scanned == 0
    assert report.findings == []
    assert report.errors == []


def test_outputs_are_excluded_when_scanning_same_root_twice(tmp_path):
    (tmp_path / "app.py").write_text("hashlib.md5(b'x')", encoding="utf-8")
    cbom = tmp_path / "cbom.json"
    html = tmp_path / "report.html"
    arguments = ["scan", str(tmp_path), "--cbom-out", str(cbom), "--html-out", str(html)]
    assert cli_main(arguments) == 0
    assert cli_main(arguments) == 0
    document = json.loads(cbom.read_text(encoding="utf-8"))
    files_scanned = next(p["value"] for p in document["metadata"]["properties"] if p["name"] == "pqc-cbom-scan:files-scanned")
    assert files_scanned == "1"
    assert len(document["components"]) == 1


def test_cli_output_errors_return_two(tmp_path, capsys):
    (tmp_path / "app.py").write_text("hashlib.sha256(b'x')", encoding="utf-8")
    missing_parent = tmp_path / "missing" / "report.html"
    assert cli_main(["scan", str(tmp_path), "--html-out", str(missing_parent)]) == 2
    assert "error:" in capsys.readouterr().err


def test_algorithm_labels_do_not_assume_key_size_or_authentication(tmp_path):
    (tmp_path / "ambiguous.py").write_text("AESGCM(key)\nChaCha20.new(key=key)\n", encoding="utf-8")
    assert scan_path(str(tmp_path)).findings == []

    (tmp_path / "ambiguous.py").write_text("AES-256-GCM\nChaCha20_Poly1305.new(key=key)\n", encoding="utf-8")
    report = scan_path(str(tmp_path))
    assert [f.algorithm for f in report.findings] == ["AES-256", "ChaCha20-Poly1305"]
    components = build_cyclonedx_cbom(report)["components"]
    chacha = next(c for c in components if c["name"] == "ChaCha20-Poly1305")
    assert chacha["cryptoProperties"]["algorithmProperties"]["primitive"] == "ae"
def test_scan_skips_fifo_without_hanging(tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("requires POSIX mkfifo")
    (tmp_path / "app.py").write_text("import hashlib\n", encoding="utf-8")
    os.mkfifo(tmp_path / "pipe.py")
    report = scan_path(str(tmp_path))
    assert report.files_scanned == 1
    assert report.errors == []


def test_scan_empty_file_detected_as_no_findings(tmp_path):
    """Empty files should scan without error and find no crypto."""
    empty_file = tmp_path / "empty.py"
    empty_file.write_text("", encoding="utf-8")
    report = scan_path(str(tmp_path))
    assert report.files_scanned == 1
    assert report.counts["broken"] == 0
    assert report.counts["quantum-vulnerable"] == 0
    assert report.findings == []


def test_scan_binary_only_file_handled_gracefully(tmp_path):
    """Binary files without UTF-8 content should be handled gracefully."""
    # Create a file with non-UTF-8 bytes
    binary_file = tmp_path / "data.bin"
    binary_file.write_bytes(b"\x00\x01\x02\x03\xff\xfe\xfd")
    
    report = scan_path(str(tmp_path))
    # Should either skip or handle gracefully
    # The file should not crash the scanner
    assert report is not None
    assert hasattr(report, "files_scanned")


def test_scan_mixed_rsa_ecdsa_snippets_recognized(tmp_path):
    """RSA and ECDSA snippets together should be detected independently."""
    (tmp_path / "mixed.py").write_text(
        "# Mixed crypto implementations\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
        "rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "ec_key = ec.generate_private_key(ec.SECP256R1())\n"
        "md5_hash = hashlib.md5(b'data').hexdigest()  # Vulnerable\n"
        "sha256_hash = hashlib.sha256(b'data').hexdigest()  # Safe\n",
        encoding="utf-8"
    )
    report = scan_path(str(tmp_path))
    # Should detect MD5 (broken) and RSA/ECDSA (quantum-vulnerable)
    assert report.counts["broken"] >= 1  # MD5
    assert report.counts["quantum-vulnerable"] >= 1  # RSA
    assert report.counts["quantum-safe"] >= 1  # SHA256/SHA2 or higher
