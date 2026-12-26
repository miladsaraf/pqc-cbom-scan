from __future__ import annotations
import os
import re
import stat
import time
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple

_SCAN_EXTS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".rs", ".rb", ".php",
    ".c", ".cpp", ".h", ".cs", ".yaml", ".yml", ".json", ".toml", ".tf", ".env", ".pem",
}

_SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build", ".tox", ".mypy_cache"}
# Lock files and minified bundles list hashes of third-party packages (e.g. "sha1-..." integrity strings);
# they are not your own cryptographic choices, so they would only create noise.
_SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "cargo.lock", "go.sum", "composer.lock", "pipfile.lock"}
_IGNORE_MARK = re.compile(r"pqc-ignore", re.I)
_DEFAULT_MAX_FILE_SIZE = 2_000_000

# Boundaries only treat ASCII identifier characters as part of a token, so
# algorithm names next to CJK or other non-ASCII text (e.g. "使用MD5加密")
# are still detected. Python's \b treats those neighbours as word chars.
_LEFT = r"(?<![A-Za-z0-9_])"
_RIGHT = r"(?![A-Za-z0-9_])"

# (algorithm, status, guidance, regex)
_RULES: List[Tuple[str, str, str, "re.Pattern[str]"]] = [
    ("MD5", "broken", "Replace immediately with SHA-256 or SHA-3 (BSI TR-02102-1).", re.compile(_LEFT + r"(?:hashlib\.md5|createHash\([\x27\x22]md5[\x27\x22]\)|MD5)" + _RIGHT, re.I)),
    ("SHA-1", "broken", "Replace immediately with SHA-256+ for integrity/signatures.", re.compile(_LEFT + r"(?:hashlib\.sha1|createHash\([\x27\x22]sha1[\x27\x22]\)|SHA-?1)" + _RIGHT, re.I)),
    ("DES/3DES", "broken", "Replace immediately with AES-256-GCM or ChaCha20-Poly1305.", re.compile(_LEFT + r"(?:3DES|TripleDES|DESede|DES_EDE)" + _RIGHT)),
    ("RC4", "broken", "Replace immediately: RC4 is cryptographically broken (prohibited by RFC 7465).", re.compile(_LEFT + r"(?:RC4|ARC4|arcfour)" + _RIGHT, re.I)),
    ("Blowfish", "broken", "Replace with AES-256-GCM or ChaCha20-Poly1305 (64-bit block cipher, Sweet32).", re.compile(_LEFT + r"Blowfish" + _RIGHT)),
    ("RSA", "quantum-vulnerable", "NIST IR 8547: deprecated after 2030 and disallowed after 2035; earlier deadlines can apply. Migrate to ML-KEM/ML-DSA.", re.compile(_LEFT + r"(?:RSA\.generate|rsa\.generate_private_key|RSA_PKCS1|RSA-(?:OAEP|PSS)|RS(?:256|384|512)" + _RIGHT + r"|PS(?:256|384|512)" + _RIGHT + r"|ssh-rsa|rsa\.GenerateKey|getInstance\(\s*[\x27\x22]RSA|generateKeyPair(?:Sync)?\(\s*[\x27\x22]rsa|BEGIN RSA PRIVATE KEY)", re.I)),
    ("ECDSA/ECDH", "quantum-vulnerable", "NIST IR 8547: deprecated after 2030 and disallowed after 2035; earlier deadlines can apply. Plan hybrid ML-KEM/ML-DSA migration.", re.compile(r"(?:-----BEGIN EC PRIVATE KEY-----|" + _LEFT + r"(?:ECDSA|ECDH|SECP256R1|SECP384R1|SECP256K1|secp256k1|ES256|ES384|Ed25519|Ed448|X25519|X448)" + _RIGHT + r")")),
    ("DH", "quantum-vulnerable", "NIST IR 8547: deprecated after 2030 and disallowed after 2035; plan a hybrid ML-KEM migration.", re.compile(_LEFT + r"(?:DiffieHellman|dh\.generate_parameters|DH_generate|ECDHE|DHE)" + _RIGHT)),
    ("AES-256", "quantum-safe", "AES-256 is the NIST category-5 key-search reference; use an approved AEAD mode correctly.", re.compile(r"(?<![A-Za-z0-9])AES[-_]?256(?![A-Za-z0-9])", re.I)),
    ("ChaCha20-Poly1305", "quantum-safe", "This AEAD construction is considered quantum-resistant when implemented correctly.", re.compile(r"(?<![A-Za-z0-9])ChaCha20[-_]?Poly1305(?![A-Za-z0-9])", re.I)),
    ("SHA-256/512", "quantum-safe", "Cryptographic hash remains quantum-resistant.", re.compile(r"(?<![A-Za-z0-9])SHA[-_]?(?:256|512)(?![A-Za-z0-9])", re.I)),
    ("ML-KEM/ML-DSA", "pqc-ready", "NIST FIPS 203/204/205 post-quantum algorithm detected.", re.compile(_LEFT + r"(?:ML-?KEM|ML-?DSA|SLH-?DSA|Kyber|Dilithium|SPHINCS\+)" + _RIGHT, re.I)),
]


@dataclass
class Finding:
    file: str
    line: int
    algorithm: str
    status: str  # broken | quantum-vulnerable | quantum-safe | pqc-ready
    guidance: str
    snippet: str


@dataclass
class ScanReport:
    root: str
    files_scanned: int
    readiness_score: int
    counts: Dict[str, int] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def scan_path(
    root: str,
    ignore_dirs: Sequence[str] = (),
    max_file_size: int = _DEFAULT_MAX_FILE_SIZE,
    exclude_paths: Sequence[str] = (),
) -> ScanReport:
    """Scan a directory with bounded UTF-8 reads and explicit incomplete-scan errors."""
    if not os.path.isdir(root):
        raise ValueError(f"scan root is not a directory: {root}")
    if isinstance(max_file_size, bool) or not isinstance(max_file_size, int) or max_file_size <= 0:
        raise ValueError("max_file_size must be a positive integer")
    root_abs = os.path.abspath(root)
    skip = {d.lower() for d in _SKIP_DIRS} | {d.lower() for d in ignore_dirs}
    excluded = {os.path.normcase(os.path.realpath(os.path.abspath(path))) for path in exclude_paths}
    findings: List[Finding] = []
    errors: List[str] = []
    files_scanned = 0

    def walk_error(exc: OSError) -> None:
        errors.append(f"{exc.filename}: {exc.strerror or type(exc).__name__}")

    for dirpath, dirnames, filenames in os.walk(root_abs, onerror=walk_error):
        dirnames[:] = sorted(
            d for d in dirnames
            if d.lower() not in skip
            and os.path.normcase(os.path.realpath(os.path.join(dirpath, d))) not in excluded
        )
        for fn in sorted(filenames):
            name_lower = fn.lower()
            if name_lower.startswith(".env."):
                ext = ".env"
            elif name_lower in _SCAN_EXTS:
                ext = name_lower
            else:
                ext = os.path.splitext(name_lower)[1]
            if ext not in _SCAN_EXTS or name_lower in _SKIP_FILES or name_lower.endswith((".min.js", ".min.css")):
                continue
            fp = os.path.join(dirpath, fn)
            if os.path.islink(fp):
                continue  # keep the scan inside root and avoid reading unrelated local files
            if os.path.normcase(os.path.realpath(fp)) in excluded:
                continue
            rel = os.path.relpath(fp, root_abs).replace(os.sep, "/")
            try:
                mode = os.lstat(fp).st_mode
            except OSError as exc:
                errors.append(f"{rel}: {exc.strerror or type(exc).__name__}")
                continue
            if not stat.S_ISREG(mode):
                continue  # FIFOs/devices/sockets would block or mislead the scan
            try:
                with open(fp, "rb") as f:
                    raw = f.read(max_file_size + 1)
            except OSError as exc:
                errors.append(f"{rel}: {exc.strerror or type(exc).__name__}")
                continue
            if len(raw) > max_file_size:
                errors.append(f"{rel}: file exceeds size limit of {max_file_size} bytes")
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                errors.append(f"{rel}: invalid UTF-8 at byte {exc.start}")
                continue
            files_scanned += 1
            for idx, line in enumerate(text.splitlines(), 1):
                if _IGNORE_MARK.search(line):
                    continue
                for algo, status, guidance, rx in _RULES:
                    if rx.search(line):
                        findings.append(
                            Finding(
                                file=rel,
                                line=idx,
                                algorithm=algo,
                                status=status,
                                guidance=guidance,
                                snippet=line.strip()[:120],
                            )
                        )

    counts = {"broken": 0, "quantum-vulnerable": 0, "quantum-safe": 0, "pqc-ready": 0}
    for item in findings:
        counts[item.status] = counts.get(item.status, 0) + 1

    penalty = min(60, counts["broken"] * 25) + min(40, counts["quantum-vulnerable"] * 10)
    bonus = min(15, counts["pqc-ready"] * 5)
    score = max(0, min(100, 100 - penalty + bonus))

    return ScanReport(
        root=root_abs,
        files_scanned=files_scanned,
        readiness_score=score,
        counts=counts,
        findings=findings,
        errors=errors,
    )


_PRIMITIVE = {
    "MD5": "hash", "SHA-1": "hash", "SHA-256/512": "hash", "DES/3DES": "block-cipher", "AES-256": "block-cipher",
    "ChaCha20-Poly1305": "ae", "RC4": "stream-cipher", "Blowfish": "block-cipher",
    "RSA": "other", "ECDSA/ECDH": "other", "DH": "key-agree", "ML-KEM/ML-DSA": "other",
}
__version__ = "0.3.0"


def build_cyclonedx_cbom(report: ScanReport) -> Dict[str, object]:
    """Build a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM). Validated against the official 1.6 JSON schema."""
    grouped: Dict[Tuple[str, str], List[Finding]] = {}
    for f in report.findings:
        grouped.setdefault((f.algorithm, f.status), []).append(f)

    components = []
    for (algo, status), items in sorted(grouped.items()):
        algo_props: Dict[str, object] = {"primitive": _PRIMITIVE.get(algo, "unknown")}
        if status in ("broken", "quantum-vulnerable"):
            algo_props["nistQuantumSecurityLevel"] = 0
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": "crypto/algorithm/" + re.sub(r"[^a-z0-9]+", "-", algo.lower()).strip("-"),
            "name": algo,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": algo_props},
            "evidence": {"occurrences": [{"location": f.file, "line": f.line} for f in items[:200]]},
            "properties": [
                {"name": "pqc-cbom-scan:status", "value": status},
                {"name": "pqc-cbom-scan:guidance", "value": items[0].guidance},
                {"name": "pqc-cbom-scan:occurrences", "value": str(len(items))},
            ],
        })

    return {
        "$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tools": {"components": [{"type": "application", "name": "pqc-cbom-scan", "version": __version__, "publisher": "Datanito"}]},
            "properties": [
                {"name": "pqc-cbom-scan:readiness-score", "value": str(report.readiness_score)},
                {"name": "pqc-cbom-scan:files-scanned", "value": str(report.files_scanned)},
                {"name": "pqc-cbom-scan:root", "value": report.root},
                {"name": "pqc-cbom-scan:scan-errors", "value": str(len(report.errors))},
            ],
        },
        "components": components,
    }
