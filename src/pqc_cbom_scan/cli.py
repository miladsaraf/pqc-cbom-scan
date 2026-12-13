"""CLI for pqc-cbom-scan (CBOM, PQC readiness & HTML report)."""
from __future__ import annotations
import argparse
import html
import json
import os
import sys
from .scanner import ScanReport, __version__, build_cyclonedx_cbom, scan_path


def _render_html(rep: ScanReport) -> str:
    rows = []
    for f in rep.findings:
        badge = html.escape(f.status)
        rows.append(
            f"<tr><td>{html.escape(f.file)}:{f.line}</td><td><b>{html.escape(f.algorithm)}</b></td>"
            f"<td><span class='s {badge}'>{badge}</span></td><td>{html.escape(f.guidance)}</td></tr>"
        )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>pqc-cbom-scan Report</title>
<style>body{{margin:0;background:#0c0f14;color:#eef2f7;font:14px/1.5 -apple-system,BlinkMacSystemFont,Segoe UI,sans-serif}}.w{{max-width:920px;margin:32px auto;padding:0 20px}}
.meta{{color:#94a3b8;margin-bottom:18px}}table{{width:100%;border-collapse:collapse;background:#141922;border:1px solid #232a36;border-radius:8px;overflow:hidden}}
th,td{{padding:10px 12px;border-bottom:1px solid #232a36;text-align:left;font-size:13px}}.s{{padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}}
.broken{{background:#450a0a;color:#fca5a5}}.quantum-vulnerable{{background:#422006;color:#fde047}}.quantum-safe,.pqc-ready{{background:#052e16;color:#86efac}}</style>
</head><body><div class="w"><h1>Post-Quantum Cryptography Readiness (CBOM)</h1>
<p class="meta">Files Scanned: {rep.files_scanned} · Scan Errors: {len(rep.errors)} · Readiness Score: <b>{rep.readiness_score}/100</b> · Broken: {rep.counts['broken']} · Quantum-Vulnerable: {rep.counts['quantum-vulnerable']} · Built by Milad Saraf (Datanito)</p>
<table><thead><tr><th>Location</th><th>Algorithm</th><th>Status</th><th>Migration guidance</th></tr></thead><tbody>{''.join(rows) or '<tr><td colspan=4>No cryptographic primitives detected.</td></tr>'}</tbody></table>
</div></body></html>"""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="pqc-cbom-scan", description="Post-Quantum Cryptography CBOM & PQC readiness scanner.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="cmd")

    p_scan = sub.add_parser("scan", help="Scan directory for cryptographic algorithms")
    p_scan.add_argument("path", nargs="?", default=".")
    p_scan.add_argument("--cbom-out", default=None, help="Write CycloneDX 1.6 CBOM JSON")
    p_scan.add_argument("--html-out", default=None, help="Write HTML readiness report")
    p_scan.add_argument("--ignore-dir", action="append", default=[], help="Directory name to skip (repeatable)")
    p_scan.add_argument("--fail-on", choices=["none", "broken", "quantum-vulnerable"], default="none")
    p_scan.add_argument("--min-score", type=int, default=None, help="Exit 1 if the readiness score is below this value (0-100)")
    p_scan.add_argument("--json-out", default=None, help="Write a machine-readable JSON report")
    p_scan.add_argument("--max-file-size", type=int, default=2_000_000, help="Maximum bytes to read per file (default: 2000000)")

    args = parser.parse_args(argv)
    if args.cmd == "scan":
        if args.min_score is not None and not 0 <= args.min_score <= 100:
            parser.error("--min-score must be between 0 and 100")
        outputs = [os.path.abspath(p) for p in (args.cbom_out, args.html_out, args.json_out) if p]
        try:
            rep = scan_path(args.path, args.ignore_dir, args.max_file_size, outputs)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        try:
            if args.cbom_out:
                with open(args.cbom_out, "w", encoding="utf-8") as f:
                    json.dump(build_cyclonedx_cbom(rep), f, indent=2)
            if args.html_out:
                with open(args.html_out, "w", encoding="utf-8") as f:
                    f.write(_render_html(rep))
            if args.json_out:
                payload = {
                    "root": rep.root,
                    "files_scanned": rep.files_scanned,
                    "readiness_score": rep.readiness_score,
                    "counts": rep.counts,
                    "findings": [f.__dict__ for f in rep.findings],
                    "errors": rep.errors,
                }
                with open(args.json_out, "w", encoding="utf-8") as f:
                    json.dump(payload, f, indent=2, ensure_ascii=False)
        except OSError as exc:
            print(f"error: cannot write output: {exc}", file=sys.stderr)
            return 2
        for err in rep.errors:
            print(f"scan error: {err}", file=sys.stderr)
        print(
            f"Scanned {rep.files_scanned} file(s) | PQC Readiness: {rep.readiness_score}/100 | "
            f"broken={rep.counts['broken']} quantum-vulnerable={rep.counts['quantum-vulnerable']} "
            f"quantum-safe={rep.counts['quantum-safe']} pqc-ready={rep.counts['pqc-ready']} errors={len(rep.errors)}"
        )
        if rep.errors:
            return 2
        if args.fail_on == "broken" and rep.counts["broken"] > 0:
            return 1
        if args.fail_on == "quantum-vulnerable" and (rep.counts["broken"] > 0 or rep.counts["quantum-vulnerable"] > 0):
            return 1
        if args.min_score is not None and rep.readiness_score < args.min_score:
            print(f"readiness score {rep.readiness_score} < --min-score {args.min_score}", file=sys.stderr)
            return 1
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
