"""
Report Formatters for CodeShield v2.6 (Terminal, JSON, SARIF 2.1.0, PDF)
========================================================================
Zero external PDF libraries required — writes a clean valid PDF 1.4 summary
directly when `--format pdf` is requested.
"""

import json
from typing import Any, Dict, List

from . import __version__


def format_terminal(result: Dict[str, Any]) -> str:
    lines = [
        f"CodeShield v{__version__} ({result['mode']}) — Decision: {result['decision']}",
        f"Files scanned: {result['files_scanned']} | Findings: {len(result['findings'])} "
        f"| Suppressed: {result['suppressed_count']} | Unscanned: {len(result['unscanned'])} "
        f"| Time: {result['duration_s']:.2f}s",
    ]
    if not result["findings"]:
        lines.append("No active findings.")
    else:
        lines.append("-" * 78)
        for f in result["findings"]:
            lines.append(
                f"[{f['action']}] {f['severity']} {f['cwe_id']} ({f['rule_id']}) "
                f"{f['file']}:{f['line']} — {f['title']}"
            )
            if f.get("snippet"):
                lines.append(f"    code: {f['snippet']}")
            if f.get("fix"):
                lines.append(f"    fix:  {f['fix']}")
            lines.append(f"    id:   {f['fingerprint']}  (source: {f['source']})")
    if result["unscanned"]:
        lines.append("-" * 78)
        lines.append("Unscanned items:")
        for u in result["unscanned"][:20]:
            lines.append(f"  - {u.get('file')}: {u.get('reason')}")
    return "\n".join(lines)


def format_json(result: Dict[str, Any]) -> str:
    return json.dumps(result, indent=2, ensure_ascii=False)


def _sarif_level(severity: str) -> str:
    sev = severity.upper()
    if sev in ("CRITICAL", "HIGH"):
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def format_sarif(result: Dict[str, Any]) -> str:
    rules_map: Dict[str, Dict[str, Any]] = {}
    sarif_results: List[Dict[str, Any]] = []

    for f in result["findings"]:
        rid = f.get("rule_id", "CS-GENERIC")
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "name": f.get("title", rid),
                "shortDescription": {"text": f.get("title", rid)},
                "help": {"text": f.get("fix", "")},
                "properties": {"tags": ["security", f.get("cwe_id", "")]},
            }
        sarif_results.append({
            "ruleId": rid,
            "level": _sarif_level(f.get("severity", "LOW")),
            "message": {"text": f"{f.get('message', f.get('title', ''))} | Fix: {f.get('fix', '')}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(f.get("file", "")).replace("\\", "/")},
                    "region": {"startLine": max(1, int(f.get("line", 1)))},
                }
            }],
            "fingerprints": {"codeshield/v1": f.get("fingerprint", "")},
        })

    doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "CodeShield",
                    "version": __version__,
                    "rules": list(rules_map.values()),
                }
            },
            "results": sarif_results,
        }],
    }
    return json.dumps(doc, indent=2)


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def format_pdf_bytes(result: Dict[str, Any]) -> bytes:
    """Minimal self-contained PDF 1.4 report (no external dependencies)."""
    text_lines = [
        f"CodeShield v{__version__} Offline Security Report",
        f"Mode: {result['mode']}   Decision: {result['decision']}",
        f"Files: {result['files_scanned']}   Findings: {len(result['findings'])}   "
        f"Suppressed: {result['suppressed_count']}   Unscanned: {len(result['unscanned'])}   Time: {result['duration_s']:.2f}s",
        "",
    ]
    if not result["findings"]:
        text_lines.append("No active findings.")
    else:
        for f in result["findings"][:45]:
            line = f"[{f['action']}] {f['severity']} {f['cwe_id']} {f['file']}:{f['line']} - {f['title']}"
            text_lines.append(line[:100])
            if f.get("fix"):
                text_lines.append(f"  Fix: {f['fix']}"[:100])

    content_cmds = ["BT", "/F1 9 Tf", "40 760 Td", "13 TL"]
    for i, ln in enumerate(text_lines):
        safe = _pdf_escape(ln.encode("latin-1", errors="replace").decode("latin-1"))
        if i == 0:
            content_cmds.append(f"({safe}) Tj")
        else:
            content_cmds.append(f"T* ({safe}) Tj")
    content_cmds.append("ET")
    stream = "\n".join(content_cmds).encode("latin-1")

    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        f"4 0 obj << /Length {len(stream)} >> stream\n".encode("latin-1") + stream + b"\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj\n",
    ]
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(pdf))
        pdf.extend(obj)
    xref_pos = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n".encode("latin-1"))
    pdf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode("latin-1"))
    pdf.extend(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin-1")
    )
    return bytes(pdf)
