"""
File Gate, Binary Screening & Safe Archive Inspector (CodeShield v2.6)
======================================================================
- Skips unsafe / noisy paths (.git, node_modules, venv, data, models).
- Detects binaries via magic-byte signatures + null bytes (NEVER executes them).
- Optionally calls local ClamAV (`clamscan`) / YARA (`yara`) if installed offline.
- Safely inspects ZIP archives, blocking path traversal, symlink escapes,
  excessive size, entry count, and nesting depth.
"""

import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__",
    "dist", "build", "target", "data", "models", ".next", ".pytest_cache", "vendor",
}

ARCHIVE_EXTS = {".zip", ".whl", ".jar", ".egg", ".tar", ".gz", ".tgz"}

MAGIC_SIGNATURES: List[Tuple[bytes, str]] = [
    (b"MZ", "PE/Windows Executable"),
    (b"\x7fELF", "ELF Executable/Library"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit Binary"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit Binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit Binary (LE)"),
    (b"\xca\xfe\xba\xbe", "Mach-O Universal / Java Class"),
    (b"PK\x03\x04", "ZIP/Archive"),
    (b"\x1f\x8b", "GZIP Archive"),
    (b"%PDF-", "PDF Document"),
    (b"SQLite format 3\x00", "SQLite Database"),
]

MAX_FILE_BYTES = 5 * 1024 * 1024       # Above 5 MB: smart peek + 1 MB overlapping chunk stream
STREAM_CHUNK_BYTES = 1 * 1024 * 1024   # 1 MB streaming chunk
STREAM_OVERLAP_BYTES = 4096            # 4 KB overlap so secrets/lines never split across chunks
MAX_ARCHIVE_UNCOMPRESSED = 50 * 1024 * 1024  # 50 MB
MAX_ARCHIVE_ENTRIES = 1000
MAX_ARCHIVE_DEPTH = 2


def is_minified_text(sample: bytes) -> bool:
    """Return True if an 8 KB text prefix looks like a minified/single-line generated dump."""
    if not sample:
        return False
    text = sample[:8192].decode("utf-8", errors="ignore")
    lines = text.splitlines()
    if not lines:
        return False
    avg_len = len(text) / len(lines)
    max_len = max(len(ln) for ln in lines)
    return avg_len > 500 or (len(lines) <= 2 and max_len > 1000)


def iter_text_chunks(
    path: Path,
    chunk_bytes: int = STREAM_CHUNK_BYTES,
    overlap_bytes: int = STREAM_OVERLAP_BYTES,
):
    """Yield `(chunk_text, start_line_1idx)` across a large text file with flat RAM."""
    carry = b""
    line_offset = 1
    with path.open("rb") as f:
        while True:
            raw = f.read(chunk_bytes)
            if not raw:
                break
            data = carry + raw
            text = data.decode("utf-8", errors="ignore")
            # Line offset for this chunk equals total newlines strictly before `carry`
            carry_newlines = carry.decode("utf-8", errors="ignore").count("\n")
            yield text, max(1, line_offset - carry_newlines)
            line_offset += raw.decode("utf-8", errors="ignore").count("\n")
            carry = data[-overlap_bytes:] if overlap_bytes > 0 else b""


def should_skip_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    parts = norm.split("/")
    if any(p in SKIP_DIRS for p in parts[:-1]):
        return True
    # Skip vendored static JS libraries (e.g. static/js/libs/ace.js)
    norm_low = f"/{norm.lower()}"
    if any(seg in norm_low for seg in ("/static/js/libs/", "/public/js/libs/", "/assets/vendor/")):
        return True
    if ".." in parts:
        return True
    name_low = parts[-1].lower()
    if name_low.endswith((".min.js", ".min.css", "-min.js", "-min.css", ".map", ".d")):
        return True
    return False


def detect_binary_signature(data: bytes) -> Optional[str]:
    """Return signature label if `data` matches a known binary magic header or contains NUL bytes."""
    if not data:
        return None
    for magic, label in MAGIC_SIGNATURES:
        if data.startswith(magic):
            return label
    if b"\x00" in data[:4096]:
        return "Binary Data (NUL bytes)"
    return None


def screen_binary_optional_tools(file_path: Path, yara_rules: Optional[Path] = None) -> Dict[str, Any]:
    """Run local ClamAV / YARA if installed on PATH. Never executes the target file."""
    results: Dict[str, Any] = {"clamav": "skipped (not installed)", "yara": "skipped (not installed)", "alerts": []}

    clam = shutil.which("clamscan")
    if clam and file_path.exists():
        try:
            proc = subprocess.run([clam, "--no-summary", str(file_path)], capture_output=True, text=True, timeout=30)
            if proc.returncode == 1:
                results["clamav"] = "alert"
                results["alerts"].append(f"ClamAV flagged {file_path}: {proc.stdout.strip()}")
            elif proc.returncode == 0:
                results["clamav"] = "clean"
            else:
                results["clamav"] = f"error ({proc.returncode})"
        except Exception as exc:
            results["clamav"] = f"error ({exc})"

    yara = shutil.which("yara")
    if yara and yara_rules and yara_rules.exists() and file_path.exists():
        try:
            proc = subprocess.run([yara, str(yara_rules), str(file_path)], capture_output=True, text=True, timeout=30)
            if proc.stdout.strip():
                results["yara"] = "alert"
                results["alerts"].append(f"YARA matched {file_path}: {proc.stdout.strip()}")
            else:
                results["yara"] = "clean"
        except Exception as exc:
            results["yara"] = f"error ({exc})"

    return results


def inspect_zip_safe(data_or_path: Any, source_name: str = "<archive>", depth: int = 0) -> List[Dict[str, Any]]:
    """
    Validate a ZIP archive without extracting to disk:
      - blocks path traversal (`..` or leading `/` or drive letters)
      - blocks symlink entries (Unix mode 0o120000)
      - enforces entry count, total uncompressed size, and nesting depth limits.
    """
    findings: List[Dict[str, Any]] = []
    if depth > MAX_ARCHIVE_DEPTH:
        findings.append({
            "rule_id": "CS-ARCH-DEPTH",
            "cwe_id": "CWE-409",
            "title": "Archive nesting depth limit exceeded",
            "severity": "HIGH",
            "file": source_name,
            "line": 1,
            "snippet": f"depth={depth} > max={MAX_ARCHIVE_DEPTH}",
            "message": "Nested archives can cause decompression bombs.",
            "fix": "Avoid committing nested archives.",
            "source": "archive-gate",
            "action": "WARN",
        })
        return findings

    try:
        with zipfile.ZipFile(data_or_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                findings.append({
                    "rule_id": "CS-ARCH-COUNT",
                    "cwe_id": "CWE-409",
                    "title": "Archive entry count exceeds limit",
                    "severity": "HIGH",
                    "file": source_name,
                    "line": 1,
                    "snippet": f"entries={len(infos)} > max={MAX_ARCHIVE_ENTRIES}",
                    "message": "Too many entries in archive (potential zip bomb).",
                    "fix": "Remove large/untrusted archives from Git.",
                    "source": "archive-gate",
                    "action": "WARN",
                })
                return findings

            total_size = 0
            for info in infos:
                name = info.filename.replace("\\", "/")
                total_size += info.file_size
                if name.startswith("/") or ".." in name.split("/") or (len(name) > 1 and name[1] == ":"):
                    findings.append({
                        "rule_id": "CS-ARCH-TRAV",
                        "cwe_id": "CWE-22",
                        "title": "Zip-Slip path traversal in archive",
                        "severity": "CRITICAL",
                        "file": source_name,
                        "line": 1,
                        "snippet": name[:120],
                        "message": f"Unsafe archive entry path `{name}` escapes extraction root.",
                        "fix": "Remove or rebuild archive with safe relative paths.",
                        "source": "archive-gate",
                        "action": "BLOCK",
                    })
                # Check Unix symlink bit
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == 0o120000:
                    findings.append({
                        "rule_id": "CS-ARCH-SYMLINK",
                        "cwe_id": "CWE-59",
                        "title": "Symlink entry inside archive",
                        "severity": "CRITICAL",
                        "file": source_name,
                        "line": 1,
                        "snippet": name[:120],
                        "message": "Archive contains a symlink which can escape the target directory.",
                        "fix": "Strip symlinks before packaging archives.",
                        "source": "archive-gate",
                        "action": "BLOCK",
                    })

            if total_size > MAX_ARCHIVE_UNCOMPRESSED:
                findings.append({
                    "rule_id": "CS-ARCH-SIZE",
                    "cwe_id": "CWE-409",
                    "title": "Archive uncompressed size exceeds limit",
                    "severity": "HIGH",
                    "file": source_name,
                    "line": 1,
                    "snippet": f"uncompressed={total_size // (1024*1024)}MB > max={MAX_ARCHIVE_UNCOMPRESSED // (1024*1024)}MB",
                    "message": "Archive exceeds uncompressed safety threshold.",
                    "fix": "Keep large binary assets out of Git (use LFS or artifact storage).",
                    "source": "archive-gate",
                    "action": "WARN",
                })
    except zipfile.BadZipFile:
        pass
    return findings


def inspect_tar_safe(data_or_path: Any, source_name: str = "<archive>") -> List[Dict[str, Any]]:
    """
    Validate a TAR/TGZ/GZ archive without extracting to disk:
      - blocks path traversal (`..`, leading `/`, or drive letters)
      - blocks symlink and hardlink entries
      - enforces entry count and total uncompressed size limits.
    """
    findings: List[Dict[str, Any]] = []
    try:
        open_kwargs = {"fileobj": data_or_path, "mode": "r:*"} if hasattr(data_or_path, "read") else {"name": str(data_or_path), "mode": "r:*"}
        with tarfile.open(**open_kwargs) as tf:
            members = tf.getmembers()
            if len(members) > MAX_ARCHIVE_ENTRIES:
                findings.append({
                    "rule_id": "CS-ARCH-COUNT",
                    "cwe_id": "CWE-409",
                    "title": "Archive entry count exceeds limit",
                    "severity": "HIGH",
                    "file": source_name,
                    "line": 1,
                    "snippet": f"entries={len(members)} > max={MAX_ARCHIVE_ENTRIES}",
                    "message": "Too many entries in archive (potential tar bomb).",
                    "fix": "Remove large/untrusted archives from Git.",
                    "source": "archive-gate",
                    "action": "WARN",
                })
                return findings

            total_size = 0
            for m in members:
                name = m.name.replace("\\", "/")
                total_size += max(0, int(m.size or 0))
                if name.startswith("/") or ".." in name.split("/") or (len(name) > 1 and name[1] == ":"):
                    findings.append({
                        "rule_id": "CS-ARCH-TRAV",
                        "cwe_id": "CWE-22",
                        "title": "Tar-Slip path traversal in archive",
                        "severity": "CRITICAL",
                        "file": source_name,
                        "line": 1,
                        "snippet": name[:120],
                        "message": f"Unsafe archive entry path `{name}` escapes extraction root.",
                        "fix": "Remove or rebuild archive with safe relative paths.",
                        "source": "archive-gate",
                        "action": "BLOCK",
                    })
                if m.issym() or m.islnk():
                    findings.append({
                        "rule_id": "CS-ARCH-SYMLINK",
                        "cwe_id": "CWE-59",
                        "title": "Symlink/hardlink entry inside tar archive",
                        "severity": "CRITICAL",
                        "file": source_name,
                        "line": 1,
                        "snippet": f"{name[:80]} -> {m.linkname[:40]}",
                        "message": "Archive contains a symlink/hardlink which can escape the target directory.",
                        "fix": "Strip links before packaging archives.",
                        "source": "archive-gate",
                        "action": "BLOCK",
                    })

            if total_size > MAX_ARCHIVE_UNCOMPRESSED:
                findings.append({
                    "rule_id": "CS-ARCH-SIZE",
                    "cwe_id": "CWE-409",
                    "title": "Archive uncompressed size exceeds limit",
                    "severity": "HIGH",
                    "file": source_name,
                    "line": 1,
                    "snippet": f"uncompressed={total_size // (1024*1024)}MB > max={MAX_ARCHIVE_UNCOMPRESSED // (1024*1024)}MB",
                    "message": "Archive exceeds uncompressed safety threshold.",
                    "fix": "Keep large binary assets out of Git (use LFS or artifact storage).",
                    "source": "archive-gate",
                    "action": "WARN",
                })
    except (tarfile.TarError, OSError):
        pass
    return findings
