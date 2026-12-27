"""
CodeShield v2.6 Offline CLI
===========================
Commands:
  codeshield init
  codeshield scan --staged | --range <base>..<head> | --all
  codeshield suppress <fingerprint> --reason "<written reason>"
  codeshield history [--limit N]
"""

import argparse
import stat
import sys
from pathlib import Path

from .reports import format_json, format_pdf_bytes, format_sarif, format_terminal
from .scanner import run_scan, scan_git_history_secrets
from .store import LocalStore

PRE_COMMIT_HOOK = """#!/bin/sh
# CodeShield pre-commit hook (fast secrets + critical rules on STAGED blobs only, <1s)
python -m codeshield scan --staged
"""

PRE_PUSH_HOOK_ML = """#!/bin/sh
# CodeShield pre-push hook (opt-in: scans pushed commit range with cached offline ML)
while read local_ref local_sha remote_ref remote_sha; do
  if [ "$local_sha" = "0000000000000000000000000000000000000000" ]; then
    continue
  fi
  if [ "$remote_sha" = "0000000000000000000000000000000000000000" ]; then
    range="HEAD~1..$local_sha"
  else
    range="$remote_sha..$local_sha"
  fi
  python -m codeshield scan --range "$range" --use-model --smart-ml || exit 1
done
"""


def cmd_init(repo_root: Path, with_push_ml: bool = False) -> int:
    hooks_dir = repo_root / ".git" / "hooks"
    if not hooks_dir.exists():
        print(f"Error: {hooks_dir} not found. Run `codeshield init` inside a Git repository.", file=sys.stderr)
        return 1

    hooks = [("pre-commit", PRE_COMMIT_HOOK)]
    if with_push_ml:
        hooks.append(("pre-push", PRE_PUSH_HOOK_ML))
    else:
        print("Note: pre-push ML hook is opt-in (pass `--with-push-ml` to enable). CI PR gate handles full checks without slowing pushes.")

    for name, body in hooks:
        hp = hooks_dir / name
        hp.write_text(body, encoding="utf-8", newline="\n")
        hp.chmod(hp.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        print(f"Installed hook: {hp}")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    if args.history:
        try:
            result = scan_git_history_secrets(Path(args.repo).resolve(), max_commits=args.max_commits)
        except (FileNotFoundError, RuntimeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
    else:
        if args.staged:
            mode = "staged"
        elif args.range:
            mode = "range"
        elif args.file:
            mode = "file"
        else:
            mode = "all"

        targets_override = None
        if mode == "file":
            fp = Path(args.file).resolve()
            if not fp.exists():
                print(f"Error: File does not exist: {fp}", file=sys.stderr)
                return 2
            repo_root = Path(args.repo).resolve()
            try:
                rel = str(fp.relative_to(repo_root)).replace("\\", "/")
            except ValueError:
                rel = fp.name
            targets_override = [(rel, fp.read_bytes())]

        try:
            result = run_scan(
                mode=mode,
                repo_root=Path(args.repo),
                rev_range=args.range,
                use_model=args.use_model,
                smart_ml=args.smart_ml,
                skip_tests=args.skip_tests,
                skip_examples=args.skip_examples,
                model_dir=Path(args.model_dir),
                db_path=Path(args.db),
                time_limit_s=args.timeout,
                strict_threshold=args.strict,
                triage=args.triage,
                triage_model_dir=Path(args.triage_model_dir),
                triage_threshold=args.triage_threshold,
                triage_all_langs=args.triage_all_langs,
                targets_override=targets_override,
            )
        except (FileNotFoundError, ValueError, RuntimeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    if args.format == "pdf":
        out_path = Path(args.out or "codeshield_report.pdf")
        out_path.write_bytes(format_pdf_bytes(result))
        print(f"Wrote PDF report: {out_path}")
    else:
        rendered = (
            format_json(result) if args.format == "json"
            else format_sarif(result) if args.format == "sarif"
            else format_terminal(result)
        )
        if args.out:
            Path(args.out).write_text(rendered, encoding="utf-8")
            print(f"Wrote {args.format.upper()} report: {args.out}")
        else:
            print(rendered)

    return 1 if result["decision"] == "BLOCK" else 0


def cmd_suppress(args: argparse.Namespace) -> int:
    store = LocalStore(Path(args.db))
    store.add_suppression(args.fingerprint, args.reason)
    store.close()
    print(f"Suppressed `{args.fingerprint}` with reason: {args.reason}")
    return 0


def cmd_update_db(args: argparse.Namespace) -> int:
    """Download/refresh offline OSV snapshot (`data/offline_osv.json`) using stdlib only."""
    import io
    import json
    import urllib.request
    import zipfile
    from datetime import datetime, timezone

    base_url = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
    if args.dry_run:
        for eco in args.ecosystems:
            print(f"[DRY-RUN] Would fetch {base_url.format(eco=eco)} -> {args.out}")
        return 0

    snapshot = {"generated_at": datetime.now(timezone.utc).isoformat(), "ecosystems": {}}
    for eco in args.ecosystems:
        url = base_url.format(eco=eco)
        print(f"[OSV] Downloading {eco} from {url} ...", flush=True)
        with urllib.request.urlopen(url, timeout=60) as resp:
            blob = resp.read()
        out_map = {}
        count = 0
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            for name in zf.namelist():
                if not name.endswith(".json"):
                    continue
                try:
                    adv = json.loads(zf.read(name).decode("utf-8", errors="ignore"))
                except Exception:
                    continue
                adv_id = adv.get("id", "")
                summary = (adv.get("summary") or adv.get("details") or "")[:180]
                sev = str((adv.get("database_specific") or {}).get("severity", "HIGH")).upper()
                if sev not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                    sev = "HIGH"
                for aff in adv.get("affected") or []:
                    pkg = (aff.get("package") or {}).get("name", "")
                    if not pkg:
                        continue
                    entry = {"id": adv_id, "summary": summary, "ecosystem": eco, "severity": sev}
                    if aff.get("ranges"):
                        entry["ranges"] = [{"type": r.get("type", "ECOSYSTEM"), "events": r.get("events", [])} for r in aff["ranges"][:3]]
                    if aff.get("versions"):
                        entry["versions"] = aff["versions"][:50]
                    out_map.setdefault(pkg.lower(), []).append(entry)
                    count += 1
                if count >= args.max_per_ecosystem:
                    break
        print(f"[OSV] {eco}: indexed {count:,} links across {len(out_map):,} packages")
        snapshot["ecosystems"][eco.lower()] = out_map

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    print(f"[OSV] Saved offline snapshot to {out_path} ({out_path.stat().st_size/1e6:.2f} MB)")
    return 0


def cmd_download_models(args: argparse.Namespace) -> int:
    """Check local offline ONNX model availability and print setup instructions."""
    models_dir = Path(args.out_dir)
    expected = {
        "c_cpp": models_dir / "qwen_v2_5_onnx" / "model_int8_wo.onnx",
        "java": models_dir / "qwen_v3_2_java_onnx" / "model_int8_wo.onnx",
    }
    print("CodeShield Offline ML Model Status:")
    missing = []
    for lang, p in expected.items():
        if p.exists():
            total_mb = sum(f.stat().st_size for f in p.parent.iterdir() if f.is_file()) / 1e6
            print(f"  [OK]      {lang}: {p} (dir total {total_mb:.1f} MB)")
        else:
            print(f"  [MISSING] {lang}: {p}")
            missing.append(lang)
    if missing:
        print("\nNote: CodeShield works 100% offline without ML models (rules + secrets + taint + OSV deps).")
        print("To enable offline ONNX ML scoring, place exported MatMulNBits INT8 directories under:")
        print(f"  - {models_dir / 'qwen_v2_5_onnx'}   (C/C++, PrimeVul-calibrated)")
        print(f"  - {models_dir / 'qwen_v3_2_java_onnx'} (Java, MegaVul-calibrated)")
        print("Python & JS adapters are intentionally excluded (rejected on OOD Zenodo checks).")
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    store = LocalStore(Path(args.db))
    rows = store.list_history(limit=args.limit)
    store.close()
    if not rows:
        print("No local scan history recorded yet.")
        return 0
    for r in rows:
        print(
            f"#{r['id']} [{r['decision']}] mode={r['mode']} files={r['files_scanned']} "
            f"findings={r['findings_count']} suppressed={r['suppressed_count']} "
            f"unscanned={r['unscanned_count']} time={r['duration_s']:.2f}s"
        )
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="codeshield", description="CodeShield v2.6 Offline Scanner")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Install fast pre-commit hook (and optional pre-push ML hook).")
    p_init.add_argument("--repo", default=".")
    p_init.add_argument("--with-push-ml", action="store_true", help="Also install pre-push cached ML hook (opt-in).")

    p_scan = sub.add_parser("scan", help="Scan staged content, a file, a commit range, or the full repo.")
    grp = p_scan.add_mutually_exclusive_group(required=True)
    grp.add_argument("--staged", action="store_true", help="Scan staged Git blobs (pre-commit).")
    grp.add_argument("--range", type=str, help="Scan changed files in <base>..<head> (CI / pre-push).")
    grp.add_argument("--file", type=str, help="Scan a single file (fast mode for VS Code on-save).")
    grp.add_argument("--history", action="store_true", help="Scan previous Git commits for leaked secrets (redacted).")
    grp.add_argument("--all", action="store_true", help="Full repository scan.")
    p_scan.add_argument("--max-commits", type=int, default=100, help="Commit limit for --history secret scan.")
    p_scan.add_argument("--repo", default=".")
    p_scan.add_argument("--use-model", action="store_true", help="Enable offline ONNX MatMulNBits INT8 model.")
    p_scan.add_argument("--smart-ml", action="store_true", help="2-stage funnel: run ML only on risk-gated candidate functions.")
    p_scan.add_argument("--skip-tests", action="store_true", help="Skip test/ and __tests__/ directories.")
    p_scan.add_argument("--skip-examples", action="store_true", help="Skip examples/ and demo/ directories.")
    p_scan.add_argument("--model-dir", default="models/qwen_v2_5_onnx")
    p_scan.add_argument("--db", default=".codeshield/history.sqlite")
    p_scan.add_argument("--timeout", type=float, default=120.0)
    p_scan.add_argument("--strict", action="store_true", help="Use strict FPR<=2%% threshold (0.82).")
    p_scan.add_argument("--triage", action="store_true", help="Run optional FP-triage reranker on in-domain (C/C++/Java) rule hits.")
    p_scan.add_argument("--triage-model-dir", default="models/fp_triage_v4_4_onnx")
    p_scan.add_argument("--triage-threshold", type=float, default=0.425)
    p_scan.add_argument("--triage-all-langs", action="store_true", help="Also run FP-triage on out-of-domain languages (JS/Py/Go/YAML).")
    p_scan.add_argument("--format", choices=["terminal", "json", "sarif", "pdf"], default="terminal")
    p_scan.add_argument("--out", default=None, help="Optional output file path.")

    p_sup = sub.add_parser("suppress", help="Suppress a false alarm with a written reason.")
    p_sup.add_argument("fingerprint")
    p_sup.add_argument("--reason", required=True)
    p_sup.add_argument("--db", default=".codeshield/history.sqlite")

    p_hist = sub.add_parser("history", help="View local SQLite scan history.")
    p_hist.add_argument("--limit", type=int, default=20)
    p_hist.add_argument("--db", default=".codeshield/history.sqlite")

    p_db = sub.add_parser("update-db", help="Download/refresh offline OSV dependency vulnerability snapshot.")
    p_db.add_argument("--ecosystems", nargs="+", default=["PyPI", "npm", "Maven", "Go", "crates.io"])
    p_db.add_argument("--max-per-ecosystem", type=int, default=2500)
    p_db.add_argument("--out", default="data/offline_osv.json")
    p_db.add_argument("--dry-run", action="store_true")

    p_dl = sub.add_parser("download-models", help="Check offline ONNX model status and setup paths.")
    p_dl.add_argument("--out-dir", default="models")

    args = parser.parse_args()
    if args.command == "init":
        sys.exit(cmd_init(Path(args.repo), with_push_ml=args.with_push_ml))
    elif args.command == "scan":
        sys.exit(cmd_scan(args))
    elif args.command == "suppress":
        sys.exit(cmd_suppress(args))
    elif args.command == "history":
        sys.exit(cmd_history(args))
    elif args.command == "update-db":
        sys.exit(cmd_update_db(args))
    elif args.command == "download-models":
        sys.exit(cmd_download_models(args))


if __name__ == "__main__":
    main()
