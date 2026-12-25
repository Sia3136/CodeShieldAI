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
from .scanner import run_scan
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
    grp.add_argument("--all", action="store_true", help="Full repository scan.")
    p_scan.add_argument("--repo", default=".")
    p_scan.add_argument("--use-model", action="store_true", help="Enable offline ONNX MatMulNBits INT8 model.")
    p_scan.add_argument("--smart-ml", action="store_true", help="2-stage funnel: run ML only on risk-gated candidate functions.")
    p_scan.add_argument("--skip-tests", action="store_true", help="Skip test/ and __tests__/ directories.")
    p_scan.add_argument("--skip-examples", action="store_true", help="Skip examples/ and demo/ directories.")
    p_scan.add_argument("--model-dir", default="models/qwen_v2_5_onnx")
    p_scan.add_argument("--db", default=".codeshield/history.sqlite")
    p_scan.add_argument("--timeout", type=float, default=120.0)
    p_scan.add_argument("--strict", action="store_true", help="Use strict FPR<=2%% threshold (0.82).")
    p_scan.add_argument("--format", choices=["terminal", "json", "sarif", "pdf"], default="terminal")
    p_scan.add_argument("--out", default=None, help="Optional output file path.")

    p_sup = sub.add_parser("suppress", help="Suppress a false alarm with a written reason.")
    p_sup.add_argument("fingerprint")
    p_sup.add_argument("--reason", required=True)
    p_sup.add_argument("--db", default=".codeshield/history.sqlite")

    p_hist = sub.add_parser("history", help="View local SQLite scan history.")
    p_hist.add_argument("--limit", type=int, default=20)
    p_hist.add_argument("--db", default=".codeshield/history.sqlite")

    args = parser.parse_args()
    if args.command == "init":
        sys.exit(cmd_init(Path(args.repo), with_push_ml=args.with_push_ml))
    elif args.command == "scan":
        sys.exit(cmd_scan(args))
    elif args.command == "suppress":
        sys.exit(cmd_suppress(args))
    elif args.command == "history":
        sys.exit(cmd_history(args))


if __name__ == "__main__":
    main()
