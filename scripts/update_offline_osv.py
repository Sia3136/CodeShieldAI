"""
Offline OSV Snapshot Updater (CodeShield v3.3)
==============================================
Refreshes `data/offline_osv.json` from the public OSV.dev bulk vulnerability
dumps so air-gapped teams can update dependency advisories once per week
and then disconnect completely.

Usage:
    python scripts/update_offline_osv.py --ecosystems PyPI npm Maven --out data/offline_osv.json
    python scripts/update_offline_osv.py --dry-run
"""

import argparse
import io
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

import requests

OSV_BULK_URL = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"


def fetch_ecosystem_advisories(ecosystem: str, max_items: int = 5000) -> Dict[str, List[Dict]]:
    url = OSV_BULK_URL.format(ecosystem=ecosystem)
    print(f"[OSV] Downloading {ecosystem} from {url} ...", flush=True)
    resp = requests.get(url, timeout=60)
    resp.raise_for_status()

    out: Dict[str, List[Dict]] = {}
    count = 0
    with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
        for name in zf.namelist():
            if not name.endswith(".json"):
                continue
            try:
                adv = json.loads(zf.read(name).decode("utf-8", errors="ignore"))
            except Exception:
                continue
            adv_id = adv.get("id", "")
            summary = (adv.get("summary") or adv.get("details") or "")[:180]
            for aff in adv.get("affected") or []:
                pkg = (aff.get("package") or {}).get("name", "")
                if not pkg:
                    continue
                sev = "HIGH"
                db_spec = adv.get("database_specific") or {}
                if isinstance(db_spec.get("severity"), str):
                    sev = db_spec["severity"].upper()
                entry: Dict = {
                    "id": adv_id,
                    "summary": summary,
                    "ecosystem": ecosystem,
                    "severity": sev if sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "HIGH",
                }
                if aff.get("ranges"):
                    entry["ranges"] = [
                        {"type": r.get("type", "ECOSYSTEM"), "events": r.get("events", [])}
                        for r in aff["ranges"][:3]
                    ]
                if aff.get("versions"):
                    entry["versions"] = aff["versions"][:50]
                out.setdefault(pkg.lower(), []).append(entry)
                count += 1
            if count >= max_items:
                break
    print(f"[OSV] {ecosystem}: indexed {count:,} package-advisory links across {len(out):,} packages", flush=True)
    return out


def main():
    parser = argparse.ArgumentParser(description="Update local offline OSV vulnerability snapshot.")
    parser.add_argument("--ecosystems", nargs="+", default=["PyPI", "npm", "Maven"])
    parser.add_argument("--max-per-ecosystem", type=int, default=5000)
    parser.add_argument("--out", type=Path, default=Path("data/offline_osv.json"))
    parser.add_argument("--dry-run", action="store_true", help="Print URLs and target path without downloading.")
    args = parser.parse_args()

    if args.dry_run:
        for eco in args.ecosystems:
            print(f"[DRY-RUN] Would fetch {OSV_BULK_URL.format(ecosystem=eco)} -> {args.out}")
        return

    snapshot: Dict = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "ecosystems": {},
    }
    for eco in args.ecosystems:
        snapshot["ecosystems"][eco.lower()] = fetch_ecosystem_advisories(eco, max_items=args.max_per_ecosystem)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    print(f"[OSV] Saved offline snapshot to {args.out} ({args.out.stat().st_size/1e6:.2f} MB)")


if __name__ == "__main__":
    main()
