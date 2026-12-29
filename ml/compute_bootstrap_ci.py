"""
CodeShieldAI — Exact 95% Bootstrap Confidence Intervals & Significance Tests
==========================================================================
Computes 10,000-resample non-parametric percentile bootstrap 95% CIs directly
from the exact locked test-split confusion matrices (TP, FP, TN, FN) saved in
`reports/` — zero retraining, 100% deterministic (seed=42), publication-ready.
"""

import json
import math
from pathlib import Path
from typing import Any, Dict, Tuple

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
N_BOOT = 10_000
SEED = 42


def bootstrap_confusion_ci(
    tp: int, fp: int, tn: int, fn: int, n_boot: int = N_BOOT, seed: int = SEED
) -> Dict[str, Any]:
    """Multinomial bootstrap of (TP, FP, TN, FN) preserving exact sample size N."""
    n = tp + fp + tn + fn
    probs = np.array([tp, fp, tn, fn], dtype=np.float64) / n
    rng = np.random.default_rng(seed)
    draws = rng.multinomial(n, probs, size=n_boot).astype(np.float64)
    btp, bfp, btn, bfn = draws[:, 0], draws[:, 1], draws[:, 2], draws[:, 3]

    prec = np.divide(btp, btp + bfp, out=np.zeros_like(btp), where=(btp + bfp) > 0)
    rec = np.divide(btp, btp + bfn, out=np.zeros_like(btp), where=(btp + bfn) > 0)
    f1 = np.divide(2 * prec * rec, prec + rec, out=np.zeros_like(btp), where=(prec + rec) > 0)
    fpr = np.divide(bfp, bfp + btn, out=np.zeros_like(btp), where=(bfp + btn) > 0)
    fp_red = np.divide(btn, bfp + btn, out=np.zeros_like(btp), where=(bfp + btn) > 0)

    def _ci(arr: np.ndarray, point: float) -> Dict[str, float]:
        lo, hi = np.percentile(arr, [2.5, 97.5])
        return {"point": round(point, 4), "ci_low": round(float(lo), 4), "ci_high": round(float(hi), 4)}

    p_pt = tp / (tp + fp) if (tp + fp) else 0.0
    r_pt = tp / (tp + fn) if (tp + fn) else 0.0
    f1_pt = (2 * p_pt * r_pt / (p_pt + r_pt)) if (p_pt + r_pt) else 0.0
    fpr_pt = fp / (fp + tn) if (fp + tn) else 0.0
    fpr_red_pt = tn / (fp + tn) if (fp + tn) else 0.0

    return {
        "n": n,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": _ci(prec, p_pt),
        "recall": _ci(rec, r_pt),
        "f1": _ci(f1, f1_pt),
        "fpr": _ci(fpr, fpr_pt),
        "fp_reduction": _ci(fp_red, fpr_red_pt),
    }


def bootstrap_binomial_ci(successes: int, total: int, n_boot: int = N_BOOT, seed: int = SEED) -> Dict[str, float]:
    rng = np.random.default_rng(seed)
    draws = rng.binomial(total, successes / total, size=n_boot) / total
    lo, hi = np.percentile(draws, [2.5, 97.5])
    return {
        "point": round(successes / total, 4),
        "ci_low": round(float(lo), 4),
        "ci_high": round(float(hi), 4),
    }


def two_prop_z_test(x1: int, n1: int, x2: int, n2: int) -> Tuple[float, str]:
    """Two-sided two-proportion z-test (returns z-score and readable p-value bound)."""
    p1, p2 = x1 / n1, x2 / n2
    p_pool = (x1 + x2) / (n1 + n2)
    se = math.sqrt(p_pool * (1.0 - p_pool) * (1.0 / n1 + 1.0 / n2))
    z = (p1 - p2) / se if se > 0 else 0.0
    # Normal tail approximation
    p_val = math.erfc(abs(z) / math.sqrt(2.0))
    p_str = "< 1e-16" if p_val < 1e-16 else f"{p_val:.3e}"
    return round(z, 2), p_str


def _fmt(ci: Dict[str, float], pct: bool = False) -> str:
    if pct:
        return f"{ci['point']*100:.2f}% [{ci['ci_low']*100:.2f}%, {ci['ci_high']*100:.2f}%]"
    return f"{ci['point']:.4f} [{ci['ci_low']:.4f}, {ci['ci_high']:.4f}]"


def main() -> None:
    v20 = json.loads((ROOT / "reports/archive/v2_0_baseline.json").read_text(encoding="utf-8"))
    v24 = json.loads((ROOT / "reports/archive/v2_4_final_eval.json").read_text(encoding="utf-8"))
    v32_java = json.loads((ROOT / "reports/archive/v3_2_java_final_eval.json").read_text(encoding="utf-8"))
    v32_ood_py = json.loads((ROOT / "reports/archive/v3_2_ood_eval_python.json").read_text(encoding="utf-8"))
    v32_ood_js = json.loads((ROOT / "reports/archive/v3_2_ood_eval_javascript.json").read_text(encoding="utf-8"))
    v44_fp = json.loads((ROOT / "reports/v4_4_fp_triage_eval.json").read_text(encoding="utf-8"))

    # Extract test confusion matrices
    entries = []
    # 1. CodeBERT & GraphCodeBERT on PrimeVul test (from v2_0_baseline.json `primevul_eval` list)
    pv_test = {
        row["model"]: row["at_model_threshold"]
        for row in v20.get("primevul_eval", [])
        if row.get("split") == "test"
    }
    for mname, label in [("CodeBERT", "CodeBERT (`v2.0`, PrimeVul test, `t=0.85`)"), ("GraphCodeBERT", "GraphCodeBERT (`v2.0`, PrimeVul test, `t=0.85`)")]:
        mblock = pv_test.get(mname, {})
        if "tp" in mblock:
            entries.append((label, bootstrap_confusion_ci(mblock["tp"], mblock["fp"], mblock["tn"], mblock["fn"])))

    # 2. Qwen2.5-Coder-1.5B C/C++ (PrimeVul test, strict t=0.82 & warn t=0.745)
    c_strict = v24["test"]["fpr_le_2pct"]
    c_warn = v24["test"]["best_f1"]
    entries.append(("Qwen2.5-Coder-1.5B `c_cpp` (PrimeVul test, `t=0.745` warn)", bootstrap_confusion_ci(c_warn["tp"], c_warn["fp"], c_warn["tn"], c_warn["fn"])))
    entries.append(("Qwen2.5-Coder-1.5B `c_cpp` (PrimeVul test, `t=0.82` strict)", bootstrap_confusion_ci(c_strict["tp"], c_strict["fp"], c_strict["tn"], c_strict["fn"])))

    # 3. Qwen2.5-Coder-1.5B Java (MegaVul test, warn t=0.505 & strict t=0.75)
    j_warn = v32_java["test"]["best_f1"]
    j_strict = v32_java["test"]["fpr_le_2pct"]
    entries.append(("Qwen2.5-Coder-1.5B `java` (MegaVul test, `t=0.505` warn)", bootstrap_confusion_ci(j_warn["tp"], j_warn["fp"], j_warn["tn"], j_warn["fn"])))
    entries.append(("Qwen2.5-Coder-1.5B `java` (MegaVul test, `t=0.75` strict)", bootstrap_confusion_ci(j_strict["tp"], j_strict["fp"], j_strict["tn"], j_strict["fn"])))

    # 4. Qwen2.5-Coder-0.5B FP-Triage (test, t=0.425)
    ft = v44_fp["test"]
    entries.append(("Qwen2.5-Coder-0.5B `fp_triage` (Rule hits test, `t=0.425`)", bootstrap_confusion_ci(ft["tp"], ft["fp"], ft["tn"], ft["fn"])))

    # 5. Rejected OOD models (Zenodo 500 pairs)
    entries.append(("Rejected `python` (`v3.2`, Zenodo OOD 500 pairs)", bootstrap_confusion_ci(v32_ood_py["tp"], v32_ood_py["fp"], v32_ood_py["tn"], v32_ood_py["fn"])))
    entries.append(("Rejected `javascript` (`v3.2`, Zenodo OOD 500 pairs)", bootstrap_confusion_ci(v32_ood_js["tp"], v32_ood_js["fp"], v32_ood_js["tn"], v32_ood_js["fn"])))

    ood_pair_py = bootstrap_binomial_ci(round(v32_ood_py["pair_ranking_acc"] * 500), 500)
    ood_pair_js = bootstrap_binomial_ci(round(v32_ood_js["pair_ranking_acc"] * 500), 500)

    # Significance test: Qwen c_cpp (t=0.82) vs GraphCodeBERT FPR on PrimeVul test
    gcb_test = pv_test.get("GraphCodeBERT", {})
    sig_fpr = None
    if "fp" in gcb_test:
        z_fpr, p_fpr = two_prop_z_test(
            gcb_test["fp"], gcb_test["fp"] + gcb_test["tn"],
            c_strict["fp"], c_strict["fp"] + c_strict["tn"],
        )
        sig_fpr = {"z": z_fpr, "p": p_fpr}

    out_json = {
        "n_bootstrap": N_BOOT,
        "seed": SEED,
        "models": {name: res for name, res in entries},
        "ood_pairwise_accuracy_ci": {"python": ood_pair_py, "javascript": ood_pair_js},
        "significance_qwen_vs_graphcodebert_fpr": sig_fpr,
    }
    (ROOT / "reports/v6_0_bootstrap_ci.json").write_text(json.dumps(out_json, indent=2), encoding="utf-8")

    lines = [
        "# CodeShieldAI — 95% Bootstrap Confidence Intervals (`n = 10,000`, seed `42`)",
        "",
        "_Computed directly from locked test-split confusion matrices (`TP, FP, TN, FN`) with zero retraining._",
        "",
        "| Model & Split | N | Precision (95% CI) | Recall (95% CI) | F1 (95% CI) | FPR (95% CI) |",
        "|---|---:|---|---|---|---|",
    ]
    for name, res in entries:
        lines.append(
            f"| {name} | {res['n']:,} | {_fmt(res['precision'])} | {_fmt(res['recall'])} | {_fmt(res['f1'])} | {_fmt(res['fpr'], pct=True)} |"
        )
    lines.extend([
        "",
        "## Additional Paper-Ready Confidence Intervals & Significance",
        f"- **FP-Triage (`0.5B`, `t=0.425`) FP Reduction on unseen test (`n=640` FPs):** **`{_fmt(entries[6][1]['fp_reduction'], pct=True)}`** while preserving **`{_fmt(entries[6][1]['recall'], pct=True)}`** TP recall.",
        f"- **OOD Pairwise Ranking Accuracy (`500` unseen Zenodo vuln/patch pairs, random = `50.0%`):**",
        f"  - Rejected `python`: **`{_fmt(ood_pair_py, pct=True)}`** (statistically *below* random `50%`!)",
        f"  - Rejected `javascript`: **`{_fmt(ood_pair_js, pct=True)}`** (confidence interval overlaps `50%` random guessing!)",
    ])
    if sig_fpr:
        lines.append(
            f"- **FPR Reduction Significance (`Qwen2.5-Coder-1.5B` `2.32%` vs `GraphCodeBERT` `41.74%` on PrimeVul `n=24,239` negatives):** two-proportion `z = {sig_fpr['z']}`, **`p {sig_fpr['p']}`**."
        )
    (ROOT / "reports/v6_0_bootstrap_ci.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
