"""
FP-Triage Reranker Hook (CodeShield v4.5)
=========================================
Optional offline Stage-2 reranker that runs ONLY on rule-flagged lines using
the fine-tuned `Qwen2.5-Coder-0.5B` adapter/ONNX trained by
`notebooks/v4_4_fp_triage_t4x2.ipynb`.

Safety invariant:
  - Confirmed secrets (`secret-scan`, `git-history-secret`, `CWE-798`),
    archive escapes (`archive-gate`), and known malicious packages (`dep-check`)
    are NEVER downgraded by ML triage.
  - Only `rule-engine` findings are annotated with `triage_prob` /
    `triage_verdict` (and downgraded `BLOCK -> WARN` when `prob < threshold`).
  - Gracefully no-ops if `models/fp_triage_v4_4_onnx/` is not present locally.
"""

import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np

PROTECTED_SOURCES = {"secret-scan", "git-history-secret", "archive-gate", "dep-check", "binary-gate"}
IN_DOMAIN_LANGS = {"c_cpp", "java"}  # Trained on PrimeVul (C/C++) + MegaVul (Java) rule hits


def build_triage_prompt(lang: str, cwe_id: str, title: str, snippet: str, code: str, line_no: int, radius: int = 12) -> str:
    """Exact prompt format produced by `ml/build_fp_triage_dataset.py`."""
    lines = code.splitlines()
    start = max(0, line_no - 1 - radius)
    end = min(len(lines), line_no + radius)
    numbered = [
        f"{'>>' if idx == line_no - 1 else '  '} {idx + 1:4d} | {lines[idx]}"
        for idx in range(start, end)
    ]
    ctx = "\n".join(numbered)
    return (
        f"LANG: {lang}\n"
        f"RULE: {cwe_id} - {title}\n"
        f"FLAGGED: {snippet}\n"
        f"CONTEXT:\n{ctx}\n"
        f"QUESTION: Is this rule alert a TRUE vulnerability (1) or a FALSE positive (0)?"
    )


def _infer_lang(file_path: str) -> str:
    ext = Path(file_path).suffix.lower()
    if ext == ".java":
        return "java"
    if ext in {".c", ".cpp", ".cc", ".cxx", ".h", ".hpp"}:
        return "c_cpp"
    if ext == ".py":
        return "python"
    if ext in {".js", ".ts", ".mjs", ".cjs"}:
        return "javascript"
    if ext == ".go":
        return "go"
    if ext == ".rs":
        return "rust"
    return "generic"


def _sigmoid(x: float) -> float:
    x = max(-50.0, min(50.0, x))
    return float(1.0 / (1.0 + np.exp(-x)))


class FpTriageReranker:
    def __init__(self, model_dir: Path = Path("models/fp_triage_v4_4_onnx"), threshold: float = 0.425):
        self.model_dir = Path(model_dir)
        self.model_path = self.model_dir / "model_int8_wo.onnx"
        self.tok_dir = self.model_dir / "tokenizer"
        self.threshold = float(threshold)
        self._sess = None
        self._tokenizer = None
        self.load_error: Optional[str] = None

    def ensure_loaded(self) -> bool:
        if self._sess is not None:
            return True
        if not self.model_path.exists() or not self.tok_dir.exists():
            self.load_error = f"FP-triage ONNX model not found at {self.model_path}"
            return False
        try:
            import onnxruntime as ort

            tok_json = self.tok_dir / "tokenizer.json"
            if tok_json.exists():
                try:
                    from tokenizers import Tokenizer
                    fast_tok = Tokenizer.from_file(str(tok_json))
                    fast_tok.enable_truncation(max_length=768)
                    self._tokenizer = ("tokenizers", fast_tok)
                except Exception:
                    self._tokenizer = None
            if self._tokenizer is None:
                from transformers import AutoTokenizer
                self._tokenizer = (
                    "transformers",
                    AutoTokenizer.from_pretrained(str(self.tok_dir), local_files_only=True, use_fast=True),
                )

            opts = ort.SessionOptions()
            opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            opts.intra_op_num_threads = max(1, min(8, os.cpu_count() or 4))
            self._sess = ort.InferenceSession(str(self.model_path), sess_options=opts, providers=["CPUExecutionProvider"])
            return True
        except Exception as exc:
            self.load_error = str(exc)
            return False

    def score_prompt(self, prompt: str, max_len: int = 768) -> float:
        if not self.ensure_loaded():
            raise RuntimeError(self.load_error or "FP-triage model unavailable")
        kind, tok = self._tokenizer
        if kind == "tokenizers":
            tok.enable_truncation(max_length=max_len)
            enc = tok.encode(prompt)
            ids = np.array([enc.ids], dtype=np.int64)
            mask = np.array([enc.attention_mask], dtype=np.int64)
        else:
            enc = tok(prompt, truncation=True, max_length=max_len, return_tensors="np")
            ids = enc["input_ids"].astype(np.int64)
            mask = enc["attention_mask"].astype(np.int64)
        logits = self._sess.run(None, {"input_ids": ids, "attention_mask": mask})[0]
        margin = float(logits[0, 1] - logits[0, 0])
        return round(_sigmoid(margin), 4)

    def rerank_findings(
        self,
        findings: List[Dict[str, Any]],
        file_texts: Dict[str, str],
        all_langs: bool = False,
    ) -> List[Dict[str, Any]]:
        """Annotate rule-engine findings with TP probability; downgrade likely FPs BLOCK -> WARN.

        By default, scores only in-domain languages (`c_cpp`, `java`) matching the
        `fp_triage_v4_4` training set; pass `all_langs=True` to score other languages.
        """
        if not self.ensure_loaded():
            return findings
        for f in findings:
            if f.get("source") in PROTECTED_SOURCES or f.get("cwe_id") == "CWE-798":
                continue
            if f.get("source") != "rule-engine":
                continue
            fpath = f.get("file", "")
            lang = _infer_lang(fpath)
            if not all_langs and lang not in IN_DOMAIN_LANGS:
                continue
            code = file_texts.get(fpath, "")
            if not code:
                continue
            prompt = build_triage_prompt(
                lang=lang,
                cwe_id=f.get("cwe_id", "CWE-000"),
                title=f.get("title", ""),
                snippet=f.get("snippet", ""),
                code=code,
                line_no=int(f.get("line", 1)),
            )
            prob = self.score_prompt(prompt)
            f["triage_prob"] = prob
            if prob < self.threshold:
                f["triage_verdict"] = "likely_fp"
                if f.get("action") == "BLOCK":
                    f["action"] = "WARN"
            else:
                f["triage_verdict"] = "likely_tp"
        return findings
