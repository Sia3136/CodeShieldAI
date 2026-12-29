"""
Offline ONNX MatMulNBits INT8 Model Runner (CodeShield v2.6)
============================================================
Loads `models/qwen_v2_5_onnx/model_int8_wo.onnx` + local tokenizer strictly
offline (zero network calls). Uses v2.4 calibrated temperature T=1.3500 and
thresholds (default warn=0.7450, strict=0.8200).
"""

import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

import numpy as np

_BUNDLED_DIR = Path(__file__).resolve().parent / "_bundled"
_REPO_ROOT = Path(__file__).resolve().parent.parent


def _sigmoid(x: float) -> float:
    x = max(-50.0, min(50.0, x))
    return float(1.0 / (1.0 + np.exp(-x)))


class OfflineOnnxModel:
    def __init__(self, model_dir: Path = Path("models/qwen_v2_5_onnx"), language: str = "c_cpp"):
        self.model_dir = Path(model_dir)
        self.language = language
        self.model_path = self.model_dir / "model_int8_wo.onnx"
        self.meta_path = self.model_dir / "export_meta.json"
        self.tok_dir = self.model_dir / "tokenizer"

        self.temperature = 1.3500
        self.warn_threshold = 0.7450
        self.strict_threshold = 0.8200
        self._sess = None
        self._tokenizer = None
        self.available = False
        self.load_error: Optional[str] = None

        # Prefer language-specific calibrated thresholds from repo config or bundled thresholds.json
        cfg_path = _REPO_ROOT / "config" / "thresholds.json"
        if not cfg_path.exists():
            cfg_path = _BUNDLED_DIR / "thresholds.json"
        loaded_from_cfg = False
        if cfg_path.exists():
            try:
                lang_cfg = json.loads(cfg_path.read_text(encoding="utf-8")).get(language, {})
                if "temperature" in lang_cfg and lang_cfg.get("status") == "trained_and_evaluated":
                    self.temperature = float(lang_cfg["temperature"])
                    self.warn_threshold = float(lang_cfg.get("default_warn_threshold", self.warn_threshold))
                    self.strict_threshold = float(lang_cfg.get("strict_threshold_fpr_2pct", self.strict_threshold))
                    loaded_from_cfg = True
            except Exception:
                pass

        if not loaded_from_cfg and self.meta_path.exists():
            try:
                cal = json.loads(self.meta_path.read_text(encoding="utf-8")).get("calibration_v2_4", {})
                self.temperature = float(cal.get("temperature", self.temperature))
                self.warn_threshold = float(cal.get("default_warn_threshold", self.warn_threshold))
                self.strict_threshold = float(cal.get("strict_threshold_fpr_2pct", self.strict_threshold))
            except Exception:
                pass

    def ensure_loaded(self) -> bool:
        if self._sess is not None:
            return True
        if not self.model_path.exists() or not self.tok_dir.exists():
            self.load_error = f"Offline ONNX model not found at {self.model_path}"
            return False
        try:
            import onnxruntime as ort
            from transformers import AutoTokenizer

            self._tokenizer = AutoTokenizer.from_pretrained(str(self.tok_dir), local_files_only=True, use_fast=True)
            opts = ort.SessionOptions()
            opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            opts.intra_op_num_threads = min(8, os.cpu_count() or 4)
            self._sess = ort.InferenceSession(str(self.model_path), sess_options=opts, providers=["CPUExecutionProvider"])
            self.available = True
            return True
        except Exception as exc:
            self.load_error = str(exc)
            return False

    def score_function(self, code: str, window_size: int = 2048, overlap: int = 256) -> Dict[str, Any]:
        """Score a function using sliding windows + max pooling (zero silent truncation)."""
        if not self.ensure_loaded():
            raise RuntimeError(self.load_error or "ONNX model unavailable")

        from ._bundled.windowing import chunk_function_to_windows

        wins = chunk_function_to_windows(
            code=code,
            tokenizer=self._tokenizer,
            window_size=window_size,
            overlap=overlap,
            add_special_tokens=True,
        )
        max_margin = -1e9
        peak_window = wins[0]
        for w in wins:
            ids = np.array([w.input_ids], dtype=np.int64)
            mask = np.ones_like(ids, dtype=np.int64)
            logits = self._sess.run(None, {"input_ids": ids, "attention_mask": mask})[0]
            margin = float(logits[0, 1] - logits[0, 0])
            if margin > max_margin:
                max_margin = margin
                peak_window = w

        prob = _sigmoid(max_margin / self.temperature)
        return {
            "score": round(prob, 4),
            "windows": len(wins),
            "peak_rel_start_line": peak_window.start_line,
            "peak_rel_end_line": peak_window.end_line,
        }
