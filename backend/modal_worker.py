"""
Modal Serverless ONNX Inference Worker (CodeShield v5.2)
========================================================
Scale-to-zero cloud inference for heavy INT8 MatMulNBits ONNX models so the
always-on Fly.io backend stays lightweight (<1 GB RAM):
  - `c_cpp`:     Qwen2.5-Coder-1.5B (`2.41 GB`, PrimeVul calibrated)
  - `java`:      Qwen2.5-Coder-1.5B (`2.41 GB`, MegaVul calibrated)
  - `fp_triage`: Qwen2.5-Coder-0.5B (`0.91 GB`, calibrated t=0.425)

One-time setup (when you're ready to deploy):
  1. pip install modal
  2. modal setup
  3. modal volume create codeshield-models
  4. modal volume put codeshield-models models/qwen_v2_5_onnx /qwen_v2_5_onnx
     modal volume put codeshield-models models/qwen_v3_2_java_onnx /qwen_v3_2_java_onnx
     modal volume put codeshield-models models/fp_triage_v4_4_onnx /fp_triage_v4_4_onnx
  5. modal deploy backend/modal_worker.py
  6. Set MODAL_INFERENCE_URL=<deployed endpoint> in Fly.io secrets.
"""

import json
import os
from pathlib import Path
from typing import Any, Dict

MODEL_SUBDIRS = {
    "c_cpp": "qwen_v2_5_onnx",
    "java": "qwen_v3_2_java_onnx",
    "fp_triage": "fp_triage_v4_4_onnx",
}


def _sigmoid(x: float) -> float:
    import math
    x = max(-50.0, min(50.0, x))
    return 1.0 / (1.0 + math.exp(-x))


def score_local_onnx(models_root: Path, language: str, text: str, max_len: int = 2048) -> Dict[str, Any]:
    """Pure ONNX scoring helper (testable without Modal installed)."""
    import numpy as np
    import onnxruntime as ort
    from tokenizers import Tokenizer

    if language not in MODEL_SUBDIRS:
        raise ValueError(f"Unsupported model language '{language}'. Allowed: {sorted(MODEL_SUBDIRS)}")

    model_dir = models_root / MODEL_SUBDIRS[language]
    model_path = model_dir / "model_int8_wo.onnx"
    tok_path = model_dir / "tokenizer" / "tokenizer.json"
    if not model_path.exists() or not tok_path.exists():
        raise FileNotFoundError(f"Model files missing under {model_dir}")

    meta_path = model_dir / "export_meta.json"
    temp = 1.0
    threshold = 0.425 if language == "fp_triage" else 0.50
    if meta_path.exists():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        cal = meta.get("calibration") or meta.get("calibration_v2_4") or {}
        if language != "fp_triage":
            temp = float(cal.get("temperature", 1.0))
            threshold = float(cal.get("default_warn_threshold", threshold))

    tok = Tokenizer.from_file(str(tok_path))
    cap = min(max_len, 768 if language == "fp_triage" else 2048)
    enc = tok.encode(text)
    ids = enc.ids[:cap]
    mask = enc.attention_mask[:cap]

    opts = ort.SessionOptions()
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    opts.intra_op_num_threads = max(1, min(8, os.cpu_count() or 4))
    sess = ort.InferenceSession(str(model_path), sess_options=opts, providers=["CPUExecutionProvider"])

    logits = sess.run(None, {
        "input_ids": np.array([ids], dtype=np.int64),
        "attention_mask": np.array([mask], dtype=np.int64),
    })[0]
    margin = float(logits[0, 1] - logits[0, 0]) / max(0.05, temp)
    prob = round(_sigmoid(margin), 4)
    return {
        "language": language,
        "prob": prob,
        "score": round(prob * 100.0, 2),
        "threshold": threshold,
        "flagged": bool(prob >= threshold),
        "tokens": len(ids),
    }


try:
    import modal

    app = modal.App("codeshield-onnx-inference")
    volume = modal.Volume.from_name("codeshield-models", create_if_missing=False)
    image = modal.Image.debian_slim(python_version="3.11").pip_install(
        "numpy", "onnxruntime", "tokenizers>=0.20,<1.0", "fastapi[standard]"
    )

    @app.cls(
        image=image,
        volumes={"/models": volume},
        cpu=4,
        memory=6144,
        scaledown_window=180,
    )
    class CodeShieldScorer:
        @modal.enter()
        def warmup(self):
            self.models_root = Path("/models")
            self._sessions: Dict[str, Any] = {}

        def _get_bundle(self, language: str):
            if language in self._sessions:
                return self._sessions[language]
            import onnxruntime as ort
            from tokenizers import Tokenizer

            model_dir = self.models_root / MODEL_SUBDIRS[language]
            model_path = model_dir / "model_int8_wo.onnx"
            tok_path = model_dir / "tokenizer" / "tokenizer.json"
            if not model_path.exists() or not tok_path.exists():
                raise FileNotFoundError(f"Model files missing under {model_dir}")

            meta_path = model_dir / "export_meta.json"
            temp = 1.0
            threshold = 0.425 if language == "fp_triage" else 0.50
            if meta_path.exists():
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                cal = meta.get("calibration") or meta.get("calibration_v2_4") or {}
                if language != "fp_triage":
                    temp = float(cal.get("temperature", 1.0))
                    threshold = float(cal.get("default_warn_threshold", threshold))

            tok = Tokenizer.from_file(str(tok_path))
            opts = ort.SessionOptions()
            opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            opts.intra_op_num_threads = max(1, min(4, os.cpu_count() or 4))
            sess = ort.InferenceSession(str(model_path), sess_options=opts, providers=["CPUExecutionProvider"])
            bundle = (tok, sess, temp, threshold)
            self._sessions[language] = bundle
            return bundle

        @modal.fastapi_endpoint(method="POST")
        def score(self, payload: Dict[str, Any]) -> Dict[str, Any]:
            import numpy as np

            lang = str(payload.get("language", "")).strip()
            text = str(payload.get("text", ""))
            if lang not in MODEL_SUBDIRS:
                return {"error": f"Unsupported language '{lang}'. Allowed: {sorted(MODEL_SUBDIRS)}"}
            if not text.strip():
                return {"error": "text must not be empty"}
            cap = 768 if lang == "fp_triage" else 2048
            max_len = max(16, min(int(payload.get("max_len", cap)), cap))

            tok, sess, temp, threshold = self._get_bundle(lang)
            enc = tok.encode(text)
            ids = enc.ids[:max_len]
            mask = enc.attention_mask[:max_len]
            logits = sess.run(None, {
                "input_ids": np.array([ids], dtype=np.int64),
                "attention_mask": np.array([mask], dtype=np.int64),
            })[0]
            margin = float(logits[0, 1] - logits[0, 0]) / max(0.05, temp)
            prob = round(_sigmoid(margin), 4)
            return {
                "language": lang,
                "prob": prob,
                "score": round(prob * 100.0, 2),
                "temperature": temp,
                "threshold": threshold,
                "flagged": bool(prob >= threshold),
                "tokens": len(ids),
            }

except ImportError:
    # Modal is optional locally; pure helper `score_local_onnx` remains importable/testable.
    app = None
    CodeShieldScorer = None
