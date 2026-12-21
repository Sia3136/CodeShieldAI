"""
Merge LoRA Adapter & Export Qwen2.5-Coder-1.5B to ONNX + INT8 (CodeShield v2.5)
===============================================================================
1. Loads Qwen/Qwen2.5-Coder-1.5B (2-class SequenceClassification) on CPU.
2. Merges the winning v2.4.2 (1:5) LoRA adapter + trained `score` head via `merge_and_unload()`.
3. Saves merged Hugging Face checkpoint (optional, for PyTorch baseline comparison).
4. Exports to ONNX (FP32) via `torch.onnx.export` with dynamic batch/seq axes.
5. Applies ONNX Runtime dynamic INT8 quantization (`quantize_dynamic`) for CPU inference.
6. Verifies numerical agreement (max logit diff) between PyTorch, ONNX FP32, and ONNX INT8.
"""

import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import onnxruntime as ort
import torch
from onnxruntime.quantization import QuantType, quantize_dynamic
from peft import PeftModel
from transformers import AutoModelForSequenceClassification, AutoTokenizer


class LogitsOnlyWrapper(torch.nn.Module):
    """Wraps SequenceClassification so ONNX export outputs a clean `logits` tensor."""

    def __init__(self, model: torch.nn.Module):
        super().__init__()
        self.model = model

    def forward(self, input_ids: torch.Tensor, attention_mask: torch.Tensor) -> torch.Tensor:
        return self.model(input_ids=input_ids, attention_mask=attention_mask).logits


def dir_size_mb(path: Path) -> float:
    if path.is_file():
        return round(path.stat().st_size / (1024 ** 2), 1)
    total = sum(p.stat().st_size for p in path.rglob("*") if p.is_file())
    return round(total / (1024 ** 2), 1)


def main():
    parser = argparse.ArgumentParser(description="Merge v2.4.2 LoRA adapter and export to ONNX + INT8.")
    parser.add_argument("--adapter-dir", type=Path, required=True)
    parser.add_argument("--model-name", type=str, default="Qwen/Qwen2.5-Coder-1.5B")
    parser.add_argument("--out-dir", type=Path, default=Path("/kaggle/working/qwen_v2_5_onnx"))
    parser.add_argument("--opset", type=int, default=17)
    parser.add_argument("--save-merged-hf", action="store_true", help="Also save full merged HF checkpoint (~6 GB).")
    parser.add_argument("--skip-fp32-after-quant", action="store_true", help="Delete FP32 ONNX after INT8 to save disk.")
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()

    print(f"[1/4] Loading {args.model_name} + merging adapter {args.adapter_dir}...", flush=True)
    tokenizer = AutoTokenizer.from_pretrained(args.model_name, use_fast=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    base = AutoModelForSequenceClassification.from_pretrained(
        args.model_name, num_labels=2, dtype=torch.float32
    )
    base.config.pad_token_id = tokenizer.pad_token_id
    base.config.use_cache = False

    peft_model = PeftModel.from_pretrained(base, str(args.adapter_dir))
    merged = peft_model.merge_and_unload()
    merged.eval()

    # Save tokenizer + calibration config alongside ONNX model
    tok_dir = args.out_dir / "tokenizer"
    tokenizer.save_pretrained(str(tok_dir))

    if args.save_merged_hf:
        hf_dir = args.out_dir / "merged_hf"
        merged.save_pretrained(str(hf_dir))
        print(f"  Saved merged HF checkpoint to {hf_dir} ({dir_size_mb(hf_dir)} MB)", flush=True)

    # Sanity sample for export + numerical agreement verification
    sample_code = "void copy(char *dst, const char *src) { strcpy(dst, src); }"
    enc = tokenizer(sample_code, return_tensors="pt", padding=True, truncation=True, max_length=256)
    dummy_ids = enc["input_ids"].to(torch.long)
    dummy_mask = enc["attention_mask"].to(torch.long)

    with torch.no_grad():
        pt_logits = merged(input_ids=dummy_ids, attention_mask=dummy_mask).logits.numpy()

    print("[2/4] Exporting merged model to ONNX (FP32)...", flush=True)
    fp32_path = args.out_dir / "model_fp32.onnx"
    wrapper = LogitsOnlyWrapper(merged)
    wrapper.eval()

    torch.onnx.export(
        wrapper,
        (dummy_ids, dummy_mask),
        str(fp32_path),
        input_names=["input_ids", "attention_mask"],
        output_names=["logits"],
        dynamic_axes={
            "input_ids": {0: "batch_size", 1: "seq_len"},
            "attention_mask": {0: "batch_size", 1: "seq_len"},
            "logits": {0: "batch_size"},
        },
        opset_version=args.opset,
        do_constant_folding=True,
    )
    fp32_mb = dir_size_mb(fp32_path)
    # Check external data file if PyTorch split >2GB weights
    ext_size = sum(
        p.stat().st_size for p in args.out_dir.iterdir()
        if p.is_file() and p.name != fp32_path.name and p.suffix not in (".json", ".md") and not p.name.startswith("model_int8")
    ) / (1024 ** 2)
    fp32_total_mb = round(fp32_mb + ext_size, 1)
    print(f"  Exported ONNX FP32: {fp32_path} ({fp32_total_mb} MB total)", flush=True)

    print("[3/4] Running dynamic INT8 quantization for CPU...", flush=True)
    int8_path = args.out_dir / "model_int8.onnx"
    quantize_dynamic(
        model_input=str(fp32_path),
        model_output=str(int8_path),
        weight_type=QuantType.QInt8,
        per_channel=True,
    )
    int8_mb = dir_size_mb(int8_path)
    print(f"  Quantized ONNX INT8: {int8_path} ({int8_mb} MB)", flush=True)

    print("[4/4] Verifying numerical agreement (PyTorch vs ONNX FP32 vs ONNX INT8)...", flush=True)
    ort_opts = ort.SessionOptions()
    ort_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

    fp32_sess = ort.InferenceSession(str(fp32_path), sess_options=ort_opts, providers=["CPUExecutionProvider"])
    fp32_logits = fp32_sess.run(None, {"input_ids": dummy_ids.numpy(), "attention_mask": dummy_mask.numpy()})[0]
    diff_fp32 = float(np.max(np.abs(pt_logits - fp32_logits)))

    int8_sess = ort.InferenceSession(str(int8_path), sess_options=ort_opts, providers=["CPUExecutionProvider"])
    int8_logits = int8_sess.run(None, {"input_ids": dummy_ids.numpy(), "attention_mask": dummy_mask.numpy()})[0]
    diff_int8 = float(np.max(np.abs(pt_logits - int8_logits)))

    if args.skip_fp32_after_quant:
        fp32_path.unlink(missing_ok=True)
        for p in list(args.out_dir.iterdir()):
            if p.is_file() and (p.name.endswith(".onnx.data") or p.name.startswith("onnx__")):
                p.unlink(missing_ok=True)

    meta = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model_name": args.model_name,
        "adapter_dir": str(args.adapter_dir),
        "opset": args.opset,
        "fp32_total_mb": fp32_total_mb,
        "int8_mb": int8_mb,
        "compression_ratio": round(fp32_total_mb / max(0.1, int8_mb), 2),
        "sanity_max_abs_diff_fp32": round(diff_fp32, 6),
        "sanity_max_abs_diff_int8": round(diff_int8, 6),
        "pt_logits": pt_logits.tolist(),
        "fp32_logits": fp32_logits.tolist(),
        "int8_logits": int8_logits.tolist(),
        "calibration_v2_4": {
            "temperature": 1.3500,
            "default_warn_threshold": 0.7450,
            "strict_threshold_fpr_2pct": 0.8200,
        },
        "total_export_time_s": round(time.perf_counter() - t0, 1),
    }
    (args.out_dir / "export_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
