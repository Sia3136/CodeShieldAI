# `notebooks/` — Reproducible Kaggle GPU Training & CPU ONNX Export Notebooks

All fine-tuning runs were executed on **Kaggle T4 GPUs** (`1×` or `2× T4`, `16 GB` VRAM each) and exported to **`MatMulNBits` INT8 ONNX (`--opset 18`)** for 100% offline CPU inference.

## Active `v4.4+` Notebooks

| Notebook | Hardware | Runtime | Purpose & Verified Result |
|---|---|---|---|
| `v4_4_fp_triage_t4x2.ipynb` | 1× Kaggle T4 (`CUDA_VISIBLE_DEVICES=0`) | `9m 52s` | LoRA fine-tunes `Qwen/Qwen2.5-Coder-0.5B` (`r=16, alpha=32`, `fp16` AMP) on `2,748` leak-free real rule alerts (`PrimeVul` + `MegaVul`). Unseen test: `ROC-AUC = 0.6684`, `PR-AUC = 0.3202` (`2.7×` random). |
| `v4_4_export_fp_triage_cpu.ipynb` | Kaggle CPU | `119.5s` | Merges LoRA adapter, exports FP32 ONNX (`--opset 18`), quantizes to `907 MB` `MatMulNBits` INT8 WO (`max_abs_diff = 0.0989` vs PyTorch), packages `fp_triage_v4_4_onnx_wo.zip`. |

## Historical Notebooks (`archive/`)

Kept for full auditability of every shipped model **and** every rejected ablation:
- **`v2.2`–`v2.5` (`PrimeVul` C/C++ `Qwen2.5-Coder-1.5B`):** `v2_2_long_context.ipynb`, `v2_3_tokenize_cpu.ipynb`, `v2_3_train_qwen_t4x2.ipynb`, `v2_4_calibrate_v2_3.ipynb`, `v2_4_experiments_t4x2.ipynb`, `v2_4_ratio_1_1_t4x2.ipynb` *(rejected: `21.07%` FPR)*, `v2_4_ratio_1_5_t4x2.ipynb` *(**shipped winner**: `2.32%` FPR, `0.2461` F1)*, `v2_4_final_eval_test.ipynb`, `v2_5_export_quantize.ipynb` (`Spearman r = 0.9991`).
- **`v3.2` Multi-Language (`Java` shipped; `Python` & `JS` rejected by OOD gate):** `v3_2_java_t4x2.ipynb` *(**shipped winner**: `ROC-AUC = 0.9010`, `PR-AUC = 0.4908`)*, `v3_2_export_java_onnx_cpu.ipynb`, `v3_2_python_t4x2.ipynb` *(rejected on OOD)*, `v3_2_javascript_t4x2.ipynb` *(rejected on OOD)*, `v3_2_ood_and_export.ipynb`.
