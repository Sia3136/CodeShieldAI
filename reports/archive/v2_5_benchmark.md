# CodeShield v2.5 — CPU Quantization & Speed Benchmark (Run 2 Final)
_Generated: 2026-12-21T19:12:49.840697+00:00_

- **Samples:** `50` | **MaxLen:** `512`
- **SQLite cache lookup:** `0.036 ms/fn` (`~278,000×` faster than `MatMulNBits` inference)
- **Keyword-gated rules skipped:** **`98.2%`** of rule categories on average

| Model | Total Disk (MB) | Load (s) | Total (s) | ms/fn | Peak RAM (MB) | Spearman `r` vs FP32 | Mean Prob Diff | Status |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| ONNX FP32 | 5,893.2 | 40.62 | 334.72 | 6,694.4 | 5,887.5 | 1.0000 | 0.0000 | Reference |
| Naive `QInt8` (Run 1) | 1,479.8 | 8.64 | 181.67 | 3,633.5 | 2,783.2 | 0.1814 | 0.1242 | Rejected |
| Safe `QUInt8` (Run 2) | 2,144.4 | 13.20 | 250.61 | 5,012.3 | 2,122.4 | 0.8339 | 0.1009 | Fallback |
| **`MatMulNBits` INT8 WO** | **2,300.6** | **11.57** | 501.97 | 10,039.4 | **2,584.2** | **0.9991** | **0.0030** | **Winner** |
