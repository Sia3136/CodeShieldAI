# CodeShield v2.5 — CPU Quantization & Speed Benchmark
_Generated: 2026-12-21T17:31:09.946784+00:00_

- **Samples:** `50` | **MaxLen:** `512`
- **SQLite cache lookup:** `0.036 ms/fn`
- **Keyword-gated rules skipped:** **`98.2%`** of rule categories on average

| Model | Size (MB) | Load (s) | Total (s) | ms/fn | Peak RAM (MB) |
|---|---:|---:|---:|---:|---:|
| ONNX FP32 | 4.4 | 17.66 | 264.83 | 5296.6 | 5895.2 |
| ONNX INT8 | 1479.8 | 8.64 | 181.67 | 3633.5 | 2783.2 |

**FP32 vs INT8 Agreement:** Spearman `r = 0.1814`, mean prob diff = `0.1242`, max abs margin diff = `6.1563`
