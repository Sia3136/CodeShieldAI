# CodeShield v2: version-wise plan

> **Current Status:** `v2.0.0` ✅ · `v2.1.0` ✅ · `v2.2.0` ✅ · `v2.3.0` ✅ · `v2.4.0` ✅ · `v2.5.0` ✅ · `v2.6.0` ✅ · `v2.7.0` ✅ · `v2.8.0` ✅ (full roadmap complete — see [logs.md](logs.md) and `reports/`).

## The product

**Goal:** an offline scanner that finds secrets and vulnerable code before it leaves a developer's machine, built around a model you fine-tuned and measured.

**How it works**
1. **File gate:** skips unsafe paths and flags binaries.
2. **Secret scan:** checks known key patterns and high-entropy strings.
3. **Parser:** splits changed files into functions with line numbers.
4. **Rules:** flag exact risky lines.
5. **Model:** scores each function.
6. **Dependency check:** looks up packages in offline lists.
7. **Decision:** block, warn or pass.
8. **Report:** file, lines, severity, reason and suggested fix.

**Decision policy:** block on confirmed secret patterns and critical rule hits. Model-only findings warn until their false-positive rate is acceptable. A low model score never cancels a critical rule hit.

## 2.0: Audit and baseline
**Do**
- Freeze the current code with a Git tag.
- Count duplicates, conflicting labels, languages, class balance and token lengths in your 50k samples.
- Evaluate CodeBERT and GraphCodeBERT on PrimeVul, downloaded from its official repository.
- Record precision, recall, F1, PR-AUC, false-positive rate, scan time and memory.

**Done when:** one script reproduces the results table.

## 2.1: Clean data
**Do**
- Normalize whitespace, hash every function and remove duplicates.
- Remove training samples that also appear in validation or test.
- Keep PrimeVul's chronological splits.
- Train on all 5,574 vulnerable functions and three times as many safe ones.
- Leave validation and test imbalanced, as real code is.

**Done when:** there is no exact overlap between splits, and the dataset is versioned.

## 2.2: Longer context
**Do**
- Parse functions with Tree-sitter.
- For CodeBERT models, use 512-token windows with 128 overlap.
- For Qwen, use 2,048-token windows with 256 overlap, then try 4,096.
- Combine window scores with max pooling.
- Map every window back to its file and lines.

**Done when:** no code is silently truncated, and results are compared by function length.

## 2.3: First fine-tune
**Model:** Qwen2.5-Coder-1.5B (base, not Instruct) with a two-class head. It is code-trained, handles long input and is small enough for a T4.

**Setup on Kaggle**
1. Create a notebook, choose **GPU T4 x2** and turn internet on for downloads.
2. Run `pip install -U transformers peft accelerate datasets scikit-learn`.
3. Attach your cleaned data as a private dataset.
4. Tokenize in a CPU session and save the result.
5. Train with `accelerate launch --multi_gpu --num_processes 2 --mixed_precision fp16 train.py` (you write `train.py` in this step).

**Settings to start with**

| Setting | Value |
|---|---|
| LoRA rank / alpha / dropout | 16 / 32 / 0.05 |
| Target modules | `q_proj`, `k_proj`, `v_proj`, `o_proj` |
| Learning rate | 2e-4 |
| Batch per GPU / accumulation | 2 / 4 (16 in total) |
| Memory and loss | Gradient checkpointing, weighted cross-entropy |
| Epochs | Up to 3, with early stopping |

Set the padding token. If class weights and downsampling together cause too many alarms, reduce the weight.

**Order:** overfit 50 samples, then train on 5,000, then about 22,300.

**Checkpoints:** save the adapter, classification head, optimizer, scheduler and step. Save the notebook version or upload the checkpoint privately so the next session can resume.

**Done when:** it beats the 2.2 baseline on validation.

## 2.4: Better accuracy
Run one experiment at a time:
1. Safe-to-vulnerable ratios of 1:1, 1:3 and 1:5.
2. Ranking loss on vulnerable and patched pairs.
3. Hard safe examples that the model wrongly flags in training data.
4. Extra cleaned data.
5. CWE type as a second head.
6. A 4B model, only if GPU quota allows.

Then calibrate with temperature scaling and choose the threshold on validation data.

**Done when:** gains hold across three seeds. Use the test set only for the final comparison.

## 2.5: Quantize and speed up
**Do**
- Merge the LoRA adapter into the base model.
- Export to ONNX and try 8-bit on CPU. Treat 4-bit as experimental.
- Scan only changed functions.
- Cache results using a hash of the code, model version and rules version.
- Run rules only when their keywords appear.
- Set a time limit, and report anything left unscanned.

**Done when:** you have compared accuracy, time and RAM before and after on a real laptop.

## 2.6: Offline product and Git hooks
**Features**
- **Secrets:** Gitleaks, with values redacted in output.
- **Dependencies:** offline OSV data, plus package-name lists to catch invented packages.
- **Fixes:** templates by CWE, applied by the developer and then rescanned.
- **Binaries:** file signatures, ClamAV and YARA; never execute them.
- **Archives:** block path traversal and symlink escapes; limit size and depth.
- **Reports:** terminal, JSON, SARIF and PDF.
- **Feedback:** suppress a false alarm with a written reason.

**Target commands** (to be built; these don't exist yet)
- `codeshield init` installs the hooks.
- `codeshield scan --staged` checks before commit.
- `codeshield scan --range <base>..<head>` checks before push.
- `codeshield scan --all` runs a full repo scan.

The commit hook must read the **staged** content, not just the file on disk. Run secrets there, and the slower model before push.

**Privacy:** download models and databases in advance, send no telemetry, and delete temporary files. Offline reports and history stay in SQLite rather than MongoDB Atlas.

**Done when:** every command works with the network disconnected.

## 2.7: CI/CD and web app
- A GitHub Action scans pull request changes and publishes SARIF, where the repository supports code scanning.
- Give it read access to contents, plus `security-events: write` only for SARIF upload.
- Private companies can use a self-hosted runner. Uploaded reports still go to GitHub, so make upload optional.
- Keep your dashboard, repo URL scan, file upload and model comparison. Self-host them for private code.

**Done when:** a test pull request with planted flaws is correctly reported.

## 2.8: Python, JavaScript and multi-file bugs
- Add Python using PyVul, then JavaScript using JsVul, after checking labels and licenses.
- Give each language its own test set and threshold.
- Test on a small, manually reviewed set of AI-generated code.
- Add call graphs and source-to-sink tracing, starting with one language.

**Done when:** each supported language and multi-file case has reported results.

## Limitations
- A clean scan does not prove code is safe.
- Until 2.8, model accuracy claims cover C/C++ only.
- A 1.5B model may be slow on some CPUs, even when quantized.
- Model scores don't identify exact lines or write patches.
- Local hooks can be bypassed.
- Offline vulnerability and package data becomes stale without updates.
- Binary screening can miss new malware.
- Cross-file analysis will miss some dynamic calls.
- Fine-tuning may fail to beat the baseline. Report that honestly.

---

## CodeShield v3: Next Roadmap (Planned)

### 3.1: Real-Repo Benchmarks & Rule Tuning
- Run `codeshield scan --all` on 2–3 real open-source repos (e.g., DVWA, PyGoat, OWASP Juice Shop, a real C/C++ repo).
- Measure real false-positive counts per rule, tune noisy regexes, and log reports under `reports/`.

### 3.2: Multi-Language ML Models (PyVul & JsVul)
- Audit licenses and labels for **PyVul** (Python) and **JsVul** (JavaScript/TypeScript).
- Reuse `ml/prepare_multilang.py` and `ml/train_qwen_lora.py` with separate held-out test sets and calibrated thresholds in `config/thresholds.json`.
- Export winning adapters to `MatMulNBits` INT8 ONNX alongside the C/C++ model.

### 3.3: Expanded Cross-File Taint & Explainability
- Extend AST call-graph + source-to-sink taint tracing from Python to **JavaScript/TypeScript** (using Tree-sitter).
- Add line-level explainability for ML-only warnings (`CWE-ML`) via token attribution or strictly opt-in local LLM explanations.

### 3.4: Packaging & Developer Experience
- Publish clean `codeshield` installable wheel + pre-download command for offline ONNX models & OSV snapshots.
- Add optional VS Code extension / LSP wrapper calling `codeshield scan` locally for real-time editor diagnostics.
