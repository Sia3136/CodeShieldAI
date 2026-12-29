## Summary
Briefly describe what this PR changes and why.

## Type of Change
- [ ] Bug fix / False-positive reduction
- [ ] New rule / language / taint / dependency feature
- [ ] ML pipeline / benchmark / calibration
- [ ] Documentation / community file
- [ ] Infrastructure / CI / packaging

## Checklist
- [ ] All **14/14 offline tests** pass locally (`codeshield/tests/test_*.py`)
- [ ] If editing `backend/hybrid_detection.py`, `ml/parser_treesitter.py`, `ml/scan_cache.py`, `ml/windowing.py`, or `config/thresholds.json`, I synced the copy in `codeshield/_bundled/`
- [ ] No secrets, real API keys, datasets (`data/`), or model weights (`models/`) are committed
- [ ] Updated `CHANGELOG.md` / `docs/LIMITATIONS.md` / `testresults.md` (if behavior or metrics changed)
- [ ] Added or updated regression tests for code changes

## Verification Output
Paste a short summary of the commands you ran and their results.
