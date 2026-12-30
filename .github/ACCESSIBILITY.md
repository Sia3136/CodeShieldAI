# Accessibility Statement — CodeShieldAI

## Our Commitment

**CodeShieldAI** is committed to making static security analysis and web-based vulnerability scanning accessible to as many developers as possible, regardless of assistive technology, hardware limitations, or network connectivity.

## Supported Environments & Accessibility Features

### 1. Offline CLI (`codeshield`)
- Plain-text, structured **JSON**, **SARIF**, and **PDF** output formats that work smoothly with screen readers, Braille displays, and terminal magnifiers.
- Zero reliance on color alone: every finding explicitly prints its text decision (`BLOCK` / `WARN` / `PASS`), severity (`CRITICAL` / `HIGH` / `MEDIUM` / `LOW`), rule ID, CWE ID, file path, and line number.
- Full keyboard-only operation and **100% offline** support for low-bandwidth or air-gapped environments.

### 2. Web Dashboard (`frontend/`)
- Built on **Radix UI** accessible primitives (`shadcn/ui`) with semantic HTML landmarks, labeled form controls, keyboard navigation, and visible focus indicators.
- Supports both **light and dark themes** (`ThemeToggle`) for reduced eye strain and contrast preference.
- Responsive layouts tested across desktop and narrow viewport widths.

### 3. Documentation Site (`MkDocs Material`)
- High-contrast light/dark toggle, keyboard-navigable table of contents, skip-to-content navigation, and full-text search.

## Known Limitations

- Some complex analytics charts (`Recharts` / data visualizations) may have limited screen-reader narration compared to tabular data; equivalent numeric metrics are maintained in Markdown tables in [`docs/testresults.md`](docs/testresults.md) and [`reports/`](reports/).
- Code viewer syntax highlighting uses visual color coding alongside explicit line numbers and textual severity labels.
- PDF exports generated client-side may not include full PDF/UA accessibility tags; prefer `--format json` or `--format sarif` for assistive workflows.

## Reporting Accessibility Barriers

If you encounter an accessibility barrier in the CLI, web dashboard, VS Code extension, or documentation, please open an issue at:
https://github.com/Sia3136/CodeShieldAI/issues/new/choose

Please include:
- Which interface you used (`CLI`, `Web UI`, `VS Code Extension`, or `Docs`)
- Your OS, browser, or assistive technology (e.g., NVDA, VoiceOver, Orca)
- A brief description of the barrier and any suggested improvement
