"""
Sliding-Window Chunker & Max-Pooling Aggregator for CodeShield v2.2
===================================================================
Splits long functions into overlapping token windows so NO code is silently
truncated, maps every window back to exact (file_path, start_line, end_line),
and aggregates window probabilities per function using max pooling.

Default window presets (from plan.md):
  - CodeBERT / GraphCodeBERT: window_size=512, overlap=128
  - Qwen2.5-Coder (initial):  window_size=2048, overlap=256
  - Qwen2.5-Coder (extended): window_size=4096, overlap=256
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

import numpy as np

try:
    from .parser_treesitter import build_line_starts, char_span_to_lines
except ImportError:
    from parser_treesitter import build_line_starts, char_span_to_lines

WINDOW_PRESETS: Dict[str, Dict[str, int]] = {
    "codebert": {"window_size": 512, "overlap": 128},
    "graphcodebert": {"window_size": 512, "overlap": 128},
    "qwen_2048": {"window_size": 2048, "overlap": 256},
    "qwen_4096": {"window_size": 4096, "overlap": 256},
}


@dataclass
class CodeWindow:
    func_index: int
    window_index: int
    file_path: str
    func_name: str
    start_line: int
    end_line: int
    total_tokens: int
    window_tokens: int
    input_ids: List[int]


def chunk_function_to_windows(
    code: str,
    tokenizer: Any,
    window_size: int = 512,
    overlap: int = 128,
    func_index: int = 0,
    file_path: str = "<snippet>",
    func_name: str = "<func>",
    base_line: int = 1,
    add_special_tokens: bool = True,
) -> List[CodeWindow]:
    """
    Tokenize `code` without truncation and split into overlapping windows.
    When `add_special_tokens=True` and the tokenizer has BOS/EOS tokens (e.g.
    CodeBERT/GraphCodeBERT RoBERTa), reserves room for them inside `window_size`
    so every emitted window has length <= `window_size`.
    """
    if overlap >= window_size:
        raise ValueError(f"overlap ({overlap}) must be smaller than window_size ({window_size})")

    bos_id = tokenizer.bos_token_id if add_special_tokens else None
    eos_id = tokenizer.eos_token_id if add_special_tokens else None
    prefix = [bos_id] if bos_id is not None else []
    suffix = [eos_id] if eos_id is not None else []
    # Note: Qwen base tokenizers sometimes leave bos_token_id=None; that's handled cleanly.
    reserved = len(prefix) + len(suffix)
    content_size = window_size - reserved
    if content_size <= 0:
        raise ValueError(f"window_size ({window_size}) too small for special tokens ({reserved})")

    # Guard: adjust stride so content windows overlap by `overlap` tokens
    effective_overlap = min(overlap, content_size - 1)
    stride = content_size - effective_overlap

    enc = tokenizer(
        code,
        add_special_tokens=False,
        truncation=False,
        return_offsets_mapping=True,
    )
    all_ids: List[int] = enc["input_ids"]
    offsets = enc["offset_mapping"]
    total_tokens = len(all_ids)
    line_starts = build_line_starts(code)

    if total_tokens == 0:
        empty_ids = prefix + suffix
        return [
            CodeWindow(
                func_index=func_index,
                window_index=0,
                file_path=file_path,
                func_name=func_name,
                start_line=base_line,
                end_line=base_line,
                total_tokens=0,
                window_tokens=len(empty_ids),
                input_ids=empty_ids,
            )
        ]

    windows: List[CodeWindow] = []
    start = 0
    w_idx = 0
    last_covered_token = 0

    while start < total_tokens:
        end = min(start + content_size, total_tokens)
        chunk_ids = prefix + all_ids[start:end] + suffix
        chunk_offsets = offsets[start:end]

        char_start = min(o[0] for o in chunk_offsets)
        char_end = max(o[1] for o in chunk_offsets)
        s_line, e_line = char_span_to_lines(char_start, char_end, line_starts, base_line=base_line)

        windows.append(
            CodeWindow(
                func_index=func_index,
                window_index=w_idx,
                file_path=file_path,
                func_name=func_name,
                start_line=s_line,
                end_line=e_line,
                total_tokens=total_tokens,
                window_tokens=len(chunk_ids),
                input_ids=chunk_ids,
            )
        )
        last_covered_token = end
        if end >= total_tokens:
            break
        start += stride
        w_idx += 1

    # Guarantee zero silent truncation
    assert last_covered_token == total_tokens, (
        f"Silent truncation detected: covered {last_covered_token}/{total_tokens} tokens"
    )
    return windows


def max_pool_window_scores(
    windows: Sequence[CodeWindow],
    window_probs: Sequence[float],
    num_functions: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Aggregate window probabilities back to function level using max pooling.
    Returns:
      - scores: np.ndarray of shape (num_functions,)
      - details: list of dicts with peak window line range & window count
    """
    if len(windows) != len(window_probs):
        raise ValueError("windows and window_probs must have the same length")

    if num_functions is None:
        num_functions = (max((w.func_index for w in windows), default=-1) + 1)

    scores = np.zeros(num_functions, dtype=np.float64)
    details: List[Dict[str, Any]] = [
        {
            "func_index": i,
            "num_windows": 0,
            "total_tokens": 0,
            "max_prob": 0.0,
            "peak_window_index": 0,
            "peak_start_line": 1,
            "peak_end_line": 1,
            "file_path": "",
            "func_name": "",
        }
        for i in range(num_functions)
    ]

    for w, prob in zip(windows, window_probs):
        d = details[w.func_index]
        p = float(prob)
        d["num_windows"] += 1
        d["total_tokens"] = w.total_tokens
        d["file_path"] = w.file_path
        d["func_name"] = w.func_name
        if d["num_windows"] == 1 or p > d["max_prob"]:
            d["max_prob"] = p
            d["peak_window_index"] = w.window_index
            d["peak_start_line"] = w.start_line
            d["peak_end_line"] = w.end_line
            scores[w.func_index] = p

    return {"scores": scores, "details": details}


def length_bucket(token_count: int) -> str:
    """Standard token-length buckets for comparing truncated vs sliding-window results."""
    if token_count <= 256:
        return "<=256"
    if token_count <= 512:
        return "257-512"
    if token_count <= 2048:
        return "513-2048"
    return ">2048"
