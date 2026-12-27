"""
Tree-sitter C/C++/Java Function Parser for CodeShield
=======================================================
Parses source files into function/method definitions with exact 1-based line numbers
so downstream sliding-window models can map every score back to real lines.

Falls back cleanly to whole-snippet output if Tree-sitter isn't installed or
if a snippet cannot be parsed as a full translation unit.
"""

from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple


@dataclass
class ParsedFunction:
    file_path: str
    func_name: str
    start_line: int  # 1-based inclusive
    end_line: int    # 1-based inclusive
    code: str
    language: str
    parsed_by_ast: bool = True


def build_line_starts(text: str) -> List[int]:
    """Return 0-based character offsets where each 1-based line begins."""
    starts = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            starts.append(i + 1)
    return starts


def char_span_to_lines(
    start_char: int,
    end_char: int,
    line_starts: List[int],
    base_line: int = 1,
) -> Tuple[int, int]:
    """
    Map a 0-based character span [start_char, end_char) inside a code block
    whose first line is `base_line` to 1-based (start_line, end_line) inclusive.
    """
    safe_start = max(0, start_char)
    safe_end = max(safe_start, end_char - 1) if end_char > safe_start else safe_start
    rel_start = bisect_right(line_starts, safe_start)  # 1-based
    rel_end = bisect_right(line_starts, safe_end)      # 1-based
    return (base_line + rel_start - 1, base_line + rel_end - 1)


def _load_ts_parser(language: str):
    """Load a tree-sitter Parser for C, C++, Java, Go, or Rust (supports tree-sitter >= 0.22)."""
    try:
        from tree_sitter import Language, Parser
        if language == "cpp":
            import tree_sitter_cpp as tscpp
            lang = Language(tscpp.language())
        elif language == "java":
            import tree_sitter_java as tsjava
            lang = Language(tsjava.language())
        elif language == "go":
            import tree_sitter_go as tsgo
            lang = Language(tsgo.language())
        elif language == "rust":
            import tree_sitter_rust as tsrust
            lang = Language(tsrust.language())
        else:
            import tree_sitter_c as tsc
            lang = Language(tsc.language())
        return Parser(lang)
    except ImportError:
        return None


def _detect_c_lang(file_path: str) -> str:
    ext = Path(file_path).suffix.lower()
    if ext in {".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"}:
        return "cpp"
    if ext == ".java":
        return "java"
    if ext == ".go":
        return "go"
    if ext == ".rs":
        return "rust"
    return "c"


def _extract_func_name(node, source_bytes: bytes) -> str:
    """Best-effort extraction of function identifier from a function_definition node."""
    declarator = node.child_by_field_name("declarator")
    cur = declarator
    while cur is not None:
        if cur.type == "identifier":
            return source_bytes[cur.start_byte:cur.end_byte].decode("utf-8", errors="ignore")
        if cur.type == "field_identifier":
            return source_bytes[cur.start_byte:cur.end_byte].decode("utf-8", errors="ignore")
        if cur.type == "qualified_identifier":
            return source_bytes[cur.start_byte:cur.end_byte].decode("utf-8", errors="ignore")
        next_decl = cur.child_by_field_name("declarator")
        if next_decl is not None:
            cur = next_decl
        else:
            # Fallback: look for first identifier child
            ident = next((c for c in cur.children if c.type in ("identifier", "field_identifier")), None)
            if ident is not None:
                return source_bytes[ident.start_byte:ident.end_byte].decode("utf-8", errors="ignore")
            break
    return "<anonymous>"


def parse_functions_from_code(
    code: str,
    file_path: str = "<snippet>",
    language: Optional[str] = None,
    base_line: int = 1,
) -> List[ParsedFunction]:
    """
    Extract all C/C++ function definitions with exact 1-based line ranges.
    If Tree-sitter is unavailable or finds no function_definition nodes
    (e.g., partial snippet), returns the whole snippet as a single ParsedFunction.
    """
    if not code or not code.strip():
        return []

    lang = language or _detect_c_lang(file_path)
    total_lines = code.count("\n") + 1
    parser = _load_ts_parser(lang)

    if parser is None:
        return [
            ParsedFunction(
                file_path=file_path,
                func_name="<full_snippet>",
                start_line=base_line,
                end_line=base_line + total_lines - 1,
                code=code,
                language=lang,
                parsed_by_ast=False,
            )
        ]

    source_bytes = code.encode("utf-8", errors="replace")
    tree = parser.parse(source_bytes)
    functions: List[ParsedFunction] = []

    if lang == "java":
        target_node_types = {"method_declaration", "constructor_declaration"}
    elif lang == "go":
        target_node_types = {"function_declaration", "method_declaration"}
    elif lang == "rust":
        target_node_types = {"function_item"}
    else:
        target_node_types = {"function_definition"}

    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type in target_node_types:
            start_line = base_line + node.start_point[0]
            end_line = base_line + node.end_point[0]
            func_code = source_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace")
            if lang in {"java", "go", "rust"}:
                name_node = node.child_by_field_name("name")
                func_name = (
                    source_bytes[name_node.start_byte:name_node.end_byte].decode("utf-8", errors="ignore")
                    if name_node is not None
                    else "<anonymous>"
                )
            else:
                func_name = _extract_func_name(node, source_bytes)
            functions.append(
                ParsedFunction(
                    file_path=file_path,
                    func_name=func_name,
                    start_line=start_line,
                    end_line=end_line,
                    code=func_code,
                    language=lang,
                    parsed_by_ast=True,
                )
            )
            continue
        # Push children in reverse order to preserve source order
        for child in reversed(node.children):
            stack.append(child)

    if not functions:
        return [
            ParsedFunction(
                file_path=file_path,
                func_name="<full_snippet>",
                start_line=base_line,
                end_line=base_line + total_lines - 1,
                code=code,
                language=lang,
                parsed_by_ast=False,
            )
        ]

    return functions


def parse_file(file_path: Path) -> List[ParsedFunction]:
    """Read a C/C++ file from disk and extract its function definitions."""
    text = file_path.read_text(encoding="utf-8", errors="replace")
    return parse_functions_from_code(text, file_path=str(file_path))


if __name__ == "__main__":
    sample = """#include <stdio.h>
#include <string.h>

int safe_add(int a, int b) {
    return a + b;
}

void bad_copy(char *user_input) {
    char buf[64];
    strcpy(buf, user_input);
}
"""
    funcs = parse_functions_from_code(sample, file_path="demo.c")
    for fn in funcs:
        print(f"{fn.file_path}:{fn.start_line}-{fn.end_line} {fn.func_name} (ast={fn.parsed_by_ast})")
