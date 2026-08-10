"""Tree-sitter based code context extractor.

Parses source files and extracts the function/class surrounding a
finding, plus intra-file callers.  Currently supports Python; other
languages can be added by registering new grammars.
"""

from __future__ import annotations

import os
from typing import List, Optional

from agents.models import CodeContext

# ---------------------------------------------------------------------------
# tree-sitter setup (lazy import so the module doesn't crash on import if
# tree-sitter is missing — we fall back to raw line extraction)
# ---------------------------------------------------------------------------

_ts_available = False
_PY_LANGUAGE = None
_parser = None

def _init_treesitter() -> bool:
    """Try to initialize tree-sitter with Python grammar. Return True on success."""
    global _ts_available, _PY_LANGUAGE, _parser
    if _ts_available:
        return True
    try:
        from tree_sitter import Language, Parser
        import tree_sitter_python as tspython

        _PY_LANGUAGE = Language(tspython.language())
        _parser = Parser(_PY_LANGUAGE)
        _ts_available = True
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Raw-line fallback
# ---------------------------------------------------------------------------

def _extract_raw_lines(file_path: str, target_line: int, context_lines: int = 10) -> str:
    """Read *context_lines* above/below *target_line* as a plain string."""
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return ""

    start = max(0, target_line - context_lines - 1)
    end = min(len(lines), target_line + context_lines)
    return "".join(lines[start:end])


# ---------------------------------------------------------------------------
# tree-sitter helpers
# ---------------------------------------------------------------------------

def _find_enclosing_function(root_node, byte_offset: int):
    """Walk the tree to find the innermost function_definition containing *byte_offset*."""
    candidate = None
    stack = [root_node]
    while stack:
        node = stack.pop()
        if node.type in ("function_definition", "decorated_definition"):
            if node.start_byte <= byte_offset <= node.end_byte:
                candidate = node
        for child in node.children:
            if child.start_byte <= byte_offset <= child.end_byte:
                stack.append(child)
            elif child.start_byte > byte_offset:
                break
    # If we got a decorated_definition, drill down to the inner function
    if candidate and candidate.type == "decorated_definition":
        for child in candidate.children:
            if child.type == "function_definition":
                candidate = child
                break
    return candidate


def _find_enclosing_class(root_node, byte_offset: int) -> Optional[str]:
    """Return the name of the class enclosing *byte_offset*, if any."""
    stack = [root_node]
    while stack:
        node = stack.pop()
        if node.type == "class_definition":
            if node.start_byte <= byte_offset <= node.end_byte:
                for child in node.children:
                    if child.type == "identifier":
                        return child.text.decode("utf-8", errors="replace")
        for child in node.children:
            if child.start_byte <= byte_offset <= child.end_byte:
                stack.append(child)
    return None


def _get_function_name(func_node) -> Optional[str]:
    """Extract the function name from a function_definition node."""
    for child in func_node.children:
        if child.type == "identifier":
            return child.text.decode("utf-8", errors="replace")
    return None


def _extract_imports(root_node) -> List[str]:
    """Extract top-level import statements from the AST."""
    imports: list[str] = []
    for child in root_node.children:
        if child.type in ("import_statement", "import_from_statement"):
            imports.append(child.text.decode("utf-8", errors="replace"))
    return imports


def _find_callers(root_node, function_name: str, source_bytes: bytes) -> List[str]:
    """Find all functions in the file that contain a call to *function_name*."""
    callers: list[str] = []
    if not function_name:
        return callers

    def _walk(node):
        if node.type == "function_definition":
            func_text = node.text.decode("utf-8", errors="replace")
            fname = _get_function_name(node)
            # Don't list the function as calling itself (unless it's recursion,
            # but that's an edge case we skip for clarity)
            if fname != function_name:
                # Check if this function body contains a call to function_name
                body_text = node.text.decode("utf-8", errors="replace")
                if f"{function_name}(" in body_text:
                    caller_name = fname or "<anonymous>"
                    # Extract just the signature + a few lines
                    sig_lines = body_text.split("\n")[:5]
                    callers.append(f"# Caller: {caller_name}\n" + "\n".join(sig_lines))
        for child in node.children:
            _walk(child)

    _walk(root_node)
    return callers


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def extract_context(
    file_path: str,
    target_line: int,
    language: str = "python",
) -> CodeContext:
    """Extract code context around *target_line* in *file_path*.

    Uses tree-sitter when available for structured extraction (function
    body, enclosing class, callers, imports).  Falls back to a simple
    line-range extraction if tree-sitter is not installed.

    Parameters
    ----------
    file_path:
        Absolute or relative path to the source file.
    target_line:
        The 1-indexed line number of the finding.
    language:
        Source language.  Only ``"python"`` is supported currently.

    Returns
    -------
    CodeContext
    """
    ctx = CodeContext(file_path=file_path, target_line=target_line)

    if not os.path.isfile(file_path):
        return ctx

    # Only Python is supported via tree-sitter for now
    if language != "python" or not _init_treesitter():
        ctx.raw_lines = _extract_raw_lines(file_path, target_line)
        return ctx

    try:
        with open(file_path, "rb") as fh:
            source = fh.read()
    except OSError:
        ctx.raw_lines = _extract_raw_lines(file_path, target_line)
        return ctx

    tree = _parser.parse(source)
    root = tree.root_node

    # Convert target_line (1-indexed) → byte offset
    lines = source.split(b"\n")
    byte_offset = sum(len(lines[i]) + 1 for i in range(min(target_line - 1, len(lines))))

    # Imports
    ctx.imports = _extract_imports(root)

    # Enclosing class
    ctx.class_name = _find_enclosing_class(root, byte_offset)

    # Enclosing function
    func_node = _find_enclosing_function(root, byte_offset)
    if func_node:
        ctx.function_name = _get_function_name(func_node)
        ctx.function_body = func_node.text.decode("utf-8", errors="replace")
        ctx.function_start_line = func_node.start_point[0] + 1  # 0-indexed → 1-indexed
        ctx.function_end_line = func_node.end_point[0] + 1

        # Find callers of this function within the same file
        ctx.callers = _find_callers(root, ctx.function_name, source)
    else:
        # No enclosing function — just grab raw lines around the finding
        ctx.raw_lines = _extract_raw_lines(file_path, target_line)

    return ctx
