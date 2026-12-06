"""Unit tests for the image prune stub surface."""

from __future__ import annotations

import ast
from pathlib import Path

STUB_PATH = Path(__file__).parent.parent / "microsandbox" / "_microsandbox.pyi"


def _prune() -> ast.AsyncFunctionDef:
    tree = ast.parse(STUB_PATH.read_text())
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "Image":
            for item in node.body:
                if isinstance(item, ast.AsyncFunctionDef) and item.name == "prune":
                    return item
    raise AssertionError("Image.prune missing from stub")


def test_image_prune_stub_exposes_dangling_only() -> None:
    prune = _prune()
    assert [arg.arg for arg in prune.args.kwonlyargs] == ["dangling_only"]
    assert isinstance(prune.args.kw_defaults[0], ast.Constant)
    assert prune.args.kw_defaults[0].value is False
