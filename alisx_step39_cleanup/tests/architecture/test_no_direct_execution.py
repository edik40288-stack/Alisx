from __future__ import annotations

import ast
from pathlib import Path

ENGINE_ROOT = Path(__file__).resolve().parents[2] / "alisx" / "engines"
FORBIDDEN_IMPORT_ROOTS = {"requests", "httpx", "aiohttp", "playwright"}
FORBIDDEN_BROWSER_METHODS = {"goto", "click", "fill", "evaluate", "request"}
ALLOWED_EXECUTOR_IMPORT = "alisx.executor.unified_executor"


def _engine_files() -> list[Path]:
    return sorted(path for path in ENGINE_ROOT.rglob("*.py") if path.name != "__init__.py")


def test_engines_do_not_import_network_or_browser_clients_directly():
    violations: list[str] = []
    for path in _engine_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".", 1)[0]
                    if root in FORBIDDEN_IMPORT_ROOTS:
                        violations.append(f"{path.relative_to(ENGINE_ROOT.parents[1])}:{node.lineno}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                root = module.split(".", 1)[0]
                if root in FORBIDDEN_IMPORT_ROOTS:
                    violations.append(f"{path.relative_to(ENGINE_ROOT.parents[1])}:{node.lineno}: from {module} import ...")
    assert not violations, "Engines must call UnifiedExecutor, not direct clients:\n" + "\n".join(violations)


def test_engines_do_not_call_raw_browser_actions_directly():
    violations: list[str] = []
    for path in _engine_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in FORBIDDEN_BROWSER_METHODS:
                    violations.append(f"{path.relative_to(ENGINE_ROOT.parents[1])}:{node.lineno}: .{node.func.attr}(...) call")
    assert not violations, "Engines must not drive browser/page actions directly:\n" + "\n".join(violations)


def test_executable_engines_route_through_unified_executor():
    violations: list[str] = []
    for path in _engine_files():
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        has_engine_class = any(isinstance(n, ast.ClassDef) and n.name.endswith("Engine") for n in tree.body)
        explicitly_passive = "passive" in source.lower() or "does not execute" in source.lower()
        if has_engine_class and not explicitly_passive:
            imports_executor = ALLOWED_EXECUTOR_IMPORT in source
            calls_execute = any(
                isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute)
                and n.func.attr == "execute"
                for n in ast.walk(tree)
            )
            if not imports_executor or not calls_execute:
                violations.append(str(path.relative_to(ENGINE_ROOT.parents[1])))
    assert not violations, "Executable engines must route probe plans through UnifiedExecutor.execute():\n" + "\n".join(violations)
