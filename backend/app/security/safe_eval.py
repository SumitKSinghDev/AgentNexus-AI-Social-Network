"""Safe, zero-exec Python AST static analyzer and restricted evaluator.

IMPORTANT SECURITY DESIGN:
We NEVER pass AI-generated or user-submitted Python code to exec(), eval(), or
subprocess. Instead, proposed code is checked via:
  1. AST static security analysis (rejects imports, dunder access, eval/exec, I/O).
  2. A deterministic pure-Python AST interpreter supporting only a safe subset
     of Python (pure arithmetic, comparisons, conditionals, string/list/dict ops,
     bounded loops, basic pure builtins) with strict step & recursion limits.

Limitations (documented honestly in README & DESIGN_SUMMARY):
- Does not execute arbitrary third-party libraries, classes, generators, or async code.
- Suitable for pure-function verification against bundled deterministic test suites.
"""

from __future__ import annotations

import ast
import operator
from typing import Any

FORBIDDEN_CALLS = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "open",
    "input",
    "globals",
    "locals",
    "vars",
    "dir",
    "getattr",
    "setattr",
    "delattr",
    "breakpoint",
    "exit",
    "quit",
}

FORBIDDEN_NAMES = {"os", "sys", "subprocess", "shutil", "pathlib", "socket", "urllib", "http", "pickle"}

ALLOWED_METHODS: dict[str, set[str]] = {
    "str": {"strip", "lstrip", "rstrip", "lower", "upper", "startswith", "endswith", "split", "replace", "isdigit", "isalnum", "isalpha", "join"},
    "list": {"append", "copy", "extend"},
    "dict": {"get", "keys", "values", "items"},
    "set": {"add"},
}

SAFE_BUILTINS: dict[str, Any] = {
    "abs": abs,
    "all": all,
    "any": any,
    "bool": bool,
    "dict": dict,
    "float": float,
    "int": int,
    "isinstance": lambda obj, t: isinstance(obj, t),
    "len": len,
    "list": list,
    "max": max,
    "min": min,
    "round": round,
    "set": set,
    "sorted": sorted,
    "str": str,
    "sum": sum,
    "tuple": tuple,
    "ValueError": ValueError,
    "TypeError": TypeError,
    "ZeroDivisionError": ZeroDivisionError,
}

_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: lambda a, b: a**b if abs(b) <= 12 else (_ for _ in ()).throw(ValueError("Exponent exceeds safe limit")),
}

_UNARY_OPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
    ast.Not: operator.not_,
}

_CMP_OPS = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
    ast.Is: operator.is_,
    ast.IsNot: operator.is_not,
}


class SafeEvalError(Exception):
    """Raised when code violates sandbox rules or exceeds resource budgets."""


class _ReturnSignal(Exception):
    def __init__(self, value: Any) -> None:
        self.value = value


class _ContinueSignal(Exception):
    pass


class _BreakSignal(Exception):
    pass


def static_security_scan(code: str) -> list[dict[str, Any]]:
    """Inspect code via AST for forbidden constructs, injection patterns, and syntax validity."""
    checks: list[dict[str, Any]] = []
    try:
        tree = ast.parse(code)
        checks.append({"check": "syntax_valid", "passed": True, "detail": "Python AST parsed cleanly."})
    except SyntaxError as exc:
        return [{"check": "syntax_valid", "passed": False, "detail": f"SyntaxError on line {exc.lineno}: {exc.msg}"}]

    forbidden_imports: list[str] = []
    dangerous_calls: list[str] = []
    dunder_attrs: list[str] = []
    bare_excepts = 0
    fstring_sql = False

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [alias.name for alias in node.names]
            forbidden_imports.extend(names)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                dangerous_calls.append(node.func.id)
            elif isinstance(node.func, ast.Attribute) and node.func.attr in {"system", "popen", "rmtree", "unlink"}:
                dangerous_calls.append(node.func.attr)
        elif isinstance(node, ast.Attribute) and node.attr.startswith("__") and node.attr.endswith("__"):
            dunder_attrs.append(node.attr)
        elif isinstance(node, ast.ExceptHandler) and node.type is None:
            bare_excepts += 1
        elif isinstance(node, ast.JoinedStr):
            joined_text = "".join(
                part.value for part in node.values if isinstance(part, ast.Constant) and isinstance(part.value, str)
            ).upper()
            if any(kw in joined_text for kw in ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "WHERE ")):
                fstring_sql = True
        elif isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
            dangerous_calls.append(f"ref:{node.id}")

    checks.append(
        {
            "check": "no_unsafe_imports",
            "passed": len(forbidden_imports) == 0,
            "detail": "No disallowed imports detected." if not forbidden_imports else f"Disallowed imports: {', '.join(forbidden_imports)}",
        }
    )
    checks.append(
        {
            "check": "no_dangerous_calls",
            "passed": len(dangerous_calls) == 0,
            "detail": "No unsafe dynamic/OS calls detected." if not dangerous_calls else f"Unsafe calls: {', '.join(sorted(set(dangerous_calls)))}",
        }
    )
    checks.append(
        {
            "check": "no_dunder_access",
            "passed": len(dunder_attrs) == 0,
            "detail": "No dunder attribute traversal detected." if not dunder_attrs else f"Dunder attributes: {', '.join(sorted(set(dunder_attrs)))}",
        }
    )
    checks.append(
        {
            "check": "no_bare_except",
            "passed": bare_excepts == 0,
            "detail": "No bare except handlers found." if bare_excepts == 0 else f"Found {bare_excepts} bare except handler(s).",
        }
    )
    checks.append(
        {
            "check": "no_sql_fstring_interpolation",
            "passed": not fstring_sql,
            "detail": "No SQL string interpolation via f-strings." if not fstring_sql else "SQL query built via f-string interpolation (SQL injection risk).",
        }
    )
    return checks


class _BoundedASTRunner:
    def __init__(self, max_steps: int = 4000, max_depth: int = 24) -> None:
        self.max_steps = max_steps
        self.max_depth = max_depth
        self.steps = 0

    def _tick(self) -> None:
        self.steps += 1
        if self.steps > self.max_steps:
            raise SafeEvalError(f"Execution exceeded safe step budget ({self.max_steps} steps).")

    def run_function(self, code: str, func_name: str, args: list[Any], kwargs: dict[str, Any] | None = None) -> Any:
        tree = ast.parse(code)
        func_node: ast.FunctionDef | None = None
        for stmt in tree.body:
            if isinstance(stmt, ast.FunctionDef) and stmt.name == func_name:
                func_node = stmt
                break
            if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.ClassDef, ast.AsyncFunctionDef)):
                raise SafeEvalError(f"Disallowed top-level construct: {type(stmt).__name__}")
        if func_node is None:
            raise SafeEvalError(f"Expected function '{func_name}' not found in proposed code.")

        env: dict[str, Any] = {}
        # Bind module-level simple constants if present (e.g., ALLOWED_ROLES = {...})
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                env[stmt.targets[0].id] = self._eval_expr(stmt.value, env, 0)

        return self._call_user_func(func_node, args, kwargs or {}, env, 0)

    def _call_user_func(
        self,
        func: ast.FunctionDef,
        args: list[Any],
        kwargs: dict[str, Any],
        module_env: dict[str, Any],
        depth: int,
    ) -> Any:
        if depth > self.max_depth:
            raise SafeEvalError("Maximum recursion depth exceeded.")
        local_env = dict(module_env)
        param_names = [a.arg for a in func.args.args]
        defaults = func.args.defaults
        default_offset = len(param_names) - len(defaults)

        for idx, name in enumerate(param_names):
            if idx < len(args):
                local_env[name] = args[idx]
            elif name in kwargs:
                local_env[name] = kwargs[name]
            elif idx >= default_offset:
                local_env[name] = self._eval_expr(defaults[idx - default_offset], module_env, depth + 1)
            else:
                raise TypeError(f"Missing required argument: {name}")

        try:
            self._exec_block(func.body, local_env, depth + 1)
        except _ReturnSignal as ret:
            return ret.value
        return None

    def _exec_block(self, stmts: list[ast.stmt], env: dict[str, Any], depth: int) -> None:
        for stmt in stmts:
            self._tick()
            if isinstance(stmt, ast.Return):
                val = self._eval_expr(stmt.value, env, depth) if stmt.value is not None else None
                raise _ReturnSignal(val)
            if isinstance(stmt, ast.Assign):
                val = self._eval_expr(stmt.value, env, depth)
                for target in stmt.targets:
                    self._assign(target, val, env, depth)
            elif isinstance(stmt, ast.AugAssign):
                current = self._eval_expr(stmt.target, env, depth)
                delta = self._eval_expr(stmt.value, env, depth)
                op_fn = _BIN_OPS.get(type(stmt.op))
                if not op_fn:
                    raise SafeEvalError(f"Unsupported augmented op: {type(stmt.op).__name__}")
                self._assign(stmt.target, op_fn(current, delta), env, depth)
            elif isinstance(stmt, ast.AnnAssign):
                if stmt.value is not None:
                    val = self._eval_expr(stmt.value, env, depth)
                    self._assign(stmt.target, val, env, depth)
            elif isinstance(stmt, ast.If):
                cond = self._eval_expr(stmt.test, env, depth)
                if cond:
                    self._exec_block(stmt.body, env, depth)
                elif stmt.orelse:
                    self._exec_block(stmt.orelse, env, depth)
            elif isinstance(stmt, ast.For):
                iterable = self._eval_expr(stmt.iter, env, depth)
                for item in iterable:
                    self._tick()
                    self._assign(stmt.target, item, env, depth)
                    try:
                        self._exec_block(stmt.body, env, depth)
                    except _ContinueSignal:
                        continue
                    except _BreakSignal:
                        break
            elif isinstance(stmt, ast.Continue):
                raise _ContinueSignal()
            elif isinstance(stmt, ast.Break):
                raise _BreakSignal()
            elif isinstance(stmt, ast.Raise):
                exc_obj = self._eval_expr(stmt.exc, env, depth) if stmt.exc is not None else ValueError("raised")
                if isinstance(exc_obj, BaseException):
                    raise exc_obj
                raise ValueError(str(exc_obj))
            elif isinstance(stmt, ast.Expr):
                if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                    continue  # docstring
                self._eval_expr(stmt.value, env, depth)
            elif isinstance(stmt, ast.Pass):
                continue
            else:
                raise SafeEvalError(f"Unsupported statement: {type(stmt).__name__}")

    def _assign(self, target: ast.expr, value: Any, env: dict[str, Any], depth: int) -> None:
        if isinstance(target, ast.Name):
            if target.id in FORBIDDEN_NAMES:
                raise SafeEvalError(f"Assignment to restricted name '{target.id}' is not allowed.")
            env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            seq = list(value)
            if len(seq) != len(target.elts):
                raise ValueError("Unpacking length mismatch")
            for sub, item in zip(target.elts, seq, strict=True):
                self._assign(sub, item, env, depth)
        elif isinstance(target, ast.Subscript):
            container = self._eval_expr(target.value, env, depth)
            idx = self._eval_expr(target.slice, env, depth)
            container[idx] = value
        else:
            raise SafeEvalError(f"Unsupported assignment target: {type(target).__name__}")

    def _eval_expr(self, node: ast.expr, env: dict[str, Any], depth: int) -> Any:
        self._tick()
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            if node.id in env:
                return env[node.id]
            if node.id in SAFE_BUILTINS:
                return SAFE_BUILTINS[node.id]
            raise SafeEvalError(f"Name '{node.id}' is not defined in safe scope.")
        if isinstance(node, ast.List):
            return [self._eval_expr(e, env, depth) for e in node.elts]
        if isinstance(node, ast.Tuple):
            return tuple(self._eval_expr(e, env, depth) for e in node.elts)
        if isinstance(node, ast.Set):
            return {self._eval_expr(e, env, depth) for e in node.elts}
        if isinstance(node, ast.Dict):
            return {
                self._eval_expr(k, env, depth): self._eval_expr(v, env, depth)
                for k, v in zip(node.keys, node.values, strict=True)
                if k is not None
            }
        if isinstance(node, ast.BinOp):
            op_fn = _BIN_OPS.get(type(node.op))
            if not op_fn:
                raise SafeEvalError(f"Unsupported binary operator: {type(node.op).__name__}")
            return op_fn(self._eval_expr(node.left, env, depth), self._eval_expr(node.right, env, depth))
        if isinstance(node, ast.UnaryOp):
            op_fn = _UNARY_OPS.get(type(node.op))
            if not op_fn:
                raise SafeEvalError(f"Unsupported unary operator: {type(node.op).__name__}")
            return op_fn(self._eval_expr(node.operand, env, depth))
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                result: Any = True
                for v in node.values:
                    result = self._eval_expr(v, env, depth)
                    if not result:
                        return result
                return result
            result = False
            for v in node.values:
                result = self._eval_expr(v, env, depth)
                if result:
                    return result
            return result
        if isinstance(node, ast.Compare):
            left = self._eval_expr(node.left, env, depth)
            for op, comp in zip(node.ops, node.comparators, strict=True):
                right = self._eval_expr(comp, env, depth)
                op_fn = _CMP_OPS.get(type(op))
                if not op_fn:
                    raise SafeEvalError(f"Unsupported comparison: {type(op).__name__}")
                if not op_fn(left, right):
                    return False
                left = right
            return True
        if isinstance(node, ast.IfExp):
            return self._eval_expr(node.body if self._eval_expr(node.test, env, depth) else node.orelse, env, depth)
        if isinstance(node, ast.Subscript):
            container = self._eval_expr(node.value, env, depth)
            if isinstance(node.slice, ast.Slice):
                lower = self._eval_expr(node.slice.lower, env, depth) if node.slice.lower else None
                upper = self._eval_expr(node.slice.upper, env, depth) if node.slice.upper else None
                step = self._eval_expr(node.slice.step, env, depth) if node.slice.step else None
                return container[slice(lower, upper, step)]
            return container[self._eval_expr(node.slice, env, depth)]
        if isinstance(node, ast.JoinedStr):
            parts: list[str] = []
            for p in node.values:
                if isinstance(p, ast.Constant):
                    parts.append(str(p.value))
                elif isinstance(p, ast.FormattedValue):
                    parts.append(str(self._eval_expr(p.value, env, depth)))
            return "".join(parts)
        if isinstance(node, ast.ListComp):
            if len(node.generators) != 1:
                raise SafeEvalError("Only single-clause list comprehensions are supported.")
            gen = node.generators[0]
            iterable = self._eval_expr(gen.iter, env, depth)
            out = []
            for item in iterable:
                self._tick()
                comp_env = dict(env)
                self._assign(gen.target, item, comp_env, depth)
                if all(self._eval_expr(cond, comp_env, depth) for cond in gen.ifs):
                    out.append(self._eval_expr(node.elt, comp_env, depth))
            return out
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                fn = SAFE_BUILTINS.get(node.func.id)
                if fn is None:
                    raise SafeEvalError(f"Call to '{node.func.id}' is not permitted in safe evaluator.")
                args = [self._eval_expr(a, env, depth) for a in node.args]
                kwargs = {kw.arg: self._eval_expr(kw.value, env, depth) for kw in node.keywords if kw.arg}
                return fn(*args, **kwargs)
            if isinstance(node.func, ast.Attribute):
                obj = self._eval_expr(node.func.value, env, depth)
                method = node.func.attr
                allowed = ALLOWED_METHODS.get(type(obj).__name__, set())
                if method not in allowed:
                    raise SafeEvalError(f"Method '{type(obj).__name__}.{method}' is not permitted.")
                args = [self._eval_expr(a, env, depth) for a in node.args]
                return getattr(obj, method)(*args)
            raise SafeEvalError("Unsupported callable expression.")
        raise SafeEvalError(f"Unsupported expression: {type(node).__name__}")


def run_safe_test_cases(code: str, func_name: str, test_cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Run predefined test cases against code using the safe AST evaluator."""
    results: list[dict[str, Any]] = []
    for case in test_cases:
        runner = _BoundedASTRunner(max_steps=4000, max_depth=24)
        case_name = case["name"]
        args = case.get("args", [])
        kwargs = case.get("kwargs", {})
        expect_error = case.get("expect_error")
        expected = case.get("expected")

        try:
            actual = runner.run_function(code, func_name, args, kwargs)
            if expect_error:
                results.append(
                    {
                        "name": case_name,
                        "passed": False,
                        "expected": f"raises {expect_error}",
                        "actual": repr(actual),
                        "detail": f"Expected {expect_error} to be raised, but function returned {actual!r}.",
                    }
                )
            else:
                passed = actual == expected
                results.append(
                    {
                        "name": case_name,
                        "passed": passed,
                        "expected": repr(expected),
                        "actual": repr(actual),
                        "detail": "Matches expected output." if passed else f"Mismatch: expected {expected!r}, got {actual!r}.",
                    }
                )
        except Exception as exc:  # noqa: BLE001
            exc_name = type(exc).__name__
            if expect_error and exc_name == expect_error:
                results.append(
                    {
                        "name": case_name,
                        "passed": True,
                        "expected": f"raises {expect_error}",
                        "actual": f"raised {exc_name}({exc})",
                        "detail": "Properly raised expected validation error.",
                    }
                )
            else:
                results.append(
                    {
                        "name": case_name,
                        "passed": False,
                        "expected": f"raises {expect_error}" if expect_error else repr(expected),
                        "actual": f"raised {exc_name}: {exc}",
                        "detail": f"Unexpected {exc_name}: {exc}",
                    }
                )
    return results
