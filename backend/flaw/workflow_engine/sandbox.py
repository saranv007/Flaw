from __future__ import annotations

import ast
import operator
from typing import Any

SAFE_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.Mod: operator.mod,
}

SAFE_CMPOPS = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
}

SAFE_FUNCS = {
    "len": len,
    "str": str,
    "int": int,
    "float": float,
    "bool": bool,
    "sorted": lambda x: sorted(x)[:200],
    "lower": lambda s: str(s).lower(),
    "upper": lambda s: str(s).upper(),
    "strip": lambda s: str(s).strip(),
    "contains": lambda container, needle: needle in container,
}

DISALLOWED_NODES = (
    ast.Import,
    ast.ImportFrom,
    ast.Global,
    ast.Nonlocal,
    ast.ClassDef,
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.While,
    ast.Try,
    ast.With,
    ast.Delete,
    ast.Lambda,
    ast.Await,
    ast.Yield,
)


def _eval_node(node: ast.AST, env: dict[str, Any]) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id.startswith("_"):
            raise ValueError("Underscore identifiers are prohibited in sandbox")
        if node.id == "True":
            return True
        if node.id == "False":
            return False
        if node.id == "None":
            return None
        if node.id not in env:
            raise ValueError(f"Undefined variable in sandbox: {node.id}")
        return env[node.id]
    if isinstance(node, ast.List):
        return [_eval_node(elt, env) for elt in node.elts[:200]]
    if isinstance(node, ast.Tuple):
        return tuple(_eval_node(elt, env) for elt in node.elts[:200])
    if isinstance(node, ast.Dict):
        return {_eval_node(k, env): _eval_node(v, env) for k, v in zip(node.keys[:100], node.values[:100]) if k is not None}
    if isinstance(node, ast.Subscript):
        target = _eval_node(node.value, env)
        key = _eval_node(node.slice, env)
        return target[key]
    if isinstance(node, ast.Attribute):
        if node.attr.startswith("_"):
            raise ValueError("Private attribute access is prohibited in sandbox")
        target = _eval_node(node.value, env)
        if isinstance(target, dict) and node.attr in target:
            return target[node.attr]
        raise ValueError(f"Attribute access '{node.attr}' is restricted to dict keys in sandbox")
    if isinstance(node, ast.BinOp) and type(node.op) in SAFE_BINOPS:
        return SAFE_BINOPS[type(node.op)](_eval_node(node.left, env), _eval_node(node.right, env))
    if isinstance(node, ast.UnaryOp):
        val = _eval_node(node.operand, env)
        if isinstance(node.op, ast.Not):
            return not val
        if isinstance(node.op, ast.USub):
            return -val
        raise ValueError("Unsupported unary operator")
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            res = True
            for v in node.values:
                res = _eval_node(v, env)
                if not res:
                    return False
            return res
        if isinstance(node.op, ast.Or):
            for v in node.values:
                res = _eval_node(v, env)
                if res:
                    return res
            return False
    if isinstance(node, ast.Compare):
        left = _eval_node(node.left, env)
        for op, comp in zip(node.ops, node.comparators):
            if type(op) not in SAFE_CMPOPS:
                raise ValueError("Unsupported comparison operator")
            right = _eval_node(comp, env)
            if not SAFE_CMPOPS[type(op)](left, right):
                return False
            left = right
        return True
    if isinstance(node, ast.IfExp):
        return _eval_node(node.body, env) if _eval_node(node.test, env) else _eval_node(node.orelse, env)
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and not node.func.attr.startswith("_"):
            target_obj = _eval_node(node.func.value, env)
            method_name = node.func.attr
            args = [_eval_node(a, env) for a in node.args[:5]]
            if isinstance(target_obj, dict) and method_name in {"get", "keys", "values", "items"}:
                if method_name == "get":
                    return target_obj.get(*args)
                if method_name == "keys":
                    return list(target_obj.keys())
                if method_name == "values":
                    return list(target_obj.values())
                return list(target_obj.items())
            if isinstance(target_obj, str) and method_name in {"lower", "upper", "strip", "startswith", "endswith"}:
                return getattr(target_obj, method_name)(*args)
            raise ValueError(f"Method '{method_name}' is not allowlisted in sandbox")
        if not isinstance(node.func, ast.Name) or node.func.id not in SAFE_FUNCS:
            raise ValueError("Only allowlisted pure helper functions may be called in sandbox")
        args = [_eval_node(a, env) for a in node.args[:10]]
        return SAFE_FUNCS[node.func.id](*args)

    raise ValueError(f"Unsupported AST construct in sandbox: {type(node).__name__}")


def evaluate_sandbox_expression(expression: str, context: dict[str, Any]) -> Any:
    if len(expression) > 2000:
        raise ValueError("Sandbox expression exceeds maximum length (2000 chars)")
    tree = ast.parse(expression.strip(), mode="eval")
    for sub in ast.walk(tree):
        if isinstance(sub, DISALLOWED_NODES):
            raise ValueError(f"Disallowed construct in sandbox: {type(sub).__name__}")
    return _eval_node(tree.body, dict(context))


def execute_sandbox_statements(code: str, context: dict[str, Any]) -> dict[str, Any]:
    """Execute a restricted assignment-only transform script on a sandboxed dict."""
    if len(code) > 4000:
        raise ValueError("Sandbox script exceeds maximum length (4000 chars)")
    tree = ast.parse(code, mode="exec")
    for sub in ast.walk(tree):
        if isinstance(sub, DISALLOWED_NODES):
            raise ValueError(f"Disallowed construct in sandbox: {type(sub).__name__}")

    env = dict(context)
    env.setdefault("output", {})
    if len(tree.body) > 40:
        raise ValueError("Sandbox script exceeds maximum 40 statements")

    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            if len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name):
                raise ValueError("Only simple variable assignments are allowed in sandbox")
            name = stmt.targets[0].id
            if name.startswith("_"):
                raise ValueError("Underscore variable names are prohibited")
            env[name] = _eval_node(stmt.value, env)
        elif isinstance(stmt, ast.Expr):
            _eval_node(stmt.value, env)
        else:
            raise ValueError(f"Unsupported statement in sandbox: {type(stmt).__name__}")

    return {"output": env.get("output", {}), "variables": {k: v for k, v in env.items() if k not in context and k != "output"}}
