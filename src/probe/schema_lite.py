"""A small JSON Schema (draft 2020-12) validator for the keywords schemas/happylab-probe-1.schema.json uses.

The tests use it so that no new dependency is needed. It is not a general validator: a schema with any keyword
outside KEYWORDS is refused, and a test checks the probe schema stays inside them. Anyone outside the project
should validate with a standard validator (docs/integration.md shows check-jsonschema).
"""

from __future__ import annotations

import re
from typing import Any

ANNOTATIONS = {"$schema", "$id", "$comment", "$defs", "title", "description"}
ASSERTIONS = {"type", "enum", "const", "properties", "required", "additionalProperties", "propertyNames", "items",
              "$ref", "allOf", "anyOf", "oneOf", "not", "pattern", "minimum"}
KEYWORDS = ANNOTATIONS | ASSERTIONS


class SchemaError(Exception):
    """The schema itself uses something this validator does not support."""


def _is_type(x: Any, t: str) -> bool:
    if t == "null":
        return x is None
    if t == "boolean":
        return isinstance(x, bool)
    if t == "integer":
        return (isinstance(x, int) and not isinstance(x, bool)) or (isinstance(x, float) and x.is_integer())
    if t == "number":
        return isinstance(x, (int, float)) and not isinstance(x, bool)
    if t == "string":
        return isinstance(x, str)
    if t == "array":
        return isinstance(x, list)
    if t == "object":
        return isinstance(x, dict)
    raise SchemaError(f"unknown type {t!r}")


def _equal(a: Any, b: Any) -> bool:
    """JSON equality: true is not 1."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    return a == b


def keywords_used(schema: Any) -> set[str]:
    """Every keyword in the schema, at any depth (property names under properties are not keywords)."""
    out: set[str] = set()
    if isinstance(schema, dict):
        for k, v in schema.items():
            out.add(k)
            if k in ("properties", "$defs"):
                for sub in v.values():
                    out |= keywords_used(sub)
            elif k in ("allOf", "anyOf", "oneOf"):
                for sub in v:
                    out |= keywords_used(sub)
            elif k in ("items", "not", "additionalProperties", "propertyNames"):
                out |= keywords_used(v)
    return out


def validate(instance: Any, schema: Any, root: Any = None, path: str = "$") -> list[str]:
    """Errors (empty when the instance is valid)."""
    root = schema if root is None else root
    if schema is True:
        return []
    if schema is False:
        return [f"{path}: not allowed"]
    unknown = set(schema) - KEYWORDS
    if unknown:
        raise SchemaError(f"unsupported keyword(s) {sorted(unknown)}")
    errs: list[str] = []
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/$defs/"):
            raise SchemaError(f"only local #/$defs/ references are supported, got {ref!r}")
        errs += validate(instance, root["$defs"][ref[len("#/$defs/"):]], root, path)
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_is_type(instance, t) for t in types):
            return errs + [f"{path}: expected {' or '.join(types)}"]
    if "const" in schema and not _equal(instance, schema["const"]):
        errs.append(f"{path}: must be {schema['const']!r}")
    if "enum" in schema and not any(_equal(instance, e) for e in schema["enum"]):
        errs.append(f"{path}: must be one of {schema['enum']!r}")
    if "pattern" in schema and isinstance(instance, str) and not re.search(schema["pattern"], instance):
        errs.append(f"{path}: does not match {schema['pattern']!r}")
    if "minimum" in schema and _is_type(instance, "number") and instance < schema["minimum"]:
        errs.append(f"{path}: below minimum {schema['minimum']}")
    if isinstance(instance, dict):
        props = schema.get("properties", {})
        for k in schema.get("required", []):
            if k not in instance:
                errs.append(f"{path}: missing {k!r}")
        for k, v in instance.items():
            if k in props:
                errs += validate(v, props[k], root, f"{path}.{k}")
            elif "additionalProperties" in schema:
                errs += validate(v, schema["additionalProperties"], root, f"{path}.{k}")
            if "propertyNames" in schema:
                errs += validate(k, schema["propertyNames"], root, f"{path}.{k} (name)")
    if isinstance(instance, list) and "items" in schema:
        for i, v in enumerate(instance):
            errs += validate(v, schema["items"], root, f"{path}[{i}]")
    for sub in schema.get("allOf", []):
        errs += validate(instance, sub, root, path)
    if "anyOf" in schema and not any(not validate(instance, s, root, path) for s in schema["anyOf"]):
        errs.append(f"{path}: matches none of anyOf")
    if "oneOf" in schema:
        n = sum(1 for s in schema["oneOf"] if not validate(instance, s, root, path))
        if n != 1:
            errs.append(f"{path}: matches {n} of oneOf, expected exactly 1")
    if "not" in schema and not validate(instance, schema["not"], root, path):
        errs.append(f"{path}: must not match {schema['not']!r}")
    return errs
