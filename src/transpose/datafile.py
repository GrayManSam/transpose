"""Reading the shipped JSON data files with their shape checked once, at load.

``json.loads`` gives ``Any``; these helpers turn it into plain typed values
(or raise :class:`TransposeError` naming the file and key), so no ``Any``
leaves a loader and a typo in a data file fails at the first read, not deep
inside a conversion. Keys starting with ``_`` (``_source``, ``_comment``) are
documentation and are skipped by :func:`public`.
"""

from __future__ import annotations

import json
from importlib import resources

from .model import TransposeError

Obj = dict[str, object]


def load(package: str, name: str) -> Obj:
    """The top-level object of ``package``/``name`` (e.g. ``transpose``, ``data/rpm.json``)."""
    raw: object = json.loads(resources.files(package).joinpath(name).read_text("utf-8"))
    return obj(raw, name)


def obj(value: object, where: str) -> Obj:
    if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
        raise TransposeError(f"data file: {where} must be an object")
    return {str(k): v for k, v in value.items()}


def field(o: Obj, key: str, where: str) -> object:
    if key not in o:
        raise TransposeError(f"data file: {where} has no {key!r}")
    return o[key]


def public(o: Obj) -> Obj:
    return {k: v for k, v in o.items() if not k.startswith("_")}


def text(value: object, where: str) -> str:
    if not isinstance(value, str):
        raise TransposeError(f"data file: {where} must be a string")
    return value


def texts(value: object, where: str) -> list[str]:
    if not isinstance(value, list):
        raise TransposeError(f"data file: {where} must be a list of strings")
    return [text(v, f"{where}[{i}]") for i, v in enumerate(value)]


def text_map(value: object, where: str) -> dict[str, str]:
    """An object of strings (documentation keys skipped)."""
    return {k: text(v, f"{where}.{k}") for k, v in public(obj(value, where)).items()}


def list_map(value: object, where: str) -> dict[str, list[str]]:
    """An object of string lists (documentation keys skipped)."""
    return {k: texts(v, f"{where}.{k}") for k, v in public(obj(value, where)).items()}


def names(o: Obj, key: str, where: str) -> list[str]:
    """The ``names`` list of the section ``key`` (``{"_source": ..., "names": [...]}``)."""
    section = obj(field(o, key, where), f"{where}.{key}")
    return texts(field(section, "names", f"{where}.{key}"), f"{where}.{key}.names")
