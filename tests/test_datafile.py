"""Data files are shape-checked when loaded."""

from __future__ import annotations

import pytest

from transpose import datafile
from transpose.model import TransposeError


def test_shapes_are_checked() -> None:
    assert datafile.text_map({"_source": "doc", "a": "b"}, "x") == {"a": "b"}
    assert datafile.list_map({"a": ["b", "c"]}, "x") == {"a": ["b", "c"]}
    assert datafile.names({"s": {"_source": "", "names": ["n"]}}, "s", "x") == ["n"]
    for bad in (lambda: datafile.text_map({"a": 1}, "x"),
                lambda: datafile.list_map({"a": "b"}, "x"),
                lambda: datafile.obj([], "x"),
                lambda: datafile.names({}, "s", "x")):  # fmt: skip
        with pytest.raises(TransposeError, match="data file"):
            bad()


def test_every_shipped_data_file_loads() -> None:
    from transpose import compat, versions
    from transpose.deps import elf
    from transpose.deps.tables import tables
    from transpose.formats import rpm

    compat._data.cache_clear()
    elf._data.cache_clear()
    tables.cache_clear()
    rpm._data.cache_clear()
    versions._rules.cache_clear()
    assert compat._data().tools and elf._data().machines and tables().sonames
    assert rpm._data().install_hints["unknown"] and versions._rules().pre_words
