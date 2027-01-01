"""Shared fixtures. `sample_package` builds a small staged Package in a temp
dir, so format tests can round-trip without any real distro package."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.sample import make_sample_package
from transpose.model import Package


@pytest.fixture
def sample_package(tmp_path: Path) -> Package:
    return make_sample_package(tmp_path)
