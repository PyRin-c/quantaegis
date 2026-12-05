"""Exercise the exact source files included in the Japanese tutorials."""

from pathlib import Path
import runpy

import pytest


@pytest.mark.parametrize("example", ["encrypt.py", "sign.py"])
def test_documentation_example(example: str) -> None:
    examples = Path(__file__).resolve().parents[2] / "docs" / "examples"
    runpy.run_path(str(examples / example), run_name="__main__")
