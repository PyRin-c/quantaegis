"""Exercise the source files included in both language editions of the guide."""

from pathlib import Path
import runpy

import pytest


@pytest.mark.parametrize(
    "example",
    [
        "encrypt.py",
        "sign.py",
        "migrate_envelopes.py",
        "rotate_signing_keys.py",
        "import_recipient_key.py",
    ],
)
def test_documentation_example(example: str) -> None:
    examples = Path(__file__).resolve().parents[2] / "docs" / "examples"
    runpy.run_path(str(examples / example), run_name="__main__")
