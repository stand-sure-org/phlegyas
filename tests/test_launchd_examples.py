"""The example launchd jobs get one secret from fnox, not everything it can see."""

import plistlib
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

JOBS = [
    ("responder.plist.example", "responder"),
    ("shadow-judge.plist.example", "shadow_judge"),
]


@pytest.mark.unit
@pytest.mark.parametrize(("example", "module"), JOBS)
def test_job_asks_fnox_for_the_secret_it_reads_and_no_other(example: str, module: str) -> None:
    args = plistlib.loads((ROOT / "deploy" / example).read_bytes())["ProgramArguments"]
    fnox, command = args[: args.index("--")], args[args.index("--") + 1 :]

    source = (ROOT / "phlegyas" / f"{module}.py").read_text()
    names = set(re.findall(r"""(?:environ\.get|getenv)\(\s*["'](\w+)["']""", source))

    assert names == {"ANTHROPIC_API_KEY"}
    assert fnox[1:] == ["exec", "--only", "ANTHROPIC_API_KEY"]
    assert f"phlegyas.{module}" in command
