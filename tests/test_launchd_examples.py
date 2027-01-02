"""The example launchd jobs: one secret from fnox, and a weekly review that only reports."""

import plistlib
import re
from pathlib import Path

import pytest

from phlegyas import tune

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


@pytest.mark.unit
def test_weekly_review_only_reports() -> None:
    job = plistlib.loads((ROOT / "deploy" / "tune-weekly.plist.example").read_bytes())
    python, *flags = job["ProgramArguments"]
    assert python == "/Library/Application Support/Phlegyas/runtime/current/bin/python"
    assert flags[:3] == ["-I", "-m", "phlegyas.tune"]

    args = tune.build_parser().parse_args(flags[3:])
    assert args.func is tune.cmd_report
    assert args.days == 7 and args.examples == 0
    assert "EnvironmentVariables" not in job and job["StartCalendarInterval"]["Weekday"] == 1
