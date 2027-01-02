"""The example launchd jobs: one secret from fnox, and a weekly review that only reports."""

import plistlib
import re
import shlex
import tomllib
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
    text = (ROOT / "deploy" / "tune-weekly.plist.example").read_text()
    assert "USER" not in text  # nothing to fill in, so nothing to forget
    job = plistlib.loads(text.encode())
    shell, flag, script = job["ProgramArguments"]
    assert (shell, flag) == ("/bin/sh", "-c")

    folder = "$HOME/Library/Logs/phlegyas"
    logs = f"{folder}/tune-weekly"
    words = shlex.split(script)
    assert words[:4] == ["mkdir", "-p", folder, "&&"]  # the shell opens the logs after this
    words = words[4:]
    assert words[-4:] == [">>", f"{logs}.txt", "2>>", f"{logs}.err.log"]
    python = "/Library/Application Support/Phlegyas/runtime/current/bin/python"
    assert words[:5] == ["exec", python, "-I", "-m", "phlegyas.tune"]

    args = tune.build_parser().parse_args(words[5:-4])
    assert args.func is tune.cmd_report
    assert args.days == 7 and args.examples == 0
    assert "EnvironmentVariables" not in job and job["StartCalendarInterval"]["Weekday"] == 1


@pytest.mark.unit
def test_pyxis_runs_the_same_weekly_review() -> None:
    job = plistlib.loads((ROOT / "deploy" / "tune-weekly.plist.example").read_bytes())
    pyxis = tomllib.loads((ROOT / "deploy" / "tune-weekly.toml").read_text())
    schedule = {key.lower(): value for key, value in job["StartCalendarInterval"].items()}

    assert pyxis["app"]["arguments"] == job["ProgramArguments"]
    assert pyxis["launchd"]["label"] == job["Label"]
    assert pyxis["launchd"]["process_type"] == job["ProcessType"]
    assert pyxis["launchd"]["start_calendar_interval"] == schedule
