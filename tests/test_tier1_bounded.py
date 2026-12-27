"""Tier 1 and the log's masking finish quickly, whatever the command."""

from __future__ import annotations

import multiprocessing
import time

import pytest

from phlegyas.sanitize import sanitize_value
from phlegyas.tier1_dangerous import DangerousPatternDetector


def _nested(loops: int, items: int) -> str:
    names = [f"v{i}" for i in range(loops)]
    words = " ".join(map(str, range(items)))
    heads = "; ".join(f"for {n} in {words}; do true" for n in names)
    target = "".join("${" + n + "}" for n in names)
    return f"{heads}; touch /tmp/{target}; " + "; ".join("done" for _ in names)


def _doubling(tail: str) -> str:
    return "a=xxxxxxxx; " + "a=$a$a; " * 60 + tail


def _judge(command, out):
    out.put(DangerousPatternDetector().is_dangerous("Bash", {"command": command}))


def judge(command: str) -> tuple[bool, str | None]:
    """In another process: a runaway regex can't be interrupted from this one."""
    context = multiprocessing.get_context("fork")
    out = context.Queue()
    process = context.Process(target=_judge, args=(command, out), daemon=True)
    process.start()
    try:
        return out.get(timeout=15)
    finally:
        process.kill()
        process.join()


@pytest.mark.parametrize(
    "command",
    ["git " + "--a=b " * 60 + "log", "git " + "-c " * 80 + "log!", "git " + "-c --a " * 60 + "x!"],
)
def test_many_git_options(command):
    assert judge(command) == (False, None)


def test_many_git_options_still_find_the_push():
    assert judge("git " + "--a=b -c x=y " * 30 + "push origin main")[0]


@pytest.mark.parametrize(
    "command",
    [
        _nested(8, 10),
        "sh -c 'shift; touch $1$2$3$4$5$6$7$8$9' a b c d e f g h i j k l",
        _doubling("touch /tmp/$a"),
        _doubling("git commit -m $a"),
    ],
)
def test_expanding_too_far_is_denied(command):
    dangerous, reason = judge(command)
    assert dangerous and "too far to check" in reason


@pytest.mark.parametrize(
    "command",
    [
        _nested(3, 10),
        "for f in " + " ".join(f"f{i}" for i in range(3000)) + "; do cp $f /tmp/$f; done",
    ],
)
def test_ordinary_loops_pass(command):
    assert judge(command) == (False, None)


@pytest.mark.parametrize(
    "unit",
    ["-", "a-", "--a-", "secret_", "api_key ", 'token="', "token='", 'token=\\"', "--token "],
)
def test_masking_long_input(unit):
    started = time.monotonic()
    sanitize_value(unit * (30_000 // len(unit)))
    assert time.monotonic() - started < 2
