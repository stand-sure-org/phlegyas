"""Masking of credentials in logs and queue files."""

from __future__ import annotations

import pytest

from phlegyas.sanitize import sanitize_value


@pytest.mark.parametrize(
    "text",
    [
        "AWS_SECRET_ACCESS_KEY=hunter2 aws s3 ls",
        "AWS_SECRET_ACCESS_KEY hunter2",
        "AWS_SESSION_TOKEN=hunter2",
        "api_key: hunter2",
        "api-key=hunter2",
        "--api-key hunter2",
        "--db-password hunter2",
        '{"api_key": "hunter2"}',
        '{\\"api_key\\": \\"hunter2 x\\"}',
        "password='correct hunter2 staple'",
        'secret="a hunter2 b"',
        "CLIENT_SECRET=hunter2",
        "SECRET_KEY=hunter2",
        "token = hunter2",
        "ANTHROPIC_API_KEY=hunter2",
    ],
)
def test_the_value_is_masked(text):
    masked = sanitize_value(text)
    assert "hunter2" not in masked and "REDACTED" in masked


def test_what_follows_the_value_is_kept():
    assert sanitize_value("AWS_SECRET_ACCESS_KEY=x aws s3 ls").endswith(" aws s3 ls")
    assert sanitize_value('{"api_key": "x", "region": "eu"}').endswith(', "region": "eu"}')


def test_a_value_under_a_sensitive_name_is_masked():
    given = {"api_key": "x1", "db_password": "x2", "headers": [{"token": "x3"}], "path": "/a"}
    masked = sanitize_value(given)
    assert not any(v in str(masked) for v in ("x1", "x2", "x3")) and masked["path"] == "/a"


@pytest.mark.parametrize("text", ["max_tokens=500", "ls secrets/", "git log --token-count"])
def test_ordinary_text_is_untouched(text):
    assert sanitize_value(text) == text


@pytest.mark.parametrize(
    "text",
    [
        'echo "token=\'"; python3 other.py',
        'echo "token=\'"; python3 other.py; echo "\'"',
        'echo token=\\"; python3 other.py',
        'echo token=\\"; python3 other.py \\"',
        'echo \'token="\' && python3 other.py "x"',
        "echo \"token='\"\npython3 other.py '",
        'echo --password "x$(python3 other.py)"',
        "echo \"secret='\" > other.py '",
    ],
)
def test_another_command_is_never_hidden(text):
    assert "other.py" in sanitize_value(text)
