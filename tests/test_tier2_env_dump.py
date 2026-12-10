"""
Tier 2 must not auto-approve commands that print the environment's secrets.

Bare `env`, bare `printenv`, `export -p`, and anything that expands or names a
secret-looking variable fall through to Tier 3. Printing one ordinary variable
is still approved.
"""

import pytest

from phlegyas.tier2_safe import SafeOperationDetector


@pytest.fixture
def detector():
    return SafeOperationDetector()


ENV_DUMPS = [
    "env",
    "env ",
    "printenv",
    "export -p",
    "cd /repo && printenv",
    "env | sort",
    "printenv | grep -i aws",
]

SECRET_VARIABLES = [
    "printenv GITHUB_TOKEN",
    "printenv HOME AWS_SECRET_ACCESS_KEY",
    "echo $ANTHROPIC_API_KEY",
    'echo "${SLACK_BOT_TOKEN}"',
    "echo $DB_PASSWORD",
    'curl -H "Authorization: Bearer $GH_TOKEN" https://api.github.com/user',
    "echo $PYPI_TOKEN | pbcopy",
    "printenv aws_session_token",
    "echo $NPM_AUTH",
    "echo $AZURE_CLIENT_CREDENTIAL",
    "echo ${OPENAI_APIKEY}",
]

STILL_SAFE = [
    "printenv HOME",
    "printenv PATH SHELL",
    "export FOO=bar",
    "echo hello",
]

# Tier 2 never approves an expansion (allow-only, 0.6.3): the judge sees these.
EXPANDED = [
    "echo $HOME",
    'echo "${PWD}"',
    "echo $TOKENIZER_MODEL_DIR",
]


@pytest.mark.parametrize("command", ENV_DUMPS)
def test_environment_dump_is_not_auto_approved(detector, command):
    is_safe, category = detector.is_safe("Bash", {"command": command})
    assert is_safe is False, f"{command!r} -> {category}"


@pytest.mark.parametrize("command", SECRET_VARIABLES)
def test_secret_variable_is_not_auto_approved(detector, command):
    is_safe, category = detector.is_safe("Bash", {"command": command})
    assert is_safe is False, f"{command!r} -> {category}"


@pytest.mark.parametrize("command", EXPANDED)
def test_expansions_go_to_the_next_layer(detector, command):
    assert detector.is_safe("Bash", {"command": command}) == (False, None)


@pytest.mark.parametrize("command", STILL_SAFE)
def test_ordinary_variable_is_still_approved(detector, command):
    is_safe, category = detector.is_safe("Bash", {"command": command})
    assert is_safe is True, f"{command!r} -> {category}"


@pytest.mark.parametrize(
    "command", ["env", "/usr/bin/env", "printenv", "export -p", "ls; env", "env | grep -i aws"]
)
def test_env_dump_is_reported_as_exposing_secrets(command):
    from phlegyas.tier2_safe import command_exposes_secret_env

    assert command_exposes_secret_env(command) is True


@pytest.mark.parametrize(
    "command",
    ["env FOO=1 make", "printenv HOME", "export FOO=bar", "echo environment", "envsubst < a"],
)
def test_env_with_arguments_is_not_a_dump(command):
    from phlegyas.tier2_safe import command_exposes_secret_env

    assert command_exposes_secret_env(command) is False
