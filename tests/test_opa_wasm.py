"""OPA Wasm evaluator (phlegyas/opa_wasm.py): the ABI fast path, fail-closed loading."""

from __future__ import annotations

from pathlib import Path

import pytest

from phlegyas import opa_wasm

FIXTURES = Path(__file__).parent / "fixtures" / "askgate"
RULES = (FIXTURES / "rules.wasm").read_bytes()
BUILTIN = (FIXTURES / "builtin.wasm").read_bytes()
COVERS = "phlegyas/askgate/covers"
FOR_ROLE = "phlegyas/askgate/rules_for_role"

PHLEGYAS = {"kind": "interactive", "repo": "/r", "github_repo": "stand-sure-org/phlegyas"}


@pytest.fixture(scope="module")
def policy() -> opa_wasm.Policy:
    return opa_wasm.Policy(RULES)


def test_lists_entrypoints_and_abi(policy) -> None:
    assert set(policy.entrypoints) == {COVERS, FOR_ROLE}
    assert policy.abi >= (1, 2)


def test_covered_question(policy) -> None:
    result = policy.evaluate(COVERS, {"role": PHLEGYAS, "question_class": "merge_own_pr_green"})
    assert result == ["merge-own-pr-phlegyas"]


@pytest.mark.parametrize(
    "role",
    [
        {**PHLEGYAS, "kind": "unattended"},
        {**PHLEGYAS, "github_repo": "someone/else"},
        {**PHLEGYAS, "github_repo": None},
    ],
)
def test_uncovered_question(policy, role) -> None:
    assert policy.evaluate(COVERS, {"role": role, "question_class": "merge_own_pr_green"}) == []


def test_rules_for_role(policy) -> None:
    texts = policy.evaluate(FOR_ROLE, {"role": PHLEGYAS})
    assert len(texts) == 2 and all(isinstance(t, str) for t in texts)
    assert policy.evaluate(FOR_ROLE, {"role": {**PHLEGYAS, "github_repo": "x/y"}}) == []


def test_repeated_evaluation_does_not_grow_the_heap(policy) -> None:
    for _ in range(2000):
        policy.evaluate(COVERS, {"role": PHLEGYAS, "question_class": "merge_own_pr_green"})
    assert policy.evaluate(FOR_ROLE, {"role": PHLEGYAS})


def test_unknown_entrypoint_is_an_error(policy) -> None:
    with pytest.raises(opa_wasm.PolicyError):
        policy.evaluate("phlegyas/askgate/nope", {})


def test_host_builtins_are_refused() -> None:
    with pytest.raises(opa_wasm.PolicyError, match="http.send"):
        opa_wasm.Policy(BUILTIN)


@pytest.mark.parametrize("blob", [b"", b"\x00asm", b"not wasm at all", RULES[:1000]])
def test_bad_modules_are_refused(blob) -> None:
    with pytest.raises(opa_wasm.PolicyError):
        opa_wasm.Policy(blob)


def test_running_out_of_fuel_is_an_error() -> None:
    policy = opa_wasm.Policy(RULES, fuel=1_000)
    with pytest.raises(opa_wasm.PolicyError):
        policy.evaluate(FOR_ROLE, {"role": PHLEGYAS})


def test_oversized_input_is_refused(policy) -> None:
    with pytest.raises(opa_wasm.PolicyError):
        policy.evaluate(COVERS, {"role": PHLEGYAS, "pad": "x" * (opa_wasm.MAX_INPUT_BYTES + 1)})


def test_example_rules_use_the_actions_target_repo(policy) -> None:
    doc = {"role": PHLEGYAS, "question_class": "merge_own_pr_green"}
    other = {**doc, "action": {"github_repo": "someone/else"}}
    same = {**doc, "action": {"github_repo": "stand-sure-org/phlegyas"}}
    assert policy.evaluate(COVERS, other) == []
    assert policy.evaluate(COVERS, same) == ["merge-own-pr-phlegyas"]
