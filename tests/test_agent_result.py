# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Terminal vs. retryable CLI result messages (harness.agent)."""
from harness.agent import terminal_result_error


def test_max_turns_is_terminal():
    msg = {"type": "result", "is_error": True,
           "subtype": "error_max_turns", "result": None}
    assert terminal_result_error(msg) == "error_max_turns: None"


def test_max_budget_is_terminal():
    msg = {"type": "result", "is_error": True,
           "subtype": "error_max_budget_usd", "result": "budget exhausted"}
    assert terminal_result_error(msg) == "error_max_budget_usd: budget exhausted"


def test_transient_result_error_is_not_terminal():
    msg = {"type": "result", "is_error": True,
           "subtype": "error_during_execution", "result": "boom"}
    assert terminal_result_error(msg) is None


def test_success_is_not_terminal():
    assert terminal_result_error(
        {"type": "result", "is_error": False, "subtype": "success"}) is None


def test_non_result_is_not_terminal():
    assert terminal_result_error({"type": "assistant"}) is None
