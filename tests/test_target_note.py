# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Per-target find-prompt notes (`TargetConfig.target_note`).

A target whose driver does not look like the default byte-parser (e.g. the
pgnats PostgreSQL-extension target, whose input is a SQL script) can inject a
short note into every find prompt. The note must reach the rust prompt and the
option must stay accepted by the other profile builders.
"""
import yaml

from harness.config import TargetConfig
from harness.rust.find_prompt import build_find_prompt as rust_prompt


def test_target_note_in_rust_prompt():
    prompt = rust_prompt(
        "https://example.invalid/repo", "deadbeef", "/work/src", "/work/entry",
        target_note="INPUT IS A SQL SCRIPT",
    )
    assert "## Target Notes" in prompt
    assert "INPUT IS A SQL SCRIPT" in prompt


def test_target_note_absent_by_default():
    prompt = rust_prompt(
        "https://example.invalid/repo", "deadbeef", "/work/src", "/work/entry",
    )
    assert "## Target Notes" not in prompt


def test_target_note_does_not_shadow_focus_area():
    prompt = rust_prompt(
        "https://example.invalid/repo", "deadbeef", "/work/src", "/work/entry",
        focus_area="ring queue", target_note="SQL input",
    )
    assert "ring queue" in prompt and "SQL input" in prompt


def test_config_loads_target_note(tmp_path):
    (tmp_path / "config.yaml").write_text(yaml.safe_dump({
        "image_tag": "vuln-pipeline-x:latest",
        "github_url": "https://example.invalid/repo",
        "commit": "deadbeef",
        "binary_path": "/work/entry",
        "source_root": "/work/src",
        "target_note": "note from config",
    }))
    target = TargetConfig.load(tmp_path)
    assert target.target_note == "note from config"


def test_all_profiles_accept_target_note():
    """Signature parity: find.py passes target_note to every profile builder."""
    from harness.prompts.find_prompt import build_find_prompt as cpp_prompt
    from harness.ai_agent.find_prompt import build_find_prompt as ai_prompt
    from harness.android_app.find_prompt import build_find_prompt as android_prompt

    for build in (cpp_prompt, ai_prompt, android_prompt):
        build("u", "c", "/work", "/work/x", target_note="x")
