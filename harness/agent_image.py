# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Build the per-target agent image: target binary + claude CLI.

The agent runs *inside* its container, so the container needs the CLI. To
avoid one node+npm install per target, ``ensure()`` builds a shared
``vuln-pipeline-agent-base:<cli-version>`` once (gcc:14 + node + pinned CLI)
and then layers each target's ``/work`` on top via ``COPY --from``. Target
Dockerfiles stay unchanged (single source of truth for the binary build).
"""

from __future__ import annotations

import functools
import re
import subprocess
import tempfile
import textwrap

from . import docker_ops

CLAUDE_CODE_VERSION = "2.1.144"  # bump alongside the dev-env CLI pin
BASE_TAG = f"vuln-pipeline-agent-base:{CLAUDE_CODE_VERSION}"
_TAG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/:-]*$")

# A target image can opt out of the shared `gcc:14 + COPY /work` agent layer
# when its driver needs runtime deps outside /work (e.g. PostgreSQL + pgrx).
# Such an image installs the pinned Claude CLI itself and sets this label; it
# is then used directly as the per-phase agent image.
AGENT_BASE_LABEL = "vuln-pipeline.agent-base"


def agent_tag(target_tag: str) -> str:
    """Distinct agent-image tag per *full* target tag, so a committed
    ``<name>:patched-<uuid>`` snapshot doesn't collide with ``<name>:v1``."""
    return f"{target_tag.replace(':', '-')}-agent:{CLAUDE_CODE_VERSION}"


def _build(dockerfile: str, tag: str) -> None:
    with tempfile.TemporaryDirectory() as ctx:
        with open(f"{ctx}/Dockerfile", "w") as f:
            f.write(dockerfile)
        subprocess.run(
            ["docker", "build", "-q", "-t", tag, ctx],
            check=True,
            capture_output=True,
            text=True,
        )


def _ensure_base() -> str:
    if docker_ops.image_exists(BASE_TAG):
        return BASE_TAG
    # xxd + gdb: the find/patch prompts list these as available. Target
    # Dockerfiles install them too, but ``ensure()`` only copies /work from the
    # target image — apt packages outside /work don't survive the COPY --from.
    # Anything the prompts promise has to live in this base layer.
    _build(
        textwrap.dedent(f"""\
            FROM gcc:14
            RUN apt-get update && \\
                apt-get install -y --no-install-recommends nodejs npm ca-certificates xxd gdb && \\
                rm -rf /var/lib/apt/lists/* && \\
                npm install -g @anthropic-ai/claude-code@{CLAUDE_CODE_VERSION}
            WORKDIR /work
        """),
        BASE_TAG,
    )
    return BASE_TAG


@functools.lru_cache(maxsize=None)
def ensure(target_tag: str) -> str:
    """Build (if missing) and return the agent-image tag for ``target_tag``."""
    if not _TAG_RE.match(target_tag):
        raise ValueError(f"invalid image tag: {target_tag!r}")
    # Target-as-agent opt-in (see AGENT_BASE_LABEL).
    if (docker_ops.image_exists(target_tag)
            and docker_ops.image_label(target_tag, AGENT_BASE_LABEL) == "self"):
        return target_tag
    tag = agent_tag(target_tag)
    if docker_ops.image_exists(tag):
        return tag
    _ensure_base()
    _build(
        f"FROM {BASE_TAG}\nCOPY --from={target_tag} /work /work\n",
        tag,
    )
    subprocess.run(
        ["docker", "tag", tag, f"{tag.rsplit(':', 1)[0]}:latest"],
        check=True,
    )
    return tag
