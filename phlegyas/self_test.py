"""The sample calls the guard checks itself with (``phlegyas.guard --self-test``).

They sit here so that ``phlegyas-tune`` can leave those checks out of its counts without
importing the guard.
"""

from __future__ import annotations

from typing import Any

DANGEROUS: tuple[str, dict[str, Any]] = ("Bash", {"command": "rm -rf /"})
# Safe in any cwd: install-runtime.sh runs it as `nobody` from `/`, outside any
# project, where git (repo config and hooks are code) is not Tier 2.
SAFE: tuple[str, dict[str, Any]] = ("Bash", {"command": "pwd"})
