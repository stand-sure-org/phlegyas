#!/bin/sh
# phlegyas fail-closed launcher (DESIGN §4.3).
#
# The same launcher is inlined into deploy/managed-settings.example.json; prefer
# that (root-owned, agents can't edit it). Use this file only when registering
# the hook in user settings, and keep it somewhere agents can't write.
#
# A missing or non-executable runtime exits 2, which Claude Code treats as a
# block (127 from a missing interpreter would be a non-blocking error).
R="$HOME/Library/Application Support/phlegyas/runtime/current/bin/python"
[ -x "$R" ] || { echo "phlegyas: guard runtime missing; failing closed" >&2; exit 2; }
exec "$R" -I -m phlegyas.guard
