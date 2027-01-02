"""What the command-line tools share: safe text, and the steps that install a drafted file."""

from __future__ import annotations

from pathlib import Path


def shown(value: object, limit: int | None = None) -> str:
    """Text from a file, cut to ``limit``, with anything that could redraw or reorder the
    screen escaped."""
    text = str(value)
    if limit is not None and len(text) > limit:
        text = text[:limit] + "…"
    return "".join(
        c if c.isprintable() else c.encode("unicode_escape", "backslashreplace").decode("ascii")
        for c in text
    )


def install_steps(target: Path, *, what: str, review: str = "/bin/cat -v") -> str:
    """The sudo steps for a human: copy the draft where no agent can change it, read that
    copy, install that copy."""
    copy = target.parent / "incoming" / target.name
    return (
        f"\nThe complete new {what} is on stdout. Save it, copy it to a root-owned folder where no"
        "\nagent can change it, read that copy, and only then install it:\n"
        f'  sudo install -d -o root -g wheel -m 755 "{target.parent}" "{copy.parent}"\n'
        f'  sudo install -o root -g wheel -m 644 <saved-file> "{copy}"\n'
        f'  {review} "{copy}"\n'
        f'  sudo install -o root -g wheel -m 644 "{copy}" "{target}"'
    )
