"""Compute the configuration recipe hash shared by the build and the publisher."""

from __future__ import annotations

from pathlib import Path

from .util import file_sha256


def recipe_hashes(root: str | Path) -> dict[str, str]:
    """Hash every file that influences the produced rule sets.

    The build writes this into manifest.configuration_sha256, and the publisher
    recomputes it to prove the artifact came from the same checkout."""
    root = Path(root)
    paths = list((root / "config").glob("*.json"))
    for package in ("scripts", "routing"):
        paths.extend((root / package).rglob("*.py"))
    paths.extend((root / "schemas").rglob("*.json"))
    # The standalone report ships inside the release. The setup page is rendered separately.
    paths.extend(root / "routing/web" / name for name in ("report.html", "report.css", "report.js", "lookup.js"))
    paths += [root / "requirements.txt", root / "requirements-dev.txt", root / "pyproject.toml", root / ".github/workflows/build.yml"]
    return {p.relative_to(root).as_posix(): file_sha256(p) for p in sorted(paths) if p.is_file()}
