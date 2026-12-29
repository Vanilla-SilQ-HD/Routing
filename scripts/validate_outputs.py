"""Validate generated build artifacts against the output JSON Schemas.

These schemas double as the published format documentation for external consumers.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import jsonschema

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routing.release import BUILD_FILES

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = {
    "manifest.json": "manifest_schema.json",
    "catalog.json": "catalog_schema.json",
    "presets.user.json": "presets_schema.json",
    "monitoring.json": "monitoring_schema.json",
}


def validate_outputs(build_dir: Path, schema_dir: Path, *, monitoring_only: bool = False) -> list[str]:
    required = {"monitoring.json"} if monitoring_only else BUILD_FILES | {"SHA256SUMS"}
    errors = [f"Missing required build artifact: {name}" for name in sorted(required) if not (build_dir / name).is_file()]
    for artifact, schema_name in ARTIFACTS.items():
        if monitoring_only and artifact not in required:
            continue
        path = build_dir / artifact
        if not path.is_file():
            continue  # Missing required files were reported above. Monitoring is optional.
        try:
            data: Any = json.loads(path.read_text(encoding="utf-8"))
            schema = json.loads((schema_dir / schema_name).read_text(encoding="utf-8"))
            validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
            for error in sorted(validator.iter_errors(data), key=lambda item: list(item.absolute_path)):
                location = ".".join(str(part) for part in error.absolute_path) or "<root>"
                errors.append(f"{artifact}:{location}: {error.message}")
        except (OSError, ValueError, jsonschema.SchemaError) as exc:
            errors.append(f"{artifact}: {exc}")
    return errors


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    parser.add_argument("--schema-dir", type=Path, default=ROOT / "schemas" / "output")
    parser.add_argument("--monitoring-only", action="store_true", help="Require and validate just the independent monitoring report")
    args = parser.parse_args()
    errors = validate_outputs(args.build_dir, args.schema_dir, monitoring_only=args.monitoring_only)
    if errors:
        for error in errors:
            print(f"OUTPUT ERROR: {error}")
        raise SystemExit(1)
    subject = "monitoring report" if args.monitoring_only else "build artifacts"
    print(f"Validated {subject} in {args.build_dir} against output schemas")


if __name__ == "__main__":
    main()
