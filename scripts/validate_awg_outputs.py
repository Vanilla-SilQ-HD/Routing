"""Validate generated AWG Manager catalog and user presets offline."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if str(Path(__file__).resolve().parents[1]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from routing.awg import AWGOutputError as AWGOutputError
from routing.awg import validate_outputs
from routing.datasets import DATASET_NAMES

EXPECTED_DATASETS = set(DATASET_NAMES)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    parser.add_argument("--legacy", action="store_true", help="Validate an archived catalog from before the Direct exceptions preset")
    args = parser.parse_args()
    try:
        print(json.dumps(validate_outputs(args.build_dir, legacy=args.legacy)))
    except (OSError, ValueError, KeyError) as exc:
        raise SystemExit(f"AWG OUTPUT ERROR: {exc}") from exc


if __name__ == "__main__":
    main()
