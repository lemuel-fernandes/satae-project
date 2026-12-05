"""Download and build the public datasets used by SATAE."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from satae.ml.datasets import build_processed_datasets, download_datasets


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true", help="redownload and rebuild")
    args = parser.parse_args()
    raw = download_datasets(force=args.force)
    processed = build_processed_datasets(force=args.force)
    print(
        json.dumps(
            {
                "raw": {k: str(v) for k, v in raw.items()},
                "processed": {k: str(v) for k, v in processed.items()},
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
