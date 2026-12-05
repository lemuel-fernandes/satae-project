"""Train and evaluate both shipped models."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from satae.ml.training import train_all


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true", help="retrain even if artifacts exist")
    args = parser.parse_args()
    metrics = train_all(force=args.force)
    summary = {
        name: {
            "version": payload["version"],
            "test_roc_auc": payload["test"]["roc_auc"],
            "test_average_precision": payload["test"]["average_precision"],
            "test_f1": payload["test"]["f1"],
            "threshold": payload["thresholds"]["f1_optimal"],
        }
        for name, payload in metrics.items()
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
