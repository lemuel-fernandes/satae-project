"""Dataset download, preprocessing, and reproducible feature tables.

Sources
-------
PE: ClaMP (Classification of Malware with PE headers), 5,210 labeled samples,
    69 header/derived features, CC BY 4.0.
Mouse: buy22/Human-Bot-Classifier-based-on-mouse-movement, 3,000 labeled
    trajectories (2,600 human, 400 bot), public GitHub repository.

Raw files are downloaded only on demand and are never executed.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from pathlib import Path

import pandas as pd
import requests

from satae.behavior.features import FEATURE_COLUMNS, clean_points, extract_behavior_features
from satae.config import PROCESSED_DATA_DIR, RAW_DATA_DIR
from satae.static.pe import CLAMP_FEATURE_COLUMNS

CLAMP_URL = (
    "https://raw.githubusercontent.com/urwithajit9/ClaMP/master/dataset/ClaMP_Integrated-5184.csv"
)
MOUSE_URL = (
    "https://raw.githubusercontent.com/buy22/"
    "Human-Bot-Classifier-based-on-mouse-movement/main/data/"
    "dsjtzs_txfz_training.txt"
)

CLAMP_RAW = RAW_DATA_DIR / "clamp_integrated_5184.csv"
MOUSE_RAW = RAW_DATA_DIR / "mouse_training.txt"
CLAMP_PROCESSED = PROCESSED_DATA_DIR / "clamp_pe_features.csv"
MOUSE_PROCESSED = PROCESSED_DATA_DIR / "mouse_features.csv"

DATASET_VERSION = "clamp-5184+mouse-3000-v1"

# Filled after the first verified download. The preprocessing script checks
# these values when present so a changed upstream file is visible, not silent.
EXPECTED_SHA256 = {
    "clamp": "",
    "mouse": "",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download(url: str, destination: Path) -> Path:
    if destination.exists() and destination.stat().st_size > 0:
        return destination
    destination.parent.mkdir(parents=True, exist_ok=True)
    response = requests.get(url, timeout=60, stream=True)
    response.raise_for_status()
    temporary = destination.with_suffix(destination.suffix + ".part")
    with temporary.open("wb") as handle:
        for chunk in response.iter_content(chunk_size=1024 * 1024):
            if chunk:
                handle.write(chunk)
    temporary.replace(destination)
    return destination


def download_datasets(force: bool = False) -> dict[str, Path]:
    if force:
        for path in (CLAMP_RAW, MOUSE_RAW):
            if path.exists():
                path.unlink()
    clamp = _download(CLAMP_URL, CLAMP_RAW)
    mouse = _download(MOUSE_URL, MOUSE_RAW)
    return {"clamp": clamp, "mouse": mouse}


def _write_manifest() -> None:
    manifest = {}
    for name, path in (("clamp", CLAMP_RAW), ("mouse", MOUSE_RAW)):
        if path.exists():
            manifest[name] = {
                "path": path.relative_to(RAW_DATA_DIR.parent.parent).as_posix(),
                "sha256": sha256_file(path),
                "bytes": path.stat().st_size,
            }
    (RAW_DATA_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def build_processed_datasets(force: bool = False) -> dict[str, Path]:
    download_datasets(force=force)
    _write_manifest()
    build_clamp_features(force=force)
    build_mouse_features(force=force)
    return {"clamp": CLAMP_PROCESSED, "mouse": MOUSE_PROCESSED}


def build_clamp_features(force: bool = False) -> Path:
    if CLAMP_PROCESSED.exists() and not force:
        return CLAMP_PROCESSED
    dataframe = pd.read_csv(CLAMP_RAW)
    dataframe = dataframe.drop_duplicates().reset_index(drop=True)
    missing = [column for column in CLAMP_FEATURE_COLUMNS if column not in dataframe.columns]
    if missing:
        raise ValueError(f"ClaMP file is missing expected columns: {missing}")
    if "class" not in dataframe.columns:
        raise ValueError("ClaMP file is missing the 'class' label")
    dataframe["class"] = dataframe["class"].astype(int)
    dataframe.to_csv(CLAMP_PROCESSED, index=False)
    metadata = {
        "dataset": "ClaMP Integrated 5184",
        "source": CLAMP_URL,
        "rows": int(len(dataframe)),
        "positive_class": 1,
        "positive_count": int((dataframe["class"] == 1).sum()),
        "negative_count": int((dataframe["class"] == 0).sum()),
        "feature_columns": CLAMP_FEATURE_COLUMNS,
        "raw_sha256": sha256_file(CLAMP_RAW),
        "license": "CC BY 4.0 (see source repository)",
    }
    (PROCESSED_DATA_DIR / "clamp_metadata.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )
    return CLAMP_PROCESSED


def parse_mouse_file(path: Path) -> list[tuple[str, list[list[float]], int]]:
    """Parse the public trajectory format: id trajectory target label.

    Trajectory points are ``x,y,t`` separated by ``;``. The final two tokens are
    the destination coordinates and the label (1=human, 0=bot).
    """
    rows: list[tuple[str, list[list[float]], int]] = []
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            parts = line.strip().split(" ")
            if len(parts) < 4:
                continue
            identifier = parts[0]
            points: list[list[float]] = []
            for point in parts[1].split(";"):
                try:
                    x, y, timestamp = point.split(",")
                    points.append([float(x), float(y), float(timestamp)])
                except ValueError:
                    continue
            try:
                label = int(parts[-1])
            except ValueError:
                continue
            if len(points) >= 3:
                rows.append((identifier, points, label))
    return rows


def build_mouse_features(force: bool = False) -> Path:
    if MOUSE_PROCESSED.exists() and not force:
        return MOUSE_PROCESSED
    rows = parse_mouse_file(MOUSE_RAW)
    records = []
    for identifier, points, label in rows:
        cleaned = clean_points(points)
        if len(cleaned) < 3:
            continue
        features = extract_behavior_features(cleaned)
        features["label_human"] = label
        features["label_bot"] = 1 - label
        features["sample_id"] = identifier
        records.append(features)
    dataframe = pd.DataFrame(records)
    ordered = ["sample_id", *FEATURE_COLUMNS, "label_human", "label_bot"]
    dataframe = dataframe[ordered]
    dataframe.to_csv(MOUSE_PROCESSED, index=False)
    metadata = {
        "dataset": "Human-Bot mouse movement trajectories (dataset 1)",
        "source": MOUSE_URL,
        "rows": int(len(dataframe)),
        "human_count": int((dataframe["label_human"] == 1).sum()),
        "bot_count": int((dataframe["label_bot"] == 1).sum()),
        "feature_columns": FEATURE_COLUMNS,
        "raw_sha256": sha256_file(MOUSE_RAW),
        "notes": "Label 1 is human, 0 is bot. Timestamps are converted to seconds.",
    }
    (PROCESSED_DATA_DIR / "mouse_metadata.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )
    return MOUSE_PROCESSED


def load_clamp_dataframe() -> pd.DataFrame:
    if not CLAMP_PROCESSED.exists():
        build_processed_datasets()
    return pd.read_csv(CLAMP_PROCESSED)


def load_mouse_dataframe() -> pd.DataFrame:
    if not MOUSE_PROCESSED.exists():
        build_processed_datasets()
    return pd.read_csv(MOUSE_PROCESSED)


def sample_mouse_points(sample_id: str | None = None) -> list[list[float]]:
    """Return a real trajectory from the public dataset for demos and tests."""
    download_datasets()
    rows = parse_mouse_file(MOUSE_RAW)
    if sample_id:
        for identifier, points, _label in rows:
            if identifier == sample_id:
                return points
    # Prefer an example with enough points to show the feature panel.
    candidates = [row for row in rows if len(row[1]) >= 50]
    return (candidates[0] if candidates else rows[0])[1]


def iter_mouse_trajectories() -> Iterable[tuple[str, list[list[float]], int]]:
    download_datasets()
    return parse_mouse_file(MOUSE_RAW)
