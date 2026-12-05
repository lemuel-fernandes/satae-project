"""Model loading and prediction helpers with lazy, cached initialization."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import pandas as pd
from xgboost import XGBClassifier

from satae.config import METRICS_DIR, MODEL_DIR
from satae.ml.training import (
    MOUSE_META_PATH,
    MOUSE_METRICS_PATH,
    MOUSE_MODEL_PATH,
    PE_META_PATH,
    PE_METRICS_PATH,
    PE_MODEL_PATH,
    train_mouse_model,
    train_pe_model,
)


@dataclass
class ModelBundle:
    name: str
    model: XGBClassifier
    feature_columns: list[str]
    threshold: float
    version: str
    dataset_version: str
    metrics: dict[str, Any]


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def load_pe_bundle() -> ModelBundle:
    if not (PE_MODEL_PATH.exists() and PE_META_PATH.exists() and PE_METRICS_PATH.exists()):
        train_pe_model()
    metadata = _read_json(PE_META_PATH)
    metrics = _read_json(PE_METRICS_PATH)
    model = XGBClassifier()
    model.load_model(PE_MODEL_PATH)
    return ModelBundle(
        name="pe",
        model=model,
        feature_columns=list(metadata["feature_columns"]),
        threshold=float(metadata["threshold"]),
        version=str(metadata["version"]),
        dataset_version=str(metadata["dataset_version"]),
        metrics=metrics,
    )


@lru_cache(maxsize=1)
def load_mouse_bundle() -> ModelBundle:
    if not (MOUSE_MODEL_PATH.exists() and MOUSE_META_PATH.exists() and MOUSE_METRICS_PATH.exists()):
        train_mouse_model()
    metadata = _read_json(MOUSE_META_PATH)
    metrics = _read_json(MOUSE_METRICS_PATH)
    model = XGBClassifier()
    model.load_model(MOUSE_MODEL_PATH)
    return ModelBundle(
        name="mouse",
        model=model,
        feature_columns=list(metadata["feature_columns"]),
        threshold=float(metadata["threshold"]),
        version=str(metadata["version"]),
        dataset_version=str(metadata["dataset_version"]),
        metrics=metrics,
    )


def predict_pe(features: dict[str, float]) -> tuple[float, ModelBundle]:
    bundle = load_pe_bundle()
    row = {column: float(features.get(column, 0.0)) for column in bundle.feature_columns}
    frame = pd.DataFrame([row], columns=bundle.feature_columns)
    probability = float(bundle.model.predict_proba(frame)[0, 1])
    return probability, bundle


def predict_mouse(features: dict[str, float]) -> tuple[float, ModelBundle]:
    bundle = load_mouse_bundle()
    row = {column: float(features.get(column, 0.0)) for column in bundle.feature_columns}
    frame = pd.DataFrame([row], columns=bundle.feature_columns)
    probability = float(bundle.model.predict_proba(frame)[0, 1])
    return probability, bundle


def load_metrics() -> dict[str, Any]:
    """Load both metric files, training them if the artifacts are absent."""
    if not (PE_METRICS_PATH.exists() and MOUSE_METRICS_PATH.exists()):
        train_pe_model()
        train_mouse_model()
    return {
        "pe": _read_json(PE_METRICS_PATH),
        "mouse": _read_json(MOUSE_METRICS_PATH),
        "models_dir": str(MODEL_DIR),
        "metrics_dir": str(METRICS_DIR),
    }
