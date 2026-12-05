"""Reproducible training and evaluation for the two shipped models.

The training script intentionally reports optimistic random-split metrics and a
harder grouped stress test. A near-perfect random-split score on a public
header dataset is a dataset property, not a promise of real-world accuracy.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.calibration import calibration_curve
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    log_loss,
    matthews_corrcoef,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import GroupShuffleSplit, StratifiedKFold, train_test_split
from xgboost import XGBClassifier

from satae.behavior.features import FEATURE_COLUMNS
from satae.config import METRICS_DIR, MODEL_DIR, PLOT_DIR
from satae.ml.datasets import (
    CLAMP_PROCESSED,
    DATASET_VERSION,
    MOUSE_PROCESSED,
    load_clamp_dataframe,
    load_mouse_dataframe,
)

PE_MODEL_PATH = MODEL_DIR / "pe_model.json"
PE_META_PATH = MODEL_DIR / "pe_model_meta.json"
PE_METRICS_PATH = METRICS_DIR / "pe_metrics.json"

MOUSE_MODEL_PATH = MODEL_DIR / "mouse_model.json"
MOUSE_META_PATH = MODEL_DIR / "mouse_model_meta.json"
MOUSE_METRICS_PATH = METRICS_DIR / "mouse_metrics.json"

RANDOM_STATE = 42


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json_safe(value: Any) -> Any:
    if isinstance(value, (np.integer, np.floating)):
        return value.item()
    if isinstance(value, np.ndarray):
        return value.tolist()
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return value


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_json_safe(payload), indent=2), encoding="utf-8")


def _threshold_at_fpr(y_true: np.ndarray, scores: np.ndarray, target_fpr: float) -> float:
    fpr, _tpr, thresholds = roc_curve(y_true, scores)
    eligible = thresholds[fpr <= target_fpr]
    if len(eligible) == 0:
        return 1.0
    # The smallest threshold meeting the target FPR preserves the most recall.
    return float(np.min(eligible))


def _threshold_at_recall(y_true: np.ndarray, scores: np.ndarray, target_recall: float) -> float:
    _precision, recall, thresholds = precision_recall_curve(y_true, scores)
    eligible = thresholds[recall[:-1] >= target_recall]
    if len(eligible) == 0:
        return 0.0
    # The largest threshold meeting the recall target minimizes false positives.
    return float(np.max(eligible))


def _select_threshold(y_true: np.ndarray, scores: np.ndarray) -> float:
    precision, recall, thresholds = precision_recall_curve(y_true, scores)
    if len(thresholds) == 0:
        return 0.5
    f1_values = (2 * precision[:-1] * recall[:-1]) / (precision[:-1] + recall[:-1] + 1e-12)
    best_index = int(np.argmax(f1_values))
    return float(thresholds[best_index])


def _classification_metrics(
    y_true: np.ndarray, scores: np.ndarray, threshold: float
) -> dict[str, Any]:
    predictions = (scores >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, predictions, labels=[0, 1]).ravel()
    specificity = tn / (tn + fp) if (tn + fp) else 0.0
    return {
        "threshold": round(float(threshold), 4),
        "accuracy": round(float(accuracy_score(y_true, predictions)), 4),
        "balanced_accuracy": round(float(balanced_accuracy_score(y_true, predictions)), 4),
        "precision": round(float(precision_score(y_true, predictions, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, predictions, zero_division=0)), 4),
        "specificity": round(float(specificity), 4),
        "f1": round(float(f1_score(y_true, predictions, zero_division=0)), 4),
        "mcc": round(float(matthews_corrcoef(y_true, predictions)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, scores)), 4),
        "average_precision": round(float(average_precision_score(y_true, scores)), 4),
        "brier": round(float(brier_score_loss(y_true, scores)), 4),
        "log_loss": round(float(log_loss(y_true, scores, labels=[0, 1])), 4),
        "confusion_matrix": {
            "true_negative": int(tn),
            "false_positive": int(fp),
            "false_negative": int(fn),
            "true_positive": int(tp),
        },
        "n": int(len(y_true)),
        "positive_rate": round(float(np.mean(y_true)), 4),
    }


def _plot_diagnostics(
    prefix: str,
    y_true: np.ndarray,
    scores: np.ndarray,
    threshold: float,
    feature_names: list[str],
    importances: np.ndarray,
) -> dict[str, str]:
    plots: dict[str, str] = {}
    PLOT_DIR.mkdir(parents=True, exist_ok=True)

    fpr, tpr, _ = roc_curve(y_true, scores)
    figure, axis = plt.subplots(figsize=(6, 4.5))
    axis.plot(
        fpr, tpr, color="#1f4e79", linewidth=2, label=f"AUC = {roc_auc_score(y_true, scores):.3f}"
    )
    axis.plot([0, 1], [0, 1], color="#999999", linestyle="--", linewidth=1)
    axis.set_xlabel("False positive rate")
    axis.set_ylabel("True positive rate")
    axis.set_title("ROC curve")
    axis.legend(loc="lower right")
    axis.grid(alpha=0.25)
    figure.tight_layout()
    path = PLOT_DIR / f"{prefix}_roc_curve.png"
    figure.savefig(path, dpi=150)
    plt.close(figure)
    plots["roc_curve"] = path.name

    precision, recall, _ = precision_recall_curve(y_true, scores)
    figure, axis = plt.subplots(figsize=(6, 4.5))
    axis.plot(
        recall,
        precision,
        color="#8b3a3a",
        linewidth=2,
        label=f"AP = {average_precision_score(y_true, scores):.3f}",
    )
    axis.set_xlabel("Recall")
    axis.set_ylabel("Precision")
    axis.set_title("Precision-recall curve")
    axis.legend(loc="lower left")
    axis.grid(alpha=0.25)
    figure.tight_layout()
    path = PLOT_DIR / f"{prefix}_precision_recall.png"
    figure.savefig(path, dpi=150)
    plt.close(figure)
    plots["precision_recall"] = path.name

    fraction_of_positives, mean_predicted = calibration_curve(
        y_true, scores, n_bins=10, strategy="quantile"
    )
    figure, axis = plt.subplots(figsize=(6, 4.5))
    axis.plot([0, 1], [0, 1], color="#999999", linestyle="--", linewidth=1)
    axis.plot(mean_predicted, fraction_of_positives, marker="o", color="#2e6f40", linewidth=2)
    axis.set_xlabel("Mean predicted probability")
    axis.set_ylabel("Observed positive rate")
    axis.set_title("Calibration curve")
    axis.grid(alpha=0.25)
    figure.tight_layout()
    path = PLOT_DIR / f"{prefix}_calibration.png"
    figure.savefig(path, dpi=150)
    plt.close(figure)
    plots["calibration"] = path.name

    predictions = (scores >= threshold).astype(int)
    matrix = confusion_matrix(y_true, predictions, labels=[0, 1])
    figure, axis = plt.subplots(figsize=(4.5, 4))
    image = axis.imshow(matrix, cmap="Blues")
    for row in range(2):
        for column in range(2):
            axis.text(column, row, str(matrix[row, column]), ha="center", va="center", fontsize=14)
    axis.set_xticks([0, 1], labels=["Predicted negative", "Predicted positive"])
    axis.set_yticks([0, 1], labels=["Actual negative", "Actual positive"])
    axis.set_title(f"Confusion matrix @ {threshold:.3f}")
    figure.colorbar(image, ax=axis, fraction=0.046, pad=0.04)
    figure.tight_layout()
    path = PLOT_DIR / f"{prefix}_confusion_matrix.png"
    figure.savefig(path, dpi=150)
    plt.close(figure)
    plots["confusion_matrix"] = path.name

    order = np.argsort(importances)[::-1][:20]
    figure, axis = plt.subplots(figsize=(7, 5.5))
    axis.barh(
        [feature_names[index] for index in order][::-1],
        [float(importances[index]) for index in order][::-1],
        color="#4f6f8f",
    )
    axis.set_xlabel("Relative gain")
    axis.set_title("Top 20 features")
    figure.tight_layout()
    path = PLOT_DIR / f"{prefix}_feature_importance.png"
    figure.savefig(path, dpi=150)
    plt.close(figure)
    plots["feature_importance"] = path.name
    return plots


def _new_model(max_iter: int = 800) -> XGBClassifier:
    return XGBClassifier(
        n_estimators=max_iter,
        max_depth=6,
        learning_rate=0.05,
        subsample=0.9,
        colsample_bytree=0.9,
        min_child_weight=2,
        gamma=0.1,
        reg_lambda=1.0,
        eval_metric="aucpr",
        early_stopping_rounds=50,
        random_state=RANDOM_STATE,
        n_jobs=-1,
        tree_method="hist",
    )


def _cross_validate(X: pd.DataFrame, y: np.ndarray, folds: int = 5) -> dict[str, Any]:
    cv = StratifiedKFold(n_splits=folds, shuffle=True, random_state=RANDOM_STATE)
    metrics = {"roc_auc": [], "average_precision": [], "f1": [], "precision": [], "recall": []}
    for train_index, test_index in cv.split(X, y):
        model = XGBClassifier(
            n_estimators=400,
            max_depth=6,
            learning_rate=0.05,
            subsample=0.9,
            colsample_bytree=0.9,
            min_child_weight=2,
            gamma=0.1,
            reg_lambda=1.0,
            eval_metric="logloss",
            random_state=RANDOM_STATE,
            n_jobs=-1,
            tree_method="hist",
        )
        model.fit(X.iloc[train_index], y[train_index], verbose=False)
        scores = model.predict_proba(X.iloc[test_index])[:, 1]
        metrics["roc_auc"].append(roc_auc_score(y[test_index], scores))
        metrics["average_precision"].append(average_precision_score(y[test_index], scores))
        threshold = _select_threshold(
            y[train_index], model.predict_proba(X.iloc[train_index])[:, 1]
        )
        predictions = (scores >= threshold).astype(int)
        metrics["f1"].append(f1_score(y[test_index], predictions, zero_division=0))
        metrics["precision"].append(precision_score(y[test_index], predictions, zero_division=0))
        metrics["recall"].append(recall_score(y[test_index], predictions, zero_division=0))
    return {
        key: {
            "mean": round(float(np.mean(values)), 4),
            "std": round(float(np.std(values)), 4),
            "folds": [round(float(value), 4) for value in values],
        }
        for key, values in metrics.items()
    }


def _grouped_stress_test(
    X: pd.DataFrame, y: np.ndarray, groups: pd.Series, splits: int = 5
) -> dict[str, Any]:
    splitter = GroupShuffleSplit(n_splits=splits, test_size=0.2, random_state=RANDOM_STATE)
    aucs: list[float] = []
    aps: list[float] = []
    f1s: list[float] = []
    for train_index, test_index in splitter.split(X, y, groups):
        if len(np.unique(y[test_index])) < 2:
            continue
        model = XGBClassifier(
            n_estimators=300,
            max_depth=6,
            learning_rate=0.05,
            subsample=0.9,
            colsample_bytree=0.9,
            min_child_weight=2,
            gamma=0.1,
            reg_lambda=1.0,
            eval_metric="logloss",
            random_state=RANDOM_STATE,
            n_jobs=-1,
            tree_method="hist",
        )
        model.fit(X.iloc[train_index], y[train_index], verbose=False)
        scores = model.predict_proba(X.iloc[test_index])[:, 1]
        aucs.append(roc_auc_score(y[test_index], scores))
        aps.append(average_precision_score(y[test_index], scores))
        f1s.append(f1_score(y[test_index], (scores >= 0.5).astype(int), zero_division=0))
    return {
        "split": "GroupShuffleSplit by packer family",
        "folds_used": len(aucs),
        "roc_auc_mean": round(float(np.mean(aucs)), 4) if aucs else 0.0,
        "roc_auc_min": round(float(np.min(aucs)), 4) if aucs else 0.0,
        "average_precision_mean": round(float(np.mean(aps)), 4) if aps else 0.0,
        "f1_mean": round(float(np.mean(f1s)), 4) if f1s else 0.0,
    }


def train_pe_model(force: bool = False) -> dict[str, Any]:
    if PE_META_PATH.exists() and PE_METRICS_PATH.exists() and not force:
        return json.loads(PE_METRICS_PATH.read_text(encoding="utf-8"))

    dataframe = load_clamp_dataframe()
    target = "class"
    feature_columns = [
        column
        for column in dataframe.columns
        if column not in {target, "packer_type"} and dataframe[column].nunique() > 1
    ]
    X = dataframe[feature_columns].astype(float)
    y = dataframe[target].astype(int).to_numpy()
    groups = dataframe["packer_type"].astype(str)

    X_train_full, X_test, y_train_full, y_test = train_test_split(
        X, y, test_size=0.2, random_state=RANDOM_STATE, stratify=y
    )
    X_train, X_valid, y_train, y_valid = train_test_split(
        X_train_full,
        y_train_full,
        test_size=0.125,
        random_state=RANDOM_STATE,
        stratify=y_train_full,
    )

    model = _new_model()
    model.fit(
        X_train,
        y_train,
        eval_set=[(X_valid, y_valid)],
        verbose=False,
    )
    valid_scores = model.predict_proba(X_valid)[:, 1]
    threshold_f1 = _select_threshold(y_valid, valid_scores)
    threshold_fpr_1 = _threshold_at_fpr(y_valid, valid_scores, 0.01)
    threshold_recall_95 = _threshold_at_recall(y_valid, valid_scores, 0.95)
    test_scores = model.predict_proba(X_test)[:, 1]

    metrics = {
        "model": "pe",
        "model_name": "PE header triage model",
        "version": f"pe-xgb-{datetime.now(timezone.utc).strftime('%Y%m%d')}",
        "dataset_version": DATASET_VERSION,
        "created_at": _now(),
        "algorithm": "XGBoost (histogram tree method)",
        "target": "class (1 = malicious, 0 = benign)",
        "data": {
            "processed_file": CLAMP_PROCESSED.relative_to(CLAMP_PROCESSED.parents[2]).as_posix(),
            "rows": int(len(dataframe)),
            "features": len(feature_columns),
            "positive_count": int(y.sum()),
            "negative_count": int((1 - y).sum()),
            "split": {
                "train": int(len(X_train)),
                "validation": int(len(X_valid)),
                "test": int(len(X_test)),
            },
            "group_column": "packer_type",
        },
        "feature_columns": feature_columns,
        "thresholds": {
            "f1_optimal": round(float(threshold_f1), 4),
            "fpr_at_1_percent": round(float(threshold_fpr_1), 4),
            "recall_at_95_percent": round(float(threshold_recall_95), 4),
        },
        "validation": _classification_metrics(y_valid, valid_scores, threshold_f1),
        "test": _classification_metrics(y_test, test_scores, threshold_f1),
        "test_at_0_5": _classification_metrics(y_test, test_scores, 0.5),
        "cross_validation": _cross_validate(X_train_full, y_train_full),
        "grouped_stress_test": _grouped_stress_test(X, y, groups),
        "best_iteration": int(getattr(model, "best_iteration", 0) or 0),
    }

    importance = model.feature_importances_
    metrics["feature_importance"] = [
        {"feature": feature, "gain": round(float(value), 6)}
        for feature, value in sorted(
            zip(feature_columns, importance, strict=False), key=lambda item: item[1], reverse=True
        )
    ]
    metrics["plots"] = _plot_diagnostics(
        "pe", y_test, test_scores, threshold_f1, feature_columns, importance
    )
    metrics["limitations"] = [
        "ClaMP is a historical, header-only dataset. It does not represent current malware.",
        "Random-split scores are near-perfect because the source corpus is separable; the grouped "
        "packer stress test is the more realistic estimate.",
        "The model cannot detect behavior that only appears at runtime.",
        "A model score is supporting evidence, not a verdict. Rules and analyst review are required.",
    ]

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    model.save_model(PE_MODEL_PATH)
    metadata = {
        "model_path": PE_MODEL_PATH.name,
        "feature_columns": feature_columns,
        "threshold": threshold_f1,
        "version": metrics["version"],
        "dataset_version": DATASET_VERSION,
        "target": "malicious",
    }
    _write_json(PE_META_PATH, metadata)
    _write_json(PE_METRICS_PATH, metrics)
    return metrics


def train_mouse_model(force: bool = False) -> dict[str, Any]:
    if MOUSE_META_PATH.exists() and MOUSE_METRICS_PATH.exists() and not force:
        return json.loads(MOUSE_METRICS_PATH.read_text(encoding="utf-8"))

    dataframe = load_mouse_dataframe()
    X = dataframe[FEATURE_COLUMNS].astype(float)
    y = dataframe["label_bot"].astype(int).to_numpy()

    X_train_full, X_test, y_train_full, y_test = train_test_split(
        X, y, test_size=0.2, random_state=RANDOM_STATE, stratify=y
    )
    X_train, X_valid, y_train, y_valid = train_test_split(
        X_train_full,
        y_train_full,
        test_size=0.125,
        random_state=RANDOM_STATE,
        stratify=y_train_full,
    )

    model = _new_model()
    model.fit(X_train, y_train, eval_set=[(X_valid, y_valid)], verbose=False)
    valid_scores = model.predict_proba(X_valid)[:, 1]
    threshold_f1 = _select_threshold(y_valid, valid_scores)
    threshold_fpr_5 = _threshold_at_fpr(y_valid, valid_scores, 0.05)
    threshold_recall_90 = _threshold_at_recall(y_valid, valid_scores, 0.90)
    test_scores = model.predict_proba(X_test)[:, 1]

    metrics = {
        "model": "mouse",
        "model_name": "Human vs automation mouse model",
        "version": f"mouse-xgb-{datetime.now(timezone.utc).strftime('%Y%m%d')}",
        "dataset_version": DATASET_VERSION,
        "created_at": _now(),
        "algorithm": "XGBoost (histogram tree method)",
        "target": "label_bot (1 = automated, 0 = human)",
        "data": {
            "processed_file": MOUSE_PROCESSED.relative_to(MOUSE_PROCESSED.parents[2]).as_posix(),
            "rows": int(len(dataframe)),
            "features": len(FEATURE_COLUMNS),
            "bot_count": int(y.sum()),
            "human_count": int((1 - y).sum()),
            "split": {
                "train": int(len(X_train)),
                "validation": int(len(X_valid)),
                "test": int(len(X_test)),
            },
        },
        "feature_columns": FEATURE_COLUMNS,
        "thresholds": {
            "f1_optimal": round(float(threshold_f1), 4),
            "fpr_at_5_percent": round(float(threshold_fpr_5), 4),
            "recall_at_90_percent": round(float(threshold_recall_90), 4),
        },
        "validation": _classification_metrics(y_valid, valid_scores, threshold_f1),
        "test": _classification_metrics(y_test, test_scores, threshold_f1),
        "test_at_0_5": _classification_metrics(y_test, test_scores, 0.5),
        "cross_validation": _cross_validate(X_train_full, y_train_full),
        "best_iteration": int(getattr(model, "best_iteration", 0) or 0),
    }

    geometry_columns = [
        column
        for column in FEATURE_COLUMNS
        if column
        not in {
            "duration",
            "dt_mean",
            "dt_std",
            "dt_cv",
            "dt_entropy",
            "pause_ratio",
            "pause_count",
            "pause_mean",
            "speed_mean",
            "speed_std",
            "speed_cv",
            "speed_max",
            "speed_p95",
            "speed_entropy",
            "accel_mean_abs",
            "accel_std",
            "accel_cv",
            "jerk_std",
        }
    ]
    ablation_model = XGBClassifier(
        n_estimators=400,
        max_depth=6,
        learning_rate=0.05,
        subsample=0.9,
        colsample_bytree=0.9,
        min_child_weight=2,
        gamma=0.1,
        reg_lambda=1.0,
        eval_metric="logloss",
        random_state=RANDOM_STATE,
        n_jobs=-1,
        tree_method="hist",
    )
    ablation_model.fit(X_train[geometry_columns], y_train, verbose=False)
    ablation_scores = ablation_model.predict_proba(X_test[geometry_columns])[:, 1]
    metrics["ablation_geometry_only"] = {
        "feature_count": len(geometry_columns),
        **_classification_metrics(y_test, ablation_scores, 0.5),
    }

    importance = model.feature_importances_
    metrics["feature_importance"] = [
        {"feature": feature, "gain": round(float(value), 6)}
        for feature, value in sorted(
            zip(FEATURE_COLUMNS, importance, strict=False), key=lambda item: item[1], reverse=True
        )
    ]
    metrics["plots"] = _plot_diagnostics(
        "mouse", y_test, test_scores, threshold_f1, FEATURE_COLUMNS, importance
    )
    metrics["limitations"] = [
        "The public bot trajectories were synthesised by the dataset authors; real automation may "
        "look different.",
        "Near-perfect random-split performance is a property of this benchmark. It is not evidence "
        "of production accuracy.",
        "The geometry-only ablation performs at least as well as the full feature set, so event "
        "timing is not what makes this dataset easy. Browser and device sampling can still shift "
        "the features in production.",
        "This is not user identification or biometric authentication.",
    ]

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    model.save_model(MOUSE_MODEL_PATH)
    metadata = {
        "model_path": MOUSE_MODEL_PATH.name,
        "feature_columns": FEATURE_COLUMNS,
        "threshold": threshold_f1,
        "version": metrics["version"],
        "dataset_version": DATASET_VERSION,
        "target": "bot",
    }
    _write_json(MOUSE_META_PATH, metadata)
    _write_json(MOUSE_METRICS_PATH, metrics)
    return metrics


def train_all(force: bool = False) -> dict[str, Any]:
    return {
        "pe": train_pe_model(force=force),
        "mouse": train_mouse_model(force=force),
    }
