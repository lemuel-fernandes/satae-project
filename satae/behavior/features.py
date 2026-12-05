"""Behavioral feature extraction for human-vs-automation detection."""

from __future__ import annotations

from collections.abc import Iterable

import numpy as np

from satae.domain import Finding, Severity

FEATURE_VERSION = "mouse-features-v2"

FEATURE_COLUMNS = [
    "n_points",
    "duration",
    "path_length",
    "net_displacement",
    "straightness",
    "efficiency",
    "x_range",
    "y_range",
    "bbox_area",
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
    "turn_mean_abs",
    "turn_std",
    "turn_max_abs",
    "direction_changes",
    "dt_mean",
    "dt_std",
    "dt_cv",
    "dt_entropy",
    "pause_ratio",
    "pause_count",
    "pause_mean",
    "step_mean",
    "step_std",
    "step_cv",
    "jitter",
]


def _entropy(values: np.ndarray, bins: int = 20) -> float:
    if values.size == 0:
        return 0.0
    histogram, _ = np.histogram(values, bins=bins)
    probabilities = histogram / histogram.sum()
    probabilities = probabilities[probabilities > 0]
    return float(-(probabilities * np.log2(probabilities)).sum())


def clean_points(points: Iterable[Iterable[float]]) -> np.ndarray:
    """Normalize [x, y, timestamp] points to seconds and a monotonic timeline."""
    array = np.asarray(list(points), dtype=float)
    if array.ndim != 2 or array.shape[1] < 3:
        return np.empty((0, 3), dtype=float)
    array = array[:, :3]
    array = array[np.isfinite(array).all(axis=1)]
    if array.size == 0:
        return np.empty((0, 3), dtype=float)

    # Some collectors send milliseconds. Convert when intervals are clearly ms.
    if np.median(np.abs(np.diff(array[:, 2]))) > 5:
        array[:, 2] = array[:, 2] / 1000.0

    order = np.argsort(array[:, 2], kind="stable")
    array = array[order]
    keep = np.concatenate([[True], np.diff(array[:, 2]) > 0])
    return array[keep]


def extract_behavior_features(points: Iterable[Iterable[float]]) -> dict[str, float]:
    """Compute interpretable kinematic and timing features.

    The same function is used for training and for live recordings so the model
    never sees a different feature definition at inference time.
    """
    array = clean_points(points)
    if len(array) < 3:
        return {name: 0.0 for name in FEATURE_COLUMNS}

    x = array[:, 0]
    y = array[:, 1]
    t = array[:, 2]
    dt = np.diff(t)
    dx = np.diff(x)
    dy = np.diff(y)
    distance = np.hypot(dx, dy)
    speed = distance / dt
    acceleration = np.diff(speed) / dt[:-1]
    jerk = np.diff(acceleration) / dt[:-2] if len(acceleration) > 1 else np.array([0.0])
    angles = np.arctan2(dy, dx)
    turns = np.diff(angles)
    turns = np.arctan2(np.sin(turns), np.cos(turns))

    net = float(np.hypot(x[-1] - x[0], y[-1] - y[0]))
    path_length = float(distance.sum())
    duration = float(t[-1] - t[0])
    bbox_area = float((x.max() - x.min()) * (y.max() - y.min()))
    pauses = dt[dt > 0.2]
    epsilon = 1e-9

    features = {
        "n_points": float(len(array)),
        "duration": duration,
        "path_length": path_length,
        "net_displacement": net,
        "straightness": net / (path_length + epsilon),
        "efficiency": path_length / (net + epsilon),
        "x_range": float(x.max() - x.min()),
        "y_range": float(y.max() - y.min()),
        "bbox_area": bbox_area,
        "speed_mean": float(speed.mean()),
        "speed_std": float(speed.std()),
        "speed_cv": float(speed.std() / (speed.mean() + epsilon)),
        "speed_max": float(speed.max()),
        "speed_p95": float(np.percentile(speed, 95)),
        "speed_entropy": _entropy(speed),
        "accel_mean_abs": float(np.abs(acceleration).mean()) if len(acceleration) else 0.0,
        "accel_std": float(acceleration.std()) if len(acceleration) else 0.0,
        "accel_cv": (
            float(acceleration.std() / (np.abs(acceleration).mean() + epsilon))
            if len(acceleration)
            else 0.0
        ),
        "jerk_std": float(jerk.std()) if len(jerk) else 0.0,
        "turn_mean_abs": float(np.abs(turns).mean()) if len(turns) else 0.0,
        "turn_std": float(turns.std()) if len(turns) else 0.0,
        "turn_max_abs": float(np.abs(turns).max()) if len(turns) else 0.0,
        "direction_changes": (float((np.abs(turns) > 0.2).mean()) if len(turns) else 0.0),
        "dt_mean": float(dt.mean()),
        "dt_std": float(dt.std()),
        "dt_cv": float(dt.std() / (dt.mean() + epsilon)),
        "dt_entropy": _entropy(dt),
        "pause_ratio": float((dt > 0.2).mean()),
        "pause_count": float((dt > 0.2).sum()),
        "pause_mean": float(pauses.mean()) if len(pauses) else 0.0,
        "step_mean": float(distance.mean()),
        "step_std": float(distance.std()),
        "step_cv": float(distance.std() / (distance.mean() + epsilon)),
        "jitter": (
            float(np.abs(np.diff(dx)).mean() + np.abs(np.diff(dy)).mean()) if len(dx) > 1 else 0.0
        ),
    }
    return {name: float(features.get(name, 0.0)) for name in FEATURE_COLUMNS}


def behavior_heuristics(features: dict[str, float]) -> list[Finding]:
    """Return interpretable bot/human signals.

    These rules are deliberately conservative. They explain why a session looks
    automated without pretending to identify a specific person or device.
    """
    findings: list[Finding] = []
    n_points = features.get("n_points", 0)
    duration = features.get("duration", 0)

    if n_points < 10 or duration < 0.3:
        findings.append(
            Finding(
                rule_id="BEH000",
                title="Insufficient interaction sample",
                severity=Severity.INFO,
                category="Sample quality",
                description="The recording is too short for a reliable behavioral decision.",
                evidence=f"{int(n_points)} points over {duration:.2f} seconds",
                weight=0,
            )
        )
        return findings

    regular_timing = features.get("dt_cv", 1.0) < 0.08 and features.get("dt_entropy", 0) < 1.0
    regular_speed = features.get("speed_cv", 1.0) < 0.12
    linear_path = (
        features.get("straightness", 0) > 0.97 and features.get("turn_mean_abs", 1.0) < 0.03
    )
    no_pauses = features.get("pause_ratio", 1.0) < 0.02 and duration > 2.0
    perfect_turns = features.get("turn_std", 1.0) < 0.02 and n_points >= 20
    fast_sampling = n_points / max(duration, 0.001) > 120

    if regular_timing:
        findings.append(
            Finding(
                rule_id="BEH010",
                title="Unnaturally regular event timing",
                severity=Severity.HIGH,
                category="Timing",
                description="Inter-event intervals are nearly constant. Human pointer input usually "
                "contains pauses, acceleration, and small timing irregularities.",
                evidence=f"dt_cv={features.get('dt_cv', 0):.4f}, "
                f"dt_entropy={features.get('dt_entropy', 0):.2f}",
                weight=28,
            )
        )
    if regular_speed:
        findings.append(
            Finding(
                rule_id="BEH011",
                title="Near-constant pointer speed",
                severity=Severity.HIGH,
                category="Kinematics",
                description="Speed changes very little across the session, which is typical of "
                "scripted or interpolated movement.",
                evidence=f"speed_cv={features.get('speed_cv', 0):.4f}",
                weight=24,
            )
        )
    if linear_path:
        findings.append(
            Finding(
                rule_id="BEH012",
                title="Nearly straight, low-curvature trajectory",
                severity=Severity.MEDIUM,
                category="Trajectory",
                description="The path is almost perfectly straight. People usually produce small "
                "corrections and curvature even when aiming at a target.",
                evidence=f"straightness={features.get('straightness', 0):.4f}, "
                f"turn_mean_abs={features.get('turn_mean_abs', 0):.4f}",
                weight=18,
            )
        )
    if no_pauses:
        findings.append(
            Finding(
                rule_id="BEH013",
                title="No human-like pauses",
                severity=Severity.MEDIUM,
                category="Timing",
                description="The session contains no meaningful pauses, which is unusual for a "
                "person reading or deciding where to move next.",
                evidence=f"pause_ratio={features.get('pause_ratio', 0):.4f}",
                weight=14,
            )
        )
    if perfect_turns:
        findings.append(
            Finding(
                rule_id="BEH014",
                title="Unnaturally uniform turn angles",
                severity=Severity.MEDIUM,
                category="Trajectory",
                description="Direction changes have almost no variance. This is more consistent with "
                "a generated trajectory than with hand movement.",
                evidence=f"turn_std={features.get('turn_std', 0):.5f}",
                weight=14,
            )
        )
    if fast_sampling:
        findings.append(
            Finding(
                rule_id="BEH015",
                title="Very high sampling rate",
                severity=Severity.LOW,
                category="Timing",
                description="The recording contains many points per second. Some automation tools "
                "emit dense synthetic events; some real devices also sample quickly.",
                evidence=f"{n_points / max(duration, 0.001):.0f} points/second",
                weight=8,
            )
        )

    human_signals = []
    if features.get("pause_ratio", 0) >= 0.05:
        human_signals.append("natural pauses")
    if features.get("turn_std", 0) >= 0.05:
        human_signals.append("variable turn angles")
    if features.get("speed_cv", 0) >= 0.2:
        human_signals.append("variable speed")
    if features.get("jitter", 0) >= 0.5:
        human_signals.append("micro-jitter")
    if human_signals:
        findings.append(
            Finding(
                rule_id="BEH100",
                title="Human-like movement signals",
                severity=Severity.INFO,
                category="Human signals",
                description="Several features are consistent with hand-driven pointer movement. "
                "This reduces, but does not eliminate, suspicion.",
                evidence=", ".join(human_signals),
                weight=0,
            )
        )

    return findings
