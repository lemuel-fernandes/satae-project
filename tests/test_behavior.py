from __future__ import annotations

import math
import random

from satae.analysis import analyze_behavior
from satae.behavior.features import FEATURE_COLUMNS, extract_behavior_features


def _bot_trajectory() -> list[list[float]]:
    return [[index * 4.0, 40.0 + index * 2.0, index * 16.0] for index in range(160)]


def _human_trajectory() -> list[list[float]]:
    random.seed(7)
    points = []
    x, y, timestamp, angle = 10.0, 200.0, 0.0, 0.0
    for _ in range(140):
        angle += random.uniform(-0.28, 0.28)
        speed = random.uniform(0.8, 4.5)
        x += math.cos(angle) * speed + random.uniform(-0.4, 0.4)
        y += math.sin(angle) * speed + random.uniform(-0.4, 0.4)
        timestamp += random.choice([16, 16, 17, 24, 33, 50, 180, 320])
        points.append([x, y, timestamp])
    return points


def test_feature_columns_are_stable() -> None:
    features = extract_behavior_features(_human_trajectory())
    assert set(features) == set(FEATURE_COLUMNS)
    assert features["n_points"] > 100
    assert features["duration"] > 0


def test_short_recording_is_reported_as_insufficient() -> None:
    result = analyze_behavior([[0, 0, 0], [1, 1, 10]])
    assert result.findings[0].rule_id == "BEH000"
    assert result.verdict in {"Unknown", "Human-like"}


def test_automated_trajectory_scores_higher_than_human_trajectory() -> None:
    bot = analyze_behavior(_bot_trajectory(), source="test bot")
    human = analyze_behavior(_human_trajectory(), source="test human")
    assert bot.verdict == "Bot-like"
    assert bot.risk_score > human.risk_score
    assert bot.model_probability is not None
    assert bot.recommendations
    assert human.recommendations
