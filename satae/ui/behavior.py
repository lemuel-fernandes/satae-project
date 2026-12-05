"""Behavioral human-versus-automation page."""

from __future__ import annotations

import json
from typing import Any

import streamlit as st

from satae.analysis import analyze_behavior
from satae.storage import AnalysisStore
from satae.ui.common import empty_state, page_header, render_result
from satae.ui.mouse_tracker import mouse_tracker


@st.cache_data(show_spinner="Loading the public mouse-trajectory dataset...")
def _examples() -> dict[str, list[dict[str, Any]]]:
    from satae.ml.datasets import iter_mouse_trajectories

    humans: list[dict[str, Any]] = []
    bots: list[dict[str, Any]] = []
    for identifier, points, label in iter_mouse_trajectories():
        if len(points) < 40:
            continue
        bucket = humans if label == 1 else bots
        if len(bucket) < 6:
            bucket.append({"id": identifier, "points": points, "label": label})
        if len(humans) >= 6 and len(bots) >= 6:
            break
    return {"human": humans, "bot": bots}


def _save(store: AnalysisStore, result) -> None:
    saved = st.session_state.setdefault("saved_analysis_ids", set())
    if result.id not in saved:
        store.save(result)
        saved.add(result.id)
    st.session_state["behavior_result"] = result


def _parse_points(raw: str) -> list[list[float]]:
    payload = json.loads(raw)
    if isinstance(payload, dict):
        payload = payload.get("points", [])
    if not isinstance(payload, list) or len(payload) < 3:
        raise ValueError("Provide at least three [x, y, timestamp] points.")
    points: list[list[float]] = []
    for item in payload:
        if not isinstance(item, (list, tuple)) or len(item) < 3:
            raise ValueError("Each point must be a list of three numbers: [x, y, timestamp].")
        points.append([float(item[0]), float(item[1]), float(item[2])])
    return points


def render(store: AnalysisStore) -> None:
    page_header(
        "Behavior check",
        "Compare pointer movement with a public human-versus-automation benchmark. "
        "This is a risk signal, not a CAPTCHA and not a biometric identity check.",
    )

    context = st.radio(
        "Who is reading the result?",
        options=["website", "user"],
        format_func=lambda value: (
            "Website owner / fraud team" if value == "website" else "I am the person being tested"
        ),
        horizontal=True,
    )

    tabs = st.tabs(["Record your own", "Public dataset example", "Paste a trajectory"])

    with tabs[0]:
        st.markdown(
            "Start recording, move the pointer across the pad for a few seconds, then stop. "
            "The recording stays in your browser until you choose to analyze it."
        )
        value = mouse_tracker(height=390, key="live-mouse-recorder")
        if value and isinstance(value, dict) and value.get("points"):
            st.session_state["live_points"] = value["points"]
            st.caption(
                f"Captured {len(value['points'])} points over {value.get('duration', 0):.1f} seconds."
            )
        live_points = st.session_state.get("live_points", [])
        if live_points:
            columns = st.columns([1, 1, 2])
            with columns[0]:
                if st.button("Analyze recording", type="primary", use_container_width=True):
                    result = analyze_behavior(
                        live_points, source="live browser recording", context=context
                    )
                    _save(store, result)
            with columns[1]:
                if st.button("Discard recording", use_container_width=True):
                    st.session_state.pop("live_points", None)
                    st.session_state.pop("behavior_result", None)
                    st.rerun()
            with columns[2]:
                st.caption(
                    "Tip: a short, perfectly straight movement is not enough to accuse a user. "
                    "Combine repeated sessions with account and request-rate data."
                )
        else:
            st.caption("No recording captured yet.")

    with tabs[1]:
        st.markdown(
            "Load a real trajectory from the public benchmark used to train the model. "
            "This is useful for checking that the pipeline behaves as documented."
        )
        try:
            examples = _examples()
        except Exception as exc:  # noqa: BLE001 - network or missing file
            st.warning(
                "The public dataset is not available locally. Run "
                "`python scripts/download_data.py` and reload this page."
            )
            st.caption(f"Details: {type(exc).__name__}")
            examples = {"human": [], "bot": []}

        left, right = st.columns(2)
        with left:
            human_options = {
                f"Human {index + 1} ({item['id']}, {len(item['points'])} points)": item
                for index, item in enumerate(examples["human"])
            }
            human_choice = st.selectbox(
                "Human example", options=list(human_options), key="human-example"
            )
            if human_choice and st.button("Analyze human example", use_container_width=True):
                item = human_options[human_choice]
                result = analyze_behavior(
                    item["points"],
                    source=f"public dataset human sample {item['id']}",
                    context=context,
                )
                _save(store, result)
        with right:
            bot_options = {
                f"Automated {index + 1} ({item['id']}, {len(item['points'])} points)": item
                for index, item in enumerate(examples["bot"])
            }
            bot_choice = st.selectbox(
                "Automated example", options=list(bot_options), key="bot-example"
            )
            if bot_choice and st.button("Analyze automated example", use_container_width=True):
                item = bot_options[bot_choice]
                result = analyze_behavior(
                    item["points"],
                    source=f"public dataset automated sample {item['id']}",
                    context=context,
                )
                _save(store, result)

    with tabs[2]:
        st.markdown(
            "Paste JSON in the form `[[x, y, milliseconds], ...]` or "
            '`{"points": [[x, y, milliseconds], ...]}`.'
        )
        raw = st.text_area(
            "Trajectory JSON",
            value="",
            height=180,
            placeholder="[[12, 40, 0], [18, 44, 16], [25, 51, 33]]",
        )
        if st.button("Analyze pasted trajectory", disabled=not raw.strip()):
            try:
                points = _parse_points(raw)
            except (ValueError, TypeError, json.JSONDecodeError) as exc:
                st.error(f"Could not read the trajectory: {exc}")
            else:
                result = analyze_behavior(points, source="pasted trajectory", context=context)
                _save(store, result)

    result = st.session_state.get("behavior_result")
    if result is not None:
        st.divider()
        render_result(result, key_prefix="behavior")
    else:
        empty_state(
            "No behavior analysis yet",
            "Record a session, load a dataset example, or paste points. Results are saved "
            "locally so you can revisit them in History.",
        )

    with st.expander("What the features mean", expanded=False):
        st.markdown(
            """
- **Timing regularity** (`dt_cv`, `dt_entropy`): scripted events often arrive at a nearly constant interval.
- **Speed and acceleration** (`speed_cv`, `accel_cv`): people speed up, slow down, and correct.
- **Path shape** (`straightness`, `turn_std`): human aiming usually includes small curves and overshoot.
- **Pauses** (`pause_ratio`): reading and decision time produce gaps.
- **Sampling rate**: some automation emits dense synthetic events, but high-rate devices can look similar.

The model is trained on the public `buy22/Human-Bot-Classifier-based-on-mouse-movement`
dataset. Its near-perfect benchmark score is a property of that dataset and is not a
production accuracy claim. See **Model performance**.
            """
        )
