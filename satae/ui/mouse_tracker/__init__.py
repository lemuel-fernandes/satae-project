"""Bidirectional mouse-trajectory recorder for Streamlit.

The component is plain HTML and JavaScript, so it works without a Node build
step. It records pointer positions inside a bounded pad and returns
``{"points": [[x, y, seconds], ...]}`` to Python.
"""

from __future__ import annotations

from pathlib import Path

import streamlit.components.v1 as components

_FRONTEND = Path(__file__).resolve().parent / "frontend"

_component = components.declare_component("satae_mouse_tracker", path=str(_FRONTEND))


def mouse_tracker(height: int = 380, key: str | None = None):
    """Render the recorder and return the last payload, or ``None``."""
    return _component(height=height, key=key, default=None)
