import pathlib

import streamlit.components.v1 as components

_COMPONENT_PATH = pathlib.Path(__file__).parent / "frontend"

_mouse_tracker_component = components.declare_component(
    "mouse_tracker",
    path=str(_COMPONENT_PATH),
)


def mouse_tracker(recording: bool = False, height: int = 320, key: str | None = None):
    """Render the mouse tracking component.

    Args:
        recording: When True, the component captures mouse movement.
        height: Height of the component in pixels.
        key: Streamlit key for the component.

    Returns:
        A list of [x, y, timestamp] points captured while recording.
    """

    return _mouse_tracker_component(
        recording=recording,
        height=height,
        key=key,
    )
