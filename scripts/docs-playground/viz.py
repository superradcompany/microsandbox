"""Plot helpers for the Microsandbox Python playground."""

import json
import math
import re

_series = []


def _add(kind, x, y, color):
    if color is not None and not re.fullmatch(r"#[0-9a-fA-F]{6}", color):
        raise ValueError("Use a six-digit hex color such as '#805ad5'")
    if len(_series) >= 128:
        raise ValueError("Use at most 128 series per plot")
    remaining = 6000 - sum(len(s["points"]) for s in _series)
    points = []
    for a, b in zip(x, y, strict=True):
        if len(points) >= remaining:
            raise ValueError("Use at most 6000 points per plot")
        if not (math.isfinite(a) and math.isfinite(b) and max(abs(a), abs(b)) <= 1e100):
            raise ValueError("Plot coordinates must be finite and between -1e100 and 1e100")
        points.append((float(a), float(b)))
    if not points:
        raise ValueError("Provide at least one point")
    _series.append({"kind": kind, "points": points, "color": color})


def plot(x, y, color=None):
    """Connect points in the order supplied."""
    _add("line", x, y, color)


def scatter(x, y, color=None):
    """Draw dots, colored in sequence unless you specify a color."""
    _add("scatter", x, y, color)


def bar(x, y, color=None):
    """Draw vertical bars from zero to each y value."""
    _add("bar", x, y, color)


def show(title="Plot", *, axes=True):
    """Display the current figure. Hide the axes to keep both scales equal."""
    if not _series:
        raise ValueError("Call plot(), scatter() or bar() before show()")
    figure = {"title": str(title), "axes": bool(axes), "series": _series}
    # One framed JSON record shares the worker's bounded stdout stream with
    # regular print calls. No markup or executable code crosses this boundary.
    data = json.dumps(figure, separators=(",", ":"), allow_nan=False)
    if len(data) > 120 * 1024:
        raise ValueError("Plot too large. Try fewer points.")
    print("\x1emsb-plot:" + data)
    _series.clear()
