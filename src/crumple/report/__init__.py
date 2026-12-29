"""One self-contained HTML page with the results. No server, no network, fonts included."""

from __future__ import annotations

import base64
import copy
import json
from importlib import resources
from typing import Any

from ..explain import CARRIERS, FAMILIES

_FONTS = (("Sofia Sans", "text.woff2"), ("Sofia Sans Extra Condensed", "display.woff2"))


def _for_script(value: Any) -> str:
    # "<" can only appear inside JSON strings, so escaping it keeps </script> from ending the block.
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).replace("<", "\\u003c")


def _slim(data: dict[str, Any]) -> dict[str, Any]:
    """The page needs sentences, not full attack plans. Those stay in benchmark.json."""
    data = copy.deepcopy(data)
    for row in data.get("defenses", ()):
        row["cells"] = {k: {"runs": c["runs"], "summary": c["summary"]} for k, c in row["cells"].items()}
        row.pop("replay", None)
    return data


def _labels() -> dict[str, Any]:
    from ..bench import lab_target
    from ..defenses import REGISTRY

    return {
        "routes": {k: {"label": v[0], "detail": v[1]} for k, v in CARRIERS.items()},
        "disguises": FAMILIES,
        "defenses": {name: lab_target(name).defense.title for name in REGISTRY},
    }


def render(data: dict[str, Any] | None, live: bool = False) -> str:
    folder = resources.files("crumple.report")
    fonts = "".join(
        f'@font-face{{font-family:"{family}";font-weight:1 1000;font-display:swap;'
        f"src:url(data:font/woff2;base64,{base64.b64encode(folder.joinpath(file).read_bytes()).decode()})}}\n"
        for family, file in _FONTS
    )
    page = folder.joinpath("template.html").read_text(encoding="utf-8")
    return (
        page.replace("/*FONTS*/", fonts)
        .replace("/*DATA*/null", _for_script(_slim(data) if data else None))
        .replace("/*LABELS*/null", _for_script(_labels()))
        .replace("/*LIVE*/false", "true" if live else "false")
    )
