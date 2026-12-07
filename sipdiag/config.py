from __future__ import annotations

import json
from pathlib import Path

DEFAULT_PATH = Path(__file__).with_name("default_config.json")


def load_config(path: str | Path | None = None, overrides: dict | None = None) -> dict:
    cfg = json.loads(DEFAULT_PATH.read_text())
    if path:
        _merge(cfg, json.loads(Path(path).read_text()))
    if overrides:
        _merge(cfg, overrides)
    return cfg


def _merge(base: dict, extra: dict):
    for k, v in extra.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v
