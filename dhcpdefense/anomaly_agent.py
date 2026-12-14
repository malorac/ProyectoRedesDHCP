"""Agente de detección de anomalías: Isolation Forest entrenado solo con tráfico normal."""
from __future__ import annotations

import logging
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from .bus import MessageBus
from .config import Config
from .features import FEATURE_NAMES, vector

log = logging.getLogger("anomaly")


class AnomalyAgent:
    name = "anomaly"

    def __init__(self, cfg: Config, bus: MessageBus) -> None:
        self.cfg, self.bus = cfg, bus
        self.model = None
        self.alerts = 0

    def fit(self, windows: list) -> None:
        x = np.array([vector(w["features"]) for w in windows], dtype=float)
        a = self.cfg.anomaly
        self.model = IsolationForest(n_estimators=a.n_estimators, contamination=a.contamination,
                                     random_state=a.random_state).fit(x)

    def save(self, path: str) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"model": self.model, "features": FEATURE_NAMES}, path)

    def load(self, path: str) -> None:
        data = joblib.load(path)
        if data["features"] != FEATURE_NAMES:
            raise ValueError("El modelo se entrenó con otro conjunto de características.")
        self.model = data["model"]

    def score(self, features: dict) -> float:
        """Puntuación de anomalía: positiva cuando la ventana se aleja de lo normal."""
        x = np.array([vector(features)], dtype=float)
        return float(-self.model.decision_function(x)[0])

    def evaluate(self, window: dict):
        s = self.score(window["features"])
        if s <= 0:
            return None
        norm = min(1.0, s / self.cfg.anomaly.score_scale)
        return {"window_id": window["window_id"], "agent": self.name, "score": round(s, 4),
                "normalized": round(norm, 3), "wall_emit": window["wall_emit"]}

    async def run(self) -> None:
        queue = self.bus.subscribe("window.features")
        while True:
            msg = MessageBus.decode(await queue.get())
            if msg is None:
                break
            alert = self.evaluate(msg["payload"])
            if alert:
                self.alerts += 1
                self.bus.publish("alert", self.name, alert)
