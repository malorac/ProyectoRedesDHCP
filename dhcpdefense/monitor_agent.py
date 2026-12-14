"""Agente de monitoreo: estadísticas por ventana y alertas por puntuación z."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import Counter
from pathlib import Path
from typing import Optional

import numpy as np

from .bus import MessageBus
from .config import Config
from .features import FEATURE_NAMES, vector

log = logging.getLogger("monitor")
NEGATIVE_FEATURES = {"mean_gap_discover"}   # aquí una desviación hacia abajo es la anómala


class MonitorAgent:
    name = "monitor"

    def __init__(self, cfg: Config, bus: MessageBus, out_dir: Optional[str] = None) -> None:
        self.cfg, self.bus = cfg, bus
        self.mean = None
        self.std = None
        self.stats: Counter = Counter()
        self.out_dir = Path(out_dir) if out_dir else None

    # ---- entrenamiento de la línea base (solo tráfico normal) ----
    def fit(self, windows: list) -> None:
        x = np.array([vector(w["features"]) for w in windows], dtype=float)
        self.mean, self.std = x.mean(axis=0), x.std(axis=0)

    def save(self, path: str) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps({
            "features": FEATURE_NAMES, "mean": self.mean.tolist(), "std": self.std.tolist()},
            indent=2), encoding="utf-8")

    def load(self, path: str) -> None:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if data["features"] != FEATURE_NAMES:
            raise ValueError("La línea base se entrenó con otro conjunto de características.")
        self.mean, self.std = np.array(data["mean"]), np.array(data["std"])

    # ---- cálculo ----
    def zscores(self, features: dict) -> dict:
        x = np.array(vector(features), dtype=float)
        out = {}
        for i, name in enumerate(FEATURE_NAMES):
            floor = self.cfg.monitor.min_std.get(name, self.cfg.monitor.default_min_std)
            z = (x[i] - self.mean[i]) / max(float(self.std[i]), floor)
            out[name] = float(-z if name in NEGATIVE_FEATURES else z)
        return out

    def evaluate(self, window: dict) -> Optional[dict]:
        z = self.zscores(window["features"])
        flagged = {k: round(v, 2) for k, v in z.items() if v >= self.cfg.monitor.z_threshold}
        return {"window_id": window["window_id"], "agent": self.name,
                "score": round(max(z.values()), 2), "features": flagged,
                "wall_emit": window["wall_emit"]} if flagged else None

    # ---- bucle del agente ----
    async def run(self) -> None:
        queue = self.bus.subscribe("window.features")
        events_fh = None
        if self.out_dir:
            self.out_dir.mkdir(parents=True, exist_ok=True)
            events_fh = open(self.out_dir / "monitor_events.jsonl", "a", encoding="utf-8")
        ticker = asyncio.create_task(self._dump_stats_periodically())
        try:
            while True:
                msg = MessageBus.decode(await queue.get())
                if msg is None:
                    break
                window = msg["payload"]
                self._update_stats(window, events_fh)
                alert = self.evaluate(window)
                if alert:
                    self.stats["alerts"] += 1
                    self.bus.publish("alert", self.name, alert)
        finally:
            ticker.cancel()
            self._dump_stats()
            if events_fh:
                events_fh.close()

    def _update_stats(self, w: dict, fh) -> None:
        f = w["features"]
        self.stats["windows"] += 1
        for k in ("n_discover", "n_offer", "n_request", "n_ack", "n_opt121_msgs",
                  "n_malformed", "n_unauth_server_msgs"):
            self.stats[k] += int(f[k])
        ev = w["evidence"]
        if fh and (f["n_malformed"] or f["n_unauth_server_msgs"] or f["n_opt121_suspect"]):
            fh.write(json.dumps({"window_id": w["window_id"], "start": w["start"],
                                 "malformed": ev["malformed_samples"],
                                 "malformed_sources": ev["malformed_sources"],
                                 "unauth_sources": ev["unauth_sources"],
                                 "suspect_routes": ev["suspect_routes"]}) + "\n")
            fh.flush()

    def _dump_stats(self) -> None:
        if self.out_dir:
            data = dict(self.stats)
            data["updated"] = time.time()
            (self.out_dir / "monitor_stats.json").write_text(json.dumps(data, indent=2))

    async def _dump_stats_periodically(self) -> None:
        while True:
            await asyncio.sleep(self.cfg.monitor.stats_every_s)
            self._dump_stats()
