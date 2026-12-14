"""Agente de decisión y mitigación: motor de reglas con puntuación ponderada."""
from __future__ import annotations

import asyncio
import logging
import time
from collections import OrderedDict
from typing import Optional

from .bus import MessageBus
from .config import Config
from .mitigation import Mitigator

log = logging.getLogger("decision")


class DecisionAgent:
    name = "decision"

    def __init__(self, cfg: Config, bus: MessageBus, mitigator: Mitigator) -> None:
        self.cfg, self.bus, self.mitigator = cfg, bus, mitigator
        self._windows: "OrderedDict[int, dict]" = OrderedDict()
        self._alert_ends: list = []        # (window_id, end) de ventanas con alerta ya evaluadas
        self.counts = {"discard": 0, "observe": 0, "mitigate": 0}

    # ---------- evaluación pura (sin E/S, fácil de probar) ----------
    def score(self, window: dict, alerts: dict, previous_alert: bool) -> tuple:
        d, w = self.cfg.decision, self.cfg.decision.weights
        f, rules = window["features"], []

        def add(name: str, weight: float, detail: str) -> None:
            if weight > 0:
                rules.append({"rule": name, "weight": round(weight, 2), "detail": detail})

        if f["n_unauth_server_msgs"] > 0:
            add("servidor_no_autorizado", w["servidor_no_autorizado"],
                f"{int(f['n_unauth_server_msgs'])} mensajes de servidor desde origen fuera de la lista")
        if f["n_unique_servers"] > 1:
            add("varios_servidores", w["varios_servidores"],
                f"{int(f['n_unique_servers'])} servidores distintos respondieron en la ventana")
        if f["n_opt121_suspect"] > 0:
            add("ruta_opcion121_sospechosa", w["ruta_opcion121_sospechosa"],
                f"{int(f['n_opt121_suspect'])} mensajes con rutas fuera de las redes permitidas")
        if f["n_malformed"] > 0:
            add("paquetes_fuera_de_limites", w["paquetes_fuera_de_limites"],
                f"{int(f['n_malformed'])} paquetes con longitud o tipo de opción inválido")
        if f["n_discover"] >= d.discover_burst_min and f["n_unique_clients"] >= d.discover_unique_min:
            add("rafaga_de_discover", w["rafaga_de_discover"],
                f"{int(f['n_discover'])} DISCOVER de {int(f['n_unique_clients'])} clientes distintos")
        if "monitor" in alerts and "anomaly" in alerts:
            add("ambos_agentes", w["ambos_agentes"], "monitoreo y anomalías alertaron en la misma ventana")
        if "anomaly" in alerts:
            norm = alerts["anomaly"].get("normalized", 0.0)
            add("puntuacion_de_anomalia", w["puntuacion_de_anomalia"] * norm, f"puntuación normalizada {norm}")
        if previous_alert:
            add("persistencia", w["persistencia"], "hubo alerta en una ventana reciente")
        return round(sum(r["weight"] for r in rules), 3), rules

    @staticmethod
    def classify(rules: list) -> str:
        names = {r["rule"] for r in rules}
        for rule, label in (("ruta_opcion121_sospechosa", "opt121_hijack"),
                            ("servidor_no_autorizado", "rogue_server"),
                            ("paquetes_fuera_de_limites", "malformed"),
                            ("rafaga_de_discover", "starvation")):
            if rule in names:
                return label
        return "anomaly_generic"

    def targets(self, window: dict, attack: str) -> dict:
        ev, macs, ips = window["evidence"], [], []
        for src in ev["unauth_sources"] + ev["malformed_sources"]:
            macs.append(src["mac"]); ips.append(src["ip"])
        for r in ev["suspect_routes"]:
            macs.append(r["mac"]); ips.append(r["ip"])
        if attack == "starvation":
            total = max(1, int(window["features"]["n_discover"]))
            macs += [s["mac"] for s in ev["discover_sources"] if s["count"] >= max(5, 0.3 * total)]
        limit = self.cfg.decision.max_block_targets
        return {"macs": list(dict.fromkeys(macs))[:limit], "ips": list(dict.fromkeys(ips))[:limit]}

    def decide(self, window: dict, alerts: dict) -> dict:
        d = self.cfg.decision
        previous = any(end >= window["start"] - d.persistence_s and wid != window["window_id"]
                       for wid, end in self._alert_ends)
        total, rules = self.score(window, alerts, previous)
        action = "mitigate" if total >= d.confirm_threshold else "observe" if total >= d.observe_threshold else "discard"
        attack = self.classify(rules)
        now = time.time()
        return {"window_id": window["window_id"], "window_start": window["start"], "window_end": window["end"],
                "score": total, "action": action, "attack_type": attack, "rules": rules,
                "agents": sorted(alerts), "targets": self.targets(window, attack),
                "suspect_routes": window["evidence"]["suspect_routes"],
                "wall_emit": window["wall_emit"], "wall_confirm": now,
                "proc_latency_s": round(now - window["wall_emit"], 4), "gt_label": window.get("label")}

    # ---------- bucle del agente ----------
    async def run(self) -> None:
        queue = self.bus.subscribe("window.features", "alert")
        pending: dict = {}
        tasks: set = set()
        while True:
            msg = MessageBus.decode(await queue.get())
            if msg is None:
                break
            if msg["topic"] == "window.features":
                w = msg["payload"]
                self._windows[w["window_id"]] = w
                while len(self._windows) > self.cfg.decision.window_cache:
                    self._windows.popitem(last=False)
                continue
            alert = msg["payload"]
            entry = pending.setdefault(alert["window_id"], {"alerts": {}, "scheduled": False})
            entry["alerts"][alert["agent"]] = alert
            if not entry["scheduled"]:
                entry["scheduled"] = True
                task = asyncio.create_task(self._evaluate_later(alert["window_id"], pending))
                tasks.add(task)
                task.add_done_callback(tasks.discard)
        if tasks:
            await asyncio.gather(*tasks)

    async def _evaluate_later(self, window_id: int, pending: dict) -> None:
        await asyncio.sleep(self.cfg.decision.correlation_grace_s)
        entry = pending.pop(window_id, None)
        window: Optional[dict] = self._windows.get(window_id)
        if entry is None or window is None:
            return
        decision = self.decide(window, entry["alerts"])
        self._alert_ends.append((window_id, window["end"]))
        self._alert_ends = self._alert_ends[-50:]
        self.counts[decision["action"]] += 1
        self.bus.publish("decision", self.name, decision)
        if decision["action"] == "mitigate":
            result = await self.mitigator.mitigate(decision)
            result["window_id"], result["attack_type"] = window_id, decision["attack_type"]
            result["wall_confirm"] = decision["wall_confirm"]
            self.bus.publish("mitigation.result", self.name, result)
